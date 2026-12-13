"""Opt-in pytest plugin that profiles specific functions, methods, and properties.

Measures CPU time and number of calls to each target, per test and in total,
how many happen inside Flask requests (including task handlers), who calls them,
and how many are repeats that a cache could skip.

Usage::

  python -m pytest -p scripts.fn_profile --profile-target models:Object.as1 \\
    --profile-target ids:translate_user_id -n 5 --dist=worksteal --disable-warnings tests

Targets are ``module:qualname``, eg ``models:Object.as1``, ``ids:translate_user_id``,
or ``atproto:ATProto.load``. They can be:

* module-level functions. These are also replaced in every module that already
  did ``from module import fn`` when the plugin starts. Modules imported later
  get the wrapped function anyway.
* methods, classmethods, and staticmethods. These are replaced on the named
  class, so they're also profiled in subclasses that inherit them. Subclasses
  that override them aren't, except when the override calls ``super()``; then
  the override shows up as the caller. Name the subclass's method to profile
  it directly.
* properties
* ndb ``ComputedProperty``\\s, eg ``models:Object.type``. These wrap the
  underlying function in place, since replacing the property itself would
  break the model.

Writes one JSON line per test to ``.pytest_cache/d/fn_profile/[worker].jsonl``,
then prints a summary and writes it to ``.pytest_cache/d/fn_profile/summary.txt``.
The summary has one section per target, with: call counts and CPU, overall and
inside requests; repeat kinds (below); a breakdown by label for targets in
:data:`BREAKDOWN`; top callers; top caller/caller's caller pairs; and top tests.

Each call is classified as one of:

* ``first``: first call with these args, or this object's state changed since
  its last call with them
* ``repeat_same_instance``: same ``self`` or ``cls`` (if any), args, and state
  as an earlier call in the same test. A per-instance cache would skip these.
  For functions and classmethods, this is just a repeat with the same args.
* ``repeat_other_instance``: different ndb entity with the same key, and same
  args and state, as an earlier call in the same request. A per-request cache
  keyed on entity key would skip these; a per-instance cache wouldn't.

Args are compared by ``repr``, which can be slow for big args; that time is
counted as profiler overhead and excluded from test CPU. State is only tracked
for targets in :data:`STATE`; for other targets, changes to ``self`` or args in
place aren't detected, so repeats may be overcounted. Targets nested inside
other targets are counted in both, so CPU percentages across targets can add up
to more than 100%. Calls that recurse into the same target are counted once, at
the outermost call.

``time.process_time()`` has 1µs resolution on macOS, so per-call numbers for
targets that take only a few microseconds are rough.
"""
from collections import Counter
import importlib
import json
from pathlib import Path
import sys
import time

import flask
from google.cloud import ndb
import pytest

KINDS = ('first', 'repeat_same_instance', 'repeat_other_instance')
COUNTERS = ('kinds', 'kinds_cpu', 'req_kinds', 'req_kinds_cpu', 'breakdown',
            'breakdown_cpu', 'req_callers', 'req_callers_cpu', 'req_caller_pairs')
AS1_SOURCES = ('our_as1', 'as2', 'bsky', 'mf2', 'nostr', 'farcaster')

# target => fn(self) that returns a hashable snapshot of the state it depends on
STATE = {
    'models:Object.as1': lambda obj: hash(repr((
        obj.key, obj.source_protocol, obj.extra_as1,
        *(getattr(obj, source) for source in AS1_SOURCES)))),
}
# target => fn(self) that returns a label to break calls down by
BREAKDOWN = {
    'models:Object.as1': lambda obj: next(
        (s for s in AS1_SOURCES if getattr(obj, s)), 'none'),
}

out = None
targets = []
state = None
# (target, id(self), args repr) => (self, state). holds refs so ids aren't reused
seen = {}
# stack of sets of (target, entity key, args repr, state). bottom is the test,
# outside requests
scopes = [set()]


def pytest_addoption(parser):
    parser.addoption('--profile-target', action='append', default=[],
                     help='module:qualname of a function, method, or property to profile. Repeatable.')


def is_worker(config):
    return hasattr(config, 'workerinput')


def out_dir(config):
    return Path(config.cache.mkdir('fn_profile'))


def pytest_configure(config):
    global out

    targets.extend(config.getoption('profile_target'))
    if not targets:
        raise pytest.UsageError('fn_profile needs at least one --profile-target')

    dir = out_dir(config)
    if not is_worker(config):
        for file in dir.glob('*'):
            file.unlink()

    if is_worker(config) or config.getoption('dist', 'no') == 'no':
        worker = config.workerinput['workerid'] if is_worker(config) else 'main'
        out = open(dir / f'{worker}.jsonl', 'w')
        for target in targets:
            install(target)
        flask.request_started.connect(request_started)
        flask.request_tearing_down.connect(request_tearing_down)


def pytest_unconfigure(config):
    if out:
        out.close()


def install(target):
    """Wraps ``target`` so that calls to it are recorded."""
    module_name, _, qualname = target.partition(':')
    module = importlib.import_module(module_name)
    *path, name = qualname.split('.')
    owner = module
    for part in path:
        owner = getattr(owner, part)

    if isinstance(owner, type):
        attr = next(cls.__dict__[name] for cls in owner.__mro__
                    if name in cls.__dict__)
    else:
        attr = getattr(owner, name)

    is_method = isinstance(owner, type) and not isinstance(attr, staticmethod)
    if isinstance(attr, ndb.ComputedProperty):
        attr._func = wrap(target, attr._func, is_method)
    elif isinstance(attr, property):
        setattr(owner, name, property(wrap(target, attr.fget, is_method),
                                      attr.fset, attr.fdel, attr.__doc__))
    elif isinstance(attr, (classmethod, staticmethod)):
        setattr(owner, name, type(attr)(wrap(target, attr.__func__, is_method)))
    elif isinstance(owner, type):
        setattr(owner, name, wrap(target, attr, is_method))
    else:
        wrapped = wrap(target, attr, False)
        for mod in list(sys.modules.values()):
            for var, val in list(getattr(mod, '__dict__', {}).items()):
                if val is attr:
                    setattr(mod, var, wrapped)


def wrap(target, fn, is_method):
    """Returns a wrapper for ``fn`` that records calls to it.

    Args:
      target (str)
      fn (callable)
      is_method (bool): whether the first arg is ``self`` or ``cls``
    """
    depth = 0

    def wrapper(*args, **kwargs):
        nonlocal depth
        if depth or state is None:
            return fn(*args, **kwargs)

        start = time.process_time()
        depth += 1
        try:
            before = time.process_time()
            ret = fn(*args, **kwargs)
            cpu = time.process_time() - before
        finally:
            depth -= 1

        record(target, cpu, sys._getframe(1), args, kwargs, is_method)
        state['overhead'] += time.process_time() - start - cpu
        return ret

    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    wrapper.__wrapped__ = fn
    return wrapper


def request_started(sender, **kwargs):
    if state is not None:
        state['requests'] += 1
    scopes.append(set())


def request_tearing_down(sender, **kwargs):
    if len(scopes) > 1:
        scopes.pop()


def frame_name(frame):
    return f'{Path(frame.f_code.co_filename).name}:{frame.f_code.co_name}'


def callers(frame):
    """Yields ``file:function`` for each caller, skipping ndb and our wrapper."""
    while frame:
        filename = frame.f_code.co_filename
        if '/google/cloud/ndb/' not in filename and filename != __file__:
            yield frame_name(frame)
        frame = frame.f_back


def record(target, cpu, frame, args, kwargs, is_method):
    self = args[0] if is_method and args else None
    args_repr = repr((args[1:] if is_method else args, kwargs))
    obj_state = STATE[target](self) if target in STATE else None
    key = self.key.id() if isinstance(self, ndb.Model) and self.key else None

    seen_key = (target, id(self), args_repr)
    if (prev := seen.get(seen_key)) and prev[0] is self and prev[1] == obj_state:
        kind = 'repeat_same_instance'
    elif key and (target, key, args_repr, obj_state) in scopes[-1]:
        kind = 'repeat_other_instance'
    else:
        kind = 'first'

    seen[seen_key] = (self, obj_state)
    scopes[-1].add((target, key, args_repr, obj_state))

    s = state['targets'].setdefault(target, {
        'calls': 0,
        'cpu': 0.0,
        'req_calls': 0,
        'req_cpu': 0.0,
        **{name: Counter() for name in COUNTERS},
    })
    s['calls'] += 1
    s['cpu'] += cpu
    s['kinds'][kind] += 1
    s['kinds_cpu'][kind] += cpu

    if target in BREAKDOWN:
        label = BREAKDOWN[target](self)
        s['breakdown'][label] += 1
        s['breakdown_cpu'][label] += cpu

    if len(scopes) > 1:
        s['req_calls'] += 1
        s['req_cpu'] += cpu
        s['req_kinds'][kind] += 1
        s['req_kinds_cpu'][kind] += cpu

        names = callers(frame)
        caller = next(names, '?')
        s['req_callers'][caller] += 1
        s['req_callers_cpu'][caller] += cpu
        s['req_caller_pairs'][f'{caller} <- {next(names, "?")}'] += 1


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    global state
    if not out:
        yield
        return

    state = {
        'test': item.nodeid,
        'requests': 0,
        'overhead': 0.0,
        'targets': {},
    }
    seen.clear()
    del scopes[1:]
    scopes[0].clear()

    start = time.process_time()
    yield
    state['test_cpu'] = time.process_time() - start

    out.write(json.dumps(state) + '\n')
    out.flush()
    state = None


def pytest_terminal_summary(terminalreporter, config):
    if is_worker(config):
        return

    dir = out_dir(config)
    tests = []
    for file in dir.glob('*.jsonl'):
        for line in file.open():
            tests.append(json.loads(line))

    if not tests:
        return

    requests = sum(t['requests'] for t in tests)
    overhead = sum(t['overhead'] for t in tests)
    test_cpu = sum(t['test_cpu'] for t in tests) - overhead

    def pct(num, denom):
        return f'{num / denom * 100:.1f}%' if denom else '-'

    def per(num, denom, scale=1):
        return f'{num / denom * scale:.1f}' if denom else '-'

    lines = [
        f'{len(tests)} tests, {requests} Flask requests (including tasks)',
        f'test CPU: {test_cpu:.1f}s (excluding {overhead:.1f}s profiler overhead)',
    ]

    for target in targets:
        totals = {name: Counter() for name in COUNTERS}
        calls = cpu = req_calls = req_cpu = 0
        for test in tests:
            if s := test['targets'].get(target):
                calls += s['calls']
                cpu += s['cpu']
                req_calls += s['req_calls']
                req_cpu += s['req_cpu']
                for name in COUNTERS:
                    totals[name].update(s[name])

        lines += [
            '',
            f'--- {target} ---',
            f'{calls} calls, {cpu:.2f}s CPU, {pct(cpu, test_cpu)} of test CPU, {per(cpu, calls, 1e6)}us/call',
            f'  in requests: {req_calls} calls, {req_cpu:.2f}s CPU, {per(req_calls, requests)} calls/request, {per(req_cpu, requests, 1e3)}ms/request',
            f'  outside requests (setup, assertions, direct calls): {calls - req_calls} calls, {cpu - req_cpu:.2f}s CPU',
        ]
        if not calls:
            continue

        lines += ['', f'{"kind":<24}{"all calls":>12}{"all CPU":>10}{"req calls":>12}{"req CPU":>10}']
        for kind in KINDS:
            lines.append(
                f'{kind:<24}'
                f'{pct(totals["kinds"][kind], calls):>12}'
                f'{pct(totals["kinds_cpu"][kind], cpu):>10}'
                f'{pct(totals["req_kinds"][kind], req_calls):>12}'
                f'{pct(totals["req_kinds_cpu"][kind], req_cpu):>10}')

        if totals['breakdown']:
            lines += ['', f'{"breakdown":<24}{"calls":>12}{"CPU":>10}{"us/call":>10}']
            for label, n in totals['breakdown'].most_common():
                label_cpu = totals['breakdown_cpu'][label]
                lines.append(f'{label:<24}{n:>12}{pct(label_cpu, cpu):>10}'
                             f'{per(label_cpu, n, 1e6):>10}')

        lines += ['', 'top callers in requests, by CPU:']
        for caller, caller_cpu in totals['req_callers_cpu'].most_common(20):
            lines.append(f'  {caller:<50}{totals["req_callers"][caller]:>8} calls'
                         f'{pct(caller_cpu, req_cpu):>8}')

        lines += ['', 'top caller <- caller\'s caller in requests, by calls:']
        for pair, n in totals['req_caller_pairs'].most_common(15):
            lines.append(f'  {pair:<80}{n:>8}')

        lines += ['', 'top tests by CPU:']
        by_cpu = sorted(tests, key=lambda t: t['targets'].get(target, {}).get('cpu', 0),
                        reverse=True)
        for test in by_cpu[:10]:
            if not (s := test['targets'].get(target)):
                break
            lines.append(f'  {test["test"]}')
            lines.append(f'    {s["cpu"] * 1e3:.1f}ms of {(test["test_cpu"] - test["overhead"]) * 1e3:.1f}ms, {s["calls"]} calls, {test["requests"]} requests')

    (dir / 'summary.txt').write_text('\n'.join(lines) + '\n')

    terminalreporter.section('fn profile')
    for line in lines:
        terminalreporter.write_line(line)
    terminalreporter.write_line(f'\nfull summary: {dir / "summary.txt"}')
