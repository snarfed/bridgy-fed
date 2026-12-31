"""Estimates how many AtpBlocks are orphaned, ie not in their repo's current MST.

https://github.com/snarfed/bridgy-fed/issues/1149

Read only. AtpBlock keys are hashes, so blocks after random keys are a uniform random
sample. For each one, looks up whether it's reachable from its repo's current head:

* commit: is it the head?
* MST node: is it on the path to the first key inside it?
* record: does the path in its original commit's op still point to it?

Only for estimating, *not* for deciding what to delete! Only checks the repo and path
that each block was first written for, so it miscounts the (rare) blocks that are now
only used by a different repo or path.

Bytes are just AtpBlock.encoded. They don't include other properties, eg commits' ops,
or indexes.

Usage: sample_atp_blocks.py [--num N]

Run with:

env GOOGLE_APPLICATION_CREDENTIALS=service_account_creds.json \
  python scripts/sample_atp_blocks.py ...
"""
import argparse
from collections import Counter, namedtuple
from concurrent.futures import ThreadPoolExecutor
import math
import secrets

from arroba.datastore_storage import (
    AtpBlock,
    AtpRepo,
    DatastoreSequences,
    DatastoreStorage,
)
from arroba.firehose import ROLLBACK_WINDOW
from arroba.mst import MST
from arroba.storage import SUBSCRIBE_REPOS_NSID
from google.cloud import ndb
from multiformats import CID

PROJECT = 'bridgy-federated'
DATABASE = 'us-single-region'

BLOCKS_PER_QUERY = 10
THREADS = 16

LIVE = 'live'
INACTIVE = 'live, inactive repo'
RECENT = 'orphaned, in rollback window'
ORPHANED = 'orphaned'
EVENT = 'non-commit event'
UNKNOWN = 'unknown'
STATES = (LIVE, INACTIVE, RECENT, ORPHANED, EVENT, UNKNOWN)

Result = namedtuple('Result', ['id', 'type', 'state', 'size'])

parser = argparse.ArgumentParser()
parser.add_argument('--num', type=int, default=1000, help='number of blocks to sample')
args = parser.parse_args()

client = ndb.Client(project=PROJECT, database=DATABASE)
storage = DatastoreStorage(ndb_client=client)
last_seq = DatastoreSequences(ndb_client=client).last(SUBSCRIBE_REPOS_NSID)


def block_type(data):
    if data.get('$type', '').startswith('com.atproto.sync.subscribeRepos#'):
        return 'event'
    elif data.keys() == {'l', 'e'}:
        return 'MST node'
    elif '$type' not in data and 'sig' in data:
        return 'commit'
    return 'record'


def is_live(block, type, head):
    """Returns True, False, or None if we can't tell."""
    if type == 'commit':
        return block.cid == head.cid

    mst = MST.load(storage=storage, cid=head.decoded['data'])

    if type == 'MST node':
        # nodes without entries of their own only have a left subtree
        node = block.decoded
        while not node['e'] and node['l']:
            node = storage.read(node['l']).decoded
        if not node['e']:
            return block.cid == mst.get_pointer()
        # the first entry's key is never prefix compressed
        paths = [node['e'][0]['k'].decode()]
    else:
        cid = block.key.id()
        in_commit = AtpBlock.query(AtpBlock.repo == block.repo,
                                   AtpBlock.seq == block.seq)
        paths = [op.path for b in in_commit for op in b.ops if op.cid == cid]
        if not paths:
            return None

    return any(block.cid in mst.cids_for_path(path) for path in paths)


def check(block):
    type = block_type(block.decoded)

    if type == 'event':
        state = EVENT
    else:
        repo = block.repo.get()
        live = False
        if repo:
            live = is_live(block, type, storage.read(CID.decode(repo.head)))

        if live is None:
            state = UNKNOWN
        elif live:
            state = INACTIVE if repo.status else LIVE
        elif block.seq > last_seq - ROLLBACK_WINDOW:
            state = RECENT
        else:
            state = ORPHANED

    return Result(id=block.key.id(), type=type, state=state, size=len(block.encoded))


def sample(num):
    """Checks the next num blocks after a random key."""
    digest = b'\x12\x20' + secrets.token_bytes(32)  # sha2-256, 32 bytes
    cid = CID('base32', 1, 'dag-cbor', digest)

    with client.context():
        start = ndb.Key(AtpBlock, cid.encode())
        blocks = AtpBlock.query(AtpBlock.key >= start).order(AtpBlock.key).fetch(num)
        return [check(block) for block in blocks]


def print_table(title, results):
    print(f'\n{title:<30} {"blocks":>7} {"%":>6} {"+/-":>5} {"bytes":>11} {"%":>6}')
    counts = Counter()
    sizes = Counter()
    for r in results:
        counts[r.state] += 1
        sizes[r.state] += r.size

    total = len(results)
    for state in STATES:
        if count := counts[state]:
            frac = count / total
            error = 1.96 * math.sqrt(frac * (1 - frac) / total)
            print(f'{state:<30} {count:>7,} {frac:>6.1%} {error:>5.1%} {sizes[state]:>11,} {sizes[state] / sizes.total():>6.1%}')


print(f'Last seq {last_seq:,}, rollback window {ROLLBACK_WINDOW:,}')

nums = [min(BLOCKS_PER_QUERY, args.num - i)
        for i in range(0, args.num, BLOCKS_PER_QUERY)]
results = {}  # maps string CID to Result
with ThreadPoolExecutor(THREADS) as executor:
    for i, batch in enumerate(executor.map(sample, nums), start=1):
        results.update({r.id: r for r in batch})
        if i % 10 == 0:
            print(f'{len(results):,} blocks checked')

results = list(results.values())
print_table('All', results)
for type in sorted({r.type for r in results}):
    print_table(type, [r for r in results if r.type == type])
print('\n+/- is the 95% confidence interval, for block counts only')
