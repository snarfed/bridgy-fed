"""Protocol-independent code for sending and receiving DMs aka chat messages."""
from dataclasses import dataclass
from datetime import timedelta
import html
import inspect
import logging
from typing import Callable, Optional

from granary import as1, source
import lexrpc
from oauth_dropins.bluesky import BlueskyAuth
from requests import HTTPError
from webutil import util
from webutil.util import json_dumps
from werkzeug.exceptions import BadGateway, BadRequest

from collections import namedtuple
import common
from common import create_task
from domains import DOMAIN_RE, DOMAINS
import ids
import memcache
import models
import protocol

REQUESTS_LIMIT_EXPIRE = timedelta(days=1)
REQUESTS_LIMIT_USER = 10

# populated by the command() decorator
# {str command name: {str protocol label or None: wrapped dispatch fn}}
_commands = {}

logger = logging.getLogger(__name__)


@dataclass
class CommandSpec:
    fn: Callable
    from_user_bridged: Optional[bool]
    """Whether the user sending the DM should be bridged.
       ``True``, ``False``, or ``None`` for either."""
    to_user_bridged: object        # True / False / 'eligible' / None
    """Whether ``to_user`` should already be bridged. ``True``, ``False``,
       ``None`` for either, or ``'eligible'`` for not bridged but eligible."""
    help_text: Optional[str] = None
    """One-line help string for this command, including name and args, eg
       ``'<em>username [domain]</em>: set a custom domain username (handle)'``"""


def command(names, *, to_proto=None, from_user_bridged=None, to_user_bridged=None,
            help_text=None):
    """Function decorator. Defines and registers a DM command.

    The decorated function's signature determines the cmd_args it accepts.
    After ``(from_user, to_proto)``, required positionals are required cmd_args,
    defaulted positionals are optional, and ``*args`` accepts any number.

    If the function declares a ``to_user`` parameter, ``cmd_args[0]`` is loaded via
    :func:`load_user` and passed in.

    Args:
      names (sequence of str): the command strings that trigger this command, or
        ``None`` if this command has no command string
      to_proto (str): if set, only dispatch to this handler when the DM's
        recipient protocol has this ``LABEL``. If ``None``, this handler is the
        generic fallback for any ``to_proto`` without a specific handler.
      from_user_bridged (bool): whether the user sending the DM should be
        bridged. ``True``, ``False``, or ``None`` for either.
      to_user_bridged: whether ``to_user`` should already be bridged. ``True``,
        ``False``, ``None`` for either, or ``'eligible'`` for not bridged but
        eligible.
    """
    def decorator(fn):
        spec = CommandSpec(fn=fn, from_user_bridged=from_user_bridged,
                           to_user_bridged=to_user_bridged, help_text=help_text)

        def wrapped(from_user, to_proto, cmd, cmd_args, dm_as1):
            return dispatch(spec, from_user, to_proto, cmd, cmd_args, dm_as1)

        wrapped.spec = spec

        if names is None:
            names_ = [None]
        else:
            assert isinstance(names, (tuple, list))
            names_ = names

        for name in names_:
            by_proto = _commands.setdefault(name, {})
            assert to_proto not in by_proto, \
                f'duplicate command {name} for to_proto {to_proto}'
            by_proto[to_proto] = wrapped

        return wrapped

    return decorator


def load_user(handle, proto, from_proto, bridged):
    """Loads the user for ``handle`` and applies the ``bridged`` policy.

    Args:
      handle (str): the handle or id to look up
      proto (protocol.Protocol): the protocol the handle belongs to
      from_proto (protocol.Protocol): the sender's protocol, used for the
        ``bridged`` enabled check
      bridged (bool or str): whether the user should be bridged into ``from_proto``.
        ``True``, ``False``, ``None`` for either, or ``'eligible'`` for not bridged
        but eligible.

    Returns:
      models.User:

    Raises: ValueError
    """
    try:
        to_user = models.load_user(handle, proto, create=True, allow_opt_out=True,
                                   raise_=True, resolve=True)
    except (AttributeError, RuntimeError) as err:
        raise ValueError(str(err))

    assert to_user

    enabled = to_user.is_enabled(from_proto)
    if bridged is True and not enabled:
        raise ValueError(f'{to_user.html_link(proto=from_proto)} is not bridged into {from_proto.PHRASE}.')
    if bridged in (False, 'eligible') and enabled:
        raise ValueError(f'{to_user.html_link(proto=from_proto)} is already bridged into {from_proto.PHRASE}.')
    if bridged == 'eligible' and to_user.status:
        to_user.reload_profile()
        if to_user.status:
            because = ''
            if desc := to_user.status_description():
                because = f' because their {desc}'
            raise ValueError(f"{to_user.html_link()} on {proto.PHRASE} isn't eligible for bridging into {from_proto.PHRASE}{because}.")

    return to_user


def dispatch(spec, from_user, to_proto, cmd, cmd_args, dm_as1):
    """Dispatches a parsed DM command to its handler.

    Validates ``cmd_args``, optionally loads ``to_user`` via :func:`load_user`,
    enforces ``spec.from_user_bridged``, then invokes ``spec.fn`` and sends its
    return value (if any) as a reply.

    Args:
      spec (CommandSpec): the registered command's spec
      from_user (models.User): the user who sent the DM
      to_proto (protocol.Protocol): the protocol bot account they sent it to
      cmd (str or None): the command name as typed, used in error messages
      cmd_args (list of str): the tokens after the command name
      dm_as1 (dict): the inbound DM as AS1; ``id`` is used as the reply's
        ``inReplyTo``

    Returns:
      (str, int): a ``(body, status)`` tuple suitable for returning from a
        Flask view. Always ``('OK', 200)`` once a reply (if any) is sent.
    """
    def reply(text):
        maybe_send(from_=to_proto, to_user=from_user, text=text,
                   in_reply_to=dm_as1.get('id'))
        return 'OK', 200

    # validate
    sig = inspect.signature(spec.fn)
    params = list(sig.parameters.values())
    has_to_user = any(p.name == 'to_user' for p in params)
    if spec.to_user_bridged is not None:
        assert has_to_user, f'{spec.fn.__name__}: to_user_bridged requires a to_user parameter'

    # validate fn signature
    bind_sig = sig.replace(parameters=[p for p in params if p.name != 'to_user'])
    try:
        bind_sig.bind(from_user, to_proto, *cmd_args)
    except TypeError as e:
        return reply(f'{cmd}: {e}{help_text(from_user, to_proto)}')

    kwargs = {}
    if has_to_user:
        try:
            to_user = load_user(cmd_args[0], to_proto, from_user.__class__,
                                spec.to_user_bridged)
        except ValueError as err:
            return reply(str(err))
        kwargs['to_user'] = to_user

    enabled = from_user.is_enabled(to_proto)
    if spec.from_user_bridged is True and not enabled:
        return reply(f"Looks like you're not bridged to {to_proto.PHRASE} yet! Please bridge your account first by following this account.")
    if spec.from_user_bridged is False and enabled:
        return reply(f"Looks like you're already bridged to {to_proto.PHRASE}!")

    reply_text = spec.fn(from_user, to_proto, *cmd_args, **kwargs)
    if reply_text:
        reply(reply_text)
    return 'OK', 200


def help_text(from_user, to_proto):
    items = []

    for name, by_proto in _commands.items():
        if fn := (by_proto.get(to_proto.LABEL) or by_proto.get(None)):
            if fn.spec.help_text:
                items.append(f'<li>{fn.spec.help_text}')

    items_text = '\n'.join(items)

    text = f"""\
<p>Hi! I'm a friendly bot that can help you bridge your account into {to_proto.PHRASE}. Here are some commands I respond to:</p>
<ul>
{items_text}
<li><em>help</em>: print this message
</ul>"""

    return text

@command(['?', 'help', 'commands', 'info', 'hi', 'hello'])
def help(from_user, to_proto):
    return help_text(from_user, to_proto)


@command(['yes', 'ok', 'start'], from_user_bridged=False,
         help_text='<em>start</em>: enable bridging for your account')
def start(from_user, to_proto):
    from_user.reload_profile()
    from_user.enable_protocol(to_proto)
    to_proto.bot_maybe_follow_back(from_user)


@command(['no', 'stop'], help_text='<em>stop</em>: disable bridging for your account')
def stop(from_user, to_proto):
    from_user.delete(to_proto)
    from_user.disable_protocol(to_proto)


@command(['notify'], from_user_bridged=True,
         help_text="<em>notify</em>: enable notifications when someone who's not bridged replies to you, quotes you, or @-mentions you")
def notify(from_user, to_proto):
    from_user.update(send_notifs='all')
    return f"Notifications enabled! You'll now receive batched notifications via DM when someone on {to_proto.PHRASE} who's not bridged replies to you, quotes you, or @-mentions you. To disable, reply with the text 'mute'."


@command(['mute'], from_user_bridged=True,
         help_text='<em>mute</em>: disable notifications')
def mute(from_user, to_proto):
    from_user.update(send_notifs='none')
    return f"Notifications disabled. You won't receive DM notifications when someone on {to_proto.PHRASE} who's not bridged replies to you, quotes you, or @-mentions you. To re-enable, reply with the text 'notify'."


@command(['did'], to_proto='atproto', from_user_bridged=True,
         help_text="<em>did</em>: get your bridged Atmosphere account's <a href=\"https://atproto.com/guides/identity#identifiers\">DID</a>")
def did(from_user, to_proto):
    return f'Your DID is <code>{from_user.get_copy(models.PROTOCOLS["atproto"])}</code>'


@command(['username', 'handle'], from_user_bridged=True,
         help_text='<em>username [domain]</em>: set a custom domain username (handle)')
def username(from_user, to_proto, handle):
    try:
        to_proto.set_username(from_user, handle)
    except NotImplementedError:
        return f"Sorry, Bridgy Fed doesn't support custom usernames for {to_proto.PHRASE} yet."
    except (ValueError, RuntimeError) as e:
        return str(e)

    return f"Your username in {to_proto.PHRASE} has been set to {from_user.html_link(proto=to_proto, name=False, handle=True)}. It should appear soon!"


@command(['block'], from_user_bridged=True,
         help_text="<em>block [handle or ID or list URL]...</em>: block one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}")
def block(from_user, to_proto, *handles):
    # duplicated in unblock
    links = []

    for handle in handles:
        try:
            result = to_proto.block(from_user, handle)
            links.append(result.html_link())
        except ValueError as e:
            return str(e)

    return f"""OK, you're now blocking {', '.join(links)} on {to_proto.PHRASE}."""


@command(['unblock'], from_user_bridged=True,
         help_text="<em>unblock [handle or ID or list URL]...</em>: unblock one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}")
def unblock(from_user, to_proto, *handles):
    # duplicated in block
    links = []

    for handle in handles:
        try:
            result = to_proto.unblock(from_user, handle)
            links.append(result.html_link())
        except ValueError as e:
            return str(e)

    return f"""OK, you're not blocking {', '.join(links)} on {to_proto.PHRASE}."""


@command(['migrate-to'], to_proto='activitypub', from_user_bridged=True,
         help_text='<em>migrate-to [handle]</em>: migrate your bridged fediverse account out of Bridgy Fed to a native fediverse instance')
def migrate_to_activitypub(from_user, to_proto, handle):
    """Migrates a bridged account out to a new fediverse account.

    Duplicates :func:`pages.migrate_to_activitypub` and Bounce's `confirm` and
    `migrate_out`. Keep them in sync!

    Args:
      from_user (models.User)
      handle (str)
    """
    from activitypub import ActivityPub, NeedsAlias
    assert to_proto == ActivityPub

    try:
        to_user = models.load_user(handle, ActivityPub, create=True,
                                   allow_opt_out=True, raise_=True, resolve=True)
    except (AttributeError, RuntimeError, ValueError) as err:
        return str(err)
    except BadGateway as err:
        if (err.requests_response is not None
                and err.requests_response.status_code in (401, 403)):
            return f"Couldn't load {handle}; they or their server may be blocking Bridgy Fed."
        raise
    assert to_user

    logger.info(f'Migrating out {from_user.key.id()} to {to_user.key.id()}')

    try:
        ActivityPub.check_can_migrate_out(from_user, to_user.key.id())
        ActivityPub.migrate_out(from_user, to_user.key.id())
    except NeedsAlias:
        return f"First, you'll need to <a href='https://docs.joinmastodon.org/user/moving/#summary'>add an alias</a> to that account. In the account settings for {to_user.handle}, add an alias to <code>{from_user.handle_as(ActivityPub)}</code>."
    except ValueError as e:
        return str(e)

    return f"OK, we'll migrate your bridged account on {to_proto.PHRASE} to {to_user.html_link()}."


@command(['migrate-to'], to_proto='atproto', from_user_bridged=True,
         help_text='<em>migrate-to [PDS domain] [email address] [new handle] [password] [invite code (optional)]</em>: migrate your bridged Atmosphere account out of Bridgy Fed to a native PDS')
def migrate_to_atproto(from_user, to_proto, pds, email, handle, password,
                       invite_code=None):
    """Migrates a bridged account out to a new ATProto PDS.

    Duplicates :func:`pages.migrate_to_atproto` and Bounce's `confirm` and
    `migrate_out`. Keep them in sync!

    Args:
      from_user (models.User)
      pds (str): the new PDS's domain or URL
      email (str)
      handle (str)
      password (str)
      invite_code (str): optional
    """
    from atproto import ATProto, MAIN_PDS_DOMAINS
    assert to_proto == ATProto

    if DOMAIN_RE.fullmatch(pds):
        pds = f'https://{pds}'

    if not util.is_web(pds):
        return f"{pds} doesn't look like a PDS domain or URL."

    pds_domain = util.domain_from_link(pds)
    if util.domain_or_parent_in(pds_domain, MAIN_PDS_DOMAINS):
        return f"Sorry, we can't migrate to {pds_domain}; it <a href='https://docs.bsky.app/blog/incoming-migration'>only allows accounts that it originally created</a>."

    client = lexrpc.Client(pds, requests_session=util.session)
    try:
        desc = client.com.atproto.server.describeServer()
    except Exception as e:
        _, body = util.interpret_http_exception(e)
        return f"Couldn't connect to {pds}: {body or e}"

    if desc.get('phoneVerificationRequired'):
        return f"Sorry, {pds_domain} requires phone verification, which Bridgy Fed doesn't support yet."

    logger.info(f'Migrating out {from_user.key.id()} to ATProto PDS {pds_domain}')

    try:
        resp = ATProto.create_account_for_migrate_out(
            from_user, pds=pds, email=email, password=password, handle=handle,
            invite_code=invite_code)
    except HTTPError as e:
        msg = str(e)
        if (e.response is not None
                and util.content_type(e.response) == 'application/json'):
            body = e.response.json()
            msg = body.get('message') or body.get('error') or msg
        return f'Error from {pds_domain}: {msg}'

    try:
        ATProto.migrate_out(from_user, resp['did'], to_pds=pds,
                            access_token=resp['accessJwt'],
                            refresh_token=resp['refreshJwt'],
                            handle=resp.get('handle'))
    except ValueError as e:
        return str(e)

    # this shouldn't overwrite an existing BlueskyAuth because this account is
    # currently on our PDS. (or if there is an existing BlueskyAuth, it's old,
    # from a previous migration in, and obsolete.)
    auth = BlueskyAuth(id=resp['did'], pds_url=pds, user_json=json_dumps(resp),
                       session=resp)
    auth.put()

    common.create_task(queue='migrate-out', user=from_user.key.urlsafe(),
                       auth=auth.key.urlsafe(), protocol=ATProto.LABEL)

    return f"OK, we've migrated your bridged Atmosphere (Bluesky) account to <code>{html.escape(resp['handle'])}</code> on {html.escape(pds_domain)}. To get notified if anything ever changes your account's identity (DID), try <a href='https://plckeeper.app/'>PLC Keeper</a> (currently iOS only)."


@command(None, from_user_bridged=True, to_user_bridged='eligible',
         help_text='<em>[handle or ID]</em>: ask me to DM a user on {to_proto.PHRASE} to request that they bridge their account into {from_user.PHRASE}')
def prompt(from_user, to_proto, handle, *, to_user):
    """Prompt a non-bridged user to bridge. No command, just the handle, alone."""
    from_proto = from_user.__class__
    try:
        to_user.handle_as(from_user)
    except ValueError as e:
        logger.warning(e)
        return f"Sorry, Bridgy Fed doesn't yet support bridging handle {handle} from {to_proto.PHRASE} to {from_proto.PHRASE}."

    # check and update rate limits
    attempts_key = f'dm-user-requests-{from_user.LABEL}-{from_user.key.id()}'
    # incr leaves existing expiration as is, doesn't change it
    # https://stackoverflow.com/a/4084043/186123
    attempts = memcache.memcache.incr(attempts_key, 1)
    if not attempts:
        memcache.memcache.add(
            attempts_key, 1,
            expire=int(REQUESTS_LIMIT_EXPIRE.total_seconds()))
    elif attempts > REQUESTS_LIMIT_USER:
        return f"Sorry, you've hit your limit of {REQUESTS_LIMIT_USER} requests per day. Try again tomorrow!"

    # track this as a dormant follow so we can notify the requester if to_user
    # ever enables the bridge
    # https://github.com/snarfed/bridgy-fed/issues/1321
    models.Follower.get_or_create(from_=from_user, to=to_user, status='dormant',
                                  reason='requested')

    if (models.DM(protocol=from_proto.LABEL, type='request_bridging')
          in to_user.sent_dms):
        # already requested
        return f"We've already sent {to_user.html_link()} a DM. Fingers crossed!"

    # send the DM request!
    maybe_send(from_=from_proto, to_user=to_user, type='request_bridging', text=f"""\
<p>Hi! {from_user.html_link(proto=to_proto, proto_fallback=True)} is using Bridgy Fed to bridge their account from {from_proto.PHRASE} into {to_proto.PHRASE}, and they'd like to follow you. You can bridge your account into {from_proto.PHRASE} by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.
<p>If you do nothing, your account won't be bridged, and users on {from_proto.PHRASE} won't be able to see or interact with you.
<p>Bridgy Fed will only send you this message once.""")
    return f"Got it! We'll send {to_user.html_link()} a message and say that you hope they'll enable the bridge. Fingers crossed!"


def maybe_send(*, from_, to_user, text, type=None, in_reply_to=None, **kwargs):
    """Sends a DM.

    Creates a task to send the DM asynchronously.

    If ``type`` is provided, and we've already sent this user a DM of this type
    from this protocol, does nothing.

    Args:
      from_ (protocol.Protocol or models.User)
      to_user (models.User)
      text (str): message content. May be HTML.
      type (str): optional, one of DM.TYPES
      in_reply_to (str): optional, ``id`` of a DM to reply to
      kwargs: added to the outgoing DM activity as additional (AS1) fields
    """
    if not to_user.SUPPORTS_DMS:
        return

    from_proto = from_
    if not isinstance(from_, models.User):
        assert issubclass(from_, protocol.Protocol)
        if not (from_ := from_.bot_user()):
            logger.info(f'not sending DM, {from_proto.LABEL} has no bot user')
            return

    if type:
        dm = models.DM(protocol=from_proto.LABEL, type=type)
        if dm in to_user.sent_dms:
            return

    logger.info(f'Sending DM from {from_.key.id()} to {to_user.key.id()} : {text}')

    if not to_user.obj or not to_user.obj.as1:
        logger.info("  can't send DM, recipient has no profile obj")
        return

    now = util.now().isoformat()
    dm_id = f'{from_.profile_id()}#bridgy-fed-dm-{type or "?"}-{to_user.key.id()}-{now}'
    dm_as1 = {
        'objectType': 'note',
        'id': dm_id,
        'author': from_.key.id(),
        'content': text,
        'inReplyTo': in_reply_to,
        'tags': [{
            'objectType': 'mention',
            'url': to_user.key.id(),
        }],
        'published': now,
        'to': [to_user.key.id()],
        **kwargs,
    }

    create_id = f'{dm_id}-create'
    create_as1 = {
        'objectType': 'activity',
        'verb': 'post',
        'id': create_id,
        'actor': from_.key.id(),
        'object': dm_as1,
        'published': now,
        'to': [to_user.key.id()],
    }

    target_uri = to_user.target_for(to_user.obj, shared=False)
    target = models.Target(protocol=to_user.LABEL, uri=target_uri)

    # record this before sending so that concurrent calls don't both send
    if type:
        is_new = False
        def add_dm(user):
            nonlocal is_new
            is_new = user.add('sent_dms', dm)

        to_user.update(add_dm)
        if not is_new:
            logger.info(f'  already sent {type} DM')
            return

    create_task(queue='send', id=create_id, our_as1=create_as1, source_protocol='web',
                protocol=to_user.LABEL, url=target.uri, user=from_.key.urlsafe())


def receive(*, from_user, obj):
    """Handles a DM that a user sent to one of our protocol bot users.

    Args:
      from_user (models.User)
      obj (Object): DM

    Returns:
      (str, int) tuple: (response body, HTTP status code) Flask response
    """
    recip = as1.recipient_if_dm(obj.as1)
    assert recip

    to_proto = protocol.Protocol.for_bridgy_subdomain(recip)
    assert to_proto  # already checked in check_supported call in Protocol.receive

    inner_as1 = (as1.get_object(obj.as1) if as1.object_type(obj.as1) == 'post'
                 else obj.as1)
    # parse message
    text = util.remove_invisible_chars(source.html_to_text(inner_as1.get('content', '')))
    # preserve case because some args are case sensitive, eg migrate-to password
    tokens = text.strip().split()

    # remove @-mention of bot, if any
    bot_handles = (DOMAINS + ids.BOT_ACTOR_AP_IDS
                   + tuple(h.lstrip('@') for h in ids.BOT_ACTOR_AP_HANDLES))
    if tokens and tokens[0].lstrip('@').lower() in bot_handles:
        logger.debug(f'first token is {tokens[0]}, removing')
        tokens = tokens[1:]

    # migrate-to has a password; redact it
    loggable = tokens
    if tokens and tokens[0] == 'migrate-to':
        loggable = tokens[:4]

    logger.info(f'got DM from {from_user.key.id()} to {to_proto.LABEL}: {loggable}')

    if not tokens:
        return r'¯\_(ツ)_/¯', 204

    cmd = tokens[0].lower()
    if command := _commands.get(cmd):
        args = tokens[1:]
    elif len(tokens) == 1:  # implicit req't: the no-command prompt to request a user
                            # to bridge only accepts a single arg
        command = _commands[None]
        cmd = None
        args = tokens
    else:
        return r'¯\_(ツ)_/¯', 204

    if fn := command.get(to_proto.LABEL) or command.get(None):
        return fn(from_user, to_proto, dm_as1=inner_as1, cmd=cmd, cmd_args=args)

    return r'¯\_(ツ)_/¯', 204
