"""ATProto firehose client. Enqueues receive tasks for events for bridged users.

https://atproto.com/specs/event-stream
https://atproto.com/specs/sync#firehose
"""
from collections import namedtuple
from datetime import datetime, timedelta
from io import BytesIO
import itertools
import logging
import os
from queue import Queue
from threading import Lock, Thread, Timer
import threading
import time

from arroba.datastore_storage import AtpRepo
from arroba.util import at_uri, parse_at_uri
import dag_json
from google.cloud import ndb
from google.cloud.ndb.exceptions import ContextError
from lexrpc.base import AT_URI_RE
from lexrpc.client import Client
from lexrpc import ValidationError
import libipld
from multiformats import CID
from webutil import util
from webutil.appengine_config import ndb_client
from webutil.appengine_info import DEBUG
from webutil.util import json_dumps, json_loads

from atproto import ATProto, DatastoreClient, hydrate_record
from common import (
    BETA_USER_IDS,
    create_task,
    NDB_CONTEXT_KWARGS,
    report_error,
    report_exception,
)
from domains import PROTOCOL_DOMAINS
from models import Cursor, Follower, Object, Target
from protocol import DELETE_TASK_DELAY
from web import Web

logger = logging.getLogger(__name__)

_validator = Client()

RECONNECT_DELAY = timedelta(seconds=30)
STORE_CURSOR_FREQ = timedelta(seconds=10)

# window that we'll accept firehose events' `time` values
PAST_OUTLIER_THRESHOLD = timedelta(minutes=5)
# must be <= PAST_OUTLIER_THRESHOLD, otherwise a future outlier that gets through
# makes all subsequent normal events look like stale outliers
FUTURE_OUTLIER_THRESHOLD = timedelta(seconds=30)

# #account statuses that make us delete a native ATProto user's bridged actors.
# https://atproto.com/guides/account-lifecycle
# https://www.pfrazee.com/leaflets/3lz4sgu7iec2k
#
# deleted and deactivated come from the user themselves. takendown can come from
# their PDS or the relay. #account events aren't signed, so we can't tell which,
# but we trust the relay, and if it takes an account down for network abuse, we
# want to stop bridging it too. suspended is temporary, and desynchronized and
# throttled are operational states from the relay, so we ignore those.
DELETE_ACCOUNT_STATUSES = ('deactivated', 'deleted', 'takendown')

# ATProto record types whose deletes we convert to Delete activities instead of Undo
DELETE_COLLECTIONS = (
    'app.bsky.actor.profile',
    'app.bsky.feed.post',
    'community.lexicon.calendar.event',
    'site.standard.document',
)

Event = namedtuple('Event',
                   ['action', 'repo', 'path', 'seq', 'record', 'time', 'status'],
                   # last five fields are optional
                   defaults=[None, None, None, None, None])
"""A firehose event, either a commit operation or an #account or #identity event.

Attributes:
  action (str): ``account``, ``identity``, ``create``, ``update``, or ``delete``
  repo (str): DID of the repo this event is for
  path (str): record path, ``[collection]/[rkey]``, for commit operations. None
    for ``account`` and ``identity``
  seq (int): firehose sequence number
  record (dict): JSON record object for ``create`` and ``update``, None otherwise
    (including deletes)
  time (str): event's ISO 8601 timestamp, from the firehose payload
  status (str): for ``account``, the account's status if it's inactive, eg
    ``deactivated`` or ``takendown``. None otherwise
"""

# contains Events
#
# maxsize is important here! if we hit this limit, subscribe will block when it
# tries to add more events until handle consumes some. this keeps subscribe
# from getting too far ahead of handle and using too much memory in this queue.
events = Queue(maxsize=1000)

# global so that subscribe can reuse it across calls
cursor = None

# for /admin/hub. event times, not wall clock times
last_event_at = None
last_enqueued_at = None

# global: _load_dids populates them, subscribe and handle use them
atproto_dids = set()  # native ATProto accounts that are bridged
atproto_loaded_at = datetime(1900, 1, 1)
bridged_dids = set()  # accounts elsewhere that are bridged into ATProto
bridged_loaded_at = datetime(1900, 1, 1)
protocol_bot_dids = set()
dids_initialized = threading.Event()


def load_dids():
    logger.info('Starting _load_dids timer')
    # run in a separate thread since it needs to make its own NDB
    # context when it runs in the timer thread
    Thread(target=_load_dids, daemon=True).start()
    dids_initialized.wait()
    dids_initialized.clear()


def _load_dids():
    global atproto_dids, atproto_loaded_at, bridged_dids, bridged_loaded_at

    if not DEBUG:
        Timer(STORE_CURSOR_FREQ.total_seconds(), _load_dids).start()

    with ndb_client.context(**NDB_CONTEXT_KWARGS):
        try:
            atproto_query = ATProto.query(
                ATProto.status == None,
                ndb.OR(ATProto.enabled_protocols != None,
                       ATProto.has_object_feed_followers_on != None),
                ATProto.updated > atproto_loaded_at)
            loaded_at = ATProto.query().order(-ATProto.updated).get().updated
            new_atproto = [key.id() for key in atproto_query.iter(keys_only=True)]
            atproto_dids.update(new_atproto)
            # set *after* we populate atproto_dids so that if we crash earlier, we
            # re-query from the earlier timestamp
            atproto_loaded_at = loaded_at

            bridged_query = AtpRepo.query(AtpRepo.status == None,
                                          AtpRepo.updated > bridged_loaded_at)
            loaded_at = AtpRepo.query().order(-AtpRepo.created).get().created
            new_bridged = [key.id() for key in bridged_query.iter(keys_only=True)]
            bridged_dids.update(new_bridged)
            # set *after* we populate bridged_dids so that if we crash earlier, we
            # re-query from the earlier timestamp
            bridged_loaded_at = loaded_at

            if not protocol_bot_dids:
                bot_keys = [Web(id=domain).key for domain in PROTOCOL_DOMAINS]
                for bot in ndb.get_multi(bot_keys):
                    if bot:
                        if did := bot.get_copy(ATProto):
                            logger.info(f'Loaded protocol bot user {bot.key.id()} {did}')
                            protocol_bot_dids.add(did)

            dids_initialized.set()
            total = len(atproto_dids) + len(bridged_dids)
            logger.info(f'DIDs: {total} ATProto {len(atproto_dids)} (+{len(new_atproto)}), AtpRepo {len(bridged_dids)} (+{len(new_bridged)}); events {events.qsize()}')

        except BaseException:
            # eg google.cloud.ndb.exceptions.ContextError when we lose the ndb context
            # https://console.cloud.google.com/errors/detail/CLO6nJnRtKXRyQE?project=bridgy-federated
            report_exception()


def subscriber():
    """Wrapper around :func:`_subscribe` that catches exceptions and reconnects."""
    logger.info(f'started thread to subscribe to {os.environ["BGS_HOST"]} firehose')
    load_dids()

    while True:
        try:
            with ndb_client.context(**NDB_CONTEXT_KWARGS):
                subscribe()
        except BaseException:
            report_exception()
        logger.info(f'disconnected! waiting {RECONNECT_DELAY} and then reconnecting')
        time.sleep(RECONNECT_DELAY.total_seconds())


def subscribe():
    """Subscribes to the relay's firehose.

    Relay hostname comes from the ``BGS_HOST`` environment variable.
    """
    global cursor, last_event_at
    if not cursor:
        cursor = Cursor.get_or_insert(
            f'{os.environ["BGS_HOST"]} com.atproto.sync.subscribeRepos')
        # TODO: remove? does this make us skip events? if we remove it, will we
        # infinite loop when we fail on an event?
        if cursor.cursor:
            cursor.cursor += 1

    last_stored_cursor = cur_dt = last_dt = None
    outlier = False

    client = Client(f'https://{os.environ["BGS_HOST"]}')

    for header, payload in client.com.atproto.sync.subscribeRepos(
            cursor=cursor.cursor):
        # parse header
        if header.get('op') == -1:
            logger.warning(f'Got error from relay! {payload}')
            continue

        t = header.get('t')

        if t not in ('#commit', '#account', '#identity'):
            if t not in ('#handle', '#tombstone'):
                logger.info(f'Got {t} from relay')
            continue

        # parse payload
        repo = payload.get('repo') or payload.get('did')
        if not repo:
            logger.warning(f'Payload missing repo! {payload}')
            continue

        seq = payload.get('seq')
        if not seq:
            logger.warning(f'Payload missing seq! {payload}')
            continue

        if cur_dt and not outlier and (not last_dt or cur_dt > last_dt):
            # prevent time from moving backwards for commits with outlier stale
            # time values. https://github.com/snarfed/bridgy-fed/issues/2348
            last_dt = cur_dt
        cur_timestamp = payload['time']
        cur_dt = util.parse_iso8601(cur_timestamp)
        outlier = ((last_dt and last_dt - cur_dt > PAST_OUTLIER_THRESHOLD)
                   or cur_dt - util.now() > FUTURE_OUTLIER_THRESHOLD)
        if outlier:
            # don't pass it through as received_at, it would skew our latency metric
            cur_timestamp = None
        else:
            last_event_at = cur_dt

        # if we fail processing this commit and raise an exception up to subscriber,
        # skip it and start with the next commit when we're restarted
        cursor.cursor = seq + 1

        elapsed = util.now().replace(tzinfo=None) - cursor.updated
        if elapsed > STORE_CURSOR_FREQ:
            # it's been long enough, update our stored cursor and metrics
            msg = f'updating stored cursor to {cursor.cursor}'

            if last_stored_cursor:
                events_s = int((cursor.cursor - last_stored_cursor) /
                               elapsed.total_seconds())
                msg += f', {events_s} events/s'
            last_stored_cursor = cursor.cursor

            if last_dt and not outlier:
                behind = util.now() - cur_dt
                msg += f', {behind} ({int(behind.total_seconds())} s) behind'

            logger.info(msg)
            cursor.put()
            # when running locally, comment out put above and uncomment this
            # cursor.updated = util.now().replace(tzinfo=None)

        if t in ('#account', '#identity'):
            if repo in atproto_dids or repo in bridged_dids:
                t = t.removeprefix('#')
                status = payload.get('status')
                logger.info(f'Got {t} {repo} {status or ""}')
                if payload.get('active') is False and not status:
                    logger.warning(f'{repo} is inactive but has no status')
                events.put(Event(action=t, repo=repo, seq=seq, time=cur_timestamp,
                                 status=status))
            continue

        blocks = {}  # maps base32 str CID to dict block
        if block_bytes := payload.get('blocks'):
            # WARNING: in libipld v2+ (which we're on), this returns CIDs as raw
            # bytes! we base32-encode those to strings later, in _handle_commit_op,
            # via _encode_bytes_cids background:
            # https://github.com/snarfed/bridgy-fed/issues/1316
            try:
                _, blocks = libipld.decode_car(block_bytes)
            except (TypeError, ValueError) as e:
                report_error(f'failed decoding blocks! skipping seq {seq} {repo} {payload.get("ops")} {block_bytes}', exception=True)
                continue

        # detect records from bridged ATProto users that we should handle
        for p_op in payload.get('ops', []):
            event = Event(repo=payload['repo'], action=p_op.get('action'),
                          path=p_op.get('path'), seq=payload['seq'],
                          time=cur_timestamp)
            if not event.action or not event.path:
                logger.info(
                    f'bad payload! seq {event.seq} action {event.action} path {event.path}!')
                continue

            if event.repo in atproto_dids and event.action == 'delete':
                # TODO: also detect deletes of records that *reference* our bridged
                # users, eg a delete of a follow or like or repost of them.
                # not easy because we need to getRecord the record to check
                events.put(event)
                continue

            cid = p_op.get('cid')
            block = blocks.get(cid)
            # our own commits are sometimes missing the record
            # https://github.com/snarfed/bridgy-fed/issues/1016
            if not cid or not block:
                continue
            elif not isinstance(block, dict):
                # https://github.com/snarfed/bridgy-fed/issues/1938
                logger.info(f"Skipping odd record we couldn't understand (#1938): {event} {p_op} {repr(block)}")
                continue

            event = event._replace(record=block)
            type = event.record.get('$type')
            if not type:
                logger.warning(f'commit record missing $type! {event.action} {event.repo} {event.path} {cid}')
                logger.warning(dag_json.encode(event.record).decode())
                continue
            elif (type not in ATProto.SUPPORTED_RECORD_TYPES
                  and not (event.repo in BETA_USER_IDS
                           and type in ATProto.SUPPORTED_RECORD_TYPES_BETA_USERS)
                  and type not in ATProto.STORE_RECORD_TYPES):
                continue

            def is_ours(did_or_ref, native):
                """Returns True if the arg is a bridged user.

                Args:
                  did_or_ref (str or dict): if dict, a ``com.atproto.repo.strongRef``
                    or similar
                  native (bool): if True, bridged ATProto users also count. If
                    False, only users from other protocols who are bridged into
                    ATProto count
                """
                did = None
                if isinstance(did_or_ref, dict):
                    if uri := did_or_ref.get('uri'):
                        if match := AT_URI_RE.match(uri):
                            did = match.group('repo')
                else:
                    did = did_or_ref

                return did and (did in bridged_dids or native and did in atproto_dids)

            if event.repo in atproto_dids:
                # from a bridged Bluesky user
                if type == 'app.bsky.actor.profile':
                    events.put(event)

                elif type in ('app.bsky.feed.repost', 'so.sprk.feed.repost'):
                    if is_ours(event.record.get('subject'), native=True):
                        events.put(event)

                elif type in ('app.bsky.feed.like', 'so.sprk.feed.like'):
                    if is_ours(event.record.get('subject'), native=False):
                        events.put(event)

                elif type in ('app.bsky.graph.block', 'app.bsky.graph.follow'):
                    if is_ours(event.record.get('subject'), native=False):
                        events.put(event)

                elif type in ('app.bsky.feed.post', 'so.sprk.feed.reply'):
                    reply = event.record.get('reply')
                    if not reply or is_ours(reply.get('parent'), native=True):
                        events.put(event)

                # other lexicon that we support (checked earlier). go ahead and try
                # to bridge it.
                else:
                    events.put(event)

            elif event.repo not in bridged_dids:
                # from an unbridged Bluesky user. only follows of protocol bots and
                # replies/quotes/mentions of bridged users, so that we can DM them a
                # notification
                if type == 'app.bsky.graph.follow':
                    if event.record.get('subject') in protocol_bot_dids:
                        events.put(event)

                elif type in ('app.bsky.feed.post', 'so.sprk.feed.reply'):
                    subjects = []
                    if reply := event.record.get('reply'):
                        subjects.append(reply.get('parent'))
                    if embed := event.record.get('embed'):
                        if embed.get('$type') == 'app.bsky.embed.record':
                            subjects.append(embed.get('record'))
                    for facet in event.record.get('facets', []):
                        for feat in facet.get('features', []):
                            if feat.get('$type') in (
                                    'app.bsky.richtext.facet#mention',
                                    'so.sprk.richtext.facet#mention'):
                                subjects.append(feat.get('did'))

                    for subject in subjects:
                        if is_ours(subject, native=False):
                            events.put(event)
                            break


def handler():
    """Wrapper around :func:`handle` that catches exceptions and restarts.

    Disables ndb's in memory cache, since this context is long lived, so we'd read
    stale entities from it.
    """
    logger.info(f'started handle thread to store objects and enqueue receive tasks')

    kwargs = {**NDB_CONTEXT_KWARGS, 'cache_policy': lambda key: False}
    while True:
        with ndb_client.context(**kwargs):
            try:
                handle()
                # if we return cleanly, that means we hit the limit
                break
            except BaseException:
                report_exception()
                # fall through to loop to create new ndb context in case this is
                # a ContextError
                # https://console.cloud.google.com/errors/detail/CIvwj_7MmsfOWw;time=P1D;locations=global?project=bridgy-federated


def _handle_commit_op(event):
    """
    Args:
      event (Event)
    """
    global last_enqueued_at

    at_uri = f'at://{event.repo}/{event.path}'
    type, _ = event.path.strip('/').split('/', maxsplit=1)

    record = _encode_bytes_cids(event.record)

    if type in ATProto.STORE_RECORD_TYPES and event.action in ('create', 'update'):
        # TODO: handle deletes
        logger.info(f'Just storing {event.seq} {event.action} {event.repo} {event.path}')
        assert type not in ATProto.SUPPORTED_RECORD_TYPES, (type, record)
        obj = Object.get_or_create(at_uri, bsky=record, authed_as=event.repo,
                                   source_protocol=ATProto.LABEL)
        hydrate_record(obj, remote=False)
        return

    if type not in ATProto.SUPPORTED_RECORD_TYPES:
        logger.debug(f'Skipping unsupported type {type}: {at_uri}')
        return

    # enqueue receive task
    if event.action in ('create', 'update'):
        record_kwarg = {'bsky': record}
        obj_id = at_uri

        # validate schema. don't try to handle invalid records...and also, we
        # deliberately create invalid records in eg mastodon_api, for interactions
        # with unbridged posts/accounts, so this keeps us from trying to bridge them
        try:
            _validator.validate(type, 'record', record)
        except ValidationError as e:
            report_error(f'skipping invalid {type} record on firehose: {e}; {event}')
            return

        # this loads and stores the bskyPostRef post, so do it before
        # hydrate_record, which loads it as a preview
        if type == 'site.standard.document':
            _handle_standard_site_document(event)

        # don't store bsky here, the receive task does that. hydrate_record
        # only stores its own changes
        hydrate_record(Object(id=at_uri, bsky=record), remote=False)

    elif event.action == 'delete':
        verb = ('delete' if type in DELETE_COLLECTIONS
                else 'stop-following' if type == 'app.bsky.graph.follow'
                else 'undo')
        obj_id = f'{at_uri}#{verb}'
        record_kwarg = {
            'our_as1': {
                'objectType': 'activity',
                'verb': verb,
                'id': obj_id,
                'actor': event.repo,
                'object': at_uri,
            },
        }

        # stop-following object is followee id, not follow activity's id
        if type == 'app.bsky.graph.follow':
            if (follow := ATProto.load(at_uri, remote=False)) and follow.bsky:
                record_kwarg['our_as1']['object'] = follow.bsky['subject']
            elif follower := Follower.query(
                    Follower.follow == Object(id=at_uri).key).get():
                # the follow may have expired via Object.expire
                logger.info(f"Don't have {at_uri} stored, using followee from {follower}")
                record_kwarg['our_as1']['object'] = follower.to.id()
            else:
                logger.info(f"Skipping, don't have {at_uri} or a Follower for it")
                return

    else:
        logger.error(f'Unknown action {event.action} for {event.repo} {event.path}')
        return

    logger.info(f'Got {event.seq} {event.action} {event.repo} {event.path}')
    delay = DELETE_TASK_DELAY if event.action == 'delete' else None
    try:
        create_task(queue='receive', id=obj_id, source_protocol=ATProto.LABEL,
                    authed_as=event.repo, received_at=event.time, delay=delay,
                    changed=True if event.action == 'update' else None,
                    **record_kwarg)
        # when running locally, comment out above and uncomment this
        # logger.info(f'enqueuing receive task for {at_uri}')
        if event.time:
            last_enqueued_at = util.parse_iso8601(event.time)
    except ContextError:
        raise  # handled in handle()
    except BaseException:
        report_error(obj_id, exception=True)


def handle(limit=None):
    """
    Args:
      limit: integer (optional): only used in tests
    """
    seen = 0
    while event := events.get():
        match event.action:
            case 'account':
                if (event.status in DELETE_ACCOUNT_STATUSES
                        and ATProto.get_by_id(event.repo)):
                    # delete before reloading the DID doc in case that fails
                    logger.info(f'{event.repo} is {event.status}, deleting bridged actors')
                    delete_id = f'at://{event.repo}#delete-{event.seq}'
                    create_task(queue='receive', id=delete_id,
                                source_protocol=ATProto.LABEL, our_as1={
                                    'objectType': 'activity',
                                    'verb': 'delete',
                                    'id': delete_id,
                                    'actor': event.repo,
                                    'object': event.repo,
                                }, authed_as=event.repo, received_at=event.time,
                                delay=DELETE_TASK_DELAY)

                # reload DID doc
                ATProto.load(event.repo, raw=True, remote=True)

            case 'identity':
                # reload DID doc, update user's computed handle property, send actor
                # update to followers
                ATProto.load(event.repo, raw=True, remote=True)
                if user := ATProto.get_by_id(event.repo):
                    user.update()
                    if user.obj and user.obj.as1:
                        update = Event(repo=event.repo,
                                       action='update',
                                       record=user.obj.bsky,
                                       path='app.bsky.actor.profile/self',
                                       seq=event.seq,
                                       time=event.time)
                        try:
                            _handle_commit_op(update)
                        except BaseException:
                            logger.error(f'Error handling event: {update}')
                            raise

            case _:
                try:
                    _handle_commit_op(event)
                except BaseException:
                    logger.error(f'Error handling event: {event}')
                    raise

        seen += 1
        if limit is not None and seen >= limit:
            return

    assert False, "handle thread shouldn't reach here!"


def _handle_standard_site_document(event):
    """Enqueues a delete task for the bskyPostRef post if we've already bridged it.

    This is for the case when we see a document's post record first, and then later
    see the document itself. At that point, we've already bridged the post as a post,
    but really we want to bridge the document *instead* of the post. So, we delete
    the bridged version(s) of the post, and then bridge the document normally.

    https://github.com/snarfed/bridgy-fed/issues/2324

    Args:
      event (Event)
    """
    if not (post_uri := event.record.get('bskyPostRef', {}).get('uri')):
        return

    if parse_at_uri(post_uri)[0] != event.repo:
        logger.warning(f"Ignoring bskyPostRef {post_uri} , it's not in {event.repo}")
        return

    # if the post already exists in the datastore, and isn't linked to a document,
    # that's a (mediocre) heuristic that we bridged it
    if existing := ATProto.load(post_uri, remote=False):
        for copy in existing.get_copies(ATProto):
            _, coll, _ = parse_at_uri(copy)
            if coll == 'site.standard.document':
                break
        else:
            logger.warning(f'Deleting bskyPostRef {post_uri} that we already bridged')
            delete_id = f'{post_uri}#delete-{util.now().isoformat()}'
            delete_post_as1 = {
                'objectType': 'activity',
                'verb': 'delete',
                'id': delete_id,
                'actor': event.repo,
                'object': post_uri,
            }
            create_task(queue='receive', id=delete_id, source_protocol=ATProto.LABEL,
                        our_as1=delete_post_as1, authed_as=event.repo,
                        received_at=event.time, delay=DELETE_TASK_DELAY)

    # link the bsky post to this doc
    if not (post := ATProto.load(post_uri)):
        logger.warning(f'bskyPostRef {post_uri} not found!')
        return

    doc_uri = f'at://{event.repo}/{event.path}'
    logger.warning(f'Adding doc copy {doc_uri} to bskyPostRef {post_uri}')
    post.update(lambda o: o.add('copies', Target(protocol='atproto', uri=doc_uri)))


def _encode_bytes_cids(val):
    """Convert bytes values in a record to base32-encoded string CIDs, in place.

    This is a compatibility hack for libipld v2+. v1's ``decode_car`` returned CIDs as
    strings, base32-encoded. v2 switched to raw bytes.

    https://github.com/snarfed/bridgy-fed/issues/1316
    https://github.com/MarshalX/python-libipld/releases/tag/v2.0.0

    We JSON-encode record and include them in task HTTP request bodies, so we need to
    encode these CIDs. One catch is that there are also bytes-valued fields in ATProto
    records, https://atproto.com/specs/lexicon#bytes . To do this right, we'd need to
    use the record's lexicon to introspect it determine each value's type, and do the
    right thing. That would be a lot of work, though. :meth:`lexrpc.Base.validate` has
    the logic, but it's not usable for arbitrary transformations like this.

    Fortunately, as of now (Oct 2025), the only bytes-valued field in the app.bsky
    lexicons is in subscribeLabels, and not in a record. So, as a hack, we try to
    convert all bytes values to CIDs, and if that fails, let the exception propagate
    up. (Should never happen right now.)

    Args:
      val (record dict, or other dict or list or primitive value)
    """
    if isinstance(val, bytes):
        return CID.decode(val).encode('base32')  # raises ValueError if not CID
    elif isinstance(val, dict):
        return {k: _encode_bytes_cids(v) for k, v in val.items()}
    elif isinstance(val, (list, tuple)):
        return [_encode_bytes_cids(v) for v in val]

    return val
