"""Common test utility code."""
import contextlib
import copy
from datetime import datetime, timezone
import logging
import os
import random
import re
import threading
import unittest
from unittest.mock import ANY, call, patch
from urllib.parse import parse_qs, urlencode
import warnings

from arroba import did
from arroba.datastore_storage import MemcacheSequences
import arroba.server
import arroba.util
from arroba.util import datetime_to_tid
from bs4 import MarkupResemblesLocatorWarning
import cachetools
from cryptography.hazmat.primitives.asymmetric import ec
import dag_cbor.random
from flask import get_flashed_messages
from google.cloud import ndb
from google.protobuf.timestamp_pb2 import Timestamp
from granary import as1, as2
from granary.micropub import Micropub
import granary.nostr
from granary.tests.test_as1 import (
    ACTOR,
    COMMENT,
    MENTION,
    NOTE,
)
from granary.tests.test_nostr import (
    fake_connect,
    FakeConnection,
    PRIVKEY,
)
from markupsafe import Markup
from webutil import flask_util, testutil, util
from webutil.appengine_config import ndb_client
from webutil import appengine_info
from webutil.testutil import requests_response
from webutil.util import json_dumps, json_loads
import requests
from werkzeug.exceptions import HTTPException
from werkzeug.http import parse_dict_header

# other modules are imported _after_ Fake etc classes is defined so that it's in
# PROTOCOLS when URL routes are registered.
import atproto
from common import GCP_PROJECT_ID, NDB_CONTEXT_KWARGS, TASKS_LOCATION
from webutil.appengine_info import DEBUG
import filters
import ids
from memcache import RateLimitType
import models
from models import KEY_BITS, Object, DEBUG_PROTOCOLS, PROTOCOLS, Target, User
import nostr
import nostr_hub
import protocol
import router

logger = logging.getLogger(__name__)
logging.getLogger('memcache').setLevel(logging.INFO)

ATPROTO_KEY = arroba.util.new_key(2349823483510)  # deterministic seed

# ATProto OAuth's DPoP proofs and private_key_jwt client assertions are both
# ES256, ie P-256, not the K-256 that ATPROTO_KEY (and atproto repos) use.
OAUTH_ES256_KEY = ec.generate_private_key(ec.SECP256R1())

# home page with a Micropub endpoint. webmention endpoint is so that the user's
# status isn't no-feed-or-webmention
MICROPUB_MF2 = {
    'type': ['h-card'],
    'properties': {'url': ['https://alice.com/']},
    'rel-urls': {
        'https://alice.com/mp': {'rels': ['micropub']},
        'https://alice.com/wm': {'rels': ['webmention']},
    },
}

NOTE = {
    **NOTE,
    # bare string author id
    'author': ACTOR['id'],
}
MENTION = {
    **MENTION,
    # author object with just id
    'author': {'id': ACTOR['id']},
    'content': 'a mention',
}
COMMENT = {
    **COMMENT,
    # full author object
    'author': {
        **ACTOR,
        'displayName': 'Dr. Eve',
    },
    'content': 'a comment',
}


class Fake(User, protocol.Protocol):
    ABBREV = 'fa'
    PHRASE = 'fake-phrase'
    CONTENT_TYPE = 'fa/ke'
    DEFAULT_ENABLED_PROTOCOLS = ('other',)
    HAS_COPIES = True
    CHECK_FETCHED_IDS = False
    LOGO_EMOJI = '🤡'
    LOGO_HTML = Markup('<img src="fake-logo">')
    SUPPORTED_AS1_TYPES = frozenset(
        tuple(as1.ACTOR_TYPES)
        + tuple(as1.POST_TYPES)
        + tuple(as1.CRUD_VERBS)
        + tuple(as1.VERBS_WITH_OBJECT)
        + ('move',)
    )
    BOTS_FOLLOW_BACK = True
    RECEIVE_FILTERS = (
        # every filter we have, to exercise them
        filters.content_blocklisted,
        filters.domain_blocklisted,
        filters.duplicate_content,
        filters.media_blocklisted,
    )

    # maps string ids to dict AS1 objects that can be fetched
    fetchable = {}

    # in-order list of (str target URL, dict AS1 activity)
    sent = []

    # in-order lists of ids
    fetched = []

    # in-order list of (user, to/from user id)
    migrated_out = []
    migrated_in = []

    # maps str user id to str username
    usernames = {}

    @ndb.ComputedProperty
    def handle(self):
        return self.key.id().replace(f'{self.LABEL}:', f'{self.LABEL}:handle:')

    def web_url(self):
        return f'web:{self.key.id()}'

    def id_uri(self):
        return f'uri:{self.key.id()}'

    @classmethod
    def bridged_web_url_for(cls, user, fallback=False):
        return f'web:{cls.LABEL}:{user.key.id()}'

    @classmethod
    def create_for(cls, user):
        id = user.key.id()
        logger.info(f'{cls.__name__}.create_for {id}')
        cls.created_for.append(id)

        if not user.get_copy(cls):
            copy = Target(uri=ids.translate_user_id(id=id, from_=user, to=cls),
                          protocol=cls.LABEL)
            user.update(lambda u: u.add('copies', copy))

        if user.obj and not user.obj.get_copy(cls):
            profile_copy_id = ids.translate_object_id(
                id=user.profile_id(), from_=user, to=cls)
            profile_copy = Target(uri=profile_copy_id, protocol=cls.LABEL)
            user.obj.update(lambda o: o.add('copies', profile_copy))

    @classmethod
    def migrate_out(cls, user, to_user_id):
        cls.migrated_out.append((user, to_user_id))

    @classmethod
    def _migrate_in(cls, user, from_user_id):
        cls.migrated_in.append((user, from_user_id))

    @classmethod
    def owns_id(cls, id):
        if id.startswith('nope') or id == f'{cls.LABEL}:nope':
            return False

        return ((id.startswith(f'{cls.LABEL}:')
                 and not id.startswith(f'{cls.LABEL}:handle:')
                 and '@' not in id)
                or id in cls.fetchable)

    @classmethod
    def owns_handle(cls, handle, allow_internal=False):
        return handle.startswith(f'{cls.LABEL}:handle:')

    @classmethod
    def handle_to_id(cls, handle):
        if handle == f'{cls.LABEL}:handle:nope':
            return None
        return handle.replace(f'{cls.LABEL}:handle:', f'{cls.LABEL}:')

    @classmethod
    def is_blocklisted(cls, url, allow_internal=False):
        return url.startswith(f'{cls.LABEL}:blocklisted')

    @classmethod
    def send(to, obj, target, from_user=None, orig_obj_id=None):
        logger.info(f'{to.__name__}.send {target} {obj.as1}')
        to.sent.append((target, obj.as1))

        from_ = PROTOCOLS.get(obj.source_protocol)
        if (from_ and from_ != to and to.HAS_COPIES
                and obj.type not in ('delete', 'undo')):
            obj_id = as1.get_object(obj.as1).get('id')
            if not obj_id:
                return False
            if obj.type in as1.CRUD_VERBS:
                obj = Object.get_by_id(obj_id)
            copy_id = ids.translate_object_id(
                id=obj.key.id(), from_=from_, to=to)
            obj.add('copies', Target(uri=copy_id, protocol=to.LABEL))
            obj.put()

        return True

    @classmethod
    def fetch(cls, obj,  **kwargs):
        id = obj.key.id()
        logger.info(f'{cls.__name__}.fetch {id}')
        cls.fetched.append(id)

        if id in cls.fetchable:
            obj.our_as1 = cls.fetchable[id]
            return True

        return False

    @classmethod
    def _convert(cls, obj, from_user=None, **kwargs):
        logger.info(f'{cls.__name__}.convert {obj.key.id()} {from_user}')
        return cls.translate_ids(obj.as1)

    @classmethod
    def target_for(cls, obj, shared=False):
        assert obj.source_protocol in (cls.LABEL, cls.ABBREV, 'ui', None), \
            (obj.source_protocol, cls.LABEL)

        if shared:
            return f'{cls.LABEL}:shared:target'

        user_id = ids.normalize_user_id(id=obj.key.id(), proto=cls)
        return f'{user_id}:target'

    @classmethod
    def receive(cls, obj, authed_as=None, **kwargs):
        assert isinstance(obj, Object)
        if not authed_as:
            authed_as = as1.get_owner(obj.as1) or obj.as1['id']
        return super().receive(obj=obj, authed_as=authed_as, **kwargs)

    @classmethod
    def receive_as1(cls, our_as1, **kwargs):
        assert isinstance(our_as1, dict)
        obj = Object(id=our_as1['id'], our_as1=our_as1, source_protocol=cls.LABEL)
        obj.new = kwargs.pop('new', True)
        obj.changed = kwargs.pop('changed', None)
        try:
            return cls.receive(obj, **kwargs)
        except HTTPException as e:
            resp = e.get_response()
            return resp.get_data(as_text=True) if resp else '', e.code


class OtherFake(Fake):
    """Different class because the same-protocol check special cases Fake."""
    LABEL = ABBREV = 'other'
    PHRASE = 'other-phrase'
    CONTENT_TYPE = 'ot/her'
    LOGO_EMOJI = '⏎'
    DEFAULT_ENABLED_PROTOCOLS = ('fake',)
    RECEIVE_FILTERS = ()
    SUPPORTED_AS1_TYPES = Fake.SUPPORTED_AS1_TYPES - set(('accept', 'flag'))
    SUPPORTS_DMS = True
    SEND_REPLIES_TO_ORIG_POSTS_MENTIONS = True
    HTML_PROFILES = True
    RATE_LIMIT_TYPE = RateLimitType.EXPONENTIAL

    fetchable = {}
    sent = []
    fetched = []
    created_for = []
    usernames = {}

    @classmethod
    def target_for(cls, obj, shared=False):
        """No shared target."""
        return f'{obj.key.id()}:target'

    @classmethod
    def set_username(cls, user, username):
        logger.info(f'Setting custom username for {user.key.id()} in {cls.LABEL} to {username}')
        cls.usernames[user.key.id()] = username


class ExplicitFake(Fake):
    """Fake protocol class that isn't default enabled for any other protocols."""
    LABEL = ABBREV = 'efake'
    PHRASE = 'efake-phrase'
    CONTENT_TYPE = 'un/known'
    URI_PREFIXES = ('efake:',)
    LOGO_EMOJI = '📣'
    DEFAULT_ENABLED_PROTOCOLS = ()
    SUPPORTS_DMS = True
    USES_OBJECT_FEED = True
    RATE_LIMIT_TYPE = RateLimitType.EXPONENTIAL

    fetchable = {}
    sent = []
    fetched = []
    created_for = []
    usernames = {}


# import other modules that register Flask handlers *after* Fake is defined
models.reset_protocol_properties()

import app

import activitypub
from activitypub import ActivityPub, CONNEG_HEADERS_AS2_HTML
import atproto
from atproto import ATProto
import common
from memcache import (
    global_cache,
    memcache,
    pickle_memcache,
)
import farcaster
from farcaster import Farcaster
from flask_app import app

XRPC_METHODS = dict(arroba.server.server._methods)


# stub out the Farcaster snapchain gRPC client so tests don't hit the network
class _FakeFarcasterHub:
    def __getattr__(self, _):
        def _raise(*args, **kwargs):
            import grpc
            raise grpc.RpcError('test fake Farcaster hub')
        return _raise

class _FakeFarcasterClient:
    hub = _FakeFarcasterHub()
    def get_actor(self, fid):
        return None
    def get_fid(self, username):
        return None

from nostr import Nostr
from web import Web

for proto in (ActivityPub, ATProto, Nostr, Web):
    proto.DEFAULT_ENABLED_PROTOCOLS += ('fake', 'other')

# used in TestCase.make_user() to reuse keys across Users since they're
# expensive to generate.
requests.post(f'http://{ndb_client.host}/reset')
with ndb_client.context():
    global_user = activitypub._INSTANCE_ACTOR = Fake.get_or_create('fake:user')
    # make it actually generate the keypair
    global_user.private_pem()


class TestCase(unittest.TestCase, testutil.Asserts):
    maxDiff = None

    def setUp(self):
        super().setUp()
        testutil.suppress_warnings()

        appengine_info.APP_ID = 'my-app'
        appengine_info.LOCAL_SERVER = False
        appengine_info.READ_ONLY = False
        common.RUN_TASKS_INLINE = True
        app.testing = True

        # hub edits arroba.server.server._methods wholesale when it's imported, eg by
        # test_atproto, so reset it here
        arroba.server.server._methods = dict(XRPC_METHODS)

        memcache.clear()
        pickle_memcache.clear()
        global_cache.clear()

        models.get_original_object_key.cache_clear()
        models.get_original_user_key.cache_clear()
        did.resolve_handle.cache.clear()
        did.resolve_plc.cache.clear()
        did.resolve_web.cache.clear()
        ids.web_ap_base_domain.cache.clear()
        Micropub.config.cache.clear()
        protocol.Protocol.for_id.cache.clear()
        protocol.Protocol.for_handle.cache.clear()
        User.count_followers.cache.clear()
        common.bot_user_ids.cache_clear()
        activitypub.http_signature_auths = {}

        for cls in ExplicitFake, Fake, OtherFake:
            cls.fetchable = {}
            cls.sent = []
            cls.fetched = []
            cls.created_for = []
            cls.migrated_out = []
            cls.migrated_in = []
            cls.usernames = {}

        # make random test data deterministic
        arroba.util._clockid = 17
        random.seed(1234567890)
        dag_cbor.random.set_options(seed=1234567890)

        self.client = app.test_client()
        self.client.__enter__()

        self.router_client = router.app.test_client()

        # clear datastore
        requests.post(f'http://{ndb_client.host}/reset')
        self.ndb_context = ndb_client.context(**NDB_CONTEXT_KWARGS)
        self.ndb_context.__enter__()

        util.now = lambda tz=timezone.utc: testutil.NOW.replace(tzinfo=tz)

        # used in make_user()
        self.last_make_user_id = 1

        self.app_context = app.app_context()
        self.app_context.push()

        self.request_context = app.test_request_context('/')
        self.request_context.push()

        # arroba etc config. use .invalid, not .local, so that unmocked fetches
        # fail fast. (.local goes to mDNS on macOS.)
        # https://www.rfc-editor.org/rfc/rfc6761#section-6.4
        os.environ.update({
            'APPVIEW_HOST': 'appview.invalid',
            'BGS_HOST': 'bgs.invalid',
            'PDS_HOST': 'pds.invalid',
            'PLC_HOST': 'plc.invalid',
            'MOD_SERVICE_HOST': 'mod.service.invalid',
            'MOD_SERVICE_DID': 'did:mod-service',
            'CHAT_HOST': 'chat.invalid',
            'CHAT_DID': 'did:chat',
            'SNAPCHAIN_HOST': 'snapchain.invalid',
        })
        atproto.appview.address = 'https://appview.invalid'
        atproto.init(MemcacheSequences)

        # farcaster
        farcaster.SNAPCHAIN_HOST = granary.farcaster.DEFAULT_SNAPCHAIN_HOST = \
            'snapchain.invalid'

        # nostr fake websocket
        FakeConnection.reset()
        granary.nostr.websocket_connect = util.websocket_connect = fake_connect
        nostr_hub.nostr_pubkeys = set()
        nostr_hub.bridged_pubkeys = set()
        nostr_hub.pubkeys_loaded_at = datetime(1900, 1, 1)
        nostr_hub.pubkeys_initialized.clear()
        nostr_hub.subscribed_relays = {}
        nostr_hub.seen_ids = cachetools.TTLCache(maxsize=1000, ttl=1000)
        nostr_hub.last_enqueued_at = None

        # farcaster gRPC client
        farcaster._client = _FakeFarcasterClient()

        # system level local timezone
        os.environ['TZ'] = 'America/Los_Angeles'

        self.session_patch = patch.object(
            util.session, 'send',
            side_effect=AssertionError('unmocked HTTP request!')
        ).start()

    def tearDown(self):
        self.app_context.pop()
        self.ndb_context.__exit__(None, None, None)
        self.client.__exit__(None, None, None)

        main = threading.main_thread()
        for thread in threading.enumerate():
            if thread is not main and not thread.daemon:
                thread.join()

        self.session_patch.stop()

        super().tearDown()

        # this breaks if it's before super().tearDown(). why?!
        try:
            self.request_context.pop()
        except LookupError as e:
            # the test probably popped this already
            logger.warning('', exc_info=e)

    def assert_redirected_home(self, resp, message):
        self.assertEqual(302, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual('/', resp.headers['Location'])
        # set because messages from earlier requests in the same test stay in the
        # session until a page renders them
        self.assertEqual({message}, set(get_flashed_messages()))

    def run(self, result=None):
        """Override to hide stdlib and virtualenv lines in tracebacks.

        https://docs.python.org/3.9/library/unittest.html#unittest.TestCase.run
        https://docs.python.org/3.9/library/unittest.html#unittest.TestResult
        """
        result = super().run(result=result)

        def prune(results):
            return [
                (tc, re.sub(r'\n  File ".+/(local|.venv|oauth-dropins|Python.framework)/.+\n.+\n',
                            '\n', tb))
                for tc, tb in results]

        if hasattr(result, 'errors'):
            result.errors = prune(result.errors)
            result.failures = prune(result.failures)
        return result

    def get(self, url, **kwargs):
        """Adds Cloud tasks header to ``self.client.get``."""
        return self._request('get', url, **kwargs)

    def post(self, url, **kwargs):
        """Adds Cloud tasks header to ``self.client.post``."""
        return self._request('post', url, **kwargs)

    def _request(self, fn, url, client=None, **kwargs):
        if client is None:
            client = (self.router_client
                      if url.startswith('/queue/') or url.startswith('/cron/')
                      else self.client)
        kwargs.setdefault('headers', {})[flask_util.CLOUD_TASKS_TASK_HEADER] = 'x'
        return getattr(client, fn)(url, **kwargs)

    def make_user(self, id, cls, **kwargs):
        """Reuse RSA key across Users because generating it is expensive."""
        obj_as1 = copy.deepcopy(kwargs.pop('obj_as1', None))
        obj_as2 = copy.deepcopy(kwargs.pop('obj_as2', None))
        obj_bsky = copy.deepcopy(kwargs.pop('obj_bsky', None))
        obj_mf2 = copy.deepcopy(kwargs.pop('obj_mf2', None))
        obj_nostr = copy.deepcopy(kwargs.pop('obj_nostr', None))
        objs_fc = [m.SerializeToString() for m in kwargs.pop('objs_fc', ())]
        obj_id = copy.deepcopy(kwargs.pop('obj_id', None))

        if cls == Web and not obj_mf2:
            kwargs.setdefault('last_webmention_in', testutil.NOW)

        enabled = kwargs.get('enabled_protocols', [])
        nostr_key_bytes = kwargs.pop('nostr_key_bytes', None)

        def make_copies(id):
            copies = []
            for proto in enabled:
                if proto in ('fake', 'other', 'efake'):
                    copies.append(Target(protocol=proto, uri=f'{proto}:copy:{id}'))
                elif PROTOCOLS[proto].HAS_COPIES:
                    logger.warning(f'!!! POSSIBLE TEST ISSUE: made {id} with {proto} enabled but no copy id')
            return copies

        kwargs.setdefault('copies', make_copies(id))
        keypairs = [
            models.KeyPair(protocol=kp.protocol, algorithm=kp.algorithm,
                           public_key_bytes=kp.public_key_bytes,
                           private_key_bytes=kp.private_key_bytes)
            for kp in global_user.keypairs]
        if 'nostr' in enabled or nostr_key_bytes:
            priv = nostr_key_bytes or bytes.fromhex(PRIVKEY)
            keypairs.append(models.KeyPair(
                protocol='nostr', algorithm='secp256k1',
                public_key_bytes=bytes.fromhex(
                    granary.nostr.pubkey_from_privkey(priv.hex())),
                private_key_bytes=priv))
        kwargs.setdefault('keypairs', keypairs)
        user = cls(id=id, **kwargs)

        user.obj_key = kwargs.pop('obj_key', None)
        if user.obj_key:
            assert not (obj_as1 or obj_as2 or obj_bsky or obj_mf2 or obj_nostr
                        or objs_fc or obj_id)
        elif cls != ATProto or obj_bsky:
            if not obj_id:
                obj_id = ((obj_as2 or {}).get('id')
                          or util.get_url((obj_mf2 or {}), 'properties')
                          or (('nostr:' + obj_nostr['id']) if obj_nostr else None)
                          or user.profile_id())
            if obj_id:
                user.obj_key = Object.get_or_create(
                    id=obj_id, authed_as=obj_id, our_as1=obj_as1, as2=obj_as2,
                    bsky=obj_bsky, mf2=obj_mf2, nostr=obj_nostr, farcaster=objs_fc,
                    source_protocol=cls.LABEL, copies=make_copies(obj_id)).key

        user.put()
        return user

    def add_objects(self):
        user = ndb.Key(Web, 'user.com')

        # post
        self.store_object(id='a',
                          users=[user],
                          notify=[user],
                          feed=[user],
                          our_as1=NOTE)
        # post with mention
        self.store_object(id='b',
                          notify=[user],
                          feed=[user],
                          our_as1=MENTION)
        # reply
        self.store_object(id='d',
                          notify=[user],
                          feed=[user],
                          our_as1=COMMENT)
        # not feed/notif
        self.store_object(id='e',
                          users=[user],
                          our_as1=NOTE)
        # deleted
        self.store_object(id='f',
                          notify=[user],
                          feed=[user],
                          our_as1={**NOTE, 'content': 'deleted!'},
                          deleted=True)
        # different domain
        nope = ndb.Key(Web, 'nope.org')
        self.store_object(id='g',
                          notify=[nope],
                          feed=[nope],
                          our_as1=MENTION)

        # actor whose id is in NOTE.author
        self.store_object(id=ACTOR['id'], our_as1=ACTOR)

    @staticmethod
    def store_object(**kwargs):
        obj = Object(**kwargs)
        obj.put()
        return obj

    @staticmethod
    def modify_elsewhere(entity, **props):
        """Modifies a stored entity as if from another request.

        Doesn't touch the in memory entity or ndb's in context cache, so they're
        stale afterward.
        """
        stored = entity.key.get(use_cache=False, use_global_cache=False)
        for prop, val in props.items():
            setattr(stored, prop, val)
        stored.put(use_cache=False)

    @staticmethod
    def random_keys_and_cids(num):
        def tid():
            ms = random.randint(datetime(2020, 1, 1).timestamp() * 1000,
                                datetime(2024, 1, 1).timestamp() * 1000)
            return datetime_to_tid(datetime.fromtimestamp(float(ms) / 1000))

        return [(f'com.example.record/{tid()}', cid)
                for cid in dag_cbor.random.rand_cid(num)]

    def random_tid(num):
        ms = random.randint(datetime(2020, 1, 1).timestamp() * 1000,
                            datetime(2024, 1, 1).timestamp() * 1000)
        tid = datetime_to_tid(datetime.fromtimestamp(float(ms) / 1000))
        return f'com.example.record/{tid}'

    def get_as2(self, *args, **kwargs):
        kwargs.setdefault('headers', {})['Accept'] = CONNEG_HEADERS_AS2_HTML
        return self.client.get(*args, **kwargs)

    @classmethod
    def req(cls, url, **kwargs):
        """Returns a mock requests call."""
        kwargs.setdefault('headers', {}).update({
            'User-Agent': util.user_agent,
        })
        kwargs.setdefault('timeout', util.HTTP_TIMEOUT)
        kwargs.setdefault('stream', True)
        return call(url, **kwargs)

    @classmethod
    def as2_req(cls, url, **kwargs):
        kwargs.setdefault('data', None)
        headers = {
            'Date': 'Sun, 02 Jan 2022 03:04:05 GMT',
            'Host': util.domain_from_link(url, minimize=False),
            'Content-Type': as2.CONTENT_TYPE_LD_PROFILE,
            'Digest': ANY,
            **CONNEG_HEADERS_AS2_HTML,
            **kwargs.pop('headers', {}),
        }
        return cls.req(url, auth=ANY, headers=headers, allow_redirects=False, **kwargs)

    @classmethod
    def as2_resp(cls, obj):
        return requests_response(obj, content_type=as2.CONTENT_TYPE)

    def assert_req(self, mock, url, **kwargs):
        """Checks a mock requests call."""
        kwargs.setdefault('headers', {}).setdefault(
            'User-Agent', 'Bridgy Fed (https://fed.brid.gy/)')
        kwargs.setdefault('stream', True)
        kwargs.setdefault('timeout', util.HTTP_TIMEOUT)
        mock.assert_any_call(url, **kwargs)

    def assert_object(self, id, **props):
        ignore = props.pop('ignore', [])
        got = Object.get_by_id(id)
        assert got, id

        if 'our_as1' in props:
            assert 'as2' not in props
            assert 'bsky' not in props
            assert 'mf2' not in props
            ignore.extend(['as2', 'bsky', 'mf2'])

        mf2 = props.get('mf2')
        if mf2 and 'items' in mf2:
            props['mf2'] = mf2['items'][0]

        # strip @context
        if 'as2' in props:
           props['as2'].pop('@context', None)
           for field in 'actor', 'object':
               val = props['as2'].get(field)
               if isinstance(val, dict):
                   val.pop('@context', None)

        type = props.pop('type', None)
        if type is not None:
            self.assertEqual(type, got.type)

        if in_reply_to := props.pop('in_reply_to', None):
            self.assertEqual(in_reply_to, got.in_reply_to)

        if expected_as1 := props.pop('as1', None):
            self.assert_equals(expected_as1, got.as1)

        if got.mf2:
            got.mf2.pop('url', None)

        ignore += ['as1', 'created', 'expire', 'in_reply_to', 'type', 'updated']
        self.assert_entities_equal(Object(id=id, **props), got, ignore=ignore)
        return got

    def assert_user(self, cls, id, ignore=(), **props):
        got = cls.get_by_id(id)
        assert got, id

        obj_as2 = props.pop('obj_as2', None)
        if obj_as2:
            self.assert_equals(obj_as2, as2.from_as1(got.obj.as1))

        # generated, computed, etc
        ignore = ['created', 'handle', 'handle_as_domain',
                  'handle_pay_level_domain', 'obj_key', 'status', 'updated',
                  ] + list(ignore)
        for prop in ignore:
            assert prop not in props

        self.assert_entities_equal(cls(id=id, **props), got, ignore=ignore)

        return got

    def assert_task(self, mock_create_task, queue, eta_seconds=None, **params):
        params = [(k, json_dumps(v, sort_keys=True) if isinstance(v, dict) else v)
                  for k, v in params.items()]
        expected = {
            'app_engine_http_request': {
                'http_method': 'POST',
                'relative_uri': f'/queue/{queue}',
                'body': urlencode(sorted(params), doseq=True).encode(),
                'headers': {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'traceparent': '',
                    'X-Cloud-Trace-Context': '',
                },
            },
        }
        if eta_seconds:
            expected['schedule_time'] = Timestamp(seconds=int(eta_seconds))

        try:
            mock_create_task.assert_any_call(
                parent=f'projects/{GCP_PROJECT_ID}/locations/{TASKS_LOCATION}/queues/{queue}',
                task=expected,
            )
        except AssertionError as e:
            e.args = [e.args[0] + f'\nCalls: {mock_create_task.call_args_list}']
            raise

    def assert_cavage_signed_by(self, user, method, url, kwargs):
        """Checks that a mock requests call's auth signs with ``user``'s key.

        Ignores ``keyId``.
        """
        sigs = []
        for auth in activitypub.cavage_auth(user, ''), kwargs['auth']:
            req = requests.Request(method, url, headers=kwargs['headers'],
                                   auth=auth).prepare()
            sigs.append(parse_dict_header(req.headers['Signature'])['signature'])
        self.assertEqual(*sigs)

    def assert_ap_deliveries(self, mock_post, inboxes, data, from_user=None,
                             ignore=()):
        self.assertEqual(len(inboxes), len(mock_post.call_args_list),
                         mock_post.call_args_list)

        calls = {}  # maps inbox URL to JSON data
        for args, kwargs in mock_post.call_args_list:
            self.assertEqual(as2.CONTENT_TYPE_LD_PROFILE,
                             kwargs['headers']['Content-Type'])
            self.assert_cavage_signed_by(from_user or self.user, 'POST', args[0],
                                         kwargs)
            calls[args[0]] = json_loads(kwargs['data'])

        def check_no_ui_ids(val):
            # ui: ids are internal; we should always send subdomain-wrapped URLs
            if isinstance(val, str):
                assert not val.startswith('ui:'), f'leaked {val} in {got}'
            elif isinstance(val, dict):
                for elem in val.values():
                    check_no_ui_ids(elem)
            elif isinstance(val, list):
                for elem in val:
                    check_no_ui_ids(elem)

        for inbox in inboxes:
            got = calls[inbox]
            check_no_ui_ids(got)
            as1.get_object(got).pop('publicKey', None)
            self.assert_equals(data, got, inbox, ignore=ignore)

    def parse_tasks(self, mock_create_task):
        """Returns (queue, {param name: value}) tuples, where JSON param values
        are parsed.

        Param names with a single value are returned as scalars; param names
        repeated multiple times (eg ``fc``) are returned as a list of all values.
        """
        tasks = []

        for call in mock_create_task.call_args_list:
            task = call.kwargs['task']['app_engine_http_request']
            queue = task['relative_uri'].removeprefix('/queue/')
            body = {}
            for name, vals in parse_qs(task['body'].decode()).items():
                if vals and vals[0][0] == '{':
                    body[name] = json_loads(vals[0])
                elif len(vals) == 1:
                    body[name] = vals[0]
                else:
                    body[name] = vals
            tasks.append((queue, body))

        return tasks

    def assert_sent(self, from_, tos, type, text, in_reply_to=None, strict=True,
                    **kwargs):
        if not isinstance(tos, list):
            tos = [tos]

        self.assertGreaterEqual(len(tos[-1].sent), len(tos))

        if not isinstance(from_, User):
            from_ = Web.get_by_id(from_.bot_user_id())

        for expected, (target, activity) in zip(tos, tos[-1].sent, strict=strict):
            id = expected.key.id()
            self.assertEqual(f'{id}:target', target)
            content = activity['object'].pop('content')
            activity['object'].pop('@context', None)
            if content != text:
                assert content.startswith(text), content
            expected = {
                'objectType': 'activity',
                'verb': 'post',
                'id': f'{from_.profile_id()}#bridgy-fed-dm-{type}-{id}-2022-01-02T03:04:05+00:00-create',
                'actor': from_.key.id(),
                'object': {
                    'objectType': 'note',
                    'id': f'{from_.profile_id()}#bridgy-fed-dm-{type}-{id}-2022-01-02T03:04:05+00:00',
                    'author': from_.key.id(),
                    'inReplyTo': in_reply_to,
                    'tags': [{'objectType': 'mention', 'url': id}],
                    'published': '2022-01-02T03:04:05+00:00',
                    'to': [id],
                    **kwargs,
                },
                'published': '2022-01-02T03:04:05+00:00',
                'to': [id],
            }
            self.assertEqual(expected, activity)

    def assert_equals(self, expected, actual, msg=None, ignore=(), **kwargs):
        # keypairs contains bytes that break ujson's bytes rejection when
        # assert_equals falls back to json sorting
        return super().assert_equals(
            expected, actual, msg=msg,
            ignore=tuple(ignore) + ('@context', 'keypairs'), **kwargs)

    @contextlib.contextmanager
    def assertLogs(self):
        """Wraps :meth:`unittest.TestCase.assertLogs` and enables/disables logs.

        Works around ``webutil.tests.__init__``.
        """
        orig_disable_level = logging.root.manager.disable
        logging.disable(logging.NOTSET)

        try:
            with super().assertLogs(level=logging.DEBUG) as logs:
                yield logs
        finally:
            # emit logs that were captured
            for record in logs.records:
                if record.levelno >= orig_disable_level:
                    logging.root.handle(record)
            logging.disable(orig_disable_level)
