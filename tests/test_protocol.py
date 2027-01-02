"""Unit tests for protocol.py."""
import copy
from datetime import timedelta
import logging
from threading import Condition, Thread
from unittest import skip
from unittest.mock import ANY, patch

from arroba.tests.testutil import dns_answer
from google.cloud import ndb
from google.cloud.ndb.global_cache import _InProcessGlobalCache
from granary import as2
from granary.tests.test_bluesky import ACTOR_PROFILE_BSKY
from granary.tests.test_nostr import (
    ID,
    KIND_PROFILE,
    KIND_RELAYS,
    PUBKEY,
    PUBKEY_URI,
    URI,
)
from webutil import appengine_info, util
from webutil.appengine_config import ndb_client
from webutil.flask_util import NoContent, NotModified
from webutil.testutil import NOW, NOW_SECONDS, requests_response
from webutil.util import json_dumps
from pymemcache.exceptions import MemcacheUnexpectedCloseError
import requests
from werkzeug.exceptions import BadRequest

# import first so that Fake is defined before URL routes are registered
from .testutil import ExplicitFake, Fake, OtherFake, TestCase

from activitypub import ActivityPub
from app import app
from atproto import ATProto
import common
import ids
from common import ErrorButDoNotRetryTask
from farcaster import Farcaster
import filters
import memcache
import models
from models import DM, Follower, Object, PROTOCOLS, Target, User
from nostr import Nostr
import protocol
from protocol import Protocol
from ui import UIProtocol
from web import Web

from .test_activitypub import ACTOR, NOTE
from .test_atproto import DID_DOC
from .test_web import (
    ACTOR_HTML_RESP,
    ACTOR_AS1_UNWRAPPED_URLS,
    ACTOR_MF2_REL_URLS,
    NOTE as NOTE_HTML_RESP,
    web_user_gets,
)


class ProtocolTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('foo.com', cls=Web)

    def tearDown(self):
        PROTOCOLS.pop('greedy', None)
        super().tearDown()

    def test_protocols_global(self):
        self.assertEqual(Fake, PROTOCOLS['fake'])
        self.assertEqual(Web, PROTOCOLS['web'])
        self.assertEqual(Web, PROTOCOLS['webmention'])

    def test_for_bridgy_subdomain_for_request(self):
        for domain, expected in [
                ('fake.brid.gy', Fake),
                ('ap.brid.gy', ActivityPub),
                ('activitypub.brid.gy', ActivityPub),
                ('web.brid.gy', Web),
                ('web.brid.gy.test', None),
                (None, None),
                ('brid.gy', None),
                ('www.brid.gy', None),
                ('fed.brid.gy', None),
                ('fake.fed.brid.gy', None),
                ('fake', None),
                ('fake.com', None),
        ]:
            with self.subTest(domain=domain):
                self.assertEqual(expected, Protocol.for_bridgy_subdomain(domain))
                with app.test_request_context('/foo', base_url=f'https://{domain}/'):
                    self.assertEqual(expected, Protocol.for_request())

    def test_for_bridgy_subdomain_for_request_fed(self):
        for url, expected in [
            ('https://fed.brid.gy/', Fake),
            ('http://localhost/foo', Fake),
            ('https://ap.brid.gy/bar', ActivityPub),
            ('https://baz/biff', None),
        ]:
            with self.subTest(url=url):
                self.assertEqual(expected,
                                 Protocol.for_bridgy_subdomain(url, fed=Fake))
                self.assertEqual(expected,
                                 Protocol.for_bridgy_subdomain(url, fed='fake'))
                with app.test_request_context('/foo', base_url=url):
                    self.assertEqual(expected, Protocol.for_request(fed=Fake))

    def test_id_type_default(self):
        # fake: ids don't distinguish users from objects
        for id in ('fake:foo', 'http://ui.org/obj', 'user.com', ''):
            with self.subTest(id=id):
                self.assertIsNone(Fake.id_type(id))

    def test_resolve_user_id_default_normalizes(self):
        # protocols that don't override resolve_user_id still normalize
        self.assertEqual('fake:alice', Fake.resolve_user_id('fake:profile:alice'))
        self.assertEqual('fake:alice', Fake.resolve_user_id('fake:alice'))

    def test_resolve_object_id_default_normalizes(self):
        # protocols that don't override resolve_object_id still normalize
        self.assertEqual('https://user.com/', Web.resolve_object_id('user.com'))
        self.assertEqual('fake:post', Fake.resolve_object_id('fake:post'))

    def test_for_id(self):
        for id, expected in [
                (None, None),
                ('', None),
                ('foo://bar', None),
                ('https:/abc/', None),
                ('https:/[DOMAIN]/', None),
                ('https://[DOMAIN]/', None),
                ('#bridgy-fed-foo', None),
                ('fake:foo', Fake),
                ('at://did:plc:foo', ATProto),
                # TODO: remove? should we require normalized ids?
                ('https://ap.brid.gy/foo/bar', ActivityPub),
                ('https://web.brid.gy/foo/bar', Web),
                ('https://ap.brid.gy/internal/foo', Web),
                ('https://bsky.brid.gy/internal/foo', Web),
                ('https://fed.brid.gy/', Web),
                ('https://web.brid.gy/', Web),
                ('https://bsky.brid.gy/', Web),
                ('bsky.brid.gy', Web),
        ]:
            with self.subTest(id=id):
                self.assertEqual(expected, Protocol.for_id(id, remote=False))
                self.assertEqual(expected, Protocol.for_id(id, remote=True))

    def test_for_id_true_overrides_none(self):
        class Greedy(Protocol, User):
            @classmethod
            def owns_id(cls, id):
                return True

        self.assertEqual(Greedy, Protocol.for_id('http://foo'))
        self.assertEqual(Greedy, Protocol.for_id('https://bar/baz'))

    def test_for_id_object(self):
        self.store_object(id='http://ui.org/obj', source_protocol='ui',
                          users=[self.user.key])
        self.assertEqual(UIProtocol, Protocol.for_id('http://ui.org/obj'))

    @patch.object(util.session, 'get', return_value=requests_response())
    def test_for_id_object_missing_source_protocol(self, _):
        self.store_object(id='http://b.ad/obj')
        self.assertIsNone(Protocol.for_id('http://b.ad/obj'))

    @patch.object(util.session, 'get')
    def test_for_id_activitypub_fetch(self, mock_get):
        mock_get.return_value = self.as2_resp({**ACTOR, 'id': 'http://ap.org/actor'})
        self.assertEqual(ActivityPub, Protocol.for_id('http://ap.org/actor'))
        self.assertIn(self.as2_req('http://ap.org/actor'), mock_get.mock_calls)

    def test_for_id_remote_default_shares_cache_key(self):
        # passing remote's default explicitly should still hit the cache
        key = Protocol.for_id.cache_key
        self.assertEqual(key('http://ap.org/actor'),
                         key('http://ap.org/actor', remote=True))
        self.assertNotEqual(key('http://ap.org/actor'),
                            key('http://ap.org/actor', remote=False))

    @patch.object(util.session, 'get')
    def test_for_id_activitypub_fetch_fails(self, mock_get):
        mock_get.return_value = requests_response('', status=403)
        self.assertIsNone(Protocol.for_id('http://ap.org/actor'))
        self.assertIn(self.as2_req('http://ap.org/actor'), mock_get.mock_calls)
        mock_get.assert_called_once()

    @patch.object(util.session, 'get')
    def test_for_id_fetch_fails_doesnt_cache_domain(self, mock_get):
        mock_get.side_effect = [
            requests.ConnectionError('foo'),
            self.as2_resp({**ACTOR, 'id': 'http://ap.org/actor'}),
        ]
        self.assertIsNone(Protocol.for_id('http://ap.org/post', remote=True))
        self.assertEqual(ActivityPub,
                         Protocol.for_id('http://ap.org/actor', remote=True))

        # success should be cached for the whole domain
        self.assertEqual(ActivityPub,
                         Protocol.for_id('http://ap.org/other', remote=True))
        self.assertEqual(2, mock_get.call_count)

    @patch.object(util.session, 'get')
    def test_for_id_web_fetch(self, mock_get):
        mock_get.return_value = ACTOR_HTML_RESP
        self.assertEqual(Web, Protocol.for_id('http://web.site/'))
        self.assertIn(self.req('http://web.site/'), mock_get.mock_calls)

    @patch.object(util.session, 'get')
    def test_for_id_web_fetch_not_html(self, mock_get):
        mock_get.return_value = requests_response('not html', content_type='text/abc')
        self.assertIsNone(Protocol.for_id('http://web.site/xyz'))
        self.assertIsNone(Object.get_by_id('http://web.site/xyz'))
        self.assertIn(self.req('http://web.site/xyz'), mock_get.mock_calls)

    @patch.object(util.session, 'get')
    def test_for_id_web_fetch_no_mf2(self, mock_get):
        mock_get.return_value = requests_response('<html></html>')
        self.assertEqual(Web, Protocol.for_id('http://web.site/xyz'))

        obj = self.assert_object('http://web.site/xyz', source_protocol='web')
        self.assertIsNone(obj.mf2)
        self.assertIsNone(obj.as1)

        self.assertIn(self.req('http://web.site/xyz'), mock_get.mock_calls)

    @patch.object(util.session, 'get')
    def test_for_id_web_remote_false(self, mock_get):
        self.assertIsNone(Protocol.for_id('http://web.site/', remote=False))
        mock_get.assert_not_called()

    @patch.object(util.session, 'get')
    def test_for_id_synthetic(self, mock_get):
        self.assertEqual(ATProto, Protocol.for_id(
            'at://did:plc:foo/coll/rkey#bridgy-fed-xyz'))
        self.assertEqual(Fake, Protocol.for_id('fake:post#bridgy-fed-delete-abc'))

        Object(id='http://in.st/post', source_protocol='activitypub').put()
        self.assertEqual(ActivityPub,
                         Protocol.for_id('http://in.st/post#bridgy-fed-a'))

        mock_get.assert_not_called()

    def test_for_handle_deterministic(self):
        for handle, expected in [
            (None, (None, None)),
            ('', (None, None)),
            ('foo://bar', (None, None)),
            ('fake:foo', (None, None)),
            ('fake:handle:foo', (Fake, None)),
            ('@me@foo', (ActivityPub, None)),
        ]:
            self.assertEqual(expected, Protocol.for_handle(handle))

    def test_for_handle_stored_user(self):
        user = self.make_user(id='user.com', cls=Web)
        self.assertEqual('user.com', user.handle)
        self.assertEqual((Web, 'user.com'), Protocol.for_handle('user.com'))

    def test_for_handle_opted_out_user(self):
        user = self.make_user(id='user.com', cls=Web, obj_as1={'summary': '#nobot'})
        self.assertEqual('user.com', user.handle)
        self.assertEqual((None, None), Protocol.for_handle('user.com'))

    def test_bot_user(self):
        self.assertIsNone(Fake.bot_user())

        bot = self.make_user(id='fa.brid.gy', cls=Web)
        self.assertEqual(bot, Fake.bot_user())

        # UIProtocol has no bot user id at all
        self.assertIsNone(UIProtocol.bot_user())

    @patch('dns.resolver.resolve', return_value = dns_answer(
            '_atproto.ha.nl.', '"did=did:plc:123abc"'))
    def test_for_handle_atproto_resolve(self, _):
        self.assertEqual((ATProto, 'did:plc:123abc'), Protocol.for_handle('ha.nl'))

    def test_is_user_at_domain(self):
        for handle in ('user@instance', 'user@instance.com', 'user.com@instance.com',
                       '_@sub.do.main'):
            with self.subTest(handle=handle):
                self.assertTrue(ActivityPub.is_user_at_domain(handle))

        for handle in ('instance', 'instance.com', '@user', 'x@y@user.com',
                       'http://user.com', '@user@web.brid.gy', '@user@localhost'):
            with self.subTest(handle=handle):
                self.assertEqual(False, ActivityPub.is_user_at_domain(handle))

        assert ActivityPub.is_user_at_domain('user@web.brid.gy', allow_internal=True)

    def test_load(self):
        Fake.fetchable['fake:foo'] = {'x': 'y', 'author': 'fake:alice'}

        loaded = Fake.load('fake:foo')
        self.assertEqual({
            'x': 'y',
            'author': 'fake:alice',
        }, loaded.our_as1)
        self.assertFalse(loaded.changed)
        self.assertTrue(loaded.new)
        self.assertFalse(loaded.is_csv)

        self.assertIsNotNone(Object.get_by_id('fake:foo'))
        self.assertEqual(['fake:foo'], Fake.fetched)

    def test_load_existing(self):
        self.store_object(id='fake:foo', our_as1={'x': 'y'})

        loaded = Fake.load('fake:foo')
        self.assertEqual({'x': 'y'}, loaded.our_as1)
        self.assertFalse(loaded.changed)
        self.assertFalse(loaded.new)

        self.assertEqual([], Fake.fetched)

    def test_load_existing_empty_deleted(self):
        stored = self.store_object(id='fake:foo', deleted=True)

        loaded = Fake.load('fake:foo')
        self.assert_entities_equal(stored, loaded)
        self.assertFalse(loaded.changed)
        self.assertFalse(loaded.new)

        self.assertEqual([], Fake.fetched)

    def test_load_remote_true_existing_empty(self):
        Fake.fetchable['fake:foo'] = {'x': 'y'}
        Object(id='fake:foo', our_as1={}).put()

        loaded = Fake.load('fake:foo', remote=True)
        self.assertEqual({'id': 'fake:foo', 'x': 'y'}, loaded.as1)
        self.assertTrue(loaded.changed)
        self.assertFalse(loaded.new)
        self.assertEqual(['fake:foo'], Fake.fetched)

    def test_load_remote_true_new_empty(self):
        Fake.fetchable['fake:foo'] = None
        self.store_object(id='fake:foo', our_as1={'x': 'y'})

        loaded = Fake.load('fake:foo', remote=True)
        self.assertIsNone(loaded.as1)
        self.assertTrue(loaded.changed)
        self.assertFalse(loaded.new)
        self.assertEqual(['fake:foo'], Fake.fetched)

    def test_load_remote_true_unchanged(self):
        obj = self.store_object(id='fake:foo', our_as1={'x': 'stored'},
                                source_protocol='fake')
        Fake.fetchable['fake:foo'] = {'x': 'stored'}

        loaded = Fake.load('fake:foo', remote=True)
        self.assert_entities_equal(obj, loaded,
                                   ignore=['expire', 'created', 'updated'])
        self.assertFalse(loaded.changed)
        self.assertFalse(loaded.new)
        self.assertEqual(['fake:foo'], Fake.fetched)

    def test_load_remote_true_keeps_other_changes(self):
        obj = self.store_object(id='fake:foo', our_as1={'content': 'stored'},
                                source_protocol='fake')
        # another request changes this object while we're fetching it
        other = {
            'copies': [Target(uri='other:foo', protocol='other')],
            'extra_as1': {'x': 'y'},
            'notify': [self.user.key],
        }
        self.modify_elsewhere(obj, **other)

        Fake.fetchable['fake:foo'] = {'content': 'new', 'author': 'fake:alice'}
        Fake.load('fake:foo', remote=True)
        self.assert_object('fake:foo', source_protocol='fake', our_as1={
            'content': 'new',
            'author': 'fake:alice',
        }, **other)

    def test_load_remote_true_local_false(self):
        Fake.fetchable['fake:foo'] = our_as1={'x': 'y'}

        loaded = Fake.load('fake:foo', local=False, remote=True)
        self.assertEqual({'id': 'fake:foo', 'x': 'y'}, loaded.as1)
        self.assertIsNone(loaded.changed)
        self.assertIsNone(loaded.new)
        self.assertEqual(['fake:foo'], Fake.fetched)

    def test_load_remote_true_changed(self):
        self.store_object(id='fake:foo', our_as1={'content': 'stored'})
        Fake.fetchable['fake:foo'] = {'content': 'new'}

        loaded = Fake.load('fake:foo', remote=True)
        self.assertEqual({'content': 'new'}, loaded.our_as1)
        self.assertTrue(loaded.changed)
        self.assertFalse(loaded.new)
        self.assertEqual(['fake:foo'], Fake.fetched)

    @patch.object(util.session, 'get', return_value=ACTOR_HTML_RESP)
    def test_load_remote_true_clear_our_as1(self, _):
        self.store_object(id='https://f.ooo', our_as1={'should': 'disappear'},
                          source_protocol='web')

        expected_mf2 = {
            'type': ['h-card'],
            'properties': {
                'url': ['https://f.ooo', 'https://user.com/'],
                'name': ['Ms. ☕ Baz'],
            },
            'rel-urls': {
                'https://f.ooo': {'rels': ['me'], 'text': 'Ms. ☕ Baz'},
                'https://user.com/webmention': {'rels': ['webmention'], 'text': ''},
            },
            'url': 'https://f.ooo',
        }

        loaded = Web.load('https://f.ooo', remote=True)
        self.assertEqual(expected_mf2, loaded.mf2)
        self.assertIsNone(loaded.our_as1)
        self.assertEqual({
            'objectType': 'person',
            'id': 'https://f.ooo',
            'url': 'https://f.ooo',
            'displayName': 'Ms. ☕ Baz',
            'urls': [
                {'value': 'https://f.ooo', 'displayName': 'Ms. ☕ Baz'},
                {'value': 'https://user.com/'},
            ],
        } , loaded.as1)
        self.assertTrue(loaded.changed)
        self.assertFalse(loaded.new)

    def test_load_remote_true_fetch_fails_keeps_our_as1(self):
        # only internal objects keep their data in our_as1, so they're the ones
        # that lose it if we clear it and then the fetch fails
        obj = self.store_object(id='fake:foo', our_as1={'x': 'y'})

        self.assertIsNone(Fake.load('fake:foo', remote=True))
        self.assertEqual(['fake:foo'], Fake.fetched)
        self.assertEqual({'id': 'fake:foo', 'x': 'y'}, obj.as1)

    @patch.object(util.session, 'get', return_value=requests_response(status=410))
    def test_load_remote_true_fetch_raises_keeps_our_as1(self, _):
        obj = self.store_object(id='https://f.ooo', our_as1={'x': 'y'},
                                source_protocol='web')

        with self.assertRaises(requests.HTTPError):
            Web.load('https://f.ooo', remote=True)

        self.assertEqual({'id': 'https://f.ooo', 'x': 'y'}, obj.as1)

    def test_load_remote_false(self):
        self.assertIsNone(Fake.load('fake:nope', remote=False))
        self.assertEqual([], Fake.fetched)

        obj = self.store_object(id='fake:foo', our_as1={'content': 'stored'})
        self.assert_entities_equal(obj, Fake.load('fake:foo', remote=False))
        self.assertEqual([], Fake.fetched)

    def test_load_remote_false_existing_object_empty(self):
        obj = self.store_object(id='fake:foo')
        self.assert_entities_equal(obj, Protocol.load('fake:foo', remote=False))

    def test_load_local_false_missing(self):
        self.assertIsNone(Fake.load('fake:foo', local=False))
        self.assertEqual(['fake:foo'], Fake.fetched)

    def test_load_local_false_existing(self):
        self.store_object(id='fake:foo', our_as1={'content': 'stored'},
                          source_protocol='ui', users=[self.user.key])

        Fake.fetchable['fake:foo'] = {'foo': 'bar', 'author': 'fake:alice'}
        Fake.load('fake:foo', local=False)
        self.assert_object('fake:foo', source_protocol='fake', users=[self.user.key],
                           our_as1={'foo': 'bar', 'author': 'fake:alice'})
        self.assertEqual(['fake:foo'], Fake.fetched)

    def test_load_remote_false_local_false_assert(self):
        with self.assertRaises(AssertionError):
            Fake.load('nope', local=False, remote=False)

    def test_load_resolve_ids(self):
        follow = {
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'fake:follow',
            'actor': 'fake:alice',
            'object': 'fake:bob',
        }
        Fake.fetchable = {
            'fake:follow': follow,
        }

        # no matching copy users
        obj = Fake.load('fake:follow', remote=True)
        self.assert_equals(follow, obj.our_as1)

        # matching copy user
        self.make_user('other:bob', cls=OtherFake,
                       copies=[Target(uri='fake:bob', protocol='fake')])

        obj = Fake.load('fake:follow', remote=True)
        self.assert_equals({
            **follow,
            'id': 'fake:follow',
            'object': 'other:bob',
        }, obj.our_as1)

    def test_load_preserves_fragment(self):
        stored = self.store_object(id='http://the/id#frag', our_as1={'foo': 'bar'})
        got = ActivityPub.load('http://the/id#frag')
        self.assert_entities_equal(stored, got)
        self.assertEqual([], Fake.fetched)

    def test_load_refresh(self):
        Fake.fetchable['fake:foo'] = {'fetched': 'x'}

        too_old = (NOW.replace(tzinfo=None)
                   - protocol.OBJECT_REFRESH_AGE
                   - timedelta(days=1))
        with patch('models.Object.updated._now', return_value=too_old):
            obj = Object(id='fake:foo', our_as1={'orig': 'y'})
            obj.put()

        loaded = Fake.load('fake:foo')
        self.assertEqual({'fetched': 'x'}, loaded.our_as1)

    def test_load_refresh_false(self):
        Fake.fetchable['fake:foo'] = {'fetched': 'x'}

        too_old = (NOW.replace(tzinfo=None)
                   - protocol.OBJECT_REFRESH_AGE
                   - timedelta(days=1))
        with patch('models.Object.updated._now', return_value=too_old):
            stored = Object(id='fake:foo', our_as1={'orig': 'y'})
            stored.put()

        loaded = Fake.load('fake:foo', refresh=False)
        self.assert_entities_equal(stored, loaded)
        self.assertEqual([], Fake.fetched)

    @patch('protocol.MAX_ENTITY_SIZE', new=50)
    def test_load_too_big(self):
        Fake.fetchable['fake:foo'] = {
            'objectType': 'note',
            'content': 'a bit of text that makes sure we end up over the limit ',
        }
        self.assertIsNone(Fake.load('fake:foo'))

    def test_load_csv_existing_not_csv(self):
        self.store_object(id='http://the/id', our_as1={'foo': 'bar'}, is_csv=False)
        self.assertIsNone(Web.load('http://the/id', csv=True))

    def test_load_Protocol_class_not_existing_fails(self):
        self.assertIsNone(Protocol.load('fake:obj'))

    def test_actor_key(self):
        user = self.make_user(id='fake:a', cls=Fake)
        a_key = user.key

        for expected, obj in [
                (None, Object()),
                (None, Object(our_as1={})),
                (None, Object(our_as1={'foo': 'bar'})),
                (None, Object(our_as1={'foo': 'bar'})),
                (None, Object(our_as1={'actor': ''})),
                (a_key, Object(our_as1={'actor': 'fake:a'})),
                (a_key, Object(our_as1={'author': 'fake:a'})),
        ]:
            self.assertEqual(expected, Fake.actor_key(obj))

        self.assertIsNone(Fake.actor_key(Object()))

    def test_key_for(self):
        self.assertEqual(self.user.key, Protocol.key_for(self.user.key.id()))

        user = Fake(id='fake:other', use_instead=self.user.key).put()
        self.assertEqual(self.user.key, Protocol.key_for('fake:other'))

        # no stored user
        self.assertEqual(ndb.Key('Fake', 'fake:foo'), Protocol.key_for('fake:foo'))

        # not normalized
        self.assertIsNone(Fake.key_for('fake:profile:foo'))
        self.assertIsNone(ATProto.key_for('at://did:plc:foo/app.bsky.actor.profile/self'))

        self.user.obj.our_as1 = {'summary': '#nobridge'}
        self.user.obj.put()
        self.assertIsNone(Protocol.key_for(self.user.key.id()))

    def test_bridged_web_url_for(self):
        self.assertIsNone(Protocol.bridged_web_url_for(self.user))
        self.assertEqual('https://foo.com/',
                         Protocol.bridged_web_url_for(self.user, fallback=True))

    def test_targets_checks_blocklisted_per_protocol(self):
        """_targets should call the target protocol's is_blocklisted()."""
        # non-ATProto account, ATProto target (PDS) is bsky.brid.gy
        # shouldn't be blocklisted
        user = self.make_user(id='fake:user', cls=Fake, enabled_protocols=['atproto'])

        did_doc = copy.deepcopy(DID_DOC)
        did_doc['service'][0]['serviceEndpoint'] = 'http://localhost'
        self.store_object(id='did:plc:foo', raw=did_doc)

        # store Objects so we don't try to fetch them remotely
        self.store_object(id='at://did:plc:foo/co.ll/post', our_as1={'foo': 'bar'})
        self.store_object(id='fake:post', our_as1={'foo': 'baz'})

        obj = Object(source_protocol='other', our_as1={
            'id': 'other:reply',
            'objectType': 'note',
            'inReplyTo': [
                'fake:post',
                'fake:blocklisted-post',
                'https://t.co/foo',
                'http://localhost/post',
                'at://did:plc:foo/co.ll/post',
            ],
        })
        self.assertCountEqual([
            Target(protocol='fake', uri='fake:post:target'),
            Target(protocol='atproto', uri='https://atproto.brid.gy'),
        ], Protocol.targets(obj, from_user=user).keys())

    def test_targets_undo_share_enabled_protocols(self):
        # https://console.cloud.google.com/errors/detail/CJK54eaoneesMg;time=P30D?project=bridgy-federated
        self.user = self.make_user('fake:user', cls=Fake)

        self.store_object(id='fake:orig', our_as1={'id': 'fake:orig'},
                          copies=[Target(protocol='other', uri='other:orig')])

        share = {
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'actor': 'fake:user',
            'object': 'fake:orig',
        }
        Fake.fetchable['fake:share'] = share

        obj = Object(id='fake:undo', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:user',
            'object': share,
        })
        self.assertEqual({
            Target(protocol='other', uri='other:orig:target'),
        }, Fake.targets(obj, from_user=self.user).keys())

    def test_targets_share_external_id(self):
        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['efake'])
        ExplicitFake.fetchable = {'efake:post-ext': {
            'objectType': 'note',
            'author': 'efake:charlie-ext',
        }}
        self.make_user('fake:charlie', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{'value': 'efake:charlie-ext', 'rel': 'alternate'}],
        })
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:charlie',
            'urls': [{'value': 'efake:post-ext', 'rel': 'alternate'}],
        })

        obj = Object(id='fake:share', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertEqual({
            Target(protocol='efake', uri='efake:post-ext:target'),
        }, Fake.targets(obj, from_user=user).keys())

    def test_targets_reply_external_id(self):
        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['efake'])
        ExplicitFake.fetchable = {'efake:post-ext': {
            'objectType': 'note',
            'author': 'efake:charlie-ext',
        }}
        self.make_user('fake:charlie', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{'value': 'efake:charlie-ext', 'rel': 'alternate'}],
        })
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:charlie',
            'urls': [{'value': 'efake:post-ext', 'rel': 'alternate'}],
        })

        obj = Object(id='fake:reply', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:reply',
            'author': 'fake:user',
            'inReplyTo': 'fake:post',
        })
        self.assertEqual({
            Target(protocol='efake', uri='efake:post-ext:target'),
        }, Fake.targets(obj, from_user=user).keys())

    def test_targets_share_external_id_load_fails(self):
        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['efake'])
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:charlie',
            'urls': [{'value': 'efake:post-ext', 'rel': 'alternate'}],
        })

        obj = Object(id='fake:share', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertEqual({}, Fake.targets(obj, from_user=user))

    def test_targets_share_external_id_author_enabled(self):
        """We bridge the author, so we don't use the post's proxy link."""
        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['efake'])
        self.make_user('fake:charlie', cls=Fake, enabled_protocols=['efake'])
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:charlie',
            'urls': [{'value': 'efake:post-ext', 'rel': 'alternate'}],
        }, copies=[Target(protocol='efake', uri='efake:post')])

        obj = Object(id='fake:share', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertEqual({
            Target(protocol='efake', uri='efake:post:target'),
        }, Fake.targets(obj, from_user=user).keys())

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': 'https://in.st/post',
            'type': 'Note',
            'attributedTo': 'https://in.st/charlie',
        }),
        TestCase.as2_resp({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': 'https://in.st/charlie',
            'type': 'Person',
            'inbox': 'https://in.st/charlie/inbox',
        }),
    ])
    def test_targets_like_external_id_activitypub(self, _):
        user = self.make_user('fake:user', cls=Fake,
                              enabled_protocols=['activitypub'])
        self.make_user('fake:charlie', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{
                'value': 'https://in.st/charlie',
                'rel': 'alternate',
                'mimeType': 'application/activity+json',
            }],
        })
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:charlie',
            'urls': [{
                'value': 'https://in.st/post',
                'rel': 'alternate',
                'mimeType': 'application/activity+json',
            }],
        })

        obj = Object(id='fake:like', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'id': 'fake:like',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertEqual({
            Target(protocol='activitypub', uri='https://in.st/charlie/inbox'),
        }, Fake.targets(obj, from_user=user).keys())

    def test_targets_composite_inreplyto(self):
        Fake.fetchable['fake:post'] = {
            'objectType': 'note',
        }

        reply = Object(our_as1={
            'id': 'other:reply',
            'objectType': 'note',
            'inReplyTo': {
                'id': 'fake:post',
                'url': 'http://foo',
            },
        })
        create = Object(our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': reply.as1,
        })

        self.assertEqual(
            {Target(protocol='fake', uri='fake:post:target')},
            OtherFake.targets(create, crud_obj=reply, from_user=self.user).keys())

    def test_targets_SEND_REPLIES_TO_ORIG_POSTS_MENTIONS(self):
        # https://github.com/snarfed/bridgy-fed/issues/1608
        alice = self.make_user(id='other:alice', cls=OtherFake, obj_as1={'foo': 'bar'})
        bob = self.make_user(id='other:bob', cls=OtherFake, obj_as1={'foo': 'bar'})
        eve = self.make_user(id='other:eve', cls=OtherFake, obj_as1={'foo': 'bar'})
        frank = self.make_user(id='fake:frank', cls=Fake, obj_as1={'foo': 'bar'})

        note = Object(id='other:note', source_protocol='other', our_as1={
            'objectType': 'note',
            'id': 'other:note',
            'author': 'other:alice',
            'content': 'foo @bob',
            'tags': [{
                'objectType': 'mention',
                'url': 'other:bob',
                'startIndex': 4,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'other:eve',
            }],
        })
        note.put()

        reply = Object(id='fake:reply', our_as1={
            'objectType': 'note',
            'id': 'fake:reply',
            'author': 'fake:frank',
            'content': 'ok',
            'inReplyTo': 'other:note',
            'tags': [{
                'objectType': 'mention',
                'url': 'other:alice',
            }],
        })
        create = Object(our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': reply.as1,
        })

        self.assert_equals({
            Target(protocol='other', uri='other:note:target'): note,
            Target(protocol='other', uri='other:alice:target'): None,
            Target(protocol='other', uri='other:bob:target'): note,
            Target(protocol='other', uri='other:eve:target'): note,
        }, Fake.targets(create, from_user=frank, crud_obj=reply))

    def test_targets_in_reply_to_post_empty(self):
        frank = self.make_user(id='fake:frank', cls=Fake, obj_as1={'foo': 'bar'})
        Object(id='other:note', source_protocol='other').put()

        reply = Object(id='fake:reply', our_as1={
            'objectType': 'note',
            'id': 'fake:reply',
            'author': 'fake:frank',
            'content': 'ok',
            'inReplyTo': 'other:note',
        })
        create = Object(our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': reply.as1,
        })

        self.assert_equals({
            Target(protocol='other', uri='other:note:target'): None,
        }, Fake.targets(create, from_user=frank, crud_obj=reply))

    def test_targets_link_tag_has_no_orig_obj(self):
        # https://github.com/snarfed/bridgy-fed/issues/1237
        Fake.fetchable['fake:linked-post'] = {
            'objectType': 'note',
        }

        note = Object(our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'tags': [{'url': 'fake:linked-post'}],
        })
        create = Object(our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': note.as1,
        })
        self.assertEqual(
            {Target(protocol='fake', uri='fake:linked-post:target'): None},
            OtherFake.targets(create, crud_obj=note, from_user=self.user))

    def test_targets_mention_unknown_nostr_user(self):
        note = Object(our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'tags': [{'objectType': 'mention', 'url': PUBKEY_URI}],
        })
        create = Object(our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': note.as1,
        })
        self.assertEqual({}, Fake.targets(create, crud_obj=note, from_user=self.user))

    @patch.object(Fake, 'fetch')
    def test_targets_continues_on_fetch_error(self, mock_fetch):
        def fetch(obj, **_):
            if obj.key.id() == 'fake:post-1':
                raise requests.ConnectionError('foo')
            elif obj.key.id() == 'fake:post-2':
                obj.our_as1 = {
                    'objectType': 'note',
                    'id': 'fake:post-2',
                    'author': 'fake:user',
                }
                return True

        mock_fetch.side_effect = fetch

        reply = Object(source_protocol='other', our_as1={
            'id': 'other:reply',
            'objectType': 'note',
            'author': 'other:user',
            'inReplyTo': [
                'fake:post-1',
                'fake:post-2',
            ],
        })
        create = Object(source_protocol='other', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': reply.as1,
        })

        self.assertEqual(
            {Target(protocol='fake', uri='fake:post-2:target')},
            OtherFake.targets(create, crud_obj=reply, from_user=self.user).keys())

    def test_translate_ids_follow(self):
        self.assert_equals({
            'id': 'other:o:fa:fake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'other:u:fake:alice',
            'object': 'other:u:fake:bob',
        }, OtherFake.translate_ids({
            'id': 'fake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'fake:alice',
            'object': 'fake:bob',
        }))

    def test_translate_ids_reply(self):
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'other:o:fa:fake:reply',
                'objectType': 'note',
                'inReplyTo': 'other:o:fa:fake:post',
                'author': 'other:u:fake:alice',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'uri:other:u:fake:bob',
                }],
            },
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'fake:reply',
                'objectType': 'note',
                'inReplyTo': 'fake:post',
                'author': {'id': 'fake:alice'},
                'tags': [{
                    'objectType': 'mention',
                    'url': 'fake:bob',
                }],
            },
        }))

    @patch.object(util.session, 'get')
    def test_translate_ids_audience_doesnt_fetch(self, mock_get):
        # recipients we can't identify locally are remote ids that don't need
        # translating anyway, so don't fetch them
        self.assert_equals({
            'objectType': 'note',
            'id': 'other:o:fa:fake:post',
            'author': 'other:u:fake:alice',
            'to': ['https://mas.to/users/unknown', as2.PUBLIC_AUDIENCE],
            'cc': ['https://mas.to/users/bystander', 'other:u:fake:bob'],
        }, OtherFake.translate_ids({
            'objectType': 'note',
            'id': 'fake:post',
            'author': 'fake:alice',
            'to': ['https://mas.to/users/unknown', as2.PUBLIC_AUDIENCE],
            'cc': ['https://mas.to/users/bystander', 'fake:bob'],
        }))
        mock_get.assert_not_called()

    def test_translate_ids_update_profile(self):
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'other:u:fake:alice',
            'object': {
                'objectType': 'person',
                'id': 'other:u:fake:alice',
            },
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:alice',
            'object': {
                'objectType': 'person',
                'id': 'fake:alice',
            },
        }))

    def test_translate_ids_delete_actor(self):
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'other:u:fake:alice',
            'object': 'other:u:fake:alice',
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:alice',
            'object': 'fake:alice',
        }))

    def test_translate_ids_block(self):
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'other:u:fake:alice',
            'object': 'other:u:efake:bob',
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'fake:alice',
            'object': 'efake:bob',
        }))

    def test_translate_ids_block_object_is_user(self):
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'other:u:fake:alice',
            'object': 'other:u:did:plc:123',
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'fake:alice',
            'object': 'did:plc:123',
        }))

    def test_translate_ids_block_object_is_list(self):
        # a block's object may be a blocklist instead of a user
        # https://github.com/snarfed/bridgy-fed/issues/2281
        list_uri = 'at://did:plc:123/app.bsky.graph.list/abc'
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'other:u:fake:alice',
            'object': f'other:o:bsky:{list_uri}',
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'fake:alice',
            'object': list_uri,
        }))

    def test_translate_ids_attachments_mention_tags(self):
        self.assert_equals({
            'objectType': 'note',
            'attachments': [
                {'id': 'other:o:fa:fake:123'},
                {'id': 'other:o:fa:fake:456',
                 'url': 'fake:456'},
            ],
            'tags': [
                {'objectType': 'mention', 'url': 'uri:other:u:fake:alice'},
                {'url': 'fake:000'},
            ],
        }, OtherFake.translate_ids({
            'objectType': 'note',
            'attachments': [
                {'id': 'fake:123'},
                {'url': 'fake:456'},
            ],
            'tags': [
                {'objectType': 'mention', 'url': 'fake:alice'},
                {'url': 'fake:000'},
            ],
        }))

    @patch.object(util.session, 'get')
    def test_translate_ids_link_attachment_doesnt_fetch(self, mock_get):
        note = {
            'objectType': 'note',
            'id': 'other:o:fa:fake:post',
            'attachments': [{
                'objectType': 'link',
                'url': 'https://example.com/article',
                'displayName': 'An article',
            }],
        }
        self.assert_equals(note, OtherFake.translate_ids({**note, 'id': 'fake:post'}))
        mock_get.assert_not_called()

    @patch.object(util.session, 'get')
    def test_translate_ids_remote_false(self, mock_get):
        self.assert_equals({
            'objectType': 'note',
            'id': 'other:o:fa:fake:reply',
            'author': 'other:u:fake:alice',
            'inReplyTo': 'https://mas.to/post',
            'attachments': [{'objectType': 'note', 'url': 'https://mas.to/quoted'}],
            'tags': [{'objectType': 'mention', 'url': 'uri:https://mas.to/bob'}],
        }, OtherFake.translate_ids({
            'objectType': 'note',
            'id': 'fake:reply',
            'author': 'fake:alice',
            'inReplyTo': 'https://mas.to/post',
            'attachments': [{'objectType': 'note', 'url': 'https://mas.to/quoted'}],
            'tags': [{'objectType': 'mention', 'url': 'https://mas.to/bob'}],
        }, remote=False))
        mock_get.assert_not_called()

    def test_translate_ids_attachment_url_blocklisted(self):
        self.assert_equals({
            'objectType': 'note',
            'attachments': [{'url': 'https://t.co/foo'}],
        }, OtherFake.translate_ids({
            'objectType': 'note',
            'attachments': [{'url': 'https://t.co/foo'}],
        }))

    def test_translate_ids_no_copy_keeps_own_id(self):
        note = {
            'objectType': 'note',
            'id': 'fake:post',
            'content': 'foo',
        }
        post = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:create',
            'object': note,
        }
        for obj in note, post, {**post, 'verb': 'update'}:
            for proto in ATProto, Nostr, Farcaster:
                with self.subTest(obj=obj, proto=proto.LABEL):
                    self.assert_equals(obj, proto.translate_ids(obj))

    def test_translate_ids_no_copy_required(self):
        reply = {
            'objectType': 'note',
            'id': 'fake:reply',
            'inReplyTo': 'fake:post',
        }
        activity = {
            'objectType': 'activity',
            'id': 'fake:activity',
            'object': 'fake:post',
        }
        for obj in (
                reply,
                {**reply, 'inReplyTo': {'id': 'fake:post', 'url': 'http://po.st'}},
                {**activity, 'verb': 'post', 'object': reply},
                {**activity, 'verb': 'like'},
                {**activity, 'verb': 'share'},
                {**activity, 'verb': 'flag'},
                {**activity, 'verb': 'delete'},
                {**activity, 'verb': 'undo', 'object': {
                    **activity,
                    'id': 'fake:like',
                    'verb': 'like',
                }},
                # malformed, references its own id
                {**reply, 'inReplyTo': 'fake:reply'},
                {**activity, 'verb': 'undo', 'object': {**activity, 'verb': 'like'}},
                {**activity, 'verb': 'delete', 'object': 'fake:activity'},
        ):
            for proto in ATProto, Nostr, Farcaster:
                with self.subTest(obj=obj, proto=proto.LABEL):
                    with self.assertRaises(ValueError):
                        proto.translate_ids(obj)

    def test_translate_ids_no_copy_multiple(self):
        """If we can translate at least one id, drop the ones that we can't."""
        uri = 'at://did:plc:abc/app.bsky.feed.post/123'
        self.store_object(id='fake:bridged', source_protocol='fake',
                          copies=[Target(uri=uri, protocol='atproto')])

        self.assert_equals({
            'objectType': 'note',
            'id': 'fake:reply',
            'inReplyTo': uri,
        }, ATProto.translate_ids({
            'objectType': 'note',
            'id': 'fake:reply',
            'inReplyTo': ['fake:post', 'fake:bridged'],
        }))

        self.assert_equals({
            'objectType': 'activity',
            'verb': 'flag',
            'id': 'fake:flag',
            'object': uri,
        }, ATProto.translate_ids({
            'objectType': 'activity',
            'verb': 'flag',
            'id': 'fake:flag',
            'object': ['fake:post', 'fake:bridged'],
        }))

    def test_translate_ids_no_copy_optional(self):
        uri = 'at://did:plc:abc/app.bsky.feed.post/123'
        self.store_object(id='fake:bridged', source_protocol='fake',
                          copies=[Target(uri=uri, protocol='atproto')])

        # quoted posts. fall back to id if there's no url
        self.assert_equals({
            'objectType': 'note',
            'id': 'fake:post',
            'attachments': [
                {'objectType': 'note', 'url': 'http://quoted/1'},
                {'objectType': 'note', 'url': 'fake:quoted-2'},
            ],
        }, ATProto.translate_ids({
            'objectType': 'note',
            'id': 'fake:post',
            'attachments': [
                {'objectType': 'note', 'id': 'fake:quoted-1', 'url': 'http://quoted/1'},
                {'objectType': 'note', 'id': 'fake:quoted-2'},
            ],
        }))

        # the shared post's own parent isn't bridged, but it is
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'object': {
                'objectType': 'note',
                'id': uri,
            },
        }, ATProto.translate_ids({
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'object': {
                'objectType': 'note',
                'id': 'fake:bridged',
                'inReplyTo': 'fake:post',
            },
        }))

    def test_translate_ids_copies(self):
        self.store_object(id='fake:post',
                          copies=[Target(uri='other:post', protocol='other')])
        self.make_user('other:user', cls=OtherFake,
                       copies=[Target(uri='fake:user', protocol='fake')])

        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'other:user',
            'object': {
                'id': 'other:o:fa:fake:reply',
                'inReplyTo': 'other:post',
            },
            'attachments': [{
                'objectType': 'note',
                'id': 'other:post',
                'url': 'fake:post',
            }],
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': {
                'id': 'fake:reply',
                'inReplyTo': 'fake:post',
            },
            'attachments': [{
                'objectType': 'note',
                'url': 'fake:post',
            }],
        }))

    def test_translate_ids_external_ids(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['efake'],
                       copies=[Target(uri='efake:alice', protocol='efake')])
        self.make_user('fake:bob', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{'value': 'efake:bob-ext', 'rel': 'alternate'}],
        })
        self.store_object(id='efake:post-ext', source_protocol='efake', our_as1={
            'objectType': 'note',
            'author': 'efake:bob-ext',
        })
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:bob',
            'urls': [{'value': 'efake:post-ext', 'rel': 'alternate'}],
        })

        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'efake:alice',
            'object': {
                'id': 'efake:o:fa:fake:reply',
                'author': 'efake:alice',
                'inReplyTo': 'efake:post-ext',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'uri:efake:bob-ext',
                }],
            },
        }, ExplicitFake.translate_ids({
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:alice',
            'object': {
                'id': 'fake:reply',
                'author': 'fake:alice',
                'inReplyTo': 'fake:post',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'fake:bob',
                }],
            },
        }))

        for verb, inner in [
            ('like', 'efake:post-ext'),
            ('share', 'efake:post-ext'),
            ('follow', 'efake:bob-ext'),
            ('block', 'efake:bob-ext'),
        ]:
            with self.subTest(verb=verb):
                obj = 'fake:bob' if verb in ('follow', 'block') else 'fake:post'
                self.assert_equals({
                    'id': f'efake:o:fa:fake:{verb}',
                    'objectType': 'activity',
                    'verb': verb,
                    'actor': 'efake:alice',
                    'object': inner,
                }, ExplicitFake.translate_ids({
                    'id': f'fake:{verb}',
                    'objectType': 'activity',
                    'verb': verb,
                    'actor': 'fake:alice',
                    'object': obj,
                }))

    def test_translate_ids_external_id_undo(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['efake'],
                       copies=[Target(uri='efake:alice', protocol='efake')])
        self.make_user('fake:bob', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{'value': 'efake:bob-ext', 'rel': 'alternate'}],
        })
        self.store_object(id='efake:post-ext', source_protocol='efake', our_as1={
            'objectType': 'note',
            'author': 'efake:bob-ext',
        })
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:bob',
            'urls': [{'value': 'efake:post-ext', 'rel': 'alternate'}],
        })

        self.assert_equals({
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'efake:alice',
            'object': {
                'id': 'efake:o:fa:fake:like',
                'objectType': 'activity',
                'verb': 'like',
                'actor': 'efake:alice',
                'object': 'efake:post-ext',
            },
        }, ExplicitFake.translate_ids({
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:alice',
            'object': {
                'id': 'fake:like',
                'objectType': 'activity',
                'verb': 'like',
                'actor': 'fake:alice',
                'object': 'fake:post',
            },
        }))

    def test_translate_ids_external_id_own_post(self):
        """We bridge alice, so we use our ids for her post, not its proxy links."""
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['efake'],
                       copies=[Target(uri='efake:alice', protocol='efake')],
                       obj_as1={
                           'objectType': 'person',
                           'urls': [{'value': 'efake:alice-ext', 'rel': 'alternate'}],
                       })
        post = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': 'efake:post-ext', 'rel': 'alternate'}],
        }
        self.store_object(id='fake:post', source_protocol='fake', our_as1=post)

        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'efake:alice',
            'object': {
                **post,
                'id': 'efake:o:fa:fake:post',
                'author': 'efake:alice',
            },
        }, ExplicitFake.translate_ids({
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:alice',
            'object': post,
        }))

    def test_translate_ids_multiple_objects(self):
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'flag',
            'object': [
                'other:eve',
                'other:o:fa:fake:bob',
            ],
        }, OtherFake.translate_ids({
            'objectType': 'activity',
            'verb': 'flag',
            'object': [
                'other:eve',
                'fake:bob',
            ]
        }))

    def test_translate_ids_inner_object_object_id(self):
        # https://github.com/snarfed/bridgy-fed/issues/1492
        self.assert_equals({
            'object': {
                'verb': 'flag',
                'object': 'other:o:fa:fake:post',
            },
        }, OtherFake.translate_ids({
            'object': {
                'verb': 'flag',
                'object': 'fake:post',
            },
        }))

    def test_translate_ids_inner_object_actor_id(self):
        # https://github.com/snarfed/bridgy-fed/issues/1492
        self.assert_equals({
            'object': {
                'verb': 'follow',
                'object': 'other:u:fake:bob',
            },
        }, OtherFake.translate_ids({
            'object': {
                'verb': 'follow',
                'object': 'fake:bob',
            },
        }))

    def test_translate_ids_featured_items(self):
        self.assert_equals({
            'featured': {
                'type': 'OrderedCollection',
                'orderedItems': [
                    'other:o:fa:fake:a',
                    'other:o:fa:fake:b',
                ],
            },
        }, OtherFake.translate_ids({
            'featured': {
                'type': 'OrderedCollection',
                'orderedItems': [
                    'fake:a',
                    'fake:b',
                ],
            },
        }))

    def test_translate_ids_single_featured_item(self):
        self.assert_equals({
            'featured': {
                'type': 'OrderedCollection',
                'orderedItems': [
                    'other:o:fa:fake:b',
                ],
            },
        }, OtherFake.translate_ids({
            'featured': {
                'type': 'OrderedCollection',
                'orderedItems': [
                    'fake:b',
                ],
            },
        }))

    def test_translate_ids_to_cc(self):
        self.assert_equals({
            'id': 'xyz',
            'to': ['other:u:fake:alice', 'other:bob'],
            'cc': ['other:u:efake:eve', as2.PUBLIC_AUDIENCE],
        }, OtherFake.translate_ids({
            'id': 'xyz',
            'to': ['fake:alice', 'other:bob'],
            'cc': ['efake:eve', as2.PUBLIC_AUDIENCE],
        }))

    def test_translate_ids_empty(self):
        self.assertEqual({}, Fake.translate_ids({}))

    def test_translate_ids_single_inReplyTo(self):
        obj = {'inReplyTo': 'foo'}
        self.assertEqual(obj, Fake.translate_ids(obj))

    def test_translate_ids_multiple_inReplyTo(self):
        obj = {'inReplyTo': ['foo', 'bar']}
        self.assertEqual(obj, Fake.translate_ids(obj))

    def test_translate_ui_id_uses_authors_subdomain(self):
        # ui: ids have to be on the same domain as their author's actor id, or
        # Mastodon rejects Creates for them
        note = {
            'objectType': 'note',
            'id': 'ui:my-note',
            'author': 'did:plc:bob',
        }
        self.assert_equals({
            'objectType': 'note',
            'id': 'https://bsky.brid.gy/convert/ap/ui:my-note',
            'author': 'https://bsky.brid.gy/ap/did:plc:bob',
        }, ActivityPub.translate_ids(note))

    def test_translate_ui_id_author_on_same_protocol(self):
        # the id can't be translated *from* the author's protocol, since that's
        # the protocol we're translating to, but we still use their subdomain
        self.make_user('https://inst.com/alice', cls=ActivityPub,
                       obj_as1={'id': 'https://inst.com/alice'})
        note = {
            'objectType': 'note',
            'id': 'ui:my-note',
            'author': 'https://inst.com/alice',
        }
        self.assert_equals({
            'objectType': 'note',
            'id': 'https://ap.brid.gy/convert/ap/ui:my-note',
            'author': 'https://inst.com/alice',
        }, ActivityPub.translate_ids(note))

    def test_translate_mention_handles(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['efake'])
        self.make_user('other:bob', cls=OtherFake, enabled_protocols=['efake'])
        self.make_user('efake:eve', cls=ExplicitFake, enabled_protocols=['fake'])

        content = 'Hi abc and def #and xyz!'
        obj = {
            'id': 'fake:note',
            'content': content,
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'startIndex': 3,
                'length': 3,
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
                'startIndex': 11,
                'length': 3,
            }, {
                'objectType': 'unknown',
                'url': 'foo:bar',
            }, {
                'objectType': 'hashtag',
                'startIndex': 15,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'efake:eve',
                'startIndex': 20,
                'length': 3,
            }],
            'contentMap': {
                'foo': 'bar',
                'baz': content,
            },
        }

        fake_content = 'Hi fake:handle:alice and fake:handle:other:handle:bob #and fake:handle:efake:handle:eve!'
        self.assertEqual({
            'id': 'fake:note',
            'content': fake_content,
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'displayName': 'fake:handle:alice',
                'startIndex': 3,
                'length': 17,
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
                'displayName': 'fake:handle:other:handle:bob',
                'startIndex': 25,
                'length': 28,
            }, {
                'objectType': 'unknown',
                'url': 'foo:bar',
            }, {
                'objectType': 'hashtag',
                'startIndex': 54,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'efake:eve',
                'displayName': 'fake:handle:efake:handle:eve',
                'startIndex': 59,
                'length': 28,
            }],
            'contentMap': {
                'foo': 'bar',
                'baz': fake_content,
            },
        }, Fake.translate_mention_handles(obj))

        efake_content = 'Hi efake:handle:fake:handle:alice and efake:handle:other:handle:bob #and efake:handle:eve!'
        expected_efake = {
            'id': 'fake:note',
            'content': efake_content,
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'displayName': 'efake:handle:fake:handle:alice',
                'startIndex': 3,
                'length': 30,
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
                'displayName': 'efake:handle:other:handle:bob',
                'startIndex': 38,
                'length': 29,
            }, {
                'objectType': 'unknown',
                'url': 'foo:bar',
            }, {
                'objectType': 'hashtag',
                'startIndex': 68,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'efake:eve',
                'displayName': 'efake:handle:eve',
                'startIndex': 73,
                'length': 16,
            }],
            'contentMap': {
                'foo': 'bar',
                'baz': efake_content,
            },
        }
        self.assertEqual(expected_efake, ExplicitFake.translate_mention_handles(obj))

        create = {
            'objectType': 'activity',
            'verb': 'post',
            'object': obj,
        }
        self.assertEqual({
            **create,
            'object': expected_efake,
        }, ExplicitFake.translate_mention_handles(create))

        obj_as_html = {
            **obj,
            'content_is_html': True,
        }
        self.assertEqual(obj_as_html, Fake.translate_mention_handles(obj_as_html))

    def test_translate_mention_handles_start_of_content(self):
        self.make_user('efake:eve', cls=ExplicitFake)
        self.make_user('other:bob', cls=OtherFake)

        self.assertEqual({
            'content': 'fake:handle:other:handle:bob and @eve!',
            'tags': [{
                'objectType': 'mention',
                'url': 'other:bob',
                'displayName': 'fake:handle:other:handle:bob',
                'startIndex': 0,
                'length': 28,
            }, {
                'objectType': 'article',
                'url': 'web:efake:eve',
                'startIndex': 33,
                'length': 4,
            }],
        }, Fake.translate_mention_handles({
            'content': '@bob and @eve!',
            'tags': [{
                'objectType': 'mention',
                'url': 'other:bob',
                'startIndex': 0,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'efake:eve',
                'startIndex': 9,
                'length': 4,
            }],
        }))

        self.assertEqual({
            'content': '@eve hi',
            'tags': [{
                'objectType': 'article',
                'url': 'web:efake:eve',
                'startIndex': 0,
                'length': 4,
            }],
        }, Fake.translate_mention_handles({
            'content': '@eve hi',
            'tags': [{
                'objectType': 'mention',
                'url': 'efake:eve',
                'startIndex': 0,
                'length': 4,
            }],
        }))

    def test_translate_mention_handles_not_enabled(self):
        self.make_user('efake:eve', cls=ExplicitFake)
        self.make_user('other:bob', cls=OtherFake)

        self.assertEqual({
            'content': 'Hi @eve and fake:handle:other:handle:bob!',
            'tags': [{
                'objectType': 'article',
                'url': 'web:efake:eve',
                'startIndex': 3,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
                'displayName': 'fake:handle:other:handle:bob',
                'startIndex': 12,
                'length': 28,
            }],
        }, Fake.translate_mention_handles({
            'content': 'Hi @eve and @bob!',
            'tags': [{
                'objectType': 'mention',
                'url': 'efake:eve',
                'startIndex': 3,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
                'startIndex': 12,
                'length': 4,
            }],
        }))

    def test_translate_mention_handles_not_enabled_external_id(self):
        self.make_user('efake:eve', cls=ExplicitFake, obj_as1={
            'objectType': 'person',
            'id': 'efake:eve',
            'urls': [{'value': 'https://inst/eve', 'rel': 'alternate',
                      'mimeType': as2.CONTENT_TYPE_LD_PROFILE}],
        })

        obj = {
            'content': 'Hi @eve!',
            'tags': [{
                'objectType': 'mention',
                'url': 'efake:eve',
                'startIndex': 3,
                'length': 4,
            }],
        }
        self.assertEqual(obj, ActivityPub.translate_mention_handles(obj))

    def test_translate_mention_handles_duplicate_tags(self):
        """Duplicate tags with the same indices should not corrupt content.

        https://social.wake.st/@liaizon/116218349574288470
        """
        self.make_user('fake:alice', cls=Fake)

        self.assertEqual({
            'content': 'Hi fake:handle:alice!',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'displayName': 'fake:handle:alice',
                'startIndex': 3,
                'length': 17,
            }, {
                'objectType': 'mention',
                'url': 'fake:alice',
            }],
        }, Fake.translate_mention_handles({
            'content': 'Hi abc!',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'startIndex': 3,
                'length': 3,
            }, {
                'objectType': 'mention',
                'url': 'fake:alice',
                'startIndex': 3,
                'length': 3,
            }],
        }))

    def test_translate_mention_handles_overlapping_tags(self):
        """Overlapping (but not identical) tags should not corrupt content."""
        self.make_user('fake:alice', cls=Fake)
        self.make_user('other:bob', cls=OtherFake)

        self.assertEqual({
            'content': 'Hi fake:handle:alice end!',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'displayName': 'fake:handle:alice',
                'startIndex': 3,
                'length': 17,
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
            }],
        }, Fake.translate_mention_handles({
            'content': 'Hi abcde end!',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'startIndex': 3,
                'length': 5,
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
                'startIndex': 5,
                'length': 4,
            }],
        }))

    def test_translate_mention_handles_overlapping_tag_no_url(self):
        """Overlapping tag with no url."""
        self.make_user('fake:alice', cls=Fake)

        self.assertEqual({
            'content': 'Hi fake:handle:alice!',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'displayName': 'fake:handle:alice',
                'startIndex': 3,
                'length': 17,
            }, {
                'objectType': 'hashtag',
                'displayName': 'alice',
            }],
        }, Fake.translate_mention_handles({
            'content': 'Hi abc!',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
                'startIndex': 3,
                'length': 3,
            }, {
                'objectType': 'hashtag',
                'displayName': 'alice',
                'startIndex': 3,
                'length': 3,
            }],
        }))

    def test_translate_mention_handles_unsupported_handle(self):
        self.make_user('toolongforfarcaster.com', cls=Web,
                       enabled_protocols=['farcaster'])

        obj = {
            'content': 'Hi @toolongforfarcaster.com!',
            'tags': [{
                'objectType': 'mention',
                'url': 'https://toolongforfarcaster.com/',
                'startIndex': 3,
                'length': 18,
            }],
        }
        self.assertEqual(obj, Farcaster.translate_mention_handles(obj))

    def test_convert_object_is_from_user_adds_source_links(self):
        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='other', uri='other:bot')])
        alice = Fake(id='fake:alice')
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:fake:alice',
            'url': 'http://unused',
            'summary': 'something about me<br><br>🌉 <a href="https://fed.brid.gy/fa/fake:handle:alice">bridged</a> from 🤡 <a href="web:fake:alice">fake:handle:alice</a> by <a href="https://fed.brid.gy/">Bridgy Fed</a>',
            'urls': ['http://unused', {'value': 'uri:fake:alice', 'rel': 'canonical'}],
        }, OtherFake.convert(Object(
            id='fake:profile:alice', source_protocol='fake', our_as1={
                'objectType': 'person',
                'id': 'fake:alice',
                'url': 'http://unused',
                'summary': 'something about me',
            }), from_user=alice))

    def test_convert_adds_source_links_renders_summary_whitespace(self):
        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='other', uri='other:bot')])
        alice = Fake(id='fake:alice')
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:fake:alice',
            'url': 'http://unused',
            'summary': 'foo bar<br />&nbsp;&nbsp;baz &amp; biff<br><br>🌉 <a href="https://fed.brid.gy/fa/fake:handle:alice">bridged</a> from 🤡 <a href="web:fake:alice">fake:handle:alice</a> by <a href="https://fed.brid.gy/">Bridgy Fed</a>',
            'urls': ['http://unused', {'value': 'uri:fake:alice', 'rel': 'canonical'}],
        }, OtherFake.convert(Object(
            id='fake:profile:alice', source_protocol='fake', our_as1={
                'objectType': 'person',
                'id': 'fake:alice',
                'url': 'http://unused',
                'summary': 'foo bar\n  baz & biff',
            }), from_user=alice))

    def test_convert_object_isnt_from_user_no_source_links(self):
        bob = Fake(id='fake:bob')
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:fake:alice',
            'url': 'http://al/ice',
            'urls': ['http://al/ice', {'value': 'fake:alice', 'rel': 'canonical'}],
        }, OtherFake.convert(Object(id='fake:alice', source_protocol='fake', our_as1={
            'objectType': 'person',
            'id': 'fake:alice',
            'url': 'http://al/ice',
        }), from_user=bob))

    def test_convert_object_not_default_enabled_protocol_adds_source_links(self):
        self.make_user(cls=Web, id='efake.brid.gy',
                       copies=[Target(protocol='other', uri='other:bot')])
        alice = ExplicitFake(id='efake:alice')
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:efake:alice',
            'url': 'http://unused',
            'summary': 'something about me<br><br>🌉 <a href="https://fed.brid.gy/efake/efake:handle:alice">bridged</a> from 📣 <a href="web:efake:alice">efake:handle:alice</a>, follow <a class="h-card u-author mention" rel="me" href="web:other:efake.brid.gy" title="other:handle:efake.brid.gy">other:handle:efake.brid.gy</a> to interact',
            'urls': ['http://unused', {'value': 'uri:efake:alice', 'rel': 'canonical'}],
        }, OtherFake.convert(Object(
            id='efake:profile:alice', source_protocol='efake', our_as1={
                'objectType': 'person',
                'id': 'efake:alice',
                'url': 'http://unused',
                'summary': 'something about me',
            }), from_user=alice))

    def test_convert_actor_without_from_user_doesnt_add_source_links(self):
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:fake:alice',
            'url': 'http://al/ice',
            'urls': ['http://al/ice', {'value': 'fake:alice', 'rel': 'canonical'}],
        }, OtherFake.convert(Object(id='fake:alice', source_protocol='fake', our_as1={
            'objectType': 'person',
            'id': 'fake:alice',
            'url': 'http://al/ice',
        })))

    def test_convert_doesnt_duplicate_source_links(self):
        alice = Fake(id='fake:alice')
        summary = 'something about me<br><br>🌉 bridged from <a href="http://al/ice">someone else</a> by <a href="https://fed.brid.gy/">Bridgy Fed</a>'
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:fake:alice',
            'summary': summary,
            'urls': [{'value': 'uri:fake:alice', 'rel': 'canonical'}],
        }, OtherFake.convert(Object(id='fake:alice', source_protocol='fake', our_as1={
            'objectType': 'person',
            'id': 'fake:alice',
            'summary': summary,
        }), from_user=alice))

    def test_convert_web_actor_unofficial(self):
        user = self.make_user('user.com', cls=Web, last_webmention_in=None)
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:user.com',
            'displayName': 'Alice [Unofficial]',
            'summary': '🌉 <a href="https://fed.brid.gy/web/user.com">bridged</a> from 🌐 <a href="https://user.com/">user.com</a> by <a href="https://fed.brid.gy/">Bridgy Fed</a>',
            'urls': [{
                'value': 'https://user.com/',
                'rel': 'canonical',
                'mimeType': 'text/html',
            }],
        }, OtherFake.convert(Object(id='user.com', source_protocol='web', our_as1={
            'objectType': 'person',
            'id': 'user.com',
            'displayName': 'Alice',
        }), from_user=user))

    def test_convert_web_actor_has_redirects_no_unofficial(self):
        user = self.make_user('user.com', cls=Web, has_redirects=True)
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:user.com',
            'displayName': 'Alice',
            'urls': [{
                'value': 'https://user.com/',
                'rel': 'canonical',
                'mimeType': 'text/html',
            }],
        }, OtherFake.convert(Object(id='user.com', source_protocol='web', our_as1={
            'objectType': 'person',
            'id': 'user.com',
            'displayName': 'Alice',
        }), from_user=user))

    def test_convert_web_actor_custom_atproto_handle_no_unofficial(self):
        # https://github.com/snarfed/bridgy-fed/issues/2566
        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://www.user.com'],
        })
        user = self.make_user('user.com', cls=Web, last_webmention_in=None,
                              copies=[Target(uri='did:plc:user', protocol='atproto')])
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:user.com',
            'displayName': 'Alice',
            'urls': [{
                'value': 'https://user.com/',
                'rel': 'canonical',
                'mimeType': 'text/html',
            }],
        }, OtherFake.convert(Object(id='user.com', source_protocol='web', our_as1={
            'objectType': 'person',
            'id': 'user.com',
            'displayName': 'Alice',
        }), from_user=user))

    def test_convert_web_actor_has_redirects_renders_summary(self):
        user = self.make_user('user.com', cls=Web, has_redirects=True)
        self.assertEqual({
            'objectType': 'person',
            'id': 'other:u:user.com',
            'summary': 'foo bar<br />&nbsp;&nbsp;baz &amp; biff',
            'urls': [{
                'value': 'https://user.com/',
                'rel': 'canonical',
                'mimeType': 'text/html',
            }],
        }, OtherFake.convert(Object(id='user.com', source_protocol='web', our_as1={
            'objectType': 'person',
            'id': 'user.com',
            'summary': 'foo bar\n  baz & biff',
        }), from_user=user))

    def test_convert_object_adds_source_links_to_create_update(self):
        self.make_user(cls=Web, id='efake.brid.gy',
                       copies=[Target(protocol='other', uri='other:bot')])
        alice = self.make_user('efake:alice', cls=ExplicitFake, obj_as1={
            'id': 'efake:profile:alice', 'foo': 'bar'})

        for verb in 'post', 'update':
            self.assertEqual({
                'objectType': 'activity',
                'verb': verb,
                'id': 'other:o:efake:efake:profile:update',
                'object': {
                    'objectType': 'person',
                    'id': 'other:u:efake:alice',
                    'summary': 'something about me<br><br>🌉 <a href="https://fed.brid.gy/efake/efake:handle:alice">bridged</a> from 📣 <a href="web:efake:alice">efake:handle:alice</a>, follow <a class="h-card u-author mention" rel="me" href="web:other:efake.brid.gy" title="other:handle:efake.brid.gy">other:handle:efake.brid.gy</a> to interact',
                    'urls': [{'value': 'uri:efake:alice', 'rel': 'canonical'}],
                },
            }, OtherFake.convert(
                Object(id='efake:profile:update', source_protocol='efake', our_as1={
                    'objectType': 'activity',
                    'verb': verb,
                    'object': {
                        'id': 'efake:alice',
                        'objectType': 'person',
                        'summary': 'something about me',
                    },
                }), from_user=alice))

    def test_check_supported(self):
        for obj in (
            {'objectType': 'note', 'content': 'foo'},
            {'objectType': 'note', 'attachments': {'stream': {'url': 'http://x/yz'}}},
            {'objectType': 'note', 'image': [{'url': 'http://my/pic'}]},
            {'objectType': 'activity', 'verb': 'post',
             'object': {'objectType': 'note', 'content': 'foo'}},
            {'objectType': 'activity', 'verb': 'follow'},
            {'objectType': 'activity', 'verb': 'delete', 'object': 'x'},
            {'objectType': 'activity', 'verb': 'undo', 'object': {'foo': 'bar'}},
            {'objectType': 'activity', 'verb': 'undo',
             'object': {'objectType': 'activity', 'verb': 'share'}},
            {'objectType': 'activity', 'verb': 'flag'},
        ):
            for dir in 'receive', 'send':
                with self.subTest(obj=obj, dir=dir):
                    Fake.check_supported(Object(our_as1=obj), dir)

        for obj in (
            {'objectType': 'event'},
            {'objectType': 'activity', 'verb': 'post',
             'object': {'objectType': 'event'}},
        ):
            for dir in 'receive', 'send':
                with self.subTest(obj=obj, dir=dir), self.assertRaises(NoContent):
                    Fake.check_supported(Object(our_as1=obj), dir)

        # Fake doesn't support DMs, ExplicitFake does
        for author, recip in (
                ('ap.brid.gy', 'did:bob'),
                ('did:bob', 'ap.brid.gy'),
        ):
            bot_dm = Object(our_as1={
                'objectType': 'note',
                'author': author,
                'to': [recip],
                'content': 'hello world',
            })
            ExplicitFake.check_supported(bot_dm, 'receive')
            with self.assertRaises(NoContent):
                Fake.check_supported(bot_dm, 'receive')

        # not from or to a protocol bot user
        dm = Object(our_as1={
            'objectType': 'note',
            'author': 'did:alice',
            'to': ['did:bob'],
            'content': 'hello world',
        })
        for proto in Fake, ExplicitFake:
            with self.subTest(proto=proto.LABEL):
                with self.assertRaises(NoContent):
                    proto.check_supported(dm, 'receive')

                # send is allowed because we reply to DMs as the receiving user
                proto.check_supported(dm, 'send')

        for to in 'fake:user/followers', '@unlisted':
            with self.subTest(to=to), self.assertRaises(NoContent):
                Fake.check_supported(Object(our_as1={
                    'id': 'fake:post',
                    'objectType': 'note',
                    'author': 'fake:user',
                    'to': [to],
                    'content': 'x',
                }), 'receive')

        # non-public actors are allowed, User.status handles them
        unlisted_actor = {
            'objectType': 'person',
            'id': 'fake:user',
            'to': [{'objectType': 'group', 'alias': '@unlisted'}],
        }
        for obj in (
            unlisted_actor,
            {'objectType': 'activity', 'verb': 'update', 'actor': 'fake:user',
             'object': unlisted_actor},
        ):
            with self.subTest(obj=obj):
                Fake.check_supported(Object(our_as1=obj), 'receive')

        # followers-only activities from NON_PUBLIC_DOMAINS should be allowed
        Fake.check_supported(Object(our_as1={
            'id': 'https://bird.makeup/post',
            'objectType': 'note',
            'author': 'https://bird.makeup/user',
            'to': ['https://bird.makeup/user/followers'],
            'content': 'x',
        }), 'receive')

        # blank content and no video/audio/image
        for obj in (
                {'objectType': 'note'},
                {'objectType': 'note', 'content': '  '},
                {'objectType': 'note', 'content': '<p></p>'},
                {'objectType': 'activity', 'verb': 'post',
                 'object': {'objectType': 'note'}},
                {'objectType': 'activity', 'verb': 'update',
                 'object': {'objectType': 'note'}},
                # link attachment with no url
                {'objectType': 'note',
                 'attachments': [{'objectType': 'link', 'displayName': 'foo'}]},
                {'objectType': 'article'},
                {'objectType': 'note', 'displayName': 'foo'},
        ):
            with self.subTest(obj=obj), self.assertRaises(NoContent):
                Fake.check_supported(Object(our_as1=obj), 'receive')

        # blank content but article with title
        for obj in ({
                'objectType': 'article',
                'displayName': 'foo',
        }, {
            'objectType': 'activity', 'verb': 'post',
            'object': {'objectType': 'article', 'displayName': 'foo'},
        }):
            with self.subTest(obj=obj):
                Fake.check_supported(Object(our_as1=obj), 'receive')

        # blank content but link attachment
        # https://github.com/snarfed/bridgy-fed/issues/2658
        for obj in ({
                'objectType': 'note',
                'attachments': [{'objectType': 'link', 'url': 'http://a/link'}],
        }, {
            'objectType': 'activity', 'verb': 'post',
            'object': {
                'objectType': 'note',
                'attachments': [{
                    'objectType': 'link',
                    'url': 'http://a/link',
                }],
            },
        }):
            with self.subTest(obj=obj):
                Fake.check_supported(Object(our_as1=obj), 'receive')

        # from and to a copy id of a protocol bot user
        self.make_user(cls=Web, id='ap.brid.gy',
                       copies=[Target(protocol='fake', uri='fake:ap-bot')])
        common.bot_user_ids.cache_clear()
        dm.our_as1['author'] = 'fake:ap-bot'
        proto.check_supported(dm, 'send')

        dm.our_as1.update({
            'author': 'did:alice',
            'to': ['fake:ap-bot'],
        })
        proto.check_supported(dm, 'receive')

    @patch.object(Fake, 'SUPPORTS_DMS', True)
    def test_dm_gets_reply_that_we_dont_support_dms(self):
        # DM from fake:alice to other:bob
        alice = self.make_user(id='fake:alice', cls=Fake, obj_as1={'x': 'y'})
        bob = self.make_user(id='other:bob', cls=OtherFake,
                             copies=[Target(protocol='fake', uri='fake:bob')])

        dm = {
            'objectType': 'note',
            'id': 'fake:dm',
            'author': 'fake:alice',
            'to': ['other:bob'],
            'content': 'Hello Bob!',
        }

        _, code = Fake.receive_as1(dm)
        self.assertEqual(204, code)

        alice = alice.key.get()
        self.assertEqual([DM(protocol='other', type='dms_not_supported-other:bob')],
                         alice.sent_dms)

        self.assertEqual([('fake:alice:target', {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'other:bob#bridgy-fed-dm-dms_not_supported-other:bob-fake:alice-2022-01-02T03:04:05+00:00-create',
            'actor': 'other:bob',
            'published': '2022-01-02T03:04:05+00:00',
            'to': ['fake:alice'],
            'object': {
                'objectType': 'note',
                'id': 'other:bob#bridgy-fed-dm-dms_not_supported-other:bob-fake:alice-2022-01-02T03:04:05+00:00',
                'author': 'other:bob',
                'content': "Hi! Sorry, this account is bridged from other-phrase, so it doesn't support DMs. Try getting in touch another way!",
                'inReplyTo': 'fake:dm',
                'published': '2022-01-02T03:04:05+00:00',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'fake:alice',
                }],
                'to': ['fake:alice'],
            },
        })], Fake.sent)

    @patch.object(Fake, 'BOTS_FOLLOW_BACK', False)
    def test_bot_maybe_follow_back(self):
        self.make_user(id='fa.brid.gy', cls=Web)
        user = self.make_user(id='fake:user', cls=Fake, obj_id='fake:user')
        Fake.bot_maybe_follow_back(user)
        self.assertEqual([], Fake.sent)

    def test_bot_maybe_follow_back_false(self):
        self.make_user(id='fa.brid.gy', cls=Web)
        user = self.make_user(id='fake:user', cls=Fake, obj_id='fake:user')
        Fake.bot_maybe_follow_back(user)

        self.assertEqual([('fake:user:target', {
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'https://fa.brid.gy/#follow-back-fake:user-2022-01-02T03:04:05+00:00',
            'actor': 'fa.brid.gy',
            'object': 'fake:user',
        })], Fake.sent)

    def test_bot_maybe_follow_back_user_missing_obj(self):
        self.make_user(id='fa.brid.gy', cls=Web)
        user = Fake(id='fake:user')
        assert not user.obj
        Fake.bot_maybe_follow_back(user)
        self.assertEqual([], Fake.sent)

    def test_check_can_migrate_out(self):
        fake = Fake(id='fake:user', enabled_protocols=['other'])
        OtherFake.check_can_migrate_out(fake, 'other:user')

    def test_check_can_migrate_out_bad_user_id(self):
        fake = Fake(id='fake:user', enabled_protocols=['other'])
        with self.assertRaises(ValueError):
            OtherFake.check_can_migrate_out(self.user, 'at://did:xyz')

    def test_check_can_migrate_out_user_not_enabled(self):
        fake = Fake(id='fake:user', enabled_protocols=['efake'])
        with self.assertRaises(ValueError):
            OtherFake.check_can_migrate_out(fake, 'https://in.st/eve')

    def test_check_can_migrate_out_same_protocol(self):
        fake = Fake(id='fake:user', enabled_protocols=['other'])
        with self.assertRaises(ValueError):
            Fake.check_can_migrate_out(fake, 'fake:eve')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_block_bad_url(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        alice = self.make_user(id='fake:alice', cls=Fake, obj_id='fake:alice',
                               enabled_protocols=['activitypub'])

        with self.assertRaises(ValueError):
            ActivityPub.block(alice, 'in.st/@alice')

        mock_create_task.assert_not_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_block_web_user(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        alice = self.make_user(id='alice.com', cls=Web,
                               enabled_protocols=['atproto'])

        Object(id='did:plc:user', raw=DID_DOC).put()
        self.make_user(id='did:plc:user', cls=ATProto, obj_bsky={
            '$type': 'app.bsky.actor.profile',
        })

        ATProto.block(alice, 'https://bsky.app/profile/han.dull.fa.brid.gy')

        self.assert_task(
            mock_create_task, 'send', protocol='atproto', first='True',
            obj_id='https://alice.com/#bridgy-fed-block-2022-01-02T03:04:05+00:00',
            orig_obj_id='at://did:plc:user/app.bsky.actor.profile/self',
            url='https://atproto.brid.gy', user=alice.key.urlsafe())

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_unblock_web_user(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        alice = self.make_user(id='alice.com', cls=Web,
                               enabled_protocols=['atproto'])

        Object(id='did:plc:user', raw=DID_DOC).put()
        self.make_user(id='did:plc:user', cls=ATProto, obj_bsky={
            '$type': 'app.bsky.actor.profile',
        })

        ATProto.unblock(alice, 'https://bsky.app/profile/han.dull.fa.brid.gy')

        id = 'https://alice.com/#bridgy-fed-unblock-2022-01-02T03:04:05+00:00'
        self.assert_task(
            mock_create_task, 'send', protocol='atproto', first='True',
            id=id, source_protocol='web', our_as1={
                'objectType': 'activity',
                'verb': 'undo',
                'id': id,
                'actor': 'alice.com',
                'object': {
                    'objectType': 'activity',
                    'verb': 'block',
                    'actor': 'alice.com',
                    'object': 'did:plc:user',
                },
            },
            orig_obj_id='at://did:plc:user/app.bsky.actor.profile/self',
            url='https://atproto.brid.gy', user=alice.key.urlsafe())

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_block_atproto_bsky_app_url(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        Object(id='did:plc:user', raw=DID_DOC).put()
        self.make_user(id='did:plc:user', cls=ATProto, obj_bsky={
            '$type': 'app.bsky.actor.profile',
        })

        alice = self.make_user(id='fake:alice', cls=Fake, obj_id='fake:alice',
                               enabled_protocols=['atproto'])

        ATProto.block(alice, 'https://bsky.app/profile/han.dull.fa.brid.gy')

        self.assert_task(
            mock_create_task, 'send', protocol='atproto', first='True',
            obj_id='fake:profile:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
            orig_obj_id='at://did:plc:user/app.bsky.actor.profile/self',
            url='https://atproto.brid.gy', user=alice.key.urlsafe())

    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_block_activitypub_webfinger_lookup_fails(self, mock_get, mock_create_task):
        common.RUN_TASKS_INLINE = False

        alice = self.make_user(id='http://inst/alice', cls=ActivityPub,
                               obj_as2={'type': 'Person', 'inbox': 'http://alice/in'})

        Object(id='did:plc:user', raw=DID_DOC).put()
        bob = self.make_user(id='did:plc:user', cls=ATProto)

        with self.assertRaises(ValueError):
            ActivityPub.block(bob, '@alice@inst')

    @patch.object(util.session, 'get', return_value=requests_response(
        'domain\nfoo\nbar', content_type='text/csv'))
    def test_block_csv_blocklist(self, mock_get):
        user = self.make_user(id='fake:user', cls=Fake)

        blocklist = Fake.block(user, 'http://li.st/a')
        self.assertEqual('http://li.st/a', blocklist.key.id())
        self.assertEqual('domain\nfoo\nbar', blocklist.csv)
        self.assertTrue(blocklist.is_csv)

        user = user.key.get()
        self.assertEqual([blocklist.key], user.blocks)

    def test_unblock_csv_blocklist(self):
        key = Object(id='http://li.st/a').put()
        user = self.make_user(id='fake:user', cls=Fake, blocks=[key])

        blocklist = Fake.unblock(user, 'http://li.st/a')
        self.assertEqual('http://li.st/a', blocklist.key.id())

        user = user.key.get()
        self.assertEqual([], user.blocks)

    def test_block_unblock_user_on_same_protocol(self):
        alice = self.make_user(id='fake:alice', cls=Fake)
        bob = self.make_user(id='fake:bob', cls=Fake)

        with self.assertRaises(ValueError):
            Fake.block(alice, 'fake:bob')

        with self.assertRaises(ValueError):
            Fake.unblock(alice, 'fake:bob')

    def test_block_unblock_user_on_same_protocol_infer_protocol(self):
        alice = self.make_user(id='fake:alice', cls=Fake)
        bob = self.make_user(id='fake:bob', cls=Fake)

        with self.assertRaises(ValueError):
            Protocol.block(alice, 'fake:bob')

        with self.assertRaises(ValueError):
            Protocol.unblock(alice, 'fake:bob')

    def test_block_unblock_blocklist_on_same_protocol(self):
        alice = self.make_user(id='fake:alice', cls=Fake)
        Fake.fetchable['fake:blocklist'] = Fake.fetchable['fake:profile:blocklist'] = {
            'objectType': 'collection',
        }

        with self.assertRaises(ValueError):
            Fake.block(alice, 'fake:blocklist')

        with self.assertRaises(ValueError):
            Fake.unblock(alice, 'fake:blocklist')

    def test_block_unblock_blocklist_on_same_protocol_infer_protocol(self):
        alice = self.make_user(id='fake:alice', cls=Fake)
        Fake.fetchable['fake:blocklist'] = Fake.fetchable['fake:profile:blocklist'] = {
            'objectType': 'collection',
        }

        with self.assertRaises(ValueError):
            Protocol.block(alice, 'fake:blocklist')

        with self.assertRaises(ValueError):
            Protocol.unblock(alice, 'fake:blocklist')


class ProtocolReceiveTest(TestCase):

    def setUp(self):
        super().setUp()
        # TODO: switch these to :profile: to test actor id vs profile id
        # also see TODO in ids.profile_id
        self.user = self.make_user('fake:user', cls=Fake, obj_id='fake:profile:user')
        self.alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice')
        self.bob = self.make_user('other:bob', cls=OtherFake, obj_id='other:bob')

    def assert_object(self, id, **props):
        props.setdefault('source_protocol', 'fake')
        return super().assert_object(id, **props)

    def make_followers(self):
        Follower.get_or_create(to=self.user, from_=self.alice)
        Follower.get_or_create(to=self.user, from_=self.bob)
        Follower.get_or_create(to=self.user, from_=OtherFake(id='other:eve'),
                               status='inactive')
        self.user.has_object_feed_followers_on = ['efake']
        self.user.put()

    def test_create_post(self):
        self.user.enabled_protocols = ['efake']
        self.user.put()

        self.make_followers()

        eve = self.make_user('efake:eve', cls=ExplicitFake, obj_id='efake:eve')
        Follower.get_or_create(to=self.user, from_=eve)

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'content': 'foo',
        }
        create_as1 = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': post_as1,
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(create_as1))

        self.assert_object('fake:post',
                           our_as1=post_as1,
                           type='note',
                           copies=[
                               Target(protocol='efake', uri='efake:o:fa:fake:post'),
                               Target(protocol='other', uri='other:o:fa:fake:post'),
                           ],
                           feed=[eve.key],
                           users=[self.user.key],
                           deleted=False,
                           )
        self.assertIsNone(Object.get_by_id('fake:create'))
        self.assertEqual([
            ('other:alice:target', create_as1),
            ('other:bob:target', create_as1),
        ], OtherFake.sent)

    def test_deliver_ui_object_to_followers(self):
        """The author's Followers are on their own protocol, not ui."""
        self.make_followers()

        post_as1 = {
            'id': 'ui:post-foo',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        obj = Object(id='ui:post-foo', source_protocol='ui', users=[self.user.key],
                     our_as1=post_as1)
        obj.new = True
        self.assertEqual(('OK', 202), UIProtocol.receive(obj, authed_as='fake:user'))

        create_as1 = {
            'id': 'ui:post-foo#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'published': '2022-01-02T03:04:05+00:00',
            'object': post_as1,
        }
        self.assertEqual([
            ('other:alice:target', create_as1),
            ('other:bob:target', create_as1),
        ], OtherFake.sent)

    def test_create_post_object_missing_id(self):
        self.make_followers()

        # got an activity like this from Pandacap
        # https://github.com/IsaacSchemm/Pandacap
        create_as1 = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': [{
                'Item1': 'id',
                'Item2': 'https://pandacap.azurewebsites.net/#transient-abc-123',
            }],
        }
        _, code = Fake.receive_as1(create_as1)
        self.assertEqual(299, code)

        self.assertEqual([], OtherFake.sent)

    def test_create_post_bare_object_id_not_ours(self):
        """Create whose object is a bare id we don't own, so we can't fetch it."""
        self.make_followers()

        create_as1 = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': 'nope:post',
        }
        _, code = Fake.receive_as1(create_as1)
        self.assertEqual(299, code)

        self.assertEqual([], OtherFake.sent)

    def test_create_post_fetch_object(self):
        self.make_followers()

        post_as1 = Fake.fetchable['fake:post'] = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }

        # Postmarks sends these, https://github.com/ckolderup/postmarks
        create_as1 = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(create_as1))

        self.assert_object('fake:post',
                           our_as1=post_as1,
                           type='note',
                           copies=[Target(protocol='other', uri='other:o:fa:fake:post')],
                           # users=[self.user.key],
                           )

        expected_create = {
            **create_as1,
            'object': post_as1,
        }
        self.assertEqual([
            ('other:alice:target', expected_create),
            ('other:bob:target', expected_create),
        ], OtherFake.sent)

    def test_create_post_bare_object(self):
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(post_as1))

        self.assert_object(
            'fake:post',
            our_as1=post_as1,
            type='note',
            copies=[Target(protocol='other', uri='other:o:fa:fake:post')],
            users=[Fake(id='fake:user').key],
            deleted=False,
        )

        self.assertIsNone(Object.get_by_id('fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00'))
        self.assertEqual('other:alice:target', OtherFake.sent[0][0])
        self.assertEqual('other:bob:target', OtherFake.sent[1][0])
        self.assertEqual('fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00', OtherFake.sent[0][1]['id'])
        self.assertEqual('fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00', OtherFake.sent[1][1]['id'])

    def test_create_post_bare_object_from_copy_user(self):
        # https://console.cloud.google.com/errors/detail/CIaI78mDj7DucA;time=P1D;locations=global?project=bridgy-federated
        eve = self.make_user('other:eve', cls=OtherFake,
                             copies=[Target(protocol='fake', uri='fake:user')])
        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        _, code = Fake.receive_as1(post_as1)
        self.assertEqual(204, code)

    @patch.object(ATProto, 'send', return_value=True)
    def test_post_by_user_enabled_atproto_adds_pds_target(self, mock_send):
        self.user.enabled_protocols = ['atproto']
        self.user.put()

        self.assertEqual(('OK', 202), Fake.receive_as1({
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }))

        self.assertEqual(1, mock_send.call_count)
        [obj, url], _ = mock_send.call_args
        self.assertEqual('fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00', obj.key.id())
        self.assertEqual(ATProto.DEFAULT_TARGET, url)

    def test_post_not_public_ignored(self):
        Fake.receive_as1({
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'to': ['fake:user/followers'],
        })
        self.assertIsNone(Object.get_by_id('fake:post'))

    def test_post_unlisted_ignored(self):
        Fake.receive_as1({
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'to': ['@unlisted'],
        })
        self.assertIsNone(Object.get_by_id('fake:post'))

    @patch.object(ATProto, 'send')
    def test_reply_to_not_bridged_account_skips_atproto(self, mock_send):
        user = self.make_user('efake:user', cls=ExplicitFake,
                              enabled_protocols=['atproto'])

        self.eve = self.make_user('efake:eve', cls=ExplicitFake)
        self.store_object(id='efake:post', our_as1={
            'id': 'efake:post',
            'objectType': 'note',
            'author': 'efake:eve',
        })

        _, code = ExplicitFake.receive_as1({
            'id': 'efake:reply',
            'objectType': 'note',
            'author': 'efake:user',
            'inReplyTo': 'efake:post',
            'content': 'foo',
        })
        self.assertEqual(204, code)
        self.assertEqual(0, mock_send.call_count)

    @patch.object(ATProto, 'send')
    def test_reply_to_non_bridged_post_with_mention_fails_for_retry(self, mock_send):
        self.user.enabled_protocols = ['atproto']
        self.user.put()
        self.alice.enabled_protocols = ['atproto']
        self.alice.put()

        self.store_object(id='other:post', source_protocol='other', our_as1={
            'id': 'other:post',
            'objectType': 'note',
            'author': 'other:alice',
        })

        _, code = Fake.receive_as1({
            'id': 'fake:reply',
            'objectType': 'note',
            'actor': 'fake:user',
            'inReplyTo': 'other:post',
            'content': 'foo',
            'tags': [{
                'objectType': 'mention',
                'url': 'other:bob'
            }],
        })
        self.assertEqual(304, code)  # retry

        self.assertEqual(0, mock_send.call_count)
        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)

    def test_deliver_to_proto_ignores_other_protocols_non_bridged_original(self):
        self.bob.enabled_protocols = ['efake']
        self.bob.put()
        Follower.get_or_create(to=self.bob, from_=self.user)

        # bridged to fake but not efake
        post = self.store_object(
            id='other:post', source_protocol='other',
            copies=[Target(protocol='fake', uri='fake:o:other:other:post')],
            our_as1={
                'id': 'other:post',
                'objectType': 'note',
                'author': 'other:bob',
                'content': 'foo',
            })
        update = Object(id='other:update', source_protocol='other', our_as1={
            'id': 'other:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'other:bob',
            'object': post.as1,
        })

        self.assertEqual(('OK', 202), OtherFake.deliver(
            update, from_user=self.bob, crud_obj=post, to_proto=Fake))
        self.assertEqual([('fake:shared:target', update.as1)], Fake.sent)
        self.assertEqual([], ExplicitFake.sent)

    def test_reply_to_non_bridged_post_with_enabled_protocol_fails_for_retry(self):
        self.alice.enabled_protocols = ['efake']
        self.alice.put()
        self.bob.enabled_protocols = ['efake']
        self.bob.put()

        # original post isn't bridged to efake yet
        self.store_object(id='other:post', source_protocol='other',
                          created=NOW.replace(tzinfo=None) - timedelta(minutes=9),
                          our_as1={
                              'id': 'other:post',
                              'objectType': 'note',
                              'author': 'other:alice',
                          })

        # we might be in the middle of bridging the original post. so, make sure we
        # return an error code that Cloud Tasks considers a failure, so that the task
        # gets retried later, hopefully after the OP is bridged
        # https://github.com/snarfed/bridgy-fed/issues/1361
        _, code = OtherFake.receive_as1({
            'id': 'other:reply',
            'objectType': 'note',
            'actor': 'other:bob',
            'inReplyTo': 'other:post',
            'content': 'foo',
        })
        self.assertEqual(304, code)

        self.assertEqual([], ExplicitFake.sent)
        self.assertEqual([], OtherFake.sent)

    def test_reply_from_non_bridged_user_isnt_bridged_gets_dm_prompt_and_notif(self):
        self.make_user(id='other.brid.gy', cls=Web)
        self.make_user(id='efake.brid.gy', cls=Web)

        user = self.make_user('other:user', cls=OtherFake, enabled_protocols=['efake'],
                              obj_as1={'id': 'other:user'})
        eve = self.make_user('efake:eve', cls=ExplicitFake,
                             obj_as1={'id': 'efake:eve'})

        self.store_object(id='other:post', source_protocol='other', our_as1={
            'id': 'other:post',
            'objectType': 'note',
            'author': 'other:user',
        })

        _, code = ExplicitFake.receive_as1({
            'id': 'efake:reply',
            'url': 'http://efake/reply',
            'objectType': 'note',
            'author': {
                'id': 'efake:eve',
                'username': 'evey',
            },
            'inReplyTo': 'other:post',
            'content': 'foo',
        })
        self.assertEqual(204, code)

        # check that we sent a prompt to eve and a notif to other:user
        self.assert_sent(OtherFake, eve, 'replied_to_bridged_user', """Hi! You <a href="http://efake/reply">recently replied to</a> <a class="h-card u-author mention" rel="me" href="web:other:user" title="other:handle:user">other:handle:user</a>, who's bridged here from other-phrase. To make sure they see your replies, you can bridge your account into other-phrase by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.""")
        token = common.make_jwt(user=user, scope='respond', obj_id='efake:reply')
        self.assert_sent(ExplicitFake, user, '?', f"""\
<p>Hi! Here are your recent interactions from people who aren't bridged into other-phrase. Each <em>respond</em> link shows the full post and lets you reply, like, repost, or block it.
<ul>
<li><a class="h-card u-author mention" rel="me" href="web:efake:eve" title="efake:handle:eve">efake:handle:eve</a>: <a href="http://efake/reply">foo</a> (<a href="https://fed.brid.gy/other/other:handle:user/respond?obj_id=efake:reply&amp;token={token}">respond</a>)
</ul>""", attachments=ANY)

    def test_reply_to_ui_reply_from_non_bridged_user_gets_dm_prompt_and_notif(self):
        """https://github.com/snarfed/bridgy-fed/issues/2481"""
        self.make_user(id='other.brid.gy', cls=Web)
        self.make_user(id='efake.brid.gy', cls=Web)

        user = self.make_user('other:user', cls=OtherFake,
                              enabled_protocols=['efake'],
                              obj_as1={'id': 'other:user'})
        eve = self.make_user('efake:eve', cls=ExplicitFake,
                             obj_as1={'id': 'efake:eve'})

        # reply that user wrote in our web UI, ie pages.respond_reply
        self.store_object(id='ui:reply-other:user-efake:post', source_protocol='ui',
                          users=[user.key], our_as1={
                              'id': 'ui:reply-other:user-efake:post',
                              'objectType': 'comment',
                              'author': 'other:user',
                              'inReplyTo': 'efake:post',
                              'content': 'bar',
                          })

        _, code = ExplicitFake.receive_as1({
            'id': 'efake:reply',
            'url': 'http://efake/reply',
            'objectType': 'note',
            'author': {
                'id': 'efake:eve',
                'username': 'evey',
            },
            'inReplyTo': 'ui:reply-other:user-efake:post',
            'content': 'foo',
        })
        self.assertEqual(204, code)

        # check that we sent a prompt to eve and a notif to other:user
        self.assert_sent(OtherFake, eve, 'replied_to_bridged_user', """Hi! You <a href="http://efake/reply">recently replied to</a> <a class="h-card u-author mention" rel="me" href="web:other:user" title="other:handle:user">other:handle:user</a>, who's bridged here from other-phrase. To make sure they see your replies, you can bridge your account into other-phrase by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.""")
        token = common.make_jwt(user=user, scope='respond', obj_id='efake:reply')
        self.assert_sent(ExplicitFake, user, '?', f"""\
<p>Hi! Here are your recent interactions from people who aren't bridged into other-phrase. Each <em>respond</em> link shows the full post and lets you reply, like, repost, or block it.
<ul>
<li><a class="h-card u-author mention" rel="me" href="web:efake:eve" title="efake:handle:eve">efake:handle:eve</a>: <a href="http://efake/reply">foo</a> (<a href="https://fed.brid.gy/other/other:handle:user/respond?obj_id=efake:reply&amp;token={token}">respond</a>)
</ul>""", attachments=ANY)

    @patch.object(ExplicitFake, 'REQUIRES_AVATAR', new=True)
    def test_quote_from_non_bridged_user_isnt_bridged_gets_dm_prompt_and_notif(self):
        self.make_user(id='other.brid.gy', cls=Web)
        self.make_user(id='efake.brid.gy', cls=Web)

        user = self.make_user('other:user', cls=OtherFake, enabled_protocols=['efake'],
                              obj_as1={'id': 'other:user'})
        eve = self.make_user('efake:eve', cls=ExplicitFake,
                             obj_as1={'id': 'efake:eve'})

        self.store_object(id='other:post', source_protocol='other', our_as1={
            'id': 'other:post',
            'objectType': 'note',
            'author': 'other:user',
        })
        _, code = ExplicitFake.receive_as1({
            'objectType': 'note',
            'id': 'efake:quote',
            'url': 'http://efake/quote',
            'author': 'efake:eve',
            'content': 'weird flex but ok',
            'attachments': [{
                'objectType': 'note',
                'id': 'other:post',
                'url': 'http://other/post',
            }],
        })
        self.assertEqual(204, code)

        # check that we sent a prompt to eve and a notif to other:user
        self.assert_sent(OtherFake, eve, 'replied_to_bridged_user', """Hi! You <a href="http://efake/quote">recently quoted</a> <a class="h-card u-author mention" rel="me" href="web:other:user" title="other:handle:user">other:handle:user</a>, who's bridged here from other-phrase. To make sure they see your quotes, you can bridge your account into other-phrase by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.""")
        token = common.make_jwt(user=user, scope='respond', obj_id='efake:quote')
        self.assert_sent(ExplicitFake, user, '?', f"""\
<p>Hi! Here are your recent interactions from people who aren't bridged into other-phrase. Each <em>respond</em> link shows the full post and lets you reply, like, repost, or block it.
<ul>
<li><a class="h-card u-author mention" rel="me" href="web:efake:eve" title="efake:handle:eve">efake:handle:eve</a>: <a href="http://efake/quote">weird flex but ok</a> (<a href="https://fed.brid.gy/other/other:handle:user/respond?obj_id=efake:quote&amp;token={token}">respond</a>)
</ul>""", attachments=ANY)

    def test_mention_non_bridged_user_isnt_bridged_gets_dm_prompt_and_notif(self):
        self.make_user(id='other.brid.gy', cls=Web)
        self.make_user(id='efake.brid.gy', cls=Web)

        user = self.make_user('other:user', cls=OtherFake, enabled_protocols=['efake'],
                              obj_as1={'id': 'other:user'})
        eve = self.make_user('efake:eve', cls=ExplicitFake,
                             obj_as1={'id': 'efake:eve'})

        _, code = ExplicitFake.receive_as1({
            'objectType': 'note',
            'id': 'efake:mention',
            'url': 'http://efake/mention',
            'author': 'efake:eve',
            'content': 'weird flex but ok',
            'tags': [{
                'objectType': 'mention',
                'url': 'other:user',
            }],
        })
        self.assertEqual(204, code)

        # check that we sent a prompt to eve and a notif to other:user
        self.assert_sent(OtherFake, eve, 'replied_to_bridged_user', """Hi! You <a href="http://efake/mention">recently mentioned</a> <a class="h-card u-author mention" rel="me" href="web:other:user" title="other:handle:user">other:handle:user</a>, who's bridged here from other-phrase. To make sure they see your mentions, you can bridge your account into other-phrase by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.""")
        token = common.make_jwt(user=user, scope='respond', obj_id='efake:mention')
        self.assert_sent(ExplicitFake, user, '?', f"""\
<p>Hi! Here are your recent interactions from people who aren't bridged into other-phrase. Each <em>respond</em> link shows the full post and lets you reply, like, repost, or block it.
<ul>
<li><a class="h-card u-author mention" rel="me" href="web:efake:eve" title="efake:handle:eve">efake:handle:eve</a>: <a href="http://efake/mention">weird flex but ok</a> (<a href="https://fed.brid.gy/other/other:handle:user/respond?obj_id=efake:mention&amp;token={token}">respond</a>)
</ul>""", attachments=ANY)

    @patch.object(ATProto, 'send', return_value=True)
    def test_repost_of_non_bridged_account_skips_atproto(self, mock_send):
        user = self.make_user('efake:user', cls=ExplicitFake,
                              enabled_protocols=['atproto'])

        self.eve = self.make_user('efake:eve', cls=ExplicitFake)
        self.store_object(id='efake:post', our_as1={
            'id': 'efake:post',
            'objectType': 'note',
            'author': 'efake:eve',
        })

        _, code = ExplicitFake.receive_as1({
            'id': 'efake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'efake:user',
            'object': 'efake:post',
        })
        self.assertEqual(204, code)
        self.assertEqual(0, mock_send.call_count)
        self.assertEqual([], ExplicitFake.sent)
        self.assertEqual([], Fake.sent)

    def test_ui_share_hydrates_inner_object_from_its_own_protocol(self):
        self.store_object(id='http://inst.com/post', source_protocol='activitypub',
                          our_as1={
                              'id': 'http://inst.com/post',
                              'objectType': 'note',
                              'author': 'http://inst.com/alice',
                          })

        id = 'ui:share-fake:user-http://inst.com/post'
        obj = Object(id=id, source_protocol='ui', users=[self.user.key], our_as1={
            'id': id,
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': 'http://inst.com/post',
        })
        UIProtocol.receive(obj, authed_as='fake:user')

        self.assert_equals({
            'id': 'http://inst.com/post',
            'objectType': 'note',
            'author': 'http://inst.com/alice',
        }, obj.key.get().as1['object'])

    def test_ui_post_of_ui_object_hydrates(self):
        self.store_object(id='ui:reply-fake:user-fake:post', source_protocol='ui',
                          users=[self.user.key], our_as1={
                              'id': 'ui:reply-fake:user-fake:post',
                              'objectType': 'comment',
                              'author': 'fake:user',
                              'content': 'hello',
                          })

        id = 'ui:post-fake:user-1'
        obj = Object(id=id, source_protocol='ui', users=[self.user.key], our_as1={
            'id': id,
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': 'ui:reply-fake:user-fake:post',
        })
        UIProtocol.receive(obj, authed_as='fake:user')

        self.assert_equals({
            'id': 'ui:reply-fake:user-fake:post',
            'objectType': 'comment',
            'author': 'fake:user',
            'content': 'hello',
        }, obj.as1['object'])

    def test_repost_of_not_bridged_post_last_retry_skips_unbridged_protocol(self):
        self.user.enabled_protocols = ['other', 'efake']
        self.user.put()

        self.alice.enabled_protocols = ['efake']
        self.alice.put()

        self.store_object(id='other:post', source_protocol='other', our_as1={
            'id': 'other:post',
            'objectType': 'note',
            'author': 'other:alice',
        })

        with app.test_request_context('/', headers={
                protocol.TASK_RETRIES_HEADER: str(protocol.TASK_RETRIES_RECEIVE),
        }):
            _, code = Fake.receive_as1({
                'id': 'fake:repost',
                'objectType': 'activity',
                'verb': 'share',
                'actor': 'fake:user',
                'object': 'other:post',
            })

        self.assertEqual(202, code)
        self.assertEqual([('other:post:target', {
            'actor': 'fake:user',
            'id': 'fake:repost',
            'object': 'other:post',
            'objectType': 'activity',
            'verb': 'share',
        })], OtherFake.sent)

    def test_repost_of_old_not_bridged_post_skips_unbridged_protocol(self):
        self.user.enabled_protocols = ['other', 'efake']
        self.user.put()

        self.alice.enabled_protocols = ['efake']
        self.alice.put()

        self.store_object(id='other:post', source_protocol='other',
                          created=NOW.replace(tzinfo=None) - timedelta(minutes=11),
                          our_as1={
                              'id': 'other:post',
                              'objectType': 'note',
                              'author': 'other:alice',
                          })

        _, code = Fake.receive_as1({
            'id': 'fake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': 'other:post',
        })

        self.assertEqual(202, code)
        self.assertEqual([('other:post:target', {
            'actor': 'fake:user',
            'id': 'fake:repost',
            'object': 'other:post',
            'objectType': 'activity',
            'verb': 'share',
        })], OtherFake.sent)
        self.assertEqual([], ExplicitFake.sent)

    def test_repost_of_not_bridged_user_skips_enabled_protocol_with_followers(self):
        self.alice.enabled_protocols = ['efake']
        self.alice.put()
        # bob isn't enabled for efake

        self.store_object(id='other:post', source_protocol='other', our_as1={
            'id': 'other:post',
            'objectType': 'note',
            'author': 'other:bob',
        })

        _, code = OtherFake.receive_as1({
            'id': 'other:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'other:bob',
            'object': 'other:post',
        })
        self.assertEqual(204, code)
        self.assertEqual([], ExplicitFake.sent)
        self.assertEqual([], Fake.sent)

    def test_undo_repost(self):
        self.make_followers()

        self.store_object(id='other:orig', source_protocol='other', our_as1={
            'objectType': 'note',
            'id': 'other:orig',
            'actor': 'other:user',
        })
        self.store_object(id='fake:share', source_protocol='fake',
                          copies=[Target(uri='other:share', protocol='other')],
                          our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'actor': 'fake:user',
            'object': 'other:orig',
        })

        undo_as1 = {
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'fake:undo',
            'actor': 'fake:user',
            'object': 'fake:share',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(undo_as1))
        self.assertTrue(Object.get_by_id('fake:share').deleted)
        self.assertEqual([
            ('other:alice:target', undo_as1),
            ('other:bob:target', undo_as1),
            ('other:orig:target', undo_as1),
            ('other:share:target', undo_as1),
        ], OtherFake.sent)

    def test_undo_like(self):
        self.store_object(id='other:post', source_protocol='other', our_as1={
            'objectType': 'note',
            'id': 'other:post',
            'author': 'other:bob',
        })
        self.store_object(id='fake:like', source_protocol='fake',
                          copies=[Target(uri='other:o:fa:fake:like', protocol='other')],
                          our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'id': 'fake:like',
            'actor': 'fake:user',
            'object': 'other:post',
        })

        undo_as1 = {
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'fake:undo',
            'actor': 'fake:user',
            'object': 'fake:like',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(undo_as1))
        self.assertTrue(Object.get_by_id('fake:like').deleted)
        self.assertEqual([
            ('other:o:fa:fake:like:target', undo_as1),
            ('other:post:target', undo_as1),
        ], OtherFake.sent)

    @patch.object(ATProto, 'send', return_value=True)
    def test_follow_of_bridged_account_by_not_bridged_account_skips_atproto(
            self, mock_send):
        user = self.make_user('efake:user', cls=ExplicitFake)
        self.store_object(id='did:plc:eve', raw=DID_DOC)
        eve = self.make_user('did:plc:eve', cls=ATProto, enabled_protocols=['efake'],
                             copies=[Target(uri='efake:eve', protocol='efake')],
                             obj_bsky=ACTOR_PROFILE_BSKY)

        _, code = ExplicitFake.receive_as1({
            'id': 'efake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'efake:user',
            'object': 'efake:eve',
        })
        self.assertEqual(204, code)

        self.assert_entities_equal(Follower(from_=user.key, to=eve.key,
                                            follow=Object(id='efake:follow').key),
                                   Follower.query().fetch(),
                                   ignore=['created', 'updated'])
        self.assertEqual(0, mock_send.call_count)

    def test_targets_block(self):
        self.bob.obj.our_as1 = {'foo': 'bar'}
        self.bob.obj.put()

        block = {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'other:block',
            'actor': 'other:alice',
            'object': 'other:bob',
        }
        obj = Object(our_as1=block)
        self.assertEqual(
            [Target(uri='other:bob:target', protocol='other')],
            list(Fake.targets(obj, from_user=self.user).keys()))
        self.assertEqual([], obj.notify)

    def test_targets_undo_composite_block(self):
        self.bob.obj.our_as1 = {'foo': 'bar'}
        self.bob.obj.put()

        obj = Object(id='other:undo', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'other:undo',
            'actor': 'fake:user',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'id': 'other:block',
                'actor': 'fake:user',
                'object': 'other:bob',
            },
        })
        self.assertEqual(
            [Target(uri='other:bob:target', protocol='other')],
            list(Fake.targets(obj, from_user=self.user).keys()))

    def test_targets_undo_block_id(self):
        self.bob.obj.our_as1 = {'foo': 'bar'}
        self.bob.obj.put()

        self.store_object(id='fake:block', our_as1={
            'objectType': 'activity',
            'verb': 'block',
            'id': 'fake:block',
            'actor': 'fake:user',
            'object': 'other:bob',
        })

        obj = Object(id='fake:undo', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'fake:undo',
            'actor': 'fake:user',
            'object': 'fake:block',
        })
        self.assertEqual(
            [Target(uri='other:bob:target', protocol='other')],
            list(Fake.targets(obj, from_user=self.user).keys()))

    def test_targets_undo_share_composite(self):
        self.make_followers()

        OtherFake.fetchable['other:orig'] = {
            'objectType': 'note',
            'id': 'other:orig',
        }

        share = {
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:share',
            'actor': 'fake:user',
            'object': 'other:orig',
        }
        self.store_object(id='fake:share', our_as1=share,
                          copies=[Target(uri='other:share', protocol='other')])

        obj = Object(id='fake:undo', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:user',
            'object': share,
        })
        self.assertEqual({
            Target(protocol='other', uri='other:alice:target'),
            Target(protocol='other', uri='other:bob:target'),
            Target(protocol='other', uri='other:orig:target'),
            Target(protocol='other', uri='other:share:target'),
        }, Fake.targets(obj, from_user=self.user).keys())

    def test_targets_skip_unknown_enabled_protocol(self):
        with patch.object(User.enabled_protocols, '_do_validate',
                          return_value='nope'):
            self.alice.enabled_protocols = ['nope']

        self.alice.put()

        obj = Object(our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:alice',
        })
        self.assertEqual([], list(Fake.targets(obj, from_user=self.alice)))

    def test_targets_repost_of_quote_with_article_tag_uses_quote_post_as_orig_obj(self):
        """https://github.com/snarfed/bridgy-fed/issues/1357"""
        self.make_followers()

        self.user.enabled_protocols=['web']
        self.user.put()

        eve = self.make_user('eve.com', cls=Web)
        web_link = self.store_object(id='http://eve.com/link', source_protocol='web',
                                     our_as1={'foo': 'bar'})

        quote_as1 = {
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:user',
            'content': 'foo bar baz',
            'tags': [{
                'objectType': 'article',
                'url': 'http://eve.com/link',
                'displayName': 'bar',
                'startIndex': 4,
                'length': 3
            }],
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:orig',
                'url': 'url:fake:orig',
            }]
        }
        quote_obj = self.store_object(
            id='fake:quote',
            source_protocol='fake',
            our_as1=quote_as1,
            copies=[Target(protocol='other', uri='other:quote')])

        repost_as1 = {
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:repost',
            'actor': 'fake:user',
            'object': quote_as1,
        }
        targets = Fake.targets(Object(id='fake:repost', our_as1=repost_as1),
                               from_user=self.user)
        self.assertEqual({
            'other:quote:target': quote_obj.key.id(),
            'other:alice:target': quote_obj.key.id(),
            'other:bob:target': quote_obj.key.id(),
        }, {target.uri: obj.key.id() if obj else None for target, obj in targets.items()})

    @patch.object(ATProto, 'send', return_value=True)
    def test_atproto_targets_normalize_pds_url(self, mock_send):
        # we were over-normalizing our PDS URL https://atproto.brid.gy , adding
        # a trailing slash, and then ending up with both versions in targets.
        # https://github.com/snarfed/bridgy-fed/issues/1032
        self.user.enabled_protocols = ['atproto']

        # atproto follower
        self.store_object(id='did:plc:eve', raw={**DID_DOC, 'id': 'at://did:plc:eve'})
        obj = self.store_object(id='at://did:plc:eve/app.bsky.actor.profile/self',
                                bsky=ACTOR_PROFILE_BSKY)
        eve = self.make_user('did:plc:eve', cls=ATProto, obj_key=obj.key)
        Follower.get_or_create(from_=eve, to=self.user)

        note = Object(our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
        })
        create = Object(id='fake:post', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': note.as1,
        })
        self.assertEqual({
            Target(uri='https://atproto.brid.gy', protocol='atproto'): None,
        }, Fake.targets(create, crud_obj=note, from_user=self.user))

    def test_targets_excludes_blocklisted_followers(self):
        # bob, eve, and frank follow alice
        alice = self.make_user('fake://ali.ce', cls=Fake, obj_id='fake://ali.ce')
        bob = self.make_user('other://b.ob', cls=OtherFake, obj_id='other://b.ob')
        eve = self.make_user('other://e.ve', cls=OtherFake, obj_id='other://e.ve')
        frank = self.make_user('other://fra.nk', cls=OtherFake,
                               obj_id='other://fra.nk')

        for follower in bob, eve, frank:
            Follower.get_or_create(to=alice, from_=follower)

        # alice blocks frank
        blocklist = self.store_object(id='https://list1', csv='domain\nfra.nk')
        alice.blocks = [blocklist.key]
        alice.put()

        # eve blocks alice
        blocklist = self.store_object(id='https://list2', csv='domain\nali.ce')
        eve.blocks = [blocklist.key]
        eve.put()

        # alice posts to followers
        note = Object(id='fake:note', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake://ali.ce',
        })
        create = Object(id='fake:create', our_as1={
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake://ali.ce',
            'object': note.our_as1,
        })
        self.assertEqual([
            # not eve or frank
            Target(protocol='other', uri='other://b.ob:target'),
        ], list(Fake.targets(create, from_user=alice, crud_obj=note)))

    @patch('protocol.TARGETS_CHUNK_SIZE', 2)
    def test_targets_followers_multiple_chunks(self):
        # five followers, so they're loaded in chunks of 2, 2, and 1
        alice = self.make_user('fake://ali.ce', cls=Fake, obj_id='fake://ali.ce')
        for i in range(5):
            Follower.get_or_create(to=alice, from_=self.make_user(
                f'other://follower{i}', cls=OtherFake,
                obj_id=f'other://follower{i}'))

        note = Object(id='fake:note', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake://ali.ce',
        })
        create = Object(id='fake:create', our_as1={
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake://ali.ce',
            'object': note.our_as1,
        })
        self.assertEqual(
            [Target(protocol='other', uri=f'other://follower{i}:target')
             for i in range(5)],
            list(Fake.targets(create, from_user=alice, crud_obj=note)))

    def test_targets_skips_uses_object_feed_proto_without_followers(self):
        # ExplicitFake has USES_OBJECT_FEED True
        self.user.enabled_protocols = ['efake']
        self.user.put()
        carol = self.make_user('efake:carol', cls=ExplicitFake, obj_id='efake:carol')
        Follower.get_or_create(to=self.user, from_=carol)

        note = Object(id='fake:note', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
        })
        create = Object(id='fake:create', our_as1={
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': note.our_as1,
        })
        # self.user has no has_object_feed_followers_on, so ExplicitFake followers
        # skipped
        self.assertEqual({}, Fake.targets(create, from_user=self.user, crud_obj=note))

        # with efake in has_object_feed_followers_on, ExplicitFake followers included
        self.user.has_object_feed_followers_on = ['efake']
        self.user.put()
        self.assertEqual({
            Target(protocol='efake', uri='efake:shared:target'): None,
        }, Fake.targets(create, from_user=self.user, crud_obj=note))

    def test_targets_excludes_blocklisted_direct_targets(self):
        OtherFake.fetchable = {
            'other://b.ob': {'objectType': 'person', 'id': 'other://b.ob'},
            'other://e.ve': {'objectType': 'person', 'id': 'other://e.ve'},
            'other://fra.nk': {'objectType': 'person', 'id': 'other://fra.nk'},
            'other://e.ve/note': {
                'objectType': 'note',
                'id': 'other://e.ve/note',
                'author': 'other://e.ve/',
            },
        }

        blocklist = self.store_object(id='https://list1', csv='domain\nfra.nk\ne.ve')
        self.user.blocks = [blocklist.key]
        self.user.put()

        note = Object(id='fake:note', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'inReplyTo': 'other://e.ve/note',
            'tags': [{
                'objectType': 'mention',
                'url': 'other://fra.nk',
            }, {
                'objectType': 'mention',
                'url': 'other://b.ob',
            }],
        })
        create = Object(id='fake:create', our_as1={
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': note.our_as1,
        })
        self.assertEqual([
            # not eve or frank
            Target(protocol='other', uri='other://b.ob:target'),
        ], list(Fake.targets(create, from_user=self.user, crud_obj=note)))

    @patch.object(util.session, 'get', return_value=requests_response())
    def test_targets_dedupe_url_case_normalization(self, _):
        """Target URLs should be normalized (eg lowercase domain) before lookup.

        https://console.cloud.google.com/errors/detail/CJDioeXAld2m4gE;locations=global;time=P30D?project=bridgy-federated"""
        self.make_user('https://in.st/eve', cls=ActivityPub, obj_as2={
            'type': 'Person',
            'id': 'https://in.st/eve',
            # capital letter in hostname; should be normalized to lower case
            'inbox': 'https://In.St/eve/inbox',
        })
        self.user.enabled_protocols = ['activitypub']
        self.user.put()

        self.store_object(id='https://in.st/post',
                          source_protocol='activitypub', our_as1={
            'objectType': 'note',
            'id': 'https://in.st/post',
            'author': 'https://in.st/eve',
        })

        note = Object(id='fake:note', our_as1={
            'id': 'fake:reply',
            'objectType': 'note',
            'author': 'fake:user',
            'inReplyTo': 'https://in.st/post',
        })
        create = Object(id='fake:create', our_as1={
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': note.our_as1,
        })

        self.assertEqual(
            [Target(uri='https://in.st/eve/inbox', protocol='activitypub')],
            list(Fake.targets(create, from_user=self.user, crud_obj=note)))

    def test_create_post_dont_deliver_to_follower_if_protocol_isnt_enabled(self):
        # user who hasn't enabled either Fake or OtherFake, so we shouldn't
        # deliver to followers on those protocols
        user = self.make_user('efake:user', cls=ExplicitFake,
                              obj_id='efake:user')
        frank = self.make_user('other:frank', cls=OtherFake, obj_id='other:frank')
        Follower.get_or_create(to=user, from_=self.alice)
        Follower.get_or_create(to=user, from_=frank)

        _, code = ExplicitFake.receive_as1({
            'objectType': 'note',
            'id': 'efake:post',
            'author': 'efake:user',
            'content': 'foo'
        })
        self.assertEqual(204, code)

        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)
        obj = Object.get_by_id('efake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00')

    def test_create_post_use_instead(self):
        self.make_user('fake:not-this', cls=Fake, use_instead=self.user.key, obj_mf2={
            'type': ['h-card'],
            'properties': {
                # this is the key part to test; Object.as1 uses this as id
                'url': ['fake:user'],
            },
        })
        self.make_followers()

        note_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        obj = self.store_object(id='fake:post', our_as1=note_as1,
                                source_protocol='fake')

        self.assertEqual(('OK', 202), Fake.receive_as1(note_as1))
        self.assertEqual(2, len(OtherFake.sent))

        post_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'fake:user',
            'object': note_as1,
            'published': '2022-01-02T03:04:05+00:00',
        }
        self.assertEqual([
            ('other:alice:target', post_as1),
            ('other:bob:target', post_as1),
        ], OtherFake.sent)

    def test_create_or_update_post_undeletes(self):
        for verb in 'post', 'update':
            with self.subTest(verb=verb):
                id = f'fake:{verb}'
                obj = self.store_object(id=id, source_protocol='fake', deleted=True)
                new_obj_as1 = {
                    'objectType': 'note',
                    'id': id,
                    'content': 'foo',
                }
                _, status = Fake.receive_as1({
                    'id': f'{id}#activity',
                    'objectType': 'activity',
                    'verb': verb,
                    'actor': 'fake:user',
                    'object': new_obj_as1,
                })
                self.assertEqual(204, status)
                self.assert_object(id,
                                   our_as1=new_obj_as1,
                                   users=[self.user.key],
                                   deleted=False,
                                   )

    def test_create_or_update_actor_undeletes(self):
        for verb in 'post', 'update':
            with self.subTest(verb=verb):
                id = f'fake:{verb}'
                obj = self.store_object(id=id, source_protocol='fake', deleted=True)
                new_obj_as1 = {
                    'objectType': 'person',
                    'id': id,
                    'content': 'foo',
                }
                _, status = Fake.receive_as1({
                    'id': f'{id}#activity',
                    'objectType': 'activity',
                    'verb': verb,
                    'actor': id,
                    'object': new_obj_as1,
                }, authed_as=id)
                self.assertEqual(204, status)
                self.assert_object(id,
                                   our_as1=new_obj_as1,
                                   users=[Fake(id=id).key],
                                   deleted=False,
                                   )

    def test_update_post_wrong_actor_error(self):
        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.store_object(id='fake:post', our_as1=post_as1, source_protocol='fake')

        _, code = Fake.receive_as1({
            'id': 'fake:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:other',
            'object': post_as1,
        }, authed_as='fake:eve')
        self.assertEqual(299, code)

    def test_update_post(self):
        self.make_followers()

        orig_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.store_object(id='fake:post', our_as1=orig_as1, source_protocol='fake',
                             copies=[Target(uri='other:post', protocol='other')])

        new_as1 = {
            **orig_as1,
            'content': 'bar',
        }
        update_as1 = {
            'id': 'fake:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': new_as1,
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(update_as1))

        self.assert_object('fake:post',
                           our_as1=new_as1,
                           type='note',
                           users=[self.user.key],
                           copies=[Target(uri='other:post', protocol='other')],
                           deleted=False,
                           )
        self.assertIsNone(Object.get_by_id('fake:update'))

        self.assertEqual([
            ('other:alice:target', update_as1),
            ('other:bob:target', update_as1),
        ], OtherFake.sent)

    def test_update_post_includes_stored_extra_as1(self):
        self.make_followers()

        orig_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.store_object(id='fake:post', our_as1=orig_as1, source_protocol='fake',
                          extra_as1={'preview': {'url': 'http://a.example/'}},
                          copies=[Target(uri='other:post', protocol='other')])

        update_as1 = {
            'id': 'fake:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                **orig_as1,
                'content': 'bar',
            },
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(update_as1))

        expected = {
            **update_as1,
            'object': {
                **update_as1['object'],
                'preview': {'url': 'http://a.example/'},
            },
        }
        self.assertEqual([
            ('other:alice:target', expected),
            ('other:bob:target', expected),
        ], OtherFake.sent)

    def test_update_post_bare_object(self):
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'first',
        }
        copy = Target(uri='other:post', protocol='other')
        self.store_object(id='fake:post', our_as1=post_as1,
                          source_protocol='fake',
                          copies=[copy])

        post_as1['content'] = 'second'
        _, code = Fake.receive_as1(post_as1, new=False, changed=True)
        self.assertEqual(202, code)

        self.assert_object('fake:post',
                           our_as1={
                               **post_as1,
                               'updated': '2022-01-02T03:04:05+00:00',
                           },
                           type='note',
                           users=[self.user.key],
                           copies=[copy],
                           deleted=False,
                           )

        self.assertIsNone(Object.get_by_id(
            'fake:post#bridgy-fed-update-2022-01-02T03:04:05+00:00'))
        self.assertEqual([
            ('other:alice:target', {
                'objectType': 'activity',
                'verb': 'update',
                'id': 'fake:post#bridgy-fed-update-2022-01-02T03:04:05+00:00',
                'actor': 'fake:user',
                'object': {
                    'author': 'fake:user',
                    'content': 'second',
                    'id': 'fake:post',
                    'objectType': 'note',
                    'updated': '2022-01-02T03:04:05+00:00',
                },
            }),
            ('other:bob:target', {
                'id': 'fake:post#bridgy-fed-update-2022-01-02T03:04:05+00:00',
                'objectType': 'activity',
                'verb': 'update',
                'actor': 'fake:user',
                'object': {
                    'author': 'fake:user',
                    'content': 'second',
                    'id': 'fake:post',
                    'objectType': 'note',
                    'updated': '2022-01-02T03:04:05+00:00',
                },
            })], OtherFake.sent)

    def test_post_bare_object_already_created_not_changed(self):
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'first',
        }
        copy = Target(uri='other:post', protocol='other')
        self.store_object(id='fake:post', our_as1=post_as1, source_protocol='fake',
                          copies=[copy])

        _, code = Fake.receive_as1(post_as1)
        self.assertEqual(204, code)

        self.assertIsNone(Object.get_by_id(
            'fake:post#bridgy-fed-update-2022-01-02T03:04:05+00:00'))
        self.assertEqual([], OtherFake.sent)

    def test_update_post_bare_object_memcache_lease_done(self):
        """Previous receive left 'done' in memcache; update should still process."""
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'first',
        }
        self.store_object(id='fake:post', our_as1=post_as1, source_protocol='fake',
                          copies=[Target(uri='other:post', protocol='other')])
        memcache.memcache.set(protocol.activity_id_memcache_key('fake:post'), 'done')

        post_as1['content'] = 'second'
        _, code = Fake.receive_as1(post_as1, new=False, changed=True)
        self.assertEqual(202, code)

        update = {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'fake:post#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'fake:user',
            'object': {
                'objectType': 'note',
                'id': 'fake:post',
                'author': 'fake:user',
                'content': 'second',
                'updated': '2022-01-02T03:04:05+00:00',
            },
        }
        self.assert_equals([
            ('other:alice:target', update),
            ('other:bob:target', update),
        ], OtherFake.sent)

    def test_post_memcache_lease_done_not_changed(self):
        """Duplicate delivery after a prior receive completed; should skip.

        Reproduces duplicate posts: the prior receive left 'done' in memcache,
        and this delivery has changed unset (None), not False.
        https://github.com/snarfed/bridgy-fed/issues/2507
        """
        self.make_followers()

        post = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:post:activity',
            'actor': 'fake:user',
            'object': {
                'objectType': 'note',
                'id': 'fake:post',
                'author': 'fake:user',
                'content': 'first',
            },
        }
        memcache.memcache.set(
            protocol.activity_id_memcache_key('fake:post:activity'), 'done')

        _, code = Fake.receive_as1(post)
        self.assertEqual(204, code)
        self.assertEqual([], OtherFake.sent)

    def test_post_memcache_lease_in_progress(self):
        """Another task is processing this same id right now; should skip."""
        self.make_followers()

        post = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:post:activity',
            'actor': 'fake:user',
            'object': {
                'objectType': 'note',
                'id': 'fake:post',
                'author': 'fake:user',
                'content': 'first',
            },
        }
        memcache.memcache.set(
            protocol.activity_id_memcache_key('fake:post:activity'), 'leased')

        _, code = Fake.receive_as1(post)
        self.assertEqual(204, code)
        self.assertEqual([], OtherFake.sent)

    def test_update_post_fetch_object(self):
        post = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
        }
        Fake.fetchable['fake:post'] = post

        self.store_object(id='fake:post', source_protocol='fake')

        update = {
            'id': 'fake:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        _, status = Fake.receive_as1(update)
        self.assertEqual(204, status)

        self.assertEqual(['fake:post'], Fake.fetched)
        self.assert_object('fake:post', our_as1=post, type='note')
        self.assertIsNone(Object.get_by_id('fake:update'))

    def test_post_fetch_object_owned_by_other_user(self):
        self.make_user('fake:bob', cls=Fake)
        Fake.fetchable['fake:post'] = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:bob',
            'content': 'by bob',
        }

        create = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        _, code = Fake.receive_as1(create)
        self.assertEqual(403, code)

        self.assertEqual(['fake:post'], Fake.fetched)
        self.assertEqual([], OtherFake.sent)

    def test_update_fetch_object_owned_by_other_user(self):
        self.make_user('fake:bob', cls=Fake)
        Fake.fetchable['fake:post'] = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:bob',
            'content': 'by bob',
        }

        update = {
            'id': 'fake:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        _, code = Fake.receive_as1(update)
        self.assertEqual(403, code)
        self.assertEqual([], OtherFake.sent)

    def test_update_post_fetch_object_fails(self):
        self.store_object(id='fake:post', source_protocol='fake')

        update = {
            'id': 'fake:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        _, code = Fake.receive_as1(update)
        self.assertEqual(299, code)

        self.assertEqual(['fake:post'], Fake.fetched)
        self.assertIsNone(Object.get_by_id('fake:update'))

    def test_create_reply(self):
        eve = self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')
        frank = self.make_user('other:frank', cls=OtherFake, obj_id='other:frank')
        Follower.get_or_create(to=self.user, from_=frank)

        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:eve',
        }
        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'other:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        create_as1 = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': reply_as1,
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(create_as1))

        self.assert_object(
            'fake:reply',
            our_as1=reply_as1,
            type='note',
            users=[self.user.key],
            copies=[Target(protocol='other', uri='other:o:fa:fake:reply')],
            notify=[eve.key],
            deleted=False,
        )
        self.assertIsNone(Object.get_by_id('fake:create'))
        # not a self reply, shouldn't deliver to follower frank
        self.assertEqual([('other:post:target', create_as1)], OtherFake.sent)

    def test_create_reply_already_created(self):
        """If a reply already has a copy on the target protocol, don't recreate it."""
        eve = self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')

        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:eve',
        }
        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'other:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.store_object(id='fake:reply', our_as1=reply_as1, source_protocol='fake',
                          copies=[Target(uri='other:reply', protocol='other')])

        create_as1 = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': reply_as1,
        }
        self.assertEqual(('No targets, nothing to do ¯\\_(ツ)_/¯', 204),
                         Fake.receive_as1(create_as1))
        self.assertEqual([], OtherFake.sent)

    def test_create_reply_bare_object(self):
        eve = self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')

        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'other:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'id': 'other:post',
            'author': 'other:eve',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(reply_as1))

        self.assert_object(
            'fake:reply',
            our_as1=reply_as1,
            type='note',
            users=[self.user.key],
            notify=[eve.key],
            copies=[Target(protocol='other', uri='other:o:fa:fake:reply')],
            deleted=False,
        )

        create_as1 = {
            'id': 'fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': reply_as1,
            'published': '2022-01-02T03:04:05+00:00',
        }
        self.assertIsNone(Object.get_by_id('fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00'))
        self.assertEqual([('other:post:target', create_as1)], OtherFake.sent)

    def test_create_reply_to_self_delivers_to_followers(self):
        eve = self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')
        Follower.get_or_create(to=self.user, from_=eve)

        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'fake:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.store_object(id='fake:post', source_protocol='fake',
                          copies=[Target(protocol='other', uri='other:post')],
                          our_as1={
                              'objectType': 'note',
                              'id': 'fake:post',
                              'author': 'fake:user',
                          })
        self.assertEqual(('OK', 202), Fake.receive_as1(reply_as1))

        self.assert_object(
            'fake:reply',
            our_as1=reply_as1,
            type='note',
            users=[self.user.key],
            copies=[Target(protocol='other', uri='other:o:fa:fake:reply')],
            deleted=False,
        )

        self.assertIsNone(Object.get_by_id('fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00'))
        self.assertEqual([], Fake.sent)

    def test_create_reply_to_other_protocol(self):
        eve = self.make_user('fake:eve', cls=Fake, obj_id='fake:eve')
        self.store_object(id='fake:post', source_protocol='fake',
                          copies=[Target(protocol='other', uri='other:post')],
                          our_as1={
                              'objectType': 'note',
                              'id': 'fake:post',
                              'author': 'fake:eve',
                          })
        self.store_object(id='other:post', source_protocol='other',
                          our_as1={
                              'objectType': 'note',
                              'id': 'other:post',
                              'author': 'fake:eve',
                          })

        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'fake:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(reply_as1))

        copy = Target(protocol='other', uri='other:o:fa:fake:reply')
        reply = self.assert_object(
            'fake:reply',
            our_as1=reply_as1, type='note',
            users=[self.user.key],
            notify=[eve.key],
            copies=[copy],
            deleted=False)

        self.assertEqual([('other:post:target', {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'published': '2022-01-02T03:04:05+00:00',
            'actor': 'fake:user',
            'object': reply_as1,
        })], OtherFake.sent)

    def test_create_reply_with_copy_on_not_enabled_protocol(self):
        self.store_object(id='fake:post', source_protocol='fake',
                          copies=[Target(protocol='efake', uri='efake:post')],
                          our_as1={
                              'objectType': 'note',
                              'id': 'fake:post',
                              'author': 'fake:alice',
                          })

        _, code = Fake.receive_as1({
            'objectType': 'note',
            'id': 'fake:reply',
            'author': 'fake:user',
            'inReplyTo': 'fake:post',
            'content': 'foo',
        })
        self.assertEqual(204, code)
        self.assertEqual([], ExplicitFake.sent)
        self.assertEqual([], Fake.sent)

    def test_create_self_reply_to_same_protocol_bridge_if_original_is_bridged(self):
        # use efake because Protocol.targets automatically adds fake and other
        # to to_protocols.
        # TODO: refactor tests to not do fake-to-fake delivery, then remove
        # these special cases
        user = self.make_user('efake:user', cls=ExplicitFake,
                              obj_id='efake:user', enabled_protocols=['other'])

        # eve follows user
        eve = self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')
        Follower.get_or_create(to=user, from_=eve)

        # user replies to themselves
        self.store_object(id='efake:post', source_protocol='efake',
                          copies=[Target(protocol='other', uri='other:post')],
                          our_as1={
                              'objectType': 'note',
                              'id': 'efake:post',
                              'author': 'efake:user',
                          })

        reply_as1 = {
            'id': 'efake:reply',
            'objectType': 'note',
            'inReplyTo': 'efake:post',
            'author': 'efake:user',
            'content': 'foo',
        }
        self.assertEqual(('OK', 202), ExplicitFake.receive_as1(reply_as1))

        copy = Target(protocol='other', uri='other:o:efake:efake:reply')
        reply = self.assert_object('efake:reply',
                                   type='note',
                                   source_protocol='efake',
                                   our_as1=reply_as1,
                                   users=[user.key],
                                   copies=[copy],
                                   deleted=False,
                                   )
        expected_create = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'efake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'published': '2022-01-02T03:04:05+00:00',
            'actor': 'efake:user',
            'object': reply_as1,
        }

        self.assertEqual([('other:eve:target', expected_create),
                          ('other:post:target', expected_create),
                          ], OtherFake.sent)

    @patch.object(util.session, 'post')
    def test_deliver_reply_targets_adds_original_posts_mentions(self, mock_post):
        # https://github.com/snarfed/bridgy-fed/issues/1608
        alice = self.make_user(id='http://inst/alice', cls=ActivityPub,
                               obj_as2={'type': 'Person', 'inbox': 'http://alice/in'})
        bob = self.make_user(id='http://inst/bob', cls=ActivityPub,
                               obj_as2={'type': 'Person', 'inbox': 'http://bob/in'})
        eve = self.make_user(id='http://inst/eve', cls=ActivityPub,
                               obj_as2={'type': 'Person', 'inbox': 'http://eve/in'})
        frank = self.make_user(id='fake:frank', cls=Fake,
                               enabled_protocols=['activitypub'])

        Object(id='http://inst/note', source_protocol='activitypub', our_as1={
            'objectType': 'note',
            'id': 'http://inst/note',
            'author': 'http://inst/alice',
            'content': 'foo @bob',
            'tags': [{
                'objectType': 'mention',
                'url': 'http://inst/bob',
                'startIndex': 4,
                'length': 4,
            }, {
                'objectType': 'mention',
                'url': 'http://inst/eve',
            }],
        }).put()

        self.assertEqual(('OK', 202), Fake.receive_as1({
            'objectType': 'note',
            'id': 'fake:reply',
            'author': 'fake:frank',
            'content': 'ok',
            'inReplyTo': 'http://inst/note',
            'tags': [{
                'objectType': 'mention',
                'url': 'http://inst/alice',
            }],
        }))

        inboxes = ('http://alice/in', 'http://bob/in', 'http://eve/in')
        self.assert_ap_deliveries(mock_post, inboxes, {
            'type': 'Create',
            'id': 'https://fa.brid.gy/convert/ap/fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://fa.brid.gy/ap/fake:frank',
            'object': {
                'type': 'Note',
                'id': 'https://fa.brid.gy/convert/ap/fake:reply',
                'attributedTo': 'https://fa.brid.gy/ap/fake:frank',
                'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpyZXBseQ==',
                'content': '<p>ok</p>',
                'inReplyTo': 'http://inst/note',
                'tag': [
                    {'type': 'Mention', 'href': 'http://inst/alice'},
                    {'type': 'Mention', 'href': 'http://inst/bob'},
                    {'type': 'Mention', 'href': 'http://inst/eve'},
                ],
                'url': {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'fake:reply',
                },
            },
        }, from_user=frank.key.get(),
           ignore=['contentMap', 'to', 'cc', 'published', 'interactionPolicy'])

    def test_update_reply(self):
        eve = self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')

        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:eve',
        }
        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'other:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.store_object(id='fake:reply', our_as1=reply_as1, source_protocol='fake')

        update_as1 = {
            'id': 'fake:update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': reply_as1,
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(update_as1))

        self.assert_object(
            'fake:reply',
            our_as1=reply_as1,
            type='note',
            copies=[{'protocol': 'other', 'uri': 'other:o:fa:fake:reply'}],
            users=[self.user.key],
            notify=[eve.key],
            deleted=False,
        )
        self.assertIsNone(Object.get_by_id('fake:update'))
        self.assertEqual([('other:post:target', update_as1)], OtherFake.sent)


    def test_create_quote(self):
        self.store_object(id='fake:post', source_protocol='fake',
                          copies=[Target(protocol='other', uri='other:post-copy')],
                          our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
        })
        quote_as1 = {
            'objectType': 'note',
            'id': 'other:quote',
            'url': 'http://other/quote',
            'author': 'other:alice',
            'content': 'weird flex but ok',
            'attachments': [{
                'objectType': 'note',
                'id': 'other:post-copy',
                'url': 'http://fake/post',
            }],
        }

        OtherFake.fetchable = {
            'other:post-copy': {
                'id': 'other:post-copy',
                'objectType': 'note',
            },
        }

        _, code = OtherFake.receive_as1(quote_as1)

        self.assertEqual(202, code)

        quote_as1['attachments'][0]['id'] = 'fake:post'
        self.assertEqual([('fake:post:target', {
            'id': 'other:quote#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'other:alice',
            'object': quote_as1,
            'published': '2022-01-02T03:04:05+00:00',
        })], Fake.sent)

    def test_repost(self):
        self.make_followers()

        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:bob',
        }
        repost_as1 = {
            'id': 'fake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': 'other:post',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(repost_as1))

        obj = self.assert_object('fake:repost',
                                 our_as1=repost_as1,
                                 copies=[Target(protocol='other',
                                                uri='other:o:fa:fake:repost')],
                                 type='share',
                                 users=[self.user.key],
                                 notify=[self.bob.key],
                                 )
        self.assertEqual([
            ('other:alice:target', obj.as1),
            ('other:bob:target', obj.as1),
            ('other:post:target', obj.as1),
        ], OtherFake.sent)

    def test_repost_again_keeps_copies(self):
        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:bob',
        }
        repost_as1 = {
            'id': 'fake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': 'other:post',
        }
        copy = Target(protocol='atproto',
                      uri='at://did:plc:user/app.bsky.feed.repost/123')
        self.store_object(id='fake:repost', source_protocol='fake',
                          our_as1=repost_as1, copies=[copy])

        self.assertEqual(('OK', 202), Fake.receive_as1(repost_as1))
        self.assertEqual(
            [copy, Target(protocol='other', uri='other:o:fa:fake:repost')],
            Object.get_by_id('fake:repost', use_cache=False).copies)

    def test_repost_again_after_undo_drops_copies(self):
        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:bob',
        }
        repost_as1 = {
            'id': 'fake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': 'other:post',
        }
        self.store_object(id='fake:repost', source_protocol='fake',
                          our_as1=repost_as1, deleted=True, copies=[
                              Target(protocol='atproto',
                                     uri='at://did:plc:user/app.bsky.feed.repost/123'),
                          ])

        self.assertEqual(('OK', 202), Fake.receive_as1(repost_as1))
        self.assertEqual(
            [Target(protocol='other', uri='other:o:fa:fake:repost')],
            Object.get_by_id('fake:repost', use_cache=False).copies)

    def test_deliver_keeps_changes_made_while_finding_targets(self):
        self.store_object(id='other:post', source_protocol='other', our_as1={
            'id': 'other:post',
            'objectType': 'note',
            'author': 'other:bob',
        })
        copy = Target(protocol='atproto',
                      uri='at://did:plc:user/app.bsky.feed.post/123')
        orig_targets = Fake.targets

        def targets(*args, crud_obj=None, **kwargs):
            # other requests store a copy and an edit
            stored = crud_obj.key.get(use_cache=False, use_global_cache=False)
            stored.copies = [copy]
            stored.our_as1 = {**stored.our_as1, 'content': 'edited'}
            stored.put(use_cache=False)
            return orig_targets(*args, crud_obj=crud_obj, **kwargs)

        with patch.object(Fake, 'targets', side_effect=targets):
            self.assertEqual(('OK', 202), Fake.receive_as1({
                'id': 'fake:reply',
                'objectType': 'note',
                'author': 'fake:user',
                'inReplyTo': 'other:post',
                'content': 'foo',
            }))

        reply = Object.get_by_id('fake:reply', use_cache=False)
        self.assertEqual([self.bob.key], reply.notify)
        self.assertEqual('edited', reply.our_as1['content'])
        self.assertEqual(
            [copy, Target(protocol='other', uri='other:o:fa:fake:reply')],
            reply.copies)

    def test_repost_loads_original_authors_profile(self):
        self.make_followers()

        OtherFake.fetchable = {
            'other:post': {
                'objectType': 'note',
                'author': 'other:carol',
            },
            'other:carol': {
                'objectType': 'person',
                'displayName': 'Carol',
            },
        }
        self.assertEqual(('OK', 202), Fake.receive_as1({
            'id': 'fake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': 'other:post',
        }))

        self.assert_object('other:carol', source_protocol='other', our_as1={
            'objectType': 'person',
            'displayName': 'Carol',
        })

    def test_quote_loads_quoted_authors_profile(self):
        self.make_followers()

        OtherFake.fetchable = {
            'other:post': {
                'objectType': 'note',
                'author': 'other:carol',
            },
            'other:carol': {
                'objectType': 'person',
                'displayName': 'Carol',
            },
        }
        self.assertEqual(('OK', 202), Fake.receive_as1({
            'id': 'fake:quote',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'quoting',
            'attachments': [{
                'objectType': 'note',
                'id': 'other:post',
            }],
        }))

        self.assert_object('other:carol', source_protocol='other', our_as1={
            'objectType': 'person',
            'displayName': 'Carol',
        })

    def test_repost_twitter_blocklisted(self):
        """Reposts of non-fediverse (ie blocklisted) sites aren't yet supported."""
        repost_as1 = {
            'id': 'fake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': 'https://twitter.com/foo',
        }
        _, code = Fake.receive_as1(repost_as1)
        self.assertEqual(204, code)

        obj = self.assert_object('fake:repost',
                                 our_as1=repost_as1,
                                 type='share',
                                 users=[self.user.key],
                                 )
        self.assertEqual([], Fake.sent)

    def test_repost_no_object_error(self):
        _, code = Fake.receive_as1({
            'id': 'fake:share',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:user',
            'object': None,
        })
        self.assertEqual(299, code)

    def test_like(self):
        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:bob',
        }

        like_as1 = {
            'id': 'fake:like',
            'objectType': 'activity',
            'verb': 'like',
            'actor': 'fake:user',
            'object': 'other:post',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(like_as1))

        like_obj = self.assert_object('fake:like',
                                      our_as1=like_as1,
                                      copies=[Target(protocol='other',
                                                     uri='other:o:fa:fake:like')],
                                      users=[self.user.key],
                                      notify=[self.bob.key],
                                      type='like',
                                      )

        self.assertEqual([('other:post:target', like_obj.as1)], OtherFake.sent)

    def test_like_no_object_error(self):
        _, code = Fake.receive_as1({
            'id': 'fake:like',
            'objectType': 'activity',
            'verb': 'like',
            'actor': 'fake:user',
            'object': None,
        })
        self.assertEqual(299, code)

    def test_delete(self):
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
        }
        self.store_object(id='fake:post', our_as1=post_as1, source_protocol='fake',
                          copies=[Target(protocol='other', uri='other:post')])

        delete_as1 = {
            'id': 'fake:delete',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        self.assertEqual(('OK', 202),
                         Fake.receive_as1(delete_as1, authed_as='fake:user'))

        self.assert_object('fake:post',
                           our_as1=post_as1,
                           deleted=True,
                           source_protocol='fake',
                           copies=[Target(protocol='other', uri='other:post')],
                           )

        self.assertIsNone(Object.get_by_id('fake:delete'))
        self.assertEqual('other:alice:target', OtherFake.sent[0][0])
        self.assertEqual('other:bob:target', OtherFake.sent[1][0])
        self.assertEqual('fake:delete', OtherFake.sent[0][1]['id'])
        self.assertEqual('fake:delete', OtherFake.sent[1][1]['id'])

    def test_delete_reply(self):
        self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')
        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'author': 'other:eve',
        }

        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'other:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.store_object(id='fake:reply', our_as1=reply_as1, source_protocol='fake',
                          copies=[Target(protocol='other', uri='other:o:fa:fake:reply')])

        delete_as1 = {
            'id': 'fake:delete',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:reply',
        }
        self.assertEqual(('OK', 202),
                         Fake.receive_as1(delete_as1, authed_as='fake:user'))

        self.assert_object('fake:reply',
                           our_as1=reply_as1,
                           deleted=True,
                           source_protocol='fake',
                           copies=[Target(protocol='other', uri='other:o:fa:fake:reply')],
                           )
        self.assertEqual([('other:post:target', delete_as1)], OtherFake.sent)

    def test_delete_doesnt_fetch_author(self):
        self.user.obj_key.delete()

        delete_as1 = {
            'id': 'fake:delete',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        _, status = Fake.receive_as1(delete_as1, authed_as='fake:user')
        self.assertEqual(204, status)

        self.assertIsNone(Object.get_by_id('fake:delete'))
        self.assertEqual([], Fake.fetched)

    def test_delete_no_followers_no_stored_object(self):
        delete_as1 = {
            'id': 'fake:delete',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        }
        _, code = Fake.receive_as1(delete_as1)
        self.assertEqual(204, code)

        self.assertIsNone(Object.get_by_id('fake:post'))
        self.assertIsNone(Object.get_by_id('fake:delete'))
        self.assertEqual([], Fake.sent)

    def test_delete_opted_out_user_non_actor_object_no_followers(self):
        self.make_followers()
        self.user.obj.our_as1 = {'id': 'fake:user', 'summary': '#nobridge'}
        self.user.obj.put()

        self.store_object(id='fake:post', source_protocol='fake',
                          copies=[Target(protocol='other', uri='other:post')],
                          our_as1={
                              'objectType': 'note',
                              'id': 'fake:post',
                              'author': 'fake:user',
                          })

        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'delete',
            'id': 'fake:delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        }, authed_as='fake:user')
        self.assertEqual(204, code)

        self.assertTrue(Object.get_by_id('fake:post').deleted)
        self.assertEqual([], OtherFake.sent)

    def test_delete_opted_out_user_actor_object_delivers_to_followers(self):
        self.make_followers()
        self.user.obj.our_as1 = {
            'objectType': 'person',
            'id': 'fake:user',
            'summary': '#nobridge',
        }
        self.user.obj.put()

        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'delete',
            'id': 'fake:delete',
            'actor': 'fake:user',
            'object': 'fake:user',
        }, authed_as='fake:user')
        self.assertEqual(202, code)

        self.assertEqual(['other:alice:target', 'other:bob:target'],
                         [target for target, _ in OtherFake.sent])

    def test_delete_not_authed_as_object_owner(self):
        self.make_followers()

        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'author': 'fake:user',
        })

        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'delete',
            'id': 'fake:delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        }, authed_as='fake:eve')
        self.assertEqual(299, code)

        self.assertFalse(Object.get_by_id('fake:post').deleted)
        self.assertEqual([], Fake.sent)

    def test_delete_actor(self):
        self.alice.obj.copies = [Target(protocol='fake',
                                        uri='fake:profile:other:alice')]
        self.alice.obj.put()

        follower = Follower.get_or_create(to=self.user, from_=self.alice)
        followee = Follower.get_or_create(to=self.alice, from_=self.user)
        other = Follower.get_or_create(to=self.user, from_=self.bob)
        self.assertEqual(3, Follower.query().count())

        body, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'delete',
            'id': 'other:delete',
            'actor': 'other:alice',
            'object': 'other:alice',
        })
        self.assertEqual(202, code, body)

        self.assertEqual(3, Follower.query().count())
        self.assertEqual('inactive', follower.key.get().status)
        self.assertEqual('inactive', followee.key.get().status)
        self.assertEqual('active', other.key.get().status)
        self.assert_object('other:alice', deleted=True, source_protocol='other',
                           ignore=['copies'])

    def test_move(self):
        """Test Move activity updates followers to new account."""
        alice = self.make_user('fake:alice', cls=Fake, obj_id='fake:alice')
        new_alice = self.make_user('efake:new-alice', cls=ExplicitFake, obj_id='efake:new-alice')
        ExplicitFake.fetchable['efake:new-alice'] = {
            'objectType': 'person',
            'id': 'efake:new-alice',
            'alsoKnownAs': ['fake:alice'],
        }

        # followers
        # OtherFake - should move to new_alice
        bob_follower = Follower.get_or_create(to=alice, from_=self.bob)
        # inactive
        carol = self.make_user('other:carol', cls=OtherFake)
        carol_follower = Follower.get_or_create(to=alice, from_=carol,
                                                status='inactive')
        # ExplicitFake (same as new_alice) - should NOT move
        dave = self.make_user('efake:dave', cls=ExplicitFake)
        dave_follower = Follower.get_or_create(to=alice, from_=dave)

        # alice should have 2 followers
        self.assertEqual(3, Follower.query(Follower.to == alice.key).count())
        self.assertEqual(0, Follower.query(Follower.to == new_alice.key).count())

        # send Move
        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'fake:move',
            'actor': 'fake:alice',
            'object': 'fake:alice',
            'target': 'efake:new-alice',
        })
        self.assertEqual(204, code)

        # check that only the active OtherFake follower was moved
        self.assertEqual(2, Follower.query(Follower.to == alice.key).count())
        self.assertEqual(1, Follower.query(Follower.to == new_alice.key).count())
        self.assertEqual(new_alice.key, bob_follower.key.get().to)
        self.assertEqual(alice.key, carol_follower.key.get().to)
        self.assertEqual(alice.key, dave_follower.key.get().to)

        # new_alice isn't bridged into any other protocols, so no bot should
        # have followed it back
        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], ExplicitFake.sent)

    def test_move_bridged_user(self):
        """Transfers the copy account, enables the target, disables the source."""
        self.make_user('efake.brid.gy', cls=Web)
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake'],
                               copies=[Target(protocol='efake', uri='efake:alice')])
        new_alice = self.make_user('fake:new-alice', cls=Fake)
        Fake.fetchable['fake:new-alice'] = {
            'objectType': 'person',
            'id': 'fake:new-alice',
            'alsoKnownAs': ['other:alice'],
        }

        # active follower (different protocol from both alice and new_alice) - should be moved
        carol = self.make_user('efake:carol', cls=ExplicitFake)
        carol_follower = Follower.get_or_create(to=alice, from_=carol)

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(204, code)

        # new account should be enabled on efake with the transferred copy
        new_alice = new_alice.key.get()
        self.assertEqual(['efake'], new_alice.enabled_protocols)
        self.assertEqual([Target(protocol='efake', uri='efake:alice')],
                         new_alice.copies)
        self.assertIs(False, new_alice.manual_opt_out)
        self.assertEqual(new_alice.key, carol_follower.key.get().to)

        # old account should be disabled on efake with no copies
        alice = alice.key.get()
        self.assertEqual([], alice.enabled_protocols)

        # new_alice is bridged into OtherFake (Fake's default) and ExplicitFake
        # (transferred from alice), so both of those protocols' bots should
        # have followed it back, but not Fake's own bot, since that's
        # new_alice's native protocol
        self.assertCountEqual([
            ('fake:new-alice:target', {
                'objectType': 'activity',
                'verb': 'follow',
                'id': 'https://other.brid.gy/#follow-back-fake:new-alice-2022-01-02T03:04:05+00:00',
                'actor': 'other.brid.gy',
                'object': 'fake:new-alice',
            }),
            ('fake:new-alice:target', {
                'objectType': 'activity',
                'verb': 'follow',
                'id': 'https://efake.brid.gy/#follow-back-fake:new-alice-2022-01-02T03:04:05+00:00',
                'actor': 'efake.brid.gy',
                'object': 'fake:new-alice',
            }),
        ], Fake.sent)
        self.assertEqual([], alice.copies)

    def test_move_bridged_user_dest_has_external_id(self):
        """The copy we transfer makes the dest's external id not matter."""
        self.make_user('efake.brid.gy', cls=Web)
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake'],
                               copies=[Target(protocol='efake', uri='efake:alice')])
        new_alice = self.make_user('fake:new-alice', cls=Fake, obj_as1={
            'objectType': 'person',
            'alsoKnownAs': ['other:alice'],
            'urls': [{'value': 'efake:external', 'rel': 'alternate'}],
        })
        Fake.fetchable['fake:new-alice'] = new_alice.obj.as1

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(204, code)

        new_alice = new_alice.key.get()
        self.assertEqual(['efake'], new_alice.enabled_protocols)
        self.assertEqual([Target(protocol='efake', uri='efake:alice')],
                         new_alice.copies)

    def test_move_bridged_user_dest_has_canonical_external_id(self):
        self.make_user('efake.brid.gy', cls=Web)
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake'],
                               copies=[Target(protocol='efake', uri='efake:alice')])
        new_alice = self.make_user('fake:new-alice', cls=Fake, obj_as1={
            'objectType': 'person',
            'alsoKnownAs': ['other:alice'],
            'urls': [{'value': 'unknown:external', 'rel': 'canonical'}],
        })
        Fake.fetchable['fake:new-alice'] = new_alice.obj.as1

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(204, code)

        new_alice = new_alice.key.get()
        self.assertEqual(['efake'], new_alice.enabled_protocols)
        self.assertEqual([Target(protocol='efake', uri='efake:alice')],
                         new_alice.copies)

    def test_move_some_copies_dest_has_canonical_external_id(self):
        """Transfers the copy that exists, drops the protocol that has none."""
        self.make_user('efake.brid.gy', cls=Web)
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake', 'fa'],
                               copies=[Target(protocol='efake', uri='efake:alice')])
        new_alice = self.make_user('fake:new-alice', cls=Fake, obj_as1={
            'objectType': 'person',
            'alsoKnownAs': ['other:alice'],
            'urls': [{'value': 'unknown:external', 'rel': 'canonical'}],
        })
        Fake.fetchable['fake:new-alice'] = new_alice.obj.as1

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(204, code)

        alice = alice.key.get()
        self.assertEqual([], alice.enabled_protocols)
        self.assertEqual([], alice.copies)

        new_alice = new_alice.key.get()
        self.assertEqual(['efake'], new_alice.enabled_protocols)
        self.assertEqual([Target(protocol='efake', uri='efake:alice')],
                         new_alice.copies)

    def test_move_no_copy_dest_has_external_id(self):
        """No copy to transfer, so the dest's external id wins."""
        self.make_user('efake.brid.gy', cls=Web)
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake'], copies=[])
        new_alice = self.make_user('fake:new-alice', cls=Fake, obj_as1={
            'objectType': 'person',
            'alsoKnownAs': ['other:alice'],
            'urls': [{'value': 'efake:external', 'rel': 'alternate'}],
        })
        Fake.fetchable['fake:new-alice'] = new_alice.obj.as1

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(204, code)

        new_alice = new_alice.key.get()
        self.assertEqual([], new_alice.enabled_protocols)
        self.assertEqual([], new_alice.copies)
        self.assertEqual([], alice.key.get().enabled_protocols)

    def test_move_bot_user_doesnt_exist(self):
        """Bridged into a protocol with no bot user, eg Web. Shouldn't crash."""
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice')
        new_alice = self.make_user('fake:new-alice', cls=Fake)
        Fake.fetchable['fake:new-alice'] = {
            'objectType': 'person',
            'id': 'fake:new-alice',
            'alsoKnownAs': ['other:alice'],
        }

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(204, code)

    @patch.object(Fake, 'REQUIRES_OLD_ACCOUNT', True)
    def test_move_bridged_user_dest_not_yet_eligible(self):
        """Move to an existing dest account that isn't otherwise eligible to bridge.

        eg the dest account is too new. The move should still enable it, by
        opting it in (manual_opt_out=False) to override its status.
        """
        self.make_user('efake.brid.gy', cls=Web)
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake'],
                               copies=[Target(protocol='efake', uri='efake:alice')])
        new_alice = self.make_user('fake:new-alice', cls=Fake, obj_as1={
            'objectType': 'person',
            'alsoKnownAs': ['other:alice'],
            'id': 'fake:new-alice',
            'published': util.now().isoformat(),
        })
        Fake.fetchable['fake:new-alice'] = new_alice.obj.as1
        self.assertEqual('requires-old-account', new_alice.status)

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(204, code)

        new_alice = new_alice.key.get()
        self.assertIs(False, new_alice.manual_opt_out)
        self.assertIsNone(new_alice.status)
        self.assertEqual(['efake'], new_alice.enabled_protocols)
        self.assertEqual([Target(protocol='efake', uri='efake:alice')],
                         new_alice.copies)
        self.assertTrue(new_alice.is_enabled(ExplicitFake))

    def test_move_updates_default_bridged_handle(self):
        """Move updates a bridged handle that's still the old account's default."""
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice')
        new_alice = self.make_user('fake:new-alice', cls=Fake)
        Fake.fetchable['fake:new-alice'] = {
            'objectType': 'person',
            'id': 'fake:new-alice',
            'alsoKnownAs': ['other:alice'],
        }

        with patch.object(Fake, 'handle_as', return_value=alice.handle):
            _, code = OtherFake.receive_as1({
                'objectType': 'activity',
                'verb': 'move',
                'id': 'other:move',
                'actor': 'other:alice',
                'object': 'other:alice',
                'target': 'fake:new-alice',
            })
        self.assertEqual(204, code)

        self.assertEqual({'fake:new-alice': f'other:handle:{new_alice.handle}'},
                         OtherFake.usernames)

    def test_move_keeps_custom_bridged_handle(self):
        """Move doesn't touch a bridged handle that's been customized."""
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice')
        new_alice = self.make_user('fake:new-alice', cls=Fake)
        Fake.fetchable['fake:new-alice'] = {
            'objectType': 'person',
            'id': 'fake:new-alice',
            'alsoKnownAs': ['other:alice'],
        }

        with patch.object(Fake, 'handle_as', return_value='custom.example'):
            _, code = OtherFake.receive_as1({
                'objectType': 'activity',
                'verb': 'move',
                'id': 'other:move',
                'actor': 'other:alice',
                'object': 'other:alice',
                'target': 'fake:new-alice',
            })
        self.assertEqual(204, code)

        self.assertEqual({}, OtherFake.usernames)

    def test_move_bridged_handle_set_username_not_implemented(self):
        """Move still succeeds if a protocol doesn't support custom usernames."""
        self.make_user('efake.brid.gy', cls=Web)
        self.make_user('other.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake'],
                               copies=[Target(protocol='efake', uri='efake:alice')])
        new_alice = self.make_user('fake:new-alice', cls=Fake)
        Fake.fetchable['fake:new-alice'] = {
            'objectType': 'person',
            'id': 'fake:new-alice',
            'alsoKnownAs': ['other:alice'],
        }

        def handle_as(to_proto, short=False):
            return {OtherFake: alice.handle,
                   ExplicitFake: f'efake:handle:{alice.handle}',
                  }[to_proto]

        with patch.object(Fake, 'handle_as', side_effect=handle_as):
            _, code = OtherFake.receive_as1({
                'objectType': 'activity',
                'verb': 'move',
                'id': 'other:move',
                'actor': 'other:alice',
                'object': 'other:alice',
                'target': 'fake:new-alice',
            })
        self.assertEqual(204, code)

        # ExplicitFake doesn't implement set_username; should be attempted,
        # raise NotImplementedError, and get silently skipped, while
        # OtherFake's still gets updated
        self.assertEqual({}, ExplicitFake.usernames)
        self.assertEqual({'fake:new-alice': f'other:handle:{new_alice.handle}'},
                         OtherFake.usernames)

    def test_move_target_doesnt_alias_source(self):
        """Move to an account that doesn't list the source in alsoKnownAs fails."""
        self.make_user('efake.brid.gy', cls=Web)
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice',
                               enabled_protocols=['efake'],
                               copies=[Target(protocol='efake', uri='efake:alice')])
        new_alice = self.make_user('fake:new-alice', cls=Fake)
        Fake.fetchable['fake:new-alice'] = {
            'objectType': 'person',
            'id': 'fake:new-alice',
            'alsoKnownAs': ['other:eve'],
        }
        carol = self.make_user('efake:carol', cls=ExplicitFake)
        carol_follower = Follower.get_or_create(to=alice, from_=carol)

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(299, code)

        self.assertEqual(['fake:new-alice'], Fake.fetched)
        new_alice = new_alice.key.get()
        self.assertEqual([], new_alice.enabled_protocols)
        self.assertEqual([], new_alice.copies)
        self.assertEqual(alice.key, carol_follower.key.get().to)

        alice = alice.key.get()
        self.assertEqual(['efake'], alice.enabled_protocols)
        self.assertEqual([Target(protocol='efake', uri='efake:alice')], alice.copies)

    def test_move_target_fetch_fails(self):
        alice = self.make_user('other:alice', cls=OtherFake, obj_id='other:alice')
        self.make_user('fake:new-alice', cls=Fake)

        _, code = OtherFake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'other:move',
            'actor': 'other:alice',
            'object': 'other:alice',
            'target': 'fake:new-alice',
        })
        self.assertEqual(299, code)
        self.assertEqual(['fake:new-alice'], Fake.fetched)

    def test_move_no_target(self):
        """Test Move activity without target fails."""
        alice = self.make_user('fake:alice', cls=Fake, obj_id='fake:alice')

        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'fake:move',
            'actor': 'fake:alice',
            'object': 'fake:alice',
        })
        self.assertEqual(299, code)

    def test_move_object_not_actor(self):
        """Test Move activity where object is not the actor fails."""
        alice = self.make_user('fake:alice', cls=Fake, obj_id='fake:alice')

        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'move',
            'id': 'fake:move',
            'actor': 'fake:alice',
            'object': 'fake:other',
            'target': 'other:new-alice',
        })
        self.assertEqual(299, code)

    @patch.object(Fake, 'send')
    def test_send_error(self, mock_send):
        """Two targets. First send fails, second succeeds."""
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'content': 'foo',
        }
        create_as1 = {
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': post_as1,
        }

        sent = []
        def send(obj, url, from_user=None, orig_obj_id=None):
            self.assertEqual(create_as1, obj.as1)
            if not sent:
                self.assertEqual('other:alice:target', url)
                sent.append('fail')
                raise BadRequest()
            else:
                self.assertEqual('other:bob:target', url)
                sent.append('sent')
                return True

        mock_send.side_effect = send

        self.assertEqual(('OK', 202), Fake.receive_as1(create_as1))

        self.assert_object('fake:post',
                           our_as1=post_as1,
                           type='note',
                           users=[self.user.key],
                           deleted=False,
                           )
        self.assertIsNone(Object.get_by_id('fake:create'))
        self.assertEqual(['fail', 'sent'], sent)

    def test_update_profile_keeps_other_changes_to_user(self):
        orig = Fake.handle_bare_object

        # another request opts the user out after receive loads them
        def handle_bare_object(*args, **kwargs):
            self.modify_elsewhere(self.user, manual_opt_out=True)
            return orig(*args, **kwargs)

        with patch.object(Fake, 'handle_bare_object', side_effect=handle_bare_object):
            Fake.receive_as1({
                'objectType': 'person',
                'id': 'fake:profile:user',
                'displayName': 'Ms. ☕ Baz',
            }, authed_as='fake:user')

        stored = self.user.key.get(use_cache=False, use_global_cache=False)
        self.assertTrue(stored.manual_opt_out)
        self.assertEqual('fake:profile:user', stored.obj_key.id())

    def test_update_profile(self):
        self.user.obj = self.store_object(
            id='fake:profile:user',
            copies = [Target(protocol='other', uri='other:profile:fake:user')])
        self.user.put()

        self.make_followers()

        actor = {
            'objectType': 'person',
            'id': 'fake:user',
            'displayName': 'Ms. ☕ Baz',
            'urls': [{'displayName': 'Ms. ☕ Baz', 'value': 'https://user.com/'}],
            'updated': '2022-01-02T03:04:05+00:00',
        }
        id = 'fake:user#update-2022-01-02T03:04:05+00:00'
        update_as1 = {
            'objectType': 'activity',
            'verb': 'update',
            'id': id,
            'actor': actor,
            'object': {**actor, 'id': 'fake:profile:user'},
        }
        Fake.receive_as1(update_as1)

        # profile object
        self.assert_object('fake:profile:user',
                           our_as1=update_as1['object'],
                           copies=self.user.obj.copies,
                           users=[self.user.key],
                           deleted=False,
                           )

        # update activity
        self.assertIsNone(Object.get_by_id(id))
        self.assertEqual([
            ('other:alice:target', update_as1),
            ('other:bob:target', update_as1),
        ], OtherFake.sent)

    def test_update_profile_unlisted_enabled_protocols(self):
        self.user.enabled_protocols = ['other']
        self.user.put()
        Follower.get_or_create(to=self.user, from_=self.alice)

        update_as1 = {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'fake:update',
            'actor': 'fake:user',
            'object': {
                'objectType': 'person',
                'id': 'fake:profile:user',
                'displayName': 'Ms. ☕ Baz',
                'to': [{'objectType': 'group', 'alias': '@unlisted'}],
            },
        }
        Fake.receive_as1(update_as1)

        self.assertIsNone(self.user.key.get().status)
        self.assertEqual([('other:alice:target', update_as1)], OtherFake.sent)

    def test_update_profile_bare_object_user_id_is_not_profile_id(self):
        profile = {
            'objectType': 'person',
            'id': 'fake:profile:user',
            'displayName': 'Ms. ☕ Baz',
            'summary': 'first',
        }
        self.user.obj = self.store_object(id='fake:profile:user', our_as1=profile,
                                           source_protocol='fake')
        self.user.put()

        Follower.get_or_create(to=self.user, from_=self.alice)

        # unchanged from what's already in the datastore. we should send update
        # anyway (instead of create) since it's an actor.
        Fake.receive_as1(profile)

        self.assertEqual('fake:profile:user', self.user.key.get().obj_key.id())

        # profile object
        profile['updated'] = '2022-01-02T03:04:05+00:00'
        self.assert_object(
            'fake:profile:user',
            our_as1=profile,
            users=[self.user.key],
            copies=[Target(protocol='other', uri='other:o:fa:fake:profile:user')],
            source_protocol='fake',
            deleted=False,
        )
        self.assertEqual([('other:alice:target', {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'fake:profile:user#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'fake:user',
            'object': profile,
        })], OtherFake.sent)

    def test_update_profile_bare_object_user_id_is_profile_id(self):
        profile = {
            'objectType': 'person',
            'id': 'other:alice',
            'displayName': 'Ms. ☕ Baz',
            'summary': 'first',
        }
        self.alice.obj = self.store_object(id='other:alice', our_as1=profile,
                                           source_protocol='other')
        self.alice.put()

        Follower.get_or_create(to=self.alice, from_=self.user)

        # unchanged from what's already in the datastore. we should send update
        # anyway (instead of create) since it's an actor.
        OtherFake.receive_as1(profile)

        self.assertEqual('other:alice', self.alice.key.get().obj_key.id())

        # profile object
        profile['updated'] = '2022-01-02T03:04:05+00:00'
        self.assert_object(
            'other:alice',
            our_as1=profile,
            users=[self.alice.key],
            copies=[Target(protocol='fake', uri='fake:o:other:other:alice')],
            source_protocol='other',
            deleted=False,
        )
        self.assertEqual([('fake:shared:target', {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'other:alice#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'other:alice',
            'object': profile,
        })], Fake.sent)

    def test_update_profile_bare_object_id_already_has_bridgy_fed_suffix(self):
        id = 'other:alice#bridgy-fed-update-2021-01-01T00:00:00+00:00'
        profile = {
            'objectType': 'person',
            'id': 'other:alice',
            'displayName': 'Ms. ☕ Baz',
            'summary': 'first',
        }
        self.alice.obj = self.store_object(id=id, our_as1=profile,
                                           source_protocol='other')
        self.alice.put()

        Follower.get_or_create(to=self.alice, from_=self.user)

        obj = Object(id=id, our_as1=profile, source_protocol='other')
        obj.new = True
        OtherFake.receive(obj)

        profile['updated'] = '2022-01-02T03:04:05+00:00'
        self.assertEqual([('fake:shared:target', {
            'objectType': 'activity',
            'verb': 'update',
            'id': id,
            'actor': 'other:alice',
            'object': profile,
        })], Fake.sent)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),
        requests_response({
            'uri': 'at://did:plc:user/app.bsky.actor.profile/self',
            'cid': 'bafyreigd',
            'value': ACTOR_PROFILE_BSKY,
        }),
    ])
    def test_update_atproto_profile(self, mock_get):
        self.store_object(id='did:plc:eve', raw={**DID_DOC, 'id': 'at://did:plc:eve'})
        profile_id = 'at://did:plc:eve/app.bsky.actor.profile/self'
        profile = self.store_object(id=profile_id, bsky=ACTOR_PROFILE_BSKY,
                                    source_protocol='atproto')
        eve = self.make_user('did:plc:eve', cls=ATProto, obj_key=profile.key)

        Follower.get_or_create(to=eve, from_=self.alice)

        # unchanged from what's already in the datastore. we should send update
        # anyway (instead of create) since it's an actor.
        ATProto.receive(profile, authed_as='did:plc:eve')

        self.assertEqual(profile_id, eve.key.get().obj_key.id())

        # profile object
        self.assertEqual(profile_id, profile.as1['id'])
        updated_as1 = {**profile.as1, 'updated': NOW.isoformat()}
        self.assert_object(profile_id,
            our_as1=updated_as1,
            users=[eve.key],
            copies=[Target(protocol='other', uri='other:o:bsky:at://did:plc:eve/app.bsky.actor.profile/self')],
            source_protocol='atproto',
            deleted=False,
        )
        self.assertEqual([('other:alice:target', {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'at://did:plc:eve/app.bsky.actor.profile/self#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'did:plc:eve',
            'object': updated_as1,
        })], OtherFake.sent)

    def test_update_nostr_profile(self):
        orig_profile = {
            'id': ID,
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({
                'name': 'Orig Eve',
                'nip05': '_@eve.com',
                'picture': 'http://eve/pic',
            }, sort_keys=True),
        }
        eve = self.make_user(PUBKEY_URI, cls=Nostr, enabled_protocols=['other'],
                             obj_nostr=orig_profile, obj_id=PUBKEY_URI,
                             valid_nip05='_@eve.com')
        Follower.get_or_create(to=eve, from_=self.alice)

        new_profile = {
            'id': ID,
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({
                'name': 'New Eve',
                'nip05': '_@eve.com',
                'picture': 'http://eve/pic',
            }, sort_keys=True),
        }

        id_2_uri = 'nostr:' + 'f' + ID[1:]
        Nostr.receive(Object(id=id_2_uri, source_protocol='nostr', nostr=new_profile),
                      authed_as=PUBKEY_URI)

        # stored profile object
        new_profile_as1 = {
            'objectType': 'person',
            'id': PUBKEY_URI,
            'displayName': 'New Eve',
            'username': 'eve.com',
            'image': ['http://eve/pic'],
            'updated': '2022-01-02T03:04:05+00:00',
            'urls': ['https://njump.me/eve.com'],
        }
        # TODO: the nostr property is still the original profile event. ideally
        # we should update it too or clear it
        self.assert_object(
            PUBKEY_URI, our_as1=new_profile_as1, source_protocol='nostr',
            copies=[Target(protocol='other', uri=f'other:copy:{PUBKEY_URI}')],
            users=[eve.key], deleted=False, ignore=['nostr'])
        self.assertEqual(Object(id=PUBKEY_URI).key, eve.key.get().obj_key)

        # delivery to alice
        self.assertEqual([('other:alice:target', {
            'objectType': 'activity',
            'verb': 'update',
            'id': id_2_uri +'#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': PUBKEY_URI,
            'object': new_profile_as1,
        })], OtherFake.sent)

    def test_update_profile_empty_object(self):
        profile = self.store_object(id='other:profile:alice', source_protocol='other')
        self.assertIsNone(profile.as1)
        profile.new = True

        with self.assertRaises(ErrorButDoNotRetryTask):
            OtherFake.receive(profile, authed_as='other:alice')

    def test_update_profile_use_instead(self):
        user_instead = self.make_user('fake:user-instead', cls=Fake,
                                      use_instead=self.user.key)

        profile = {
            'objectType': 'person',
            'id': 'fake:profile:user-instead',
            'foo': 'bar',
        }
        obj = Object(id='fake:profile:user', source_protocol='fake', our_as1=profile)
        _, code = Fake.receive(obj)
        self.assertEqual(204, code)

        # profile object
        self.assert_object('fake:profile:user',
                           our_as1={
                               'objectType': 'person',
                               'id': 'fake:profile:user',
                               'foo': 'bar',
                               'updated': '2022-01-02T03:04:05+00:00',
                           },
                           source_protocol='fake',
                           users=[self.user.key],
                           deleted=False,
                           )
        self.assertIsNone(Object.get_by_id(
            'fake:profile:user#bridgy-fed-update-2022-01-02T03:04:05+00:00'))

    def test_update_profile_user_with_status_rewrites_user(self):
        """Profile update for a user with non-null status. Store the user again.

        ...so that we recompute computed properties based on the profile object.
        """
        self.assertIsNone(self.alice.status)

        update = {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'other:update',
            'actor': 'other:alice',
            'object': {
                'objectType': 'person',
                'id': 'other:alice',
                'displayName': 'Ms. Baz #nobridge',
            },
        }
        _, status = OtherFake.receive_as1(update)
        self.assertEqual(204, status)

        alice = self.alice.key.get()
        self.assertEqual('nobridge', alice.status)
        self.assertEqual(update['object'], alice.obj.as1)

    def test_mention_object(self, *mocks):
        self.alice.obj.our_as1 = {'id': 'other:alice', 'objectType': 'person'}
        self.alice.obj.put()
        self.bob.obj.our_as1 = {'id': 'other:bob', 'objectType': 'person'}
        self.bob.obj.put()

        mention_as1 = {
            'objectType': 'note',
            'id': 'fake:mention',
            'author': 'fake:user',
            'content': 'something',
            'tags': [{
                'objectType': 'mention',
                'url': 'other:alice',
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
            }],
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(mention_as1))

        self.assert_object('fake:mention',
                           our_as1=mention_as1,
                           type='note',
                           users=[self.user.key],
                           notify=[self.alice.key, self.bob.key],
                           copies=[Target(protocol='other',
                                          uri='other:o:fa:fake:mention')],
                           deleted=False,
                           )

        self.assertIsNone(Object.get_by_id('fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00'))
        self.assertEqual('other:alice:target', OtherFake.sent[0][0])
        self.assertEqual('other:bob:target', OtherFake.sent[1][0])
        self.assertEqual('fake:mention#bridgy-fed-create-2022-01-02T03:04:05+00:00', OtherFake.sent[0][1]['id'])
        self.assertEqual('fake:mention#bridgy-fed-create-2022-01-02T03:04:05+00:00', OtherFake.sent[1][1]['id'])

    def test_follow(self):
        self._test_follow()

    def test_follow_existing_inactive(self):
        follower = Follower.get_or_create(to=self.alice, from_=self.user)
        self._test_follow()

    def test_follow_actor_object_composite_objects(self):
        self._test_follow(actor={'id': 'fake:user', 'objectType': 'person'},
                          object={'id': 'other:alice', 'objectType': 'person'})

    @patch.object(Fake, 'USES_OBJECT_FEED', True)
    def test_follow_uses_object_feed_updates_to_user(self):
        self._test_follow()
        self.assertEqual(['fake'], self.alice.key.get().has_object_feed_followers_on)

    def _test_follow(self, **extra):
        self.alice.obj.our_as1 = {'x': 'y'}
        self.alice.obj.put()

        follow_as1 = {
            'id': 'fake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'fake:user',
            'object': 'other:alice',
            **extra,
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(follow_as1))

        follow_obj = self.assert_object(
            'fake:follow',
            our_as1=follow_as1,
            copies=[Target(protocol='other', uri='other:o:fa:fake:follow')],
            users=[self.user.key],
            notify=[self.alice.key],
        )

        accept_id = 'other:alice/followers#accept-fake:follow'
        accept_as1 = {
            'id': accept_id,
            'objectType': 'activity',
            'verb': 'accept',
            'actor': 'other:alice',
            'object': follow_as1,
        }
        self.assertEqual([('other:alice:target', follow_obj.as1)], OtherFake.sent)
        self.assertEqual([('fake:user:target', accept_as1)], Fake.sent)

        self.assert_entities_equal(
            Follower(to=self.alice.key, from_=self.user.key, status='active',
                     follow=follow_obj.key),
            Follower.query().fetch(),
            ignore=['created', 'updated'],
        )

    @patch.object(ExplicitFake, 'REQUIRES_AVATAR', new=True)
    def test_follow_bridged_user_follower_fails_spam_filters(self):
        self.user.enable_protocol(ExplicitFake)

        bob = self.make_user('efake:bob', cls=ExplicitFake, obj_as1={
            'id': 'efake:bob',
            'objectType': 'person',
            'displayName': 'Bob',
            # no image
        })
        ExplicitFake.fetchable = {
            'efake:bob': {
                'id': 'efake:bob',
                'objectType': 'person',
                'displayName': 'Bob',
                # no image
            },
        }

        follow_as1 = {
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:bob',
            'object': 'fake:user',
        }
        _, code = ExplicitFake.receive_as1(follow_as1)
        self.assertEqual(204, code)

        follower = Follower.query().get()
        self.assertEqual(self.user.key, follower.to)
        self.assertEqual(bob.key, follower.from_)
        self.assertEqual('active', follower.status)

        accept_as1 = {
            'id': 'fake:user/followers#accept-efake:follow',
            'objectType': 'activity',
            'verb': 'accept',
            'actor': 'fake:user',
            'object': {
                **follow_as1,
                'actor': {
                    'id': 'efake:bob',
                    'objectType': 'person',
                    'displayName': 'Bob',
                },
            },
        }
        self.assertEqual([('efake:bob:target', accept_as1)], ExplicitFake.sent)

    def test_follow_protocol_that_doesnt_support_accept(self, **extra):
        self.user.obj.our_as1 = {'x': 'y'}
        self.user.obj.put()

        follow_as1 = {
            'id': 'other:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'other:eve',
            'object': 'fake:user',
        }
        self.assertEqual(('OK', 202), OtherFake.receive_as1(follow_as1))

        other = OtherFake.get_by_id('other:eve')
        self.assert_object(
            'other:follow',
            source_protocol='other',
            our_as1=follow_as1,
            copies=[Target(protocol='fake', uri='fake:o:other:other:follow')],
            users=[OtherFake(id='other:eve').key],
            notify=[self.user.key],
        )

        self.assertEqual(0, Object.query(Object.type == 'accept').count())
        self.assertEqual([], OtherFake.sent)

    def test_follow_no_actor(self):
        _, code = Fake.receive_as1({
            'id': 'fake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'object': 'fake:user',
        })
        self.assertEqual(299, code)

        self.assertEqual([], Follower.query().fetch())
        self.assertEqual([], Fake.sent)

    def test_follow_no_object(self):
        _, code = Fake.receive_as1({
            'id': 'other:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'other:alice',
        })
        self.assertEqual(299, code)

        self.assertEqual([], Follower.query().fetch())
        self.assertEqual([], Fake.sent)

    def test_follow_object_unknown_protocol(self):
        _, code = Fake.receive_as1({
            'id': 'other:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'other:alice',
            'object': 'unknown:bob',
        })
        self.assertEqual(299, code)

        self.assertEqual([], Follower.query().fetch())
        self.assertEqual([], Fake.sent)

    def test_follow_cant_fetch_follower(self):
        _, code = Fake.receive_as1({
            'id': 'fake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'fake:eve',
            'object': 'other:bob',
        })
        self.assertEqual(299, code)

        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)

    def test_accept_noop(self, **extra):
        eve = self.make_user('other:eve', cls=OtherFake)
        accept_as1 = {
            'id': 'other:accept',
            'objectType': 'activity',
            'verb': 'accept',
            'actor': 'other:eve',
            'object': 'fake:follow'
        }

        _, status = OtherFake.receive_as1(accept_as1)
        self.assertEqual(204, status)

        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)

    @patch('dms.maybe_send')
    def test_follow_accept(self, _, **extra):
        self.user.enable_protocol(ExplicitFake)
        ExplicitFake.fetchable['efake:follow'] = {'id': 'efake:follow'}
        accept_as1 = {
            'id': 'fake:accept',
            'objectType': 'activity',
            'verb': 'accept',
            'actor': 'fake:user',
            'object': 'efake:follow'
        }

        self.assertEqual(('OK', 202), Fake.receive_as1(accept_as1))
        self.assertEqual([('efake:follow:target', accept_as1)], ExplicitFake.sent)

    def test_stop_following(self):
        self.user.obj.our_as1 = {'id': 'fake:user'}
        self.user.obj.put()

        follower = Follower.get_or_create(to=self.user, from_=self.alice)

        stop_as1 = {
            'id': 'other:stop-following',
            'objectType': 'activity',
            'verb': 'stop-following',
            'actor': 'other:alice',
            'object': 'fake:user',
        }
        _, code = OtherFake.receive_as1(stop_as1)
        self.assertEqual(202, code)

        self.assertEqual('inactive', follower.key.get().status)
        self.assertEqual([('fake:user:target', stop_as1)], Fake.sent)

    def test_stop_following_author_isnt_actor(self):
        self.user.obj.our_as1 = {'id': 'fake:user'}
        self.user.obj.put()

        follower = Follower.get_or_create(to=self.user, from_=self.alice)

        OtherFake.receive_as1({
            'id': 'other:stop-following',
            'objectType': 'activity',
            'verb': 'stop-following',
            'author': 'other:bob',
            'actor': 'other:alice',
            'object': 'fake:user',
        }, authed_as='other:bob')

        self.assertEqual('active', follower.key.get().status)

    def test_stop_following_doesnt_exist(self):
        self.user.obj.our_as1 = {'id': 'fake:user'}
        self.user.obj.put()

        stop_following_as1 = {
            'id': 'other:stop-following',
            'objectType': 'activity',
            'verb': 'stop-following',
            'actor': 'other:alice',
            'object': 'fake:user',
        }
        self.assertEqual(('OK', 202), OtherFake.receive_as1(stop_following_as1))

        self.assertEqual(0, Follower.query().count())
        self.assertEqual([('fake:user:target', stop_following_as1)], Fake.sent)

    def test_stop_following_inactive(self):
        self.user.obj.our_as1 = {'id': 'fake:user'}
        self.user.obj.put()

        follower = Follower.get_or_create(to=self.user, from_=self.alice,
                                          status='inactive')

        stop_following_as1 = {
            'id': 'other:stop-following',
            'objectType': 'activity',
            'verb': 'stop-following',
            'actor': 'other:alice',
            'object': 'fake:user',
        }
        self.assertEqual(('OK', 202), OtherFake.receive_as1(stop_following_as1))

        self.assertEqual('inactive', follower.key.get().status)
        self.assertEqual([('fake:user:target', stop_following_as1)], Fake.sent)

    def test_stop_following_stale_follow_id(self):
        self.user.obj.our_as1 = {'id': 'fake:user'}
        self.user.obj.put()

        follower = Follower.get_or_create(
            to=self.user, from_=self.alice,
            follow=Object(id='other:current-follow').put())

        stop_as1 = {
            'id': 'other:stop-following',
            'objectType': 'activity',
            'verb': 'stop-following',
            'actor': 'other:alice',
            'object': 'fake:user',
            'followId': 'other:stale-follow',
        }
        self.assertEqual(('OK', 204), OtherFake.receive_as1(stop_as1))

        self.assertEqual('active', follower.key.get().status)
        self.assertEqual([], Fake.sent)

    def test_stop_following_matching_follow_id(self):
        self.user.obj.our_as1 = {'id': 'fake:user'}
        self.user.obj.put()

        follower = Follower.get_or_create(
            to=self.user, from_=self.alice,
            follow=Object(id='other:follow').put())

        stop_as1 = {
            'id': 'other:stop-following',
            'objectType': 'activity',
            'verb': 'stop-following',
            'actor': 'other:alice',
            'object': 'fake:user',
            'followId': 'other:follow',
        }
        _, code = OtherFake.receive_as1(stop_as1)
        self.assertEqual(202, code)

        self.assertEqual('inactive', follower.key.get().status)
        self.assertEqual([('fake:user:target', stop_as1)], Fake.sent)

    def test_stop_following_cant_determine_object_protocol(self):
        stop_following_as1 = {
            'id': 'other:stop-following',
            'objectType': 'activity',
            'verb': 'stop-following',
            'actor': 'other:alice',
            'object': 'not a known id format',
        }
        _, code = OtherFake.receive_as1(stop_following_as1)
        self.assertEqual(299, code)

        self.assertEqual([], OtherFake.sent)

    def test_block(self):
        self.bob.obj.our_as1 = {'id': 'other:bob'}
        self.bob.obj.put()

        block_as1 = {
            'id': 'fake:block',
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'fake:user',
            'object': 'other:bob',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(block_as1))
        self.assertEqual([('other:bob:target', block_as1)], OtherFake.sent)
        self.assertEqual([Target(protocol='other', uri='other:o:fa:fake:block')],
                         Object.get_by_id('fake:block').copies)

    def test_undo_block(self):
        eve = self.make_user(id='other:eve', cls=OtherFake,
                             obj_as1={'id': 'other:eve'})
        self.make_followers()

        block = {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'fake:block',
            'actor': 'fake:user',
            'object': 'other:eve',
        }
        self.store_object(id='fake:block', our_as1=block, source_protocol='fake')

        undo_as1 = {
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'fake:undo',
            'actor': 'fake:user',
            'object': block,
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(undo_as1))
        self.assertEqual([('other:eve:target', undo_as1)], OtherFake.sent)

    def test_undo_not_authed_as_object_owner(self):
        self.store_object(id='fake:repost', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:repost',
            'actor': 'fake:user',
            'object': 'fake:post',
        })

        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'fake:undo',
            'actor': 'fake:user',
            'object': 'fake:repost',
        }, authed_as='fake:eve')
        self.assertEqual(299, code)

        self.assertFalse(Object.get_by_id('fake:repost').deleted)
        self.assertEqual([], Fake.sent)

    @skip
    def test_from_bridgy_fed_domain_fails(self):
        with self.assertRaises(BadRequest):
            Fake.receive_as1({
                'id': 'https://fed.brid.gy/r/foo',
            })

        self.assertIsNone(Object.get_by_id('https://fed.brid.gy/r/foo'))

        with self.assertRaises(BadRequest):
            Fake.receive_as1({
                'id': 'fake:foo',
                'actor': 'https://ap.brid.gy/user.com',
            })

        self.assertIsNone(Object.get_by_id('foo'))
        self.assertIsNone(Object.get_by_id('https://ap.brid.gy/user.com'))

    def test_skip_same_protocol(self):
        self.user.obj.our_as1 = {'x': 'y'}
        self.user.obj.put()

        self.make_user('other:carol', cls=OtherFake, obj_as1={'a': 'b'})
        self.make_user('other:dan', cls=OtherFake, obj_as1={'c': 'd'})

        follow_as1 = {
            'id': 'other:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'other:carol',
            'object': ['other:dan', 'fake:user'],
        }

        self.assertEqual(('OK', 202), OtherFake.receive_as1(follow_as1))

        self.assertEqual(1, len(Fake.sent))
        self.assertEqual('other:follow', Fake.sent[0][1]['id'])

        followers = Follower.query().fetch()
        self.assertEqual(1, len(followers))
        self.assertEqual(self.user.key, followers[0].to)

    def test_skip_bridged_user(self):
        """If the actor isn't from the source protocol, skip the activity.

        (It's probably from a bridged user, and we only want to handle source
        activities, not bridged activities.)
        """
        self.user.copies = [Target(uri='other:user', protocol='other')]
        self.user.put()

        _, code = OtherFake.receive_as1({
            'id': 'other:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'fake:user',
            'object': 'other:alice',
        })
        self.assertEqual(204, code)
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], Fake.sent)
        self.assertIsNone(Object.get_by_id('other:follow'))

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_skip_web_same_domain(self, mock_get, mock_post):
        self.make_user('user.com', cls=Web)
        mock_get.side_effect = [
            ACTOR_HTML_RESP,
            NOTE_HTML_RESP,
            NOTE_HTML_RESP,
            NOTE_HTML_RESP,
            NOTE_HTML_RESP,
        ]

        follow_as1 = {
            'id': 'http://user.com/follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'http://user.com/',
            'object': ['http://user.com/bob', 'http://user.com/eve'],
        }

        _, code = Web.receive(Object(source_protocol='web', our_as1=follow_as1),
                              authed_as='user.com')
        self.assertEqual(204, code)

        mock_post.assert_not_called()
        self.assertEqual(0, Follower.query().count())

    def test_activity_id_blocklisted(self):
        _, code = Fake.receive_as1({
            'objectType': 'activity',
            'verb': 'delete',
            'id': 'fake:blocklisted:delete',
            'actor': 'fake:user',
            'object': 'fake:foo',
        })
        self.assertEqual(299, code)

    def test_resolve_ids_follow(self):
        self.alice.obj.our_as1 = {'x': 'y'}
        self.alice.obj.put()

        follow = {
            'id': 'fake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'fake:user',
            'object': 'fake:alice',
        }

        # no matching copy users
        obj = Object(id='fake:follow', our_as1=follow, source_protocol='fake')
        _, code = Fake.receive(obj, authed_as='fake:user')
        self.assertEqual(204, code)
        self.assert_equals(follow, obj.our_as1)

        # matching copy user
        self.alice.copies = [Target(uri='fake:alice', protocol='fake')]
        self.alice.put()

        models.get_original_user_key.cache_clear()
        models.get_original_object_key.cache_clear()
        memcache.memcache.clear()
        memcache.pickle_memcache.clear()

        obj.new = True
        Fake.fetchable = {
            'fake:alice': {},
        }

        self.assertEqual(('OK', 202), Fake.receive(obj, authed_as='fake:user'))
        self.assert_equals({
            **follow,
            'actor': 'fake:user',
            'object': 'other:alice',
        }, Object.get_by_id('fake:follow').our_as1)

    def test_resolve_ids_share(self):
        share = {
            'objectType': 'activity',
            'actor': 'fake:user',
            'verb': 'share',
            'object': 'fake:post',
        }

        # no matching copy object
        obj = Object(id='fake:share', our_as1=share, source_protocol='fake')
        _, code = Fake.receive(obj, authed_as='fake:user')
        self.assertEqual(204, code)

        self.assert_equals(share, obj.our_as1)

        # matching copy object
        self.store_object(id='other:post',
                          copies=[Target(uri='fake:post', protocol='fake')])

        models.get_original_user_key.cache_clear()
        models.get_original_object_key.cache_clear()
        memcache.memcache.clear()
        memcache.pickle_memcache.clear()
        obj.new = True

        _, code = Fake.receive(obj, authed_as='fake:user')
        self.assertEqual(204, code)

        self.assert_equals({
            'id': 'fake:share',
            'objectType': 'activity',
            'actor': 'fake:user',
            'verb': 'share',
            'object': 'other:post',
        }, obj.our_as1)

    def test_resolve_ids_reply_mentions(self):
        reply = {
            'id': 'fake:reply',
            'author': 'fake:user',
            'objectType': 'note',
            'content': 'foo',
            'inReplyTo': [
                'fake:unknown-post',
                'fake:post',
            ],
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
            }, {
                'objectType': 'mention',
                'url': 'fake:bob',
            }],
        }
        self.store_object(id='fake:post',
                          copies=[Target(uri='other:post', protocol='other')])

        # no matching copies
        _, code = Fake.receive_as1(reply)
        self.assertEqual(204, code)
        self.assert_equals(reply, Object.get_by_id('fake:reply').our_as1)

        # matching copies
        self.alice.copies=[Target(uri='fake:alice', protocol='fake')]
        self.alice.put()
        self.alice.obj = Object(id='other:alice', our_as1={'a': 'b'})
        self.alice.obj.our_as1 = {'a': 'b'}

        self.bob.copies=[Target(uri='fake:bob', protocol='fake')]
        self.bob.put()
        self.bob.obj = Object(id='other:bob', our_as1={'x': 'y'})
        self.bob.obj.our_as1 = {'a': 'b'}
        self.bob.obj.put()

        models.get_original_user_key.cache_clear()
        models.get_original_object_key.cache_clear()
        memcache.memcache.clear()
        memcache.pickle_memcache.clear()

        self.assertEqual(('OK', 202), Fake.receive_as1(reply, new=True))

        other_reply = {
            **reply,
            'tags': [{
                'objectType': 'mention',
                'url': 'other:alice',
            }, {
                'objectType': 'mention',
                'url': 'other:bob',
            }],
        }
        # TODO: this seems wrong, we shouldn't overwrite the Object to convert
        # mentions to an arbitrary non-native protocol (other), right?
        self.assertEqual(other_reply, Object.get_by_id('fake:reply').our_as1)

        other_reply_create = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'fake:user',
            'object': other_reply,
            'published': '2022-01-02T03:04:05+00:00',
        }
        self.assertEqual([('other:bob:target', other_reply_create)],
                         OtherFake.sent)

    def test_follow_and_block_bot_user_sets_enabled_protocols(self):
        # bot user
        self.make_user('fa.brid.gy', cls=Web)

        follow = {
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:user',
            'object': 'fa.brid.gy',
        }
        block = {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'efake:block',
            'actor': 'efake:user',
            'object': 'fa.brid.gy',
        }

        user = self.make_user('efake:user', cls=ExplicitFake)
        self.assertFalse(user.is_enabled(Fake))
        ExplicitFake.fetchable = {'efake:user': {
            'objectType': 'person',
            'profile': 'info',
        }}

        # fake protocol isn't enabled yet, block should be a noop
        _, code = ExplicitFake.receive_as1(block)
        self.assertEqual(200, code)
        user = user.key.get()
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], Fake.created_for)

        # follow should add to enabled_protocols
        _, code = ExplicitFake.receive_as1(follow)
        self.assertEqual(202, code)
        user = user.key.get()
        self.assertEqual({
            'objectType': 'person',
            'id': 'efake:user',
            'profile': 'info',
        }, user.obj.as1)

        self.assertEqual(['fake'], user.enabled_protocols)
        self.assertEqual(['efake:user'], Fake.created_for)
        self.assertTrue(user.is_enabled(Fake))

        dm_id = 'https://fa.brid.gy/#welcome-dm-efake:user-2022-01-02T03:04:05+00:00-create'
        follow_back_id = 'https://fa.brid.gy/#follow-back-efake:user-2022-01-02T03:04:05+00:00'

        self.assert_equals([
            # fa.brid.gy follows back
            ('efake:user:target', {
                'objectType': 'activity',
                'verb': 'follow',
                'id': 'https://fa.brid.gy/#follow-back-efake:user-2022-01-02T03:04:05+00:00',
                'actor': 'fa.brid.gy',
                'object': 'efake:user',
            }),
            # accept follow
            ('efake:user:target', {
                'objectType': 'activity',
                'verb': 'accept',
                'id': 'fa.brid.gy/followers#accept-efake:follow',
                'actor': 'fa.brid.gy',
                'object': {
                    **follow,
                    'actor': {
                        'objectType': 'person',
                        'id': 'efake:user',
                        'profile': 'info',
                    },
                },
            }),
        ], ExplicitFake.sent[1:])

        ExplicitFake.sent = ExplicitFake.sent[:1]
        self.assert_sent(Fake, user, 'welcome', 'Welcome to Bridgy Fed! Your account will soon be bridged to fake-phrase at <a class="h-card u-author mention" rel="me" href="web:fake:efake:user" title="fake:handle:efake:handle:user">fake:handle:efake:handle:user</a>. <a href="https://fed.brid.gy/docs">See the docs</a> and <a href="https://fed.brid.gy/efake/efake:handle:user">your user page</a> for more information. To disable this and delete your bridged profile, block this account.')

        # another follow should be a noop
        follow['id'] += '2'
        Fake.created_for = []
        _, code = ExplicitFake.receive_as1(follow)
        self.assertEqual(202, code)
        user = user.key.get()
        self.assertEqual(['fake'], user.enabled_protocols)
        self.assertTrue(user.is_enabled(Fake))
        self.assertEqual(['efake:user'], Fake.created_for)

        # block should remove from enabled_protocols
        Follower.get_or_create(to=user, from_=self.user)
        block['id'] += '2'
        self.assertEqual(('OK', 200), ExplicitFake.receive_as1(block))
        user = user.key.get()
        self.assertEqual([], user.enabled_protocols)
        self.assertFalse(user.is_enabled(Fake))

        # ...and delete copy actor
        id = 'efake:user#bridgy-fed-delete-user-fake-2022-01-02T03:04:05+00:00'
        delete_efake = {
            'objectType': 'activity',
            'verb': 'delete',
            'id': id,
            'actor': 'efake:user',
            'object': 'efake:user',
        }
        self.assertEqual([('fake:shared:target', delete_efake)], Fake.sent)
        self.assertIsNone(Object.get_by_id(id))

    def test_follow_bot_user_refreshes_profile(self):
        # bot user
        self.make_user('fa.brid.gy', cls=Web)

        # store profile that's opted out
        user = self.make_user('efake:user', cls=ExplicitFake, obj_as1={
            'id': 'efake:user',
            'summary': '#nobridge',
        })
        self.assertFalse(user.is_enabled(Fake))

        # updated profile isn't opted out
        ExplicitFake.fetchable = {'efake:user': {
            'id': 'efake:user',
            'summary': 'never mind',
        }}

        # follow should refresh profile
        _, code = ExplicitFake.receive_as1({
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:user',
            'object': 'fa.brid.gy',
        })
        self.assertEqual(202, code)

        user = user.key.get()
        self.assertTrue(user.is_enabled(Fake))
        self.assertEqual(['efake:user'], ExplicitFake.fetched)

    def test_follow_bot_user_copy_id_refreshes_profile(self):
        # bot user
        self.make_user('fa.brid.gy', cls=Web,
                       copies=[Target(uri='efake:bot', protocol='efake')])

        # profile that's opted out
        user = self.make_user('efake:user', cls=ExplicitFake, obj_as1={
            'id': 'efake:user',
            'summary': '#nobridge',
        })
        self.assertFalse(user.is_enabled(Fake))

        # updated profile isn't opted out
        ExplicitFake.fetchable = {'efake:user': {
            'id': 'efake:user',
            'summary': 'never mind',
        }}

        # follow should refresh profile
        _, code = ExplicitFake.receive_as1({
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:user',
            'object': 'efake:bot',
        })
        self.assertEqual(202, code)

        user = user.key.get()
        self.assertTrue(user.is_enabled(Fake))
        self.assertEqual(['efake:user'], ExplicitFake.fetched)

    def test_follow_bot_user_overrides_nobot(self):
        # bot user
        self.make_user('fa.brid.gy', cls=Web,
                       copies=[Target(uri='efake:bot', protocol='efake')])

        # profile that's opted out
        actor = {
            'id': 'efake:user',
            'summary': '#nobot',
        }
        user = self.make_user('efake:user', cls=ExplicitFake, obj_as1=actor)
        self.assertFalse(user.is_enabled(Fake))
        ExplicitFake.fetchable = {'efake:user': actor}

        # follow should override #nobot
        _, code = ExplicitFake.receive_as1({
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:user',
            'object': 'efake:bot',
        })
        self.assertEqual(202, code)

        user = user.key.get()
        self.assertIsNone(user.status)
        self.assertTrue(user.is_enabled(Fake))
        self.assertEqual(['efake:user'], ExplicitFake.fetched)

    @patch.object(ExplicitFake, 'REQUIRES_NAME', new=True)
    def test_follow_bot_user_spam_filter_doesnt_enable(self):
        self.make_user('fa.brid.gy', cls=Web,
                       copies=[Target(uri='efake:bot', protocol='efake')])

        user = self.make_user('efake:user', cls=ExplicitFake)
        ExplicitFake.fetchable = {'efake:user': {
            'objectType': 'person',
            'id': 'efake:user',
        }}

        follow_as1 = {
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:user',
            'object': 'efake:bot',
        }
        _, code = ExplicitFake.receive_as1(follow_as1)
        self.assertEqual(299, code)

        user = user.key.get()
        self.assertEqual('requires-name', user.status)
        self.assertFalse(user.is_enabled(Fake))
        self.assertEqual(['efake:user'], ExplicitFake.fetched)

        self.assertEqual(2, len(ExplicitFake.sent))
        self.assert_sent(
            Fake, user, 'requires-name',
            "Hi! Your account isn't eligible for bridging yet because your account's name and username are the same.",
            strict=False)
        self.assertEqual(('efake:user:target', {
            'objectType': 'activity',
            'verb': 'reject',
            'id': 'fa.brid.gy/followers#reject-efake:follow',
            'actor': 'fa.brid.gy',
            'object': {
                **follow_as1,
                'actor': {'objectType': 'person', 'id': 'efake:user'},
                'object': 'fa.brid.gy',
            },
        }), ExplicitFake.sent[1])


    @patch.object(Fake, 'owns_handle', return_value=False)
    @patch.object(ExplicitFake, 'owns_handle', return_value=True)
    def test_follow_bot_user_unsupported_handle(self, _, __):
        self.make_user('fa.brid.gy', cls=Web,
                       copies=[Target(uri='efake:bot', protocol='efake')])

        user = self.make_user('efake:user-nope', cls=ExplicitFake)
        ExplicitFake.fetchable = {'efake:user-nope': {'id': 'efake:user-nope'}}

        follow_as1 = {
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:user-nope',
            'object': 'efake:bot',
        }
        _, code = ExplicitFake.receive_as1(follow_as1)
        self.assertEqual(299, code)

        user = user.key.get()
        self.assertFalse(user.is_enabled(Fake))

        self.assertEqual(2, len(ExplicitFake.sent))
        self.assert_sent(
            Fake, user, 'unsupported-handle-fa',
            "Hi! Your account isn't eligible for bridging yet because your handle efake:handle:user-nope translated to fake-phrase is fake:handle:efake:handle:user-nope, which isn't supported there.",
            strict=False)
        self.assertEqual(('efake:user-nope:target', {
            'objectType': 'activity',
            'verb': 'reject',
            'id': 'fa.brid.gy/followers#reject-efake:follow',
            'actor': 'fa.brid.gy',
            'object': {
                **follow_as1,
                'actor': {'id': 'efake:user-nope'},
                'object': 'fa.brid.gy',
            },
        }), ExplicitFake.sent[1])

    def test_block_then_follow_bot_user_recreates_copy(self):
        # bot user
        self.make_user('fa.brid.gy', cls=Web)

        follow = {
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'efake:follow',
            'actor': 'efake:user',
            'object': 'fa.brid.gy',
        }
        block = {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'efake:block',
            'actor': 'efake:user',
            'object': 'fa.brid.gy',
        }

        copy = Target(uri='fake:user', protocol='fake')
        user = self.make_user('efake:user', cls=ExplicitFake,
                              enabled_protocols=['fake'], copies=[copy])
        self.assertTrue(user.is_enabled(Fake))
        self.assertEqual([copy], user.copies)

        # block disables fake
        self.assertEqual(('OK', 200), ExplicitFake.receive_as1(block))
        user = user.key.get()
        self.assertFalse(user.is_enabled(Fake))
        self.assertEqual([copy], user.copies)

        # follow enables fake
        ExplicitFake.fetchable = {'efake:user': {'profile': 'info'}}
        _, code = ExplicitFake.receive_as1(follow)
        self.assertEqual(202, code)
        user = user.key.get()
        self.assertEqual(['fake'], user.enabled_protocols)
        self.assertEqual([copy], user.copies)
        self.assertEqual(['efake:user'], Fake.created_for)

    def test_too_old(self):
        Follower.get_or_create(to=self.user, from_=self.alice)

        _, code = Fake.receive_as1({
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'published': '2021-12-14T03:04:05+00:00',  # NOW - 2w
        })
        self.assertEqual(204, code)
        self.assertIsNone(Object.get_by_id('fake:post'))

        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)

    @patch('protocol.CREATE_MAX_AGE_EXEMPT_DOMAINS', ['foo.bar'])
    def test_create_max_age_exempt_domains(self):
        user = self.make_user('https://x.foo.bar/users/baz', cls=ActivityPub)
        Follower.get_or_create(to=user, from_=self.alice)

        create = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://x.foo.bar/note/1#create',
            'actor': 'https://x.foo.bar/users/baz',
            'object': {
                'objectType': 'note',
                'id': 'https://x.foo.bar/note/1',
                'author': 'https://x.foo.bar/users/baz',
                'published': '2021-12-07T03:04:05+00:00',  # NOW - 3w
                'content': 'hi',
            },
        }
        obj = Object(source_protocol='activitypub', our_as1=create)
        _, code = ActivityPub.receive(obj, authed_as='https://x.foo.bar/users/baz')
        self.assertEqual(202, code)
        self.assertEqual([('other:alice:target', create)], OtherFake.sent)

    def test_too_old_published_without_timezone(self):
        Follower.get_or_create(to=self.user, from_=self.alice)

        _, code = Fake.receive_as1({
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'published': '2021-12-14T03:04:05',  # NOW - 2w
        })
        self.assertEqual(204, code)
        self.assertIsNone(Object.get_by_id('fake:post'))

        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)

    def test_receive_activity_lease(self):
        Follower.get_or_create(to=self.user, from_=self.alice)

        post_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:post',
            'actor': 'fake:user',
            'object': {
                'id': 'fake:note',
                'objectType': 'note',
                'author': 'fake:user',
                'content': 'foo',
            },
        }

        orig_send = OtherFake.send
        at_send = Condition()
        continue_send = Condition()
        def send(*args, **kwargs):
            with at_send:
                at_send.notify()
            with continue_send:
                continue_send.wait(10)  # timeout in seconds
            return orig_send(*args, **kwargs)

        def receive():
            with app.test_request_context('/'), \
                 ndb_client.context(**common.NDB_CONTEXT_KWARGS):
                try:
                    Fake.receive_as1(post_as1)
                except NoContent:  # raised by the second thread
                    pass

        first = Thread(target=receive)
        second = Thread(target=receive)

        memcache_key = protocol.activity_id_memcache_key('fake:post')
        with patch.object(OtherFake, 'send', side_effect=send):
            first.start()
            second.start()
            with at_send:
                at_send.wait(10)  # timeout in seconds
            self.assertEqual(b'leased', memcache.memcache.get(memcache_key))
            with continue_send:
                continue_send.notify(1)
            first.join()
            second.join()

        # only one receive call should try to send
        self.assertEqual([('other:alice:target', post_as1)], OtherFake.sent)

        lease_key = protocol.activity_id_memcache_key('fake:post')
        self.assertEqual(b'done', memcache.memcache.get(memcache_key))

    @patch('protocol.LIMITED_DOMAINS', ['lim.it'])
    @patch.object(util.session, 'get')
    def test_limited_domain_update_profile_without_follow(self, mock_get):
        actor = {
            **ACTOR,
            'id': 'https://lim.it/alice',
        }
        mock_get.side_effect = [
            self.as2_resp(actor),
        ]

        _, code = ActivityPub.receive(Object(source_protocol='activitypub', our_as1={
            'id': 'https://lim.it/alice#update',
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'https://lim.it/alice',
            'object': actor,
        }), authed_as='https://lim.it/alice')
        self.assertEqual(204, code)

        self.assert_object('https://lim.it/alice',
                           source_protocol='activitypub',
                           our_as1=actor,
                           users=[ActivityPub(id='https://lim.it/alice').key],
                           deleted=False,
                           )

    @patch('protocol.LIMITED_DOMAINS', ['lim.it'])
    @patch.object(ATProto, 'send')
    @patch.object(util.session, 'get')
    def test_limited_domain_create_without_follow_no_atproto(
            self, mock_get, mock_send):
        actor = 'https://lim.it/alice'
        user = self.make_user(id=actor, cls=ActivityPub, enabled_protocols=['atproto'])

        # follow by bot user shouldn't count
        Follower.get_or_create(to=user, from_=Web(id='https://bsky.brid.gy/'))

        _, code = ActivityPub.receive(Object(source_protocol='activitypub', as2={
            **NOTE,
            'id': 'https://lim.it/note',
            'actor': actor,
        }), authed_as=actor)
        self.assertEqual(204, code)

        mock_send.assert_not_called()

    def test_receive_task_handler_obj_id(self):
        note = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:other',
        }
        self.store_object(id='fake:post', our_as1=note, source_protocol='fake')

        create = {
            'id': 'fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'objectType': 'activity',
            'verb': 'post',
            'object': note,
            'actor': 'fake:other',
        }
        self.store_object(id='fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
                          source_protocol='fake', our_as1=create)

        resp = self.post('/queue/receive', data={
            'obj_id': 'fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'authed_as': 'fake:other',
        }, headers={'X-AppEngine-TaskRetryCount': '0'})
        self.assertEqual(204, resp.status_code)
        obj = Object.get_by_id('fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00')

    def test_receive_task_handler_properties(self):
        note = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:other',
            'content': 'foo',
        }
        create = {
            'id': 'fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'objectType': 'activity',
            'verb': 'post',
            'object': note,
            'actor': 'fake:other',
        }

        resp = self.post('/queue/receive', data={
            'our_as1': json_dumps(note),
            'source_protocol': 'fake',
            'authed_as': 'fake:other',
        }, headers={'X-AppEngine-TaskRetryCount': '0'})
        self.assertEqual(204, resp.status_code)

        obj = Object.get_by_id('fake:post')
        self.assertEqual(note, obj.our_as1)
        self.assertIsNone(Object.get_by_id('fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00'))

    def test_receive_task_handler_changed(self):
        # https://github.com/snarfed/bridgy-fed/issues/2686
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'first',
        }
        self.store_object(id='fake:post', our_as1=post_as1, source_protocol='fake',
                          copies=[Target(uri='other:post', protocol='other')])
        memcache.memcache.set(protocol.activity_id_memcache_key('fake:post'), 'done')

        post_as1['content'] = 'second'
        resp = self.post('/queue/receive', data={
            'our_as1': json_dumps(post_as1),
            'source_protocol': 'fake',
            'authed_as': 'fake:user',
            'changed': 'True',
        })
        self.assertEqual(202, resp.status_code)

        update = {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'fake:post#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'fake:user',
            'object': {
                **post_as1,
                'updated': '2022-01-02T03:04:05+00:00',
            },
        }
        self.assert_equals([
            ('other:alice:target', update),
            ('other:bob:target', update),
        ], OtherFake.sent)

    def test_receive_task_handler_not_new(self):
        self.make_followers()

        post_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        resp = self.post('/queue/receive', data={
            'our_as1': json_dumps(post_as1),
            'source_protocol': 'fake',
            'authed_as': 'fake:user',
            'new': 'False',
        })
        self.assertEqual(204, resp.status_code)
        self.assertEqual([], OtherFake.sent)

    @patch.object(Fake, 'receive', side_effect=requests.ConnectionError('foo'))
    def test_receive_task_handler_connection_error(self, _):
        orig_count = Object.query().count()
        got = self.post('/queue/receive', data={
            'our_as1': json_dumps({'id': 'fake:post'}),
            'source_protocol': 'fake',
        })
        self.assertEqual(304, got.status_code)
        self.assertEqual(orig_count, Object.query().count())

    def test_receive_task_handler_authed_as(self):
        note = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }

        got = self.post('/queue/receive', data={
            'our_as1': json_dumps(note),
            'source_protocol': 'fake',
            'authed_as': 'fake:user',
        })
        self.assertEqual(204, got.status_code)
        self.assertEqual(note, Object.get_by_id('fake:post').our_as1)

    def test_receive_task_handler_authed_as_domain_vs_homepage(self):
        user = self.make_user('user.com', cls=Web, obj_id='https://user.com/')
        note = {
            'id': 'https://user.com/c',
            'objectType': 'note',
            'author': 'https://user.com/',
            'content': 'foo',
        }

        got = self.post('/queue/receive', data={
            'our_as1': json_dumps(note),
            'source_protocol': 'web',
            'authed_as': 'user.com',
        })
        self.assertEqual(204, got.status_code)
        self.assertEqual({
            **note,
            'author': 'user.com',
        }, Object.get_by_id('https://user.com/c').our_as1)

    @patch.object(util.session, 'get', side_effect=web_user_gets('foo.com') + [ACTOR_HTML_RESP])
    def test_receive_task_handler_authed_as_www_subdomain(self, _):
        note = {
            'id': 'http://www.foo.com/post',
            'objectType': 'note',
            'author': 'http://www.foo.com/bar',
            'content': 'foo',
        }

        got = self.post('/queue/receive', data={
            'our_as1': json_dumps(note),
            'source_protocol': 'web',
            'authed_as': 'foo.com',
        })
        self.assertEqual(204, got.status_code)
        self.assertEqual(note, Object.get_by_id('http://www.foo.com/post').our_as1)

    @patch.object(util.session, 'get', return_value=requests_response('<html></html>'))
    def test_receive_task_handler_authed_as_mixed_subdomains(self, _):
        user = self.make_user('user.com', cls=Web, obj_id='https://user.com/')
        note = {
            'objectType': 'note',
            'id': 'http://user.com/post',
            'author': 'http://m.user.com/',
            'content': 'foo',
        }

        got = self.post('/queue/receive', data={
            'our_as1': json_dumps(note),
            'source_protocol': 'web',
            'authed_as': 'www.user.com',
        })
        self.assertEqual(204, got.status_code)
        self.assertEqual(note, Object.get_by_id('http://user.com/post').our_as1)

    @patch.object(util.session, 'get', return_value=requests_response('<html></html>'))
    def test_receive_task_handler_authed_as_wrong_domain(self, _):
        note = {
            'id': 'http://bar.com/post',
            'objectType': 'note',
            'author': 'http://bar.com/',
            'content': 'foo',
        }

        got = self.post('/queue/receive', data={
            'our_as1': json_dumps(note),
            'source_protocol': 'web',
            'authed_as': 'foo.com',
        })
        self.assertEqual(299, got.status_code)
        self.assertIsNone(Object.get_by_id('https://bar.com/post'))

    def test_receive_task_handler_not_authed_as(self):
        note = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:other',
            'content': 'foo',
        }

        got = self.post('/queue/receive', data={
            'our_as1': json_dumps(note),
            'source_protocol': 'fake',
            'authed_as': 'fake:eve',
        })
        self.assertEqual(299, got.status_code)
        self.assertIsNone(Object.get_by_id('fake:post'))

    def test_like_not_authed_as_actor(self):
        Fake.fetchable['fake:post'] = {
            'objectType': 'note',
            'author': 'other:bob',
        }

        _, code = Fake.receive_as1({
            'id': 'fake:like',
            'objectType': 'activity',
            'verb': 'like',
            'actor': 'fake:user',
            'object': 'fake:post',
        }, authed_as='fake:other')
        self.assertEqual(299, code)

        self.assertIsNone(Object.get_by_id('fake:like'))

    def test_user_opted_out(self):
        self.make_followers()
        self.user.obj.our_as1 = {'summary': '#nobridge'}
        self.user.obj.put()

        _, code = Fake.receive_as1({
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
        })
        self.assertEqual(204, code)
        self.assertEqual([], Fake.sent)

    def test_receive_filters(self):
        self.make_followers()
        Object(id='internal:content-blocklist', raw=['badword']).put()
        filters.CONTENT_BLOCKLIST.loaded_at = None

        _, code = Fake.receive_as1({
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'this has badword in it',
        })
        self.assertEqual(299, code)
        self.assertEqual([], OtherFake.sent)

    def test_no_receive_filters(self):
        Follower.get_or_create(to=self.alice, from_=self.user)
        self.make_followers()
        memcache.memcache.set('content-blocklist', 'badword')

        # OtherFake has no RECEIVE_FILTERS, so the same content is not filtered
        note = {
            'id': 'other:post',
            'objectType': 'note',
            'author': 'other:alice',
            'content': 'this has badword in it',
        }
        _, code = OtherFake.receive_as1(note)

        self.assertEqual(202, code)
        self.assertEqual([('fake:shared:target', {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'other:post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'other:alice',
            'object': note,
            'published': '2022-01-02T03:04:05+00:00',
        })], Fake.sent)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_from_protocol_unsupported_types(self, mock_create_task):
        common.RUN_TASKS_INLINE = False
        self.make_followers()

        event = {
            'id': 'fake:event',
            'objectType': 'event',
            'author': 'fake:user',
        }
        post_event = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:post-event',
            'object': event,
        }
        add = {
            'objectType': 'activity',
            'verb': 'add',
            'id': 'fake:add',
            'actor': 'fake:user',
            'object': 'fake:thing',
        }

        for activity in event, post_event, add:
            with self.subTest(activity=activity):
                _, status = Fake.receive_as1(activity)
                self.assertEqual(204, status)
                self.assertEqual([], Fake.sent)
                mock_create_task.assert_not_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_create_post_send_tasks(self, mock_create_task):
        common.RUN_TASKS_INLINE = False
        self.make_followers()

        note_as1 = {
            'id': 'fake:post',
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(note_as1))

        id = 'fake:post#bridgy-fed-create-2022-01-02T03:04:05+00:00'
        create_as1 = {
            'id': id,
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': note_as1,
            'published': '2022-01-02T03:04:05+00:00',
        }
        self.assertEqual(2, mock_create_task.call_count)
        self.assert_task(mock_create_task, 'send', source_protocol='fake',
                         protocol='other', id=id, first='True',
                         our_as1=create_as1, url='other:alice:target',
                         user=self.user.key.urlsafe())
        self.assert_task(mock_create_task, 'send', source_protocol='fake',
                         protocol='other', id=id, first='False',
                         our_as1=create_as1, url='other:bob:target',
                         user=self.user.key.urlsafe())

        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], Fake.sent)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_reply_send_tasks_orig_obj(self, mock_create_task):
        common.RUN_TASKS_INLINE = False
        eve = self.make_user('other:eve', cls=OtherFake, obj_id='other:eve')

        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'other:post',
            'author': 'fake:user',
            'content': 'foo',
        }
        OtherFake.fetchable['other:post'] = {
            'objectType': 'note',
            'id': 'other:post',
            'author': 'other:eve',
        }
        self.assertEqual(('OK', 202), Fake.receive_as1(reply_as1))

        self.assert_object('fake:reply',
                           our_as1=reply_as1,
                           type='note',
                           users=[self.user.key],
                           notify=[eve.key],
                           deleted=False,
                           )

        create_as1 = {
            'id': 'fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': reply_as1,
            'published': '2022-01-02T03:04:05+00:00',
        }
        self.assert_task(mock_create_task, 'send', source_protocol='fake',
                         protocol='other', orig_obj_id='other:post', first='True',
                         id='fake:reply#bridgy-fed-create-2022-01-02T03:04:05+00:00', our_as1=create_as1,
                         url='other:post:target', user=self.user.key.urlsafe())

        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], Fake.sent)

    def test_send_task_handler_obj_id(self):
        self.make_followers()

        note = self.store_object(id='fake:note', our_as1={
            'id': 'fake:post',
            'objectType': 'note',
            'content': 'foo',
        })
        target = Target(uri='fake:shared:target', protocol='fake')
        create = self.store_object(id='fake:create', our_as1={
            'id': 'fake:create',
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': note.as1,
        })
        resp = self.post('/queue/send', data={
            'protocol': 'fake',
            'obj_id': 'fake:create',
            'orig_obj_id': 'fake:note',
            'url': 'fake:shared:target',
            'user': self.user.key.urlsafe(),
        }, headers={'X-AppEngine-TaskRetryCount': '0'})
        self.assertEqual(200, resp.status_code)

    def test_send_task_missing_url(self):
        obj = self.store_object(id='fake:post')
        resp = self.post('/queue/send', data={
            'protocol': 'fake',
            'obj': obj.key.urlsafe(),
            'url': None,
            'user': self.user.key.urlsafe(),
        })
        self.assertEqual(204, resp.status_code)

    @patch.object(Fake, 'send', return_value=False)
    def test_send_returns_false_task_returns_204(self, mock_send):
        target = Target(protocol='fake', uri='fake:target')
        obj = self.store_object(id='fake:post', our_as1={
            'objectType': 'note',
        })
        resp = self.post('/queue/send', data={
            'protocol': 'fake',
            'obj_id': 'fake:post',
            'url': 'fake:target',
        })
        self.assertEqual(204, resp.status_code)

    def test_send_unsupported_types(self):
        target = Target(protocol='fake', uri='fake:target')

        event = {
            'id': 'fake:event',
            'objectType': 'event',
            'author': 'fake:user',
        }
        post_event = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:post-event',
            'object': event,
        }
        add = {
            'objectType': 'activity',
            'verb': 'add',
            'id': 'fake:add',
            'actor': 'fake:user',
            'object': 'fake:thing',
        }

        for activity in event, post_event, add:
            with self.subTest(activity=activity):
                self.store_object(id=activity['id'], our_as1=activity)
                resp = self.post('/queue/send', data={
                    'protocol': 'fake',
                    'obj_id': activity['id'],
                    'url': 'fake:target',
                })
                self.assertEqual(204, resp.status_code)
                self.assertEqual([], Fake.sent)

    @patch.object(Fake, 'send', return_value=True)
    def test_send_task_follow_user_use_instead(self, mock_send):
        self.bob.use_instead = self.alice.key
        self.bob.put()

        self.store_object(id='fake:note', our_as1={
            'id': 'fake:note',
            'objectType': 'note',
            'content': 'foo',
        })
        resp = self.post('/queue/send', data={
            'protocol': 'fake',
            'obj_id': 'fake:note',
            'url': 'fake:target',
            'user': self.bob.key.urlsafe(),
        })
        self.assertEqual(200, resp.status_code)

        _, kwargs = mock_send.call_args
        self.assertEqual('other:alice', kwargs['from_user'].key.id())

    @patch.object(Fake, 'send', return_value=True)
    def test_send_task_delete_actor_opted_out_user(self, mock_send):
        self.user.manual_opt_out = True
        self.user.put()

        self.store_object(id='fake:delete', our_as1={
            'id': 'fake:delete',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:user',
        })
        resp = self.post('/queue/send', data={
            'protocol': 'fake',
            'obj_id': 'fake:delete',
            'url': 'fake:target',
            'user': self.user.key.urlsafe(),
        })
        self.assertEqual(200, resp.status_code)

        _, kwargs = mock_send.call_args
        self.assertEqual('fake:user', kwargs['from_user'].key.id())

    @patch.object(Fake, 'send', return_value=True)
    def test_send_task_delete_non_actor_opted_out_user(self, mock_send):
        self.user.manual_opt_out = True
        self.user.put()

        self.store_object(id='fake:delete', our_as1={
            'id': 'fake:delete',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        resp = self.post('/queue/send', data={
            'protocol': 'fake',
            'obj_id': 'fake:delete',
            'url': 'fake:target',
            'user': self.user.key.urlsafe(),
        })
        self.assertEqual(200, resp.status_code)

        _, kwargs = mock_send.call_args
        self.assertIsNone(kwargs['from_user'])

    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(Fake, 'send', side_effect=MemcacheUnexpectedCloseError())
    def test_send_task_memcache_exception_reenqueues_with_delay(
            self, mock_send, mock_create_task):
        common.RUN_TASKS_INLINE = False

        self.store_object(id='fake:note', our_as1={
            'id': 'fake:note',
            'objectType': 'note',
            'content': 'foo',
        })

        params = {
            'protocol': 'fake',
            'obj_id': 'fake:note',
            'url': 'fake:target',
            'user': self.user.key.urlsafe(),
        }
        resp = self.post('/queue/send', data=params)
        self.assertEqual(204, resp.status_code)

        expected_eta = NOW_SECONDS + protocol.MEMCACHE_DOWN_TASK_DELAY.total_seconds()
        self.assert_task(mock_create_task, 'send', eta_seconds=expected_eta, **params)

    # These exercise protocol.user_enabled_task. Since tests run tasks inline
    # (common.RUN_TASKS_INLINE), they only implicitly cover the task's creation
    # (in User.enable_protocol) and consumption (the /queue/user-enabled route).
    def test_enable_protocol_dms_dormant_followers(self):
        self.make_user(id='efake.brid.gy', cls=Web)
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})
        bob = self.make_user(id='other:bob', cls=OtherFake, obj_as1={'x': 'y'})
        follower = Follower.get_or_create(from_=alice, to=bob, status='dormant',
                                          reason='requested')

        bob.enable_protocol(ExplicitFake)

        self.assert_sent(OtherFake, alice, '?', '<p>Hi! <a class="h-card u-author mention" rel="me" href="web:efake:other:bob" title="other:handle:bob &middot; efake:handle:other:handle:bob"><span style="unicode-bidi: isolate">other:handle:bob</span> &middot; efake:handle:other:handle:bob</a>, who you asked to bridge, has bridged their account into efake-phrase. You can follow them now if you want.')
        self.assertEqual('inactive', follower.key.get().status)

    def test_enable_protocol_dms_dormant_followers_bounce(self):
        self.make_user(id='efake.brid.gy', cls=Web)
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})
        bob = self.make_user(id='other:bob', cls=OtherFake, obj_as1={'x': 'y'})
        follower = Follower.get_or_create(from_=alice, to=bob, status='dormant',
                                          reason='bounce')

        bob.enable_protocol(ExplicitFake)
        self.assert_sent(OtherFake, alice, '?', '<p>Hi! <a class="h-card u-author mention" rel="me" href="web:efake:other:bob" title="other:handle:bob &middot; efake:handle:other:handle:bob"><span style="unicode-bidi: isolate">other:handle:bob</span> &middot; efake:handle:other:handle:bob</a>, who you originally followed before you Bounced, has bridged their account into efake-phrase. You can follow them now if you want.')
        self.assertEqual('inactive', follower.key.get().status)

    def test_enable_protocol_skips_dormant_followers_on_other_protocol(self):
        self.make_user(id='efake.brid.gy', cls=Web)
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})
        bob = self.make_user(id='other:bob', cls=OtherFake, obj_as1={'x': 'y'})
        follower = Follower.get_or_create(from_=alice, to=bob, status='dormant',
                                          reason='requested')

        # bob enables fake, but alice is on efake, so she still can't follow him
        bob.enable_protocol(Fake)

        self.assertEqual([], ExplicitFake.sent)
        self.assertEqual('dormant', follower.key.get().status)

    @patch.object(ATProto, 'migrate_out_blobs')
    def test_migrate_out_task_atproto(self, mock_migrate_out_blobs):
        user = self.make_user(id='fake:user', cls=Fake,
                              copies=[Target(uri='did:plc:user', protocol='atproto')])
        from oauth_dropins.bluesky import BlueskyAuth
        auth = BlueskyAuth(id='did:plc:user', pds_url='https://new.pds.com/',
                           user_json='{}', session={'accessJwt': 'tok'}).put().get()

        resp = self.post('/queue/migrate-out', data={
            'protocol': 'atproto',
            'user': user.key.urlsafe(),
            'auth': auth.key.urlsafe(),
        })
        self.assertEqual(200, resp.status_code)
        mock_migrate_out_blobs.assert_called_once_with(user, auth)

    def test_migrate_out_task_activitypub_noop(self):
        user = self.make_user(id='fake:user', cls=Fake)

        resp = self.post('/queue/migrate-out', data={
            'protocol': 'activitypub',
            'user': user.key.urlsafe(),
        })
        self.assertEqual(200, resp.status_code)

