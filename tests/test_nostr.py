"""Unit tests for nostr.py."""
import copy
from unittest import skip
from unittest.mock import patch

from google.cloud import ndb
import granary.nostr
from granary.nostr import (
    KIND_ARTICLE,
    KIND_AUTH,
    KIND_CONTACTS,
    KIND_DELETE,
    KIND_NOTE,
    KIND_PROFILE,
    KIND_REACTION,
    KIND_RELAYS,
    KIND_REPOST,
    id_and_sign,
)
from webutil.flask_util import NoContent
from webutil.testutil import requests_response
from webutil import util
from webutil.util import json_dumps, json_loads
import requests
from secp256k1 import PrivateKey, PublicKey
from websockets.exceptions import ConnectionClosedOK, WebSocketException

from activitypub import ActivityPub
from atproto import ATProto
import common
from flask_app import app
import ids
import models
from models import Follower, Object, Target
import nostr
from nostr import Nostr
from protocol import Protocol
from web import Web

from granary.tests.test_nostr import (
    FakeConnection,
    ID,
    NEVENT,
    NOTE_AS1,
    NOTE_NOSTR,
    NOW_TS,
    NPUB,
    NPUB_URI,
    NPUB_URI_2,
    NPUB_URI_3,
    NSEC_URI,
    NSEC_URI_2,
    PRIVKEY,
    PRIVKEY_2,
    PUBKEY,
    PUBKEY_2,
    PUBKEY_3,
    PUBKEY_URI,
    PUBKEY_URI_2,
    PUBKEY_URI_3,
)
from .testutil import ExplicitFake, Fake, TestCase
from .test_atproto import DID_DOC

ID_URI = 'nostr:' + ID


class NostrTest(TestCase):

    def setUp(self):
        super().setUp()
        common.RUN_TASKS_INLINE = False

        self.key = PrivateKey(bytes.fromhex(PRIVKEY))
        self.user = self.make_user(
            'fake:user', cls=Fake, nostr_key_bytes=self.key.private_key,
            enabled_protocols=['nostr'],
            copies=[Target(uri=PUBKEY_URI, protocol='nostr')])

    def make_profile(self, pubkey=PUBKEY, privkey=NSEC_URI, nip05='alice@foo.com'):
        """
        Returns:
          dict: JSON profile event
        """
        return id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': pubkey,
            'content': json_dumps({
                'name': 'Alice',
                'picture': 'http://alice/pic',
                'nip05': nip05,
            }),
        }, privkey=privkey)

    def test_pre_put_hook(self):
        Nostr(id=ID_URI).put()

        with self.assertRaises(AssertionError):
            Nostr(id='foo').put()

        with self.assertRaises(AssertionError):
            Nostr(id=ID_URI, keypairs=[models.KeyPair(
                protocol='nostr', algorithm='secp256k1',
                public_key_bytes=b'x' * 32, private_key_bytes=b'x' * 32)]).put()

    def test_hex_pubkey(self):
        self.assertEqual(PUBKEY, Nostr(id=PUBKEY_URI).hex_pubkey())

    def test_npub(self):
        self.assertEqual(NPUB, Nostr(id=PUBKEY_URI).npub())

    def test_id_uri(self):
        self.assertEqual(NPUB_URI, Nostr(id=PUBKEY_URI).id_uri())

    def test_web_url(self):
        self.assertIsNone(Nostr().web_url())

        user = Nostr(id=PUBKEY_URI, obj_key=Object(id=ID_URI).key)
        self.assertEqual(f'https://njump.me/{NPUB}', user.web_url())

    def test_is_profile(self):
        user = Nostr(id=PUBKEY_URI)

        self.assertFalse(user.is_profile(Object(id='x')))
        self.assertFalse(user.is_profile(Object(id=PUBKEY_URI_2)))

        self.assertTrue(user.is_profile(Object(id=PUBKEY_URI)))

        user.obj_key = Object(id=ID_URI).key
        self.assertTrue(user.is_profile(Object(id=ID_URI)))

        self.assertTrue(user.is_profile(Object(id='unused', nostr={
            'pubkey': user.hex_pubkey(),
            'kind': KIND_PROFILE,
        })))

    def test_nip_05(self):
        self.assertIsNone(Nostr().nip_05())

        for expected, event in (
                (None, {'kind': KIND_PROFILE}),
                (None, {'kind': KIND_PROFILE, 'content': '{"name":"Alice"}'}),
                ('foo', {'kind': KIND_PROFILE, 'content': '{"nip05":"foo"}'}),
                ('_@foo', {'kind': KIND_PROFILE, 'content': '{"nip05":"_@foo"}'}),
                ('a@foo', {'kind': KIND_PROFILE, 'content': '{"nip05":"a@foo"}'}),
        ):
            with self.subTest(event=event):
                obj = Object(id='x', nostr={**event, 'pubkey': PUBKEY})
                self.assertEqual(expected, Nostr(obj_key=obj.put()).nip_05())

        user = Nostr(obj=Object(id='unused', our_as1={'username': 'a@foo'}))
        self.assertEqual('a@foo', user.nip_05())

        user.obj.our_as1['username'] = 'foo'
        self.assertEqual('_@foo', user.nip_05())

    def test_handle(self):
        self.assertIsNone(Nostr().handle)

        for expected, event in (
                (None, {'kind': KIND_PROFILE}),
                (None, {'kind': KIND_PROFILE, 'content': '{"name":"Alice"}'}),
                ('foo', {'kind': KIND_PROFILE, 'content': '{"nip05":"foo"}'}),
                ('foo', {'kind': KIND_PROFILE, 'content': '{"nip05":"_@foo"}'}),
        ):
            with self.subTest(event=event):
                obj = Object(id='x', nostr={**event, 'pubkey': PUBKEY})
                user = Nostr(obj_key=obj.put())
                self.assertEqual(expected, user.handle)
                if expected is None:
                    user.key = ndb.Key(Nostr, PUBKEY_URI)
                    self.assertEqual(NPUB, user.handle)

    def test_verified_domain(self):
        self.assertIsNone(Nostr().verified_domain)
        self.assertIsNone(Nostr(valid_nip05='x@y.z').verified_domain)
        self.assertEqual('y.z', Nostr(valid_nip05='_@y.z').verified_domain)

    def test_bridged_web_url_for(self):
        self.assertIsNone(Nostr.bridged_web_url_for(Nostr()))
        self.assertIsNone(Nostr.bridged_web_url_for(Fake()))

        user = Fake(id='fake:user')
        self.assertIsNone(Nostr.bridged_web_url_for(Fake()))

        user.copies=[Target(uri=PUBKEY_URI, protocol='nostr')]
        self.assertEqual(f'https://njump.me/{NPUB}', Nostr.bridged_web_url_for(user))

    def test_owns_id(self):
        self.assertTrue(Nostr.owns_id(PUBKEY_URI))
        self.assertTrue(Nostr.owns_id(NPUB_URI))

        self.assertIsNone(Nostr.owns_id(PUBKEY))
        self.assertIsNone(Nostr.owns_id(NPUB))

        for id in (f'https://njump.me/{NPUB}', f'https://primal.net/p/{NPUB}',
                   f'https://coracle.social/notes/{NEVENT}',
                   f'https://primal.net/p/{NPUB}?foo=bar',
                   'https://njump.me/alice@foo.com', 'https://njump.me/foo.com',
                   'https://njump.me/alice@foo.com#bar'):
            with self.subTest(id=id):
                self.assertTrue(Nostr.owns_id(id))

        for id in ('abc', 'did:abc', 'foo.com', 'https://foo.com/',
                   'https://foo.com/bar', 'at://did:abc/x.y.z/123'):
            with self.subTest(id=id):
                self.assertEqual(False, Nostr.owns_id(id))

    def test_id_type(self):
        for id in (NPUB, NPUB_URI, f'https://primal.net/p/{NPUB}',
                   f'https://primal.net/p/{NPUB}?foo=bar',
                   'https://njump.me/alice@foo.com', 'https://njump.me/foo.com',
                   'https://njump.me/alice@foo.com#bar'):
            with self.subTest(id=id):
                self.assertEqual(ids.IdType.USER, Nostr.id_type(id))

        for id in (NEVENT, 'nostr:' + NEVENT, f'https://njump.me/{NEVENT}'):
            with self.subTest(id=id):
                self.assertEqual(ids.IdType.OBJECT, Nostr.id_type(id))

        # hex ids are used for both pubkeys and event ids, so they're unclear
        for id in ('', 'abc', 'did:abc', 'foo.com', PUBKEY, PUBKEY_URI, ID,
                   ID_URI, NSEC_URI):
            with self.subTest(id=id):
                self.assertIsNone(Nostr.id_type(id))

    def test_owns_handle(self):
        for handle in ('user@domain', 'user@domain.com', 'user.com@domain.com',
                       'user@domain', 'user@sub.do.main', '_@domain'):
            with self.subTest(handle=handle):
                self.assertTrue(Nostr.owns_handle(handle))

        for handle in 'domain.com', 'foo.domain.com':
            with self.subTest(handle=handle):
                self.assertIsNone(Nostr.owns_handle(handle))

        for handle in ('domain', '@user', '@user.com', 'http://user.com',
                       '@user@web.brid.gy', '@user@domain', '@user@sub.dom.ain', '_@'):
            with self.subTest(handle=handle):
                self.assertEqual(False, Nostr.owns_handle(handle))

    @patch.object(util.session, 'get')
    def test_handle_to_id(self, mock_get):
        nip05_resp = requests_response({
            'names': {'alice': PUBKEY},
            'relays': {PUBKEY: [Nostr.DEFAULT_TARGET]},
        })
        mock_get.side_effect = [
            nip05_resp,
            nip05_resp,
            requests.ConnectionError('foo')
        ]

        self.assertEqual(PUBKEY_URI, Nostr.handle_to_id('alice@foo.com'))
        self.assertIsNone(Nostr.handle_to_id('unknown@foo.com'))
        self.assertIsNone(Nostr.handle_to_id('unknown@unknown.com'))

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'names': {'alice': PUBKEY}}),
        requests_response({'names': {'alice': PUBKEY}}),
        requests.ConnectionError('foo'),
    ])
    def test_resolve_user_id(self, _):
        for id in (PUBKEY_URI, NPUB, f'https://primal.net/p/{NPUB}',
                   f'https://primal.net/p/{NPUB}?foo=bar',
                   'https://njump.me/alice@foo.com',
                   'https://njump.me/alice@foo.com?foo=bar'):
            with self.subTest(id=id):
                self.assertEqual(PUBKEY_URI, Nostr.resolve_user_id(id))

        # couldn't resolve
        self.assertIsNone(Nostr.resolve_user_id('https://njump.me/bob@foo.com'))

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'names': {'alice': PUBKEY}}),
        requests_response('', status=404),
    ])
    def test_key_for_nip05_url(self, _):
        for id in 'https://njump.me/alice@foo.com', 'https://njump.me/bob@foo.com':
            with self.subTest(id=id):
                self.assertIsNone(Nostr.key_for(id))

    def test_handle_as_domain(self):
        self.assertEqual(NPUB, Nostr(id=PUBKEY_URI).handle_as_domain)

        profile = Object(id='x', nostr={
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({'nip05': '_@x.y'}),
        })
        user = Nostr(id=PUBKEY_URI, obj_key=profile.put())
        self.assertEqual('x.y', user.handle_as_domain)

        profile.nostr['content'] = json_dumps({'nip05': 'a@x.y'})
        self.assertEqual('a.x.y', user.handle_as_domain)

    def test_profile_id(self):
        user = Nostr(id=PUBKEY_URI, obj_key=Object(id=ID_URI).key)
        user.put()
        self.assertEqual(ID_URI, user.profile_id())

    def test_convert_actor(self):
        self.assert_equals({
            'kind': KIND_PROFILE,
            'id': 'ad2022ba75a10fb2963005f14ce69ef66b466ebd4a13100d86200dcb818bcb2e',
            'pubkey': PUBKEY,
            'content': json_dumps({
                'name': 'Alice',
                'about': 'It me',
                'picture': 'http://alice/pic',
            }, sort_keys=True),
            'tags': [],
            'created_at': NOW_TS,
        }, Nostr._convert(Object(our_as1={
            'objectType': 'person',
            'id': PUBKEY_URI,
            'displayName': 'Alice',
            'summary': 'It me',
            'image': 'http://alice/pic',
            'username': 'alice',
        })))

    def test_convert_web_user_actor(self):
        user = self.make_user('alice.com', cls=Web, last_webmention_in=None, obj_as1={
            'objectType': 'person',
            'displayName': 'Ms Alice',
            'summary': 'It me',
        })

        self.assert_equals({
            'kind': KIND_PROFILE,
            'pubkey': user.hex_pubkey(),
            'content': json_dumps({
                'name': 'Ms Alice [Unofficial]',
                'about': 'It me\n\n🌉 bridged from 🌐 https://alice.com/: https://fed.brid.gy/web/alice.com',
                'nip05': 'alice.com@web.brid.gy',
                'website': 'https://alice.com/',
            }, sort_keys=True, ensure_ascii=False),
            'tags': [['proxy', 'https://alice.com/', 'web']],
            'created_at': NOW_TS,
        }, Nostr.convert(user.obj, from_user=user), ignore=['id', 'sig'])

    def test_convert_activitypub_user_actor(self):
        user = self.make_user('http://in.st/alice', cls=ActivityPub, obj_as2={
            'type': 'Person',
            'id': 'http://in.st/alice',
            'name': 'Ms Alice',
            'summary': 'It me',
            'preferredUsername': 'alice',
        })

        self.assert_equals({
            'kind': KIND_PROFILE,
            'pubkey': user.hex_pubkey(),
            'content': json_dumps({
                'name': 'Ms Alice',
                'about': 'It me\n\n🌉 bridged from ⁂ http://in.st/alice by https://fed.brid.gy/',
                'nip05': 'alice.in.st@ap.brid.gy',
            }, sort_keys=True, ensure_ascii=False),
            'tags': [['proxy', 'http://in.st/alice', 'activitypub']],
            'created_at': NOW_TS,
        }, Nostr.convert(user.obj, from_user=user), ignore=['id', 'sig'])

    def test_convert_activitypub_instance_actor(self):
        user = self.make_user('http://in.st/actor', cls=ActivityPub, obj_as2={
            'type': 'Person',
            'id': 'http://in.st/actor',
            'name': 'Ms Alice',
            'summary': 'It me',
            'preferredUsername': 'instance-actor',
        })

        self.assert_equals({
            'kind': KIND_PROFILE,
            'pubkey': user.hex_pubkey(),
            'content': json_dumps({
                'name': 'Ms Alice',
                'about': 'It me\n\n🌉 bridged from ⁂ http://in.st/actor by https://fed.brid.gy/',
                'nip05': 'instance-actor.in.st@ap.brid.gy',
            }, sort_keys=True, ensure_ascii=False),
            'tags': [['proxy', 'http://in.st/actor', 'activitypub']],
            'created_at': NOW_TS,
        }, Nostr.convert(user.obj, from_user=user), ignore=['id', 'sig'])

    def test_convert_atproto_actor(self):
        self.store_object(id='did:plc:alice', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://han.dull'],
        })
        user = self.make_user('did:plc:alice', cls=ATProto, obj_bsky={
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'hi there',
        })

        self.assert_equals({
            'kind': KIND_PROFILE,
            'pubkey': user.hex_pubkey(),
            'content': json_dumps({
                'name': 'Alice',
                'about': 'hi there\n\n🌉 bridged from 🦋 https://bsky.app/profile/han.dull by https://fed.brid.gy/',
                'nip05': 'han.dull@bsky.brid.gy',
                'website':'https://bsky.app/profile/han.dull',
            }, sort_keys=True, ensure_ascii=False),
            'tags': [['proxy', 'did:plc:alice', 'atproto']],
            'created_at': NOW_TS,
        }, Nostr.convert(user.obj, from_user=user), ignore=['id', 'sig'])

    def test_convert_note(self):
        self.assert_equals({
            'kind': KIND_NOTE,
            'id': 'd2c60861c1690d306532e116d4cdf85e613c14d6ba838ee80540d595bcd1fa30',
            'pubkey': PUBKEY,
            'content': 'Something to say',
            'created_at': NOW_TS,
            'tags': [['proxy', 'fake:note', 'fake']],
        }, Nostr._convert(Object(our_as1={
            'objectType': 'note',
            'id': 'fake:note',
            'author': PUBKEY_URI,
            'content': 'Something to say',
            'published': '2022-01-02T03:04:05+00:00',
        }, source_protocol='fake')))

    def test_convert_reply(self):
        note_obj = Object(id=f'nostr:{ID}', nostr={
            'kind': KIND_NOTE,
            'id': ID,
            'pubkey': PUBKEY,
            'content': 'original note',
            'created_at': NOW_TS,
            'tags': [],
        }, source_protocol='nostr')
        note_obj.put()
        relays_obj = Object(id=ID_URI, nostr={
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'tags': [
                ['r', 'wss://in.box', 'read'],
                ['r', 'reelaay', 'write'],
            ],
        }, source_protocol='nostr')
        user = Nostr(id=PUBKEY_URI, relays=relays_obj.put())
        user.put()

        self.assert_equals({
            'kind': KIND_NOTE,
            'id': '2ecd824add055bcb36b9babf479e0f822888cc733215ade8021fedf38730b73c',
            'pubkey': PUBKEY,
            'content': 'I hereby reply',
            'tags': [['e', ID, 'reelaay']],
            'created_at': NOW_TS,
        }, Nostr._convert(Object(our_as1={
            'objectType': 'note',
            'id': 'http://foo/bar',
            'author': PUBKEY_URI,
            'content': 'I hereby reply',
            'inReplyTo': f'nostr:{ID}',
        })))

    def test_convert_repost(self):
        Object(id=NOTE_AS1['id'], nostr=NOTE_NOSTR).put()
        relays = Object(id=ID_URI, nostr={
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'tags': [['r', 'reelaay']],
        }).put()
        Nostr(id=PUBKEY_URI, relays=relays).put()

        note_event = copy.copy(NOTE_NOSTR)
        del note_event['sig']
        self.assert_equals({
            'kind': KIND_REPOST,
            'pubkey': PUBKEY_2,
            'content': json_dumps(note_event, sort_keys=True),
            'tags': [
                # id for Nostr version of original post object, below
                ['e', NOTE_NOSTR['id'], 'reelaay', '', PUBKEY],
                ['p', PUBKEY],
            ],
            'created_at': NOW_TS,
        }, Nostr._convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': 'http://foo/bar',
            'author': PUBKEY_URI_2,
            'content': 'I hereby reply',
            'object': NOTE_AS1,
        })), ignore=['id'])

    def test_convert_follow(self):
        relays = Object(id=ID_URI, nostr={
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'tags': [['r', 'reelaay']],
        }).put()
        Nostr(id=ID_URI, relays=relays).put()

        self.assert_equals({
            'kind': KIND_CONTACTS,
            'pubkey': PUBKEY,
            'content': '',
            'tags': [
                ['p', PUBKEY, '', ''],
                ['p', PUBKEY_2, '', 'bob'],
            ],
            'created_at': NOW_TS,
        }, Nostr._convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'follow',
            'id': ID_URI,
            'actor': PUBKEY_URI,
            'published': '2022-01-02T03:04:05+00:00',
            'object': [
                f'nostr:{PUBKEY}',
                {'id': f'nostr:{PUBKEY_2}', 'displayName': 'bob'},
            ],
            'content': 'not important',
        })), ignore=['id'])

    def test_convert_multiple_follows(self):
        self.user.keypairs = [kp for kp in self.user.keypairs
                              if kp.protocol != 'nostr']
        self.user.put()

        # these should be added to the follow event
        Follower(from_=self.user.key, to=Nostr(id=PUBKEY_URI_2).key).put()
        Follower(from_=self.user.key, to=Nostr(id=PUBKEY_URI_3).key).put()
        # these shouldn't
        Follower(from_=self.user.key, to=Nostr(id=ID_URI).key, status='inactive').put()
        Follower(from_=self.user.key, to=ExplicitFake(id='efake:eve').key).put()

        self.assert_equals({
            'kind': KIND_CONTACTS,
            'pubkey': self.user.hex_pubkey(),
            'content': '',
            'tags': [
                ['p', PUBKEY, '', ''],
                ['p', PUBKEY_2, '', ''],
                ['p', PUBKEY_3, '', ''],
            ],
            'created_at': NOW_TS,
        }, Nostr._convert(Object(id='fake:follow', our_as1={
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'fake:user',
            'object': PUBKEY_URI,
        }), from_user=self.user), ignore=['id', 'sig'])

    def test_convert_note_from_user_sign(self):
        got = Nostr._convert(Object(id='fake:post', our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'author': PUBKEY_URI,
            'content': 'Something to say',
            'published': '2022-01-02T03:04:05+00:00',
        }, source_protocol='fake'), from_user=self.user)
        self.assert_equals({
            'kind': KIND_NOTE,
            'id': 'cc4ea26a0a615a509059e38089a8c582fcf9df6e8a8d4e48ec474dac9de1b44f',
            'pubkey': PUBKEY,
            'content': 'Something to say',
            'created_at': NOW_TS,
            'tags': [['proxy', 'fake:post', 'fake']],
            'sig': '64bbe5dab3554ec3992434bf6405cde379bbc485cdc08b3b25d3c803e0c96eb9ad1cf046d87bd9836adcf27f1ecba32e080d6e5d6132ff17890ca07e6d0afe33',
        }, got)
        granary.nostr.verify(got)

    def test_convert_article(self):
        obj = Object(id='fake:post', our_as1={
            'objectType': 'article',
            'id': 'fake:post',
            'author': PUBKEY_URI,
            'content': 'Something to say',
            'published': '2022-01-02T03:04:05+00:00',
        }, source_protocol='fake')

        event = {
            'kind': KIND_ARTICLE,
            'id': '9a199b8bb3a5ededd976152c467a3341028d4bbeb7352e7c4374fcdf6fe10c5c',
            'pubkey': PUBKEY,
            'content': 'Something to say',
            'created_at': NOW_TS,
            'tags': [
                ['d', 'fake:post'],
                ['proxy', 'fake:post', 'fake'],
                ['published_at', str(NOW_TS)],
            ],
            'sig': '7717ffa8302698cb1e9002f1ba07c2d250a55b6a769b69a00281e74d275f5193a03bbd5eff5e7456db0c205551743d88228b3db98695c08c4e3c45bb6086c535',
        }

        self.assert_equals(event, Nostr.convert(obj, from_user=self.user))

        # should still use the object id in the d tag even if we have
        # a mapping to Nostr event id
        obj.copies = [Target(uri='nostr:' + ID, protocol='nostr')]
        obj.put()
        self.assert_equals(event, Nostr.convert(obj, from_user=self.user))

    def test_convert_article_no_user(self):
        # without a user's key the event isn't signed, but its id still has to
        # be recomputed after the d tag is overridden
        obj = Object(id='fake:post', our_as1={
            'objectType': 'article',
            'id': 'fake:post',
            'author': PUBKEY_URI,
            'content': 'Something to say',
            'published': '2022-01-02T03:04:05+00:00',
        }, source_protocol='fake',
                     copies=[Target(uri='nostr:' + ID, protocol='nostr')])
        obj.put()

        got = Nostr._convert(obj)
        self.assertIn(['d', 'fake:post'], got['tags'])
        self.assertNotIn('sig', got)
        self.assertEqual(granary.nostr.id_for(got), got['id'])

    def test_send_bare_note(self):
        obj = Object(id='fake:note', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'Something to say',
            'published': '2019-12-02T03:04:05+00:00',
        }, source_protocol='fake')

        id = 'd2c60861c1690d306532e116d4cdf85e613c14d6ba838ee80540d595bcd1fa30'
        expected = {
            'kind': KIND_NOTE,
            'id': id,
            'pubkey': PUBKEY,
            'content': 'Something to say',
            'created_at': NOW_TS,
            'tags': [['proxy', 'fake:note', 'fake']],
            'sig': '9e51ec376b6dcbed4d64403c0d3dca0539bd222641ade55164a81706188c6a8a96506ef05caaf9ead5dfa44f7822187f4a68b2c27305075b88f6aee1befc71a2',
        }
        FakeConnection.to_receive = [
            ['OK', id, True, ''],
        ]

        self.assertTrue(Nostr.send(obj, 'reeelaaay', from_user=self.user))
        self.assert_equals(['reeelaaay'], FakeConnection.relays)
        self.assert_equals([['EVENT', expected]], FakeConnection.sent)
        granary.nostr.verify(expected)
        expected_copy = [Target(uri='nostr:' + id, protocol='nostr')]
        self.assertEqual(expected_copy, obj.key.get().copies)

        # send again should reuse the same event
        FakeConnection.sent = []
        FakeConnection.relays = []

        FakeConnection.to_receive = [
            ['OK', id, True, ''],
        ]

        # we shouldn't call now()
        with patch('granary.nostr.util.now') as mock_now:
            self.assertTrue(Nostr.send(obj, 'other-relay', from_user=self.user))

        mock_now.assert_not_called()
        self.assert_equals(['other-relay'], FakeConnection.relays)
        self.assert_equals([['EVENT', expected]], FakeConnection.sent)
        granary.nostr.verify(expected)
        self.assertEqual(expected_copy, obj.key.get().copies)

    def test_send_note_create(self):
        note = self.store_object(id='fake:note', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'Something to say',
            'published': '2019-12-02T03:04:05+00:00',
        }, source_protocol='fake')
        create = Object(id='fake:create', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'author': 'fake:user',
            'object': note.as1,
        }, source_protocol='fake')

        id = 'd2c60861c1690d306532e116d4cdf85e613c14d6ba838ee80540d595bcd1fa30'
        expected = {
            'kind': KIND_NOTE,
            'id': id,
            'pubkey': PUBKEY,
            'content': 'Something to say',
            'created_at': NOW_TS,
            'tags': [['proxy', 'fake:note', 'fake']],
            'sig': '9e51ec376b6dcbed4d64403c0d3dca0539bd222641ade55164a81706188c6a8a96506ef05caaf9ead5dfa44f7822187f4a68b2c27305075b88f6aee1befc71a2',
        }
        FakeConnection.to_receive = [
            ['OK', id, True, ''],
        ]

        self.assertTrue(Nostr.send(create, 'reeelaaay', from_user=self.user))
        self.assert_equals(['reeelaaay'], FakeConnection.relays)
        self.assert_equals([['EVENT', expected]], FakeConnection.sent)
        granary.nostr.verify(expected)
        self.assertEqual([Target(uri='nostr:' + id, protocol='nostr')],
                         note.key.get().copies)
        self.assertIsNone(create.key.get())

    def test_send_reply_original_not_bridged(self):
        obj = self.store_object(id='fake:reply', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'I hereby reply',
            'inReplyTo': 'fake:post',
        })

        self.assertFalse(Nostr.send(obj, 'reeelaaay', from_user=self.user))
        self.assertEqual([], FakeConnection.sent)

        obj = obj.key.get()
        self.assertIsNone(obj.nostr)
        self.assertEqual([], obj.copies)

    @patch.object(Nostr, 'fetch')
    def test_send_reply_fetch_not_in_transaction(self, mock_fetch):
        def fetch(*args, **kwargs):
            self.assertFalse(ndb.in_transaction())
            return False
        mock_fetch.side_effect = fetch

        obj = self.store_object(id='fake:reply', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'I hereby reply',
            'inReplyTo': ID_URI,
        })
        # relay response doesn't match, so send returns False
        FakeConnection.to_receive = [['OK', 'unused', False, '']]
        self.assertFalse(Nostr.send(obj, 'reeelaaay', from_user=self.user))

        mock_fetch.assert_called_once()
        ((_, event),) = FakeConnection.sent
        self.assertEqual(event, obj.key.get().nostr)

    @patch.object(Nostr, 'fetch')
    def test_send_concurrent_reuses_stored_event(self, mock_fetch):
        reply = {
            'id': 'fake:reply',
            'source_protocol': 'fake',
            'our_as1': {
                'objectType': 'note',
                'author': 'fake:user',
                'content': 'I hereby reply',
                'inReplyTo': ID_URI,
            },
        }
        other = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': PUBKEY,
            'content': 'I hereby reply',
            'created_at': NOW_TS - 1,
            'tags': [],
        }, privkey=NSEC_URI)

        # another send stores its event while we're converting
        def fetch(*args, **kwargs):
            self.store_object(**reply, nostr=other)
            return False
        mock_fetch.side_effect = fetch

        obj = self.store_object(**reply)
        FakeConnection.to_receive = [['OK', other['id'], True, '']]
        self.assertTrue(Nostr.send(obj, 'reeelaaay', from_user=self.user))

        self.assertEqual([['EVENT', other]], FakeConnection.sent)
        stored = obj.key.get()
        self.assertEqual(other, stored.nostr)
        self.assertEqual([Target(uri='nostr:' + other['id'], protocol='nostr')],
                         stored.copies)

    def test_convert_quote_not_bridged(self):
        self.store_object(id='fake:post', source_protocol='fake',
                          our_as1={'objectType': 'note', 'author': 'fake:bob'})
        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'I hereby quote',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:post',
                'url': 'http://fake/post',
            }],
        })

        self.assert_equals({
            'kind': KIND_NOTE,
            'pubkey': PUBKEY,
            'content': 'I hereby quote\n\nhttp://fake/post',
            'created_at': NOW_TS,
            'tags': [['proxy', 'fake:quote', 'fake']],
        }, Nostr.convert(obj, from_user=self.user), ignore=['id', 'sig'])

    def test_send_rejected_by_relay(self):
        obj = Object(id='fake:note', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'Something to say',
            'published': '2019-12-02T03:04:05+00:00',
        })

        FakeConnection.to_receive = [
            ['OK', 'id', False, 'blocked: reason here'],
        ]

        self.assertFalse(Nostr.send(obj, 'reeelaaay', from_user=self.user))

    def test_send_note_with_mentions(self):
        nostr_user = self.make_user(PUBKEY_URI, cls=Nostr, valid_nip05='bob@nos.tr')

        obj = Object(id='fake:note', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'a @fake:handle:user @bob@xyz b',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:user',
                'displayName': '@fake:handle:user@server',
            }, {
                'objectType': 'mention',
                'url': PUBKEY_URI_2,
                'displayName': '@bob',
            }],
        }, source_protocol='fake')

        id = 'b7376c77969d77c49a347ff31729bf2ac6905fe2cd1fb8c14a365e0ac88b0c5b'
        expected = {
            'kind': KIND_NOTE,
            'id': id,
            'pubkey': PUBKEY,
            'content': f'a {NPUB_URI} {NPUB_URI_2} b',
            'created_at': NOW_TS,
            'tags': [
                ['p', PUBKEY],
                ['p', PUBKEY_2],
                ['proxy', 'fake:note', 'fake'],
            ],
        }
        FakeConnection.to_receive = [
            ['OK', id, True, ''],
        ]

        self.assertTrue(Nostr.send(obj, 'reeelaaay', from_user=self.user))
        self.assert_equals(['reeelaaay'], FakeConnection.relays)
        self.assert_equals([['EVENT', expected]], FakeConnection.sent, ignore=['sig'])
        expected_copy = [Target(uri='nostr:' + id, protocol='nostr')]
        self.assertEqual(expected_copy, obj.key.get().copies)

    def test_send_profile_has_existing_copy(self):
        obj = Object(id='fake:profile:user',
                     copies=[Target(uri=ID_URI, protocol='nostr')],
                     our_as1={
                         'objectType': 'person',
                         'id': 'fake:profile:user',
                         'displayName': 'alice',
                     }, source_protocol='fake')
        obj.put()

        profile_id = 'fe2dc00628bdf59386dcddba2e3cf7363852aef8eebfe1703ce39886de47b187'
        relays_id = 'fdbc2df2541a3f9471097b1dd936badc79ebb82c15e19379e722b4a1310f2630'
        expected = [
            ['EVENT', {
                'kind': KIND_PROFILE,
                'id': profile_id,
                'pubkey': PUBKEY,
                'content': json_dumps({
                    'about': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
                    'name': 'alice',
                    'nip05': 'fake-handle-user@fa.brid.gy',
                }, ensure_ascii=False),
                'created_at': NOW_TS,
                'tags': [['proxy', 'uri:fake:user', 'fake']],
            }],
            ['EVENT', {
                'kind': KIND_RELAYS,
                'pubkey': PUBKEY,
                'id': relays_id,
                'created_at': NOW_TS,
                'tags': [['r', Nostr.DEFAULT_TARGET]],
                'content': '',
            }],
        ]
        FakeConnection.to_receive = [
            ['OK', profile_id, True, ''],
            ['OK', relays_id, True, ''],
        ]

        self.assertTrue(Nostr.send(obj, 'reeelaaay', from_user=self.user))
        self.assert_equals(['reeelaaay'], FakeConnection.relays)
        self.assert_equals(expected, FakeConnection.sent, ignore=['sig'])
        self.assertEqual([Target(uri='nostr:' + profile_id, protocol='nostr')],
                         obj.key.get().copies)

    @patch('secp256k1._gen_private_key', return_value=bytes.fromhex(PRIVKEY))
    def test_create_for(self, _):
        self.make_user(cls=Web, id='efake.brid.gy',
                       copies=[Target(protocol='nostr', uri=PUBKEY_URI)])
        alice = self.make_user('efake:alice', cls=ExplicitFake, obj_as1={
            'objectType': 'person',
            'displayName': 'Alice',
            'summary': 'foo bar'
        })

        profile_id = '455b77145dfa62fe1d4627159118e4743890a854beddd273e6804530f7120f50'
        relays_id = 'fdbc2df2541a3f9471097b1dd936badc79ebb82c15e19379e722b4a1310f2630'
        FakeConnection.to_receive = [
            ['OK', profile_id, True, ''],
            ['OK', relays_id, True, ''],
        ]

        Nostr.create_for(alice)

        self.assert_equals([
            ['EVENT', {
                'kind': KIND_PROFILE,
                'pubkey': PUBKEY,
                'id': profile_id,
                'content': json_dumps({
                    # no @-mentions in Nostr profiles 🤷
                    'about': 'foo bar\n\n🌉 bridged from 📣 web:efake:alice, follow @efake.brid.gy to interact',
                    'name':'Alice',
                    'nip05': 'efake-handle-alice@efake.brid.gy',
                }, ensure_ascii=False),
                'created_at': NOW_TS,
                'tags': [['proxy', 'uri:efake:alice', 'efake']],
            }],
            ['EVENT', {
                'kind': KIND_RELAYS,
                'pubkey': PUBKEY,
                'id': relays_id,
                'created_at': NOW_TS,
                'tags': [['r', Nostr.DEFAULT_TARGET]],
                'content': '',
            }],
        ], FakeConnection.sent, ignore=['sig'])

    def test_create_for_already_has_nostr_copy(self):
        Nostr.create_for(self.user)

        got = self.user.key.get()
        self.assertEqual([Target(uri=PUBKEY_URI, protocol='nostr')], got.copies)

        self.assertEqual(0, len(FakeConnection.sent))

    def test_create_for_no_copy(self):
        alice = self.make_user('fake:alice', cls=Fake,
                               nostr_key_bytes=self.key.private_key, obj_as1={
                                   'objectType': 'person',
                                   'displayName': 'Alice',
                               })

        FakeConnection.to_receive = [
            ['OK', 'fakeid', True, ''],
        ]

        Nostr.create_for(alice)

        got = alice.key.get()
        self.assertEqual([Target(uri=PUBKEY_URI, protocol='nostr')], got.copies)

        self.assertEqual(1, len(FakeConnection.sent))
        event_type, event = FakeConnection.sent[0]
        self.assertEqual('EVENT', event_type)
        self.assertEqual(PUBKEY, event['pubkey'])

    def test_create_for_profile_already_copied(self):
        alice = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'displayName': 'Alice',
        })
        alice.obj.copies = [Target(uri=ID_URI, protocol='nostr')]
        alice.obj.put()

        Nostr.create_for(alice)

        alice = alice.key.get()
        self.assertEqual(1, len([c for c in alice.copies if c.protocol == 'nostr']))
        self.assertEqual(0, len(FakeConnection.sent))

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_fetch_note(self, _):
        FakeConnection.to_receive = [
            ['EVENT', 'towkin', NOTE_NOSTR],
            ['EOSE', 'towkin'],
        ]

        obj = Object(id=ID_URI)
        self.assertTrue(Nostr.fetch(obj))
        self.assertEqual(NOTE_NOSTR, obj.nostr)
        self.assertEqual([Nostr.DEFAULT_TARGET], FakeConnection.relays)
        self.assertEqual([
            ['REQ', 'towkin', {'ids': [ID], 'limit': 20}],
            ['CLOSE', 'towkin'],
        ], FakeConnection.sent)

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_load_returns_different_event(self, _):
        other = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': PUBKEY_2,
            'content': 'not the one you asked for',
            'created_at': NOW_TS,
        }, privkey=NSEC_URI_2)
        FakeConnection.to_receive = [
            ['EVENT', 'towkin', other],
            ['EOSE', 'towkin'],
        ]

        self.assertIsNone(Nostr.load(ID_URI))
        self.assertIsNone(Object.get_by_id(ID_URI))

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_fetch_not_found(self, _):
        FakeConnection.to_receive = [
            ['EOSE', 'towkin'],
        ]

        obj = Object(id=ID_URI)
        self.assertFalse(Nostr.fetch(obj))
        self.assertIsNone(obj.nostr)
        self.assertEqual([Nostr.DEFAULT_TARGET], FakeConnection.relays)
        self.assertEqual([
            ['REQ', 'towkin', {'ids': [ID], 'limit': 20}],
            ['CLOSE', 'towkin'],
        ], FakeConnection.sent)

    def test_fetch_error(self):
        FakeConnection.send_err = WebSocketException('Failed to connect')

        obj = Object(id=ID_URI)
        with self.assertRaises(WebSocketException):
            Nostr.fetch(obj)

        self.assertIsNone(obj.nostr)
        self.assertEqual([Nostr.DEFAULT_TARGET], FakeConnection.relays)

    def test_fetch_invalid_id(self):
        for id in '', 'not-a-nostr-id', 'https://foo.com':
            with self.subTest(id=id):
                self.assertFalse(Nostr.fetch(Object(id=id)))

    def test_nip_05_fake_user_by_handle(self):
        user = self.make_user('fake:alice', cls=Fake, enabled_protocols=['nostr'],
                             copies=[Target(uri=PUBKEY_URI, protocol='nostr')])
        self.assertEqual('fake-handle-alice', user.handle_as_domain)

        resp = self.get('/.well-known/nostr.json?name=fake-handle-alice',
                        base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assertEqual('application/json', resp.headers['Content-Type'])
        self.assert_equals({
            'names': {'fake-handle-alice': PUBKEY},
            'relays': {PUBKEY: [Nostr.DEFAULT_TARGET]},
        }, resp.json)

    def test_nip_05_web_user(self):
        user = self.make_user('user.com', cls=Web, enabled_protocols=['nostr'],
                             copies=[Target(uri=PUBKEY_URI, protocol='nostr')])

        resp = self.get('/.well-known/nostr.json?name=user.com',
                        base_url='https://web.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assertEqual('application/json', resp.headers['Content-Type'])
        self.assert_equals({
            'names': {'user.com': PUBKEY},
            'relays': {PUBKEY: [Nostr.DEFAULT_TARGET]},
        }, resp.json)

    def test_nip_05_protocols_not_cached_together(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['nostr'],
                       copies=[Target(uri=PUBKEY_URI, protocol='nostr')])

        for base_url, expected in (
                ('https://fa.brid.gy', 200),
                ('https://other.brid.gy', 404),
        ):
            with self.subTest(base_url=base_url):
                resp = self.get('/.well-known/nostr.json?name=fake-handle-alice',
                                base_url=base_url)
                self.assertEqual(expected, resp.status_code)

    def test_nip_05_user_nostr_not_enabled(self):
        user = self.make_user('fake:disabled', cls=Fake,
                             copies=[Target(uri=PUBKEY_URI, protocol='nostr')])

        resp = self.get('/.well-known/nostr.json?name=fake:disabled',
                        base_url='https://fa.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_nip_05_no_nostr_copy(self):
        user = self.make_user('fake:charlie', cls=Fake, enabled_protocols=['nostr'])

        resp = self.get('/.well-known/nostr.json?name=fake-handle-charlie',
                        base_url='https://fa.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_nip_05_user_not_found(self):
        resp = self.get('/.well-known/nostr.json?name=fake:nonexistent',
                        base_url='https://fa.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_nip_05_missing_name_param(self):
        resp = self.get('/.well-known/nostr.json', base_url='https://fa.brid.gy')
        self.assertEqual(400, resp.status_code)

    def test_nip_05_native_nostr_user_ignored(self):
        nostr_user = self.make_user(PUBKEY_URI, cls=Nostr)

        for name in (NPUB, PUBKEY_URI, f'nostr-{PUBKEY}'):
            with self.subTest(name=name):
                resp = self.get(f'/.well-known/nostr.json?name={name}',
                                base_url='https://nostr.brid.gy')
                self.assertEqual(404, resp.status_code)

    def test_target_for_existing_user(self):
        relays = Object(id=ID_URI, nostr={
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'tags': [
                ['r', 'wss://a', 'read'],
                ['r', 'wss://b'],
            ],
        })
        relays.put()
        user = self.make_user(PUBKEY_URI, cls=Nostr, relays=relays.key)

        self.assertEqual('wss://a/', Nostr.target_for(Object(nostr=NOTE_NOSTR)))

        actor = {'objectType': 'person', 'id': user.key.id()}
        self.assertEqual('wss://a/', Nostr.target_for(Object(our_as1=actor)))

        # unmarked relays are both read and write
        relays.nostr['tags'] = [
            ['r', 'wss://c', 'write'],
            ['r', 'wss://b'],
        ]
        relays.put()
        self.assertEqual('wss://b/', Nostr.target_for(Object(nostr=NOTE_NOSTR)))
        self.assertEqual('wss://b/', Nostr.target_for(Object(our_as1=actor)))

        # write relays are outboxes, not delivery targets
        relays.nostr['tags'] = [['r', 'wss://c', 'write']]
        relays.put()
        self.assertIsNone(Nostr.target_for(Object(nostr=NOTE_NOSTR)))

    def test_target_for_no_relays_object(self):
        self.make_user(PUBKEY_URI, cls=Nostr)
        self.assertIsNone(Nostr.target_for(Object(nostr=NOTE_NOSTR)))

    def test_target_for_no_author(self):
        self.assertIsNone(Nostr.target_for(Object(our_as1={
            'objectType': 'note',
            'content': 'Hello world',
        })))

    def test_target_for_no_as1(self):
        self.assertIsNone(Nostr.target_for(Object()))

    def test_target_for_normalizes_uri(self):
        relays = Object(id=ID_URI, nostr={
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'tags': [['r', 'wss://re.lay:443']],
        })
        relays.put()
        user = self.make_user(PUBKEY_URI, cls=Nostr, relays=relays.key)

        self.assertEqual('wss://re.lay/', Nostr.target_for(Object(nostr=NOTE_NOSTR)))

        relays.nostr['tags'] = [['r', 'ws://re.lay2:80', 'read']]
        relays.put()
        self.assertEqual('ws://re.lay2/', Nostr.target_for(Object(nostr=NOTE_NOSTR)))

    @patch('secrets.token_urlsafe', return_value='towkin')
    @patch.object(util.session, 'get', return_value=requests_response({
        'names': {'alice': PUBKEY},
    }))
    def test_reload_profile(self, mock_get, _):
        profile = self.make_profile()
        relays = id_and_sign({
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'content': '',
            'created_at': NOW_TS,
            'tags': [
                ['r', 'wss://a', 'read'],
                ['r', 'wss://b'],
            ],
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'towkin', profile],
            ['EVENT', 'towkin', relays],
            ['EOSE', 'towkin'],
        ]

        user = Nostr(id=PUBKEY_URI)
        user.reload_profile()

        self.assertEqual([
            ['REQ', 'towkin', {
                'authors': [PUBKEY],
                'kinds': [KIND_PROFILE, KIND_RELAYS],
                'limit': 20,
            }],
            ['CLOSE', 'towkin'],
        ], FakeConnection.sent)
        self.assert_req(mock_get, 'https://foo.com/.well-known/nostr.json?name=alice')

        self.assertEqual(profile, user.obj_key.get().nostr)
        self.assertEqual(relays, user.relays.get().nostr)
        self.assertEqual('wss://a/', Nostr.target_for(Object(nostr=NOTE_NOSTR)))
        self.assertEqual('alice@foo.com', user.valid_nip05)
        self.assertEqual('foo.com', user.handle_pay_level_domain)

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_reload_profile_uses_write_relay(self, _):
        relays = Object(id=ID_URI, nostr={
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'tags': [
                ['r', 'wss://in.box', 'read'],
                ['r', 'wss://out.box', 'write'],
            ],
        }).put()
        profile = Object(id='nostr:profile', our_as1={
            'objectType': 'person',
            'id': PUBKEY_URI,
        }).put()
        user = self.make_user(PUBKEY_URI, cls=Nostr, relays=relays, obj_key=profile)

        FakeConnection.to_receive = [['EOSE', 'towkin']]
        user.reload_profile()
        self.assertEqual(['wss://out.box/'], FakeConnection.relays)

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_reload_profile_no_events(self, _):
        FakeConnection.to_receive = [
            ['EOSE', 'towkin'],
        ]

        user = Nostr(id=PUBKEY_URI, valid_nip05='old')
        user.reload_profile()

        self.assertIsNone(user.obj_key)
        self.assertIsNone(user.relays)
        self.assertEqual('old', user.valid_nip05)
        self.assertIsNone(user.handle_pay_level_domain)
        self.assertIsNone(Nostr.target_for(Object(nostr=NOTE_NOSTR)))

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_reload_profile_skips_other_pubkey(self, _):
        other = self.make_profile(pubkey=PUBKEY_2, privkey=NSEC_URI_2, nip05=None)
        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({'name': 'Alice'}),
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'towkin', other],
            ['EVENT', 'towkin', profile],
            ['EOSE', 'towkin'],
        ]

        user = Nostr(id=PUBKEY_URI)
        user.reload_profile()
        self.assertEqual(profile, user.obj_key.get().nostr)
        self.assertIsNone(Object.get_by_id('nostr:' + other['id']))

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_reload_profile_skips_bad_signature(self, _):
        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({'name': 'Alice'}),
        }, privkey=NSEC_URI)
        profile['content'] = json_dumps({'name': 'Eve'})

        FakeConnection.to_receive = [
            ['EVENT', 'towkin', profile],
            ['EOSE', 'towkin'],
        ]

        user = Nostr(id=PUBKEY_URI)
        user.reload_profile()
        self.assertIsNone(user.obj_key)
        self.assertIsNone(Object.get_by_id('nostr:' + profile['id']))

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_reload_profile_no_nip05(self, _):
        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({'name': 'Alice'}),
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'towkin', profile],
            ['EOSE', 'towkin'],
        ]

        user = Nostr(id=PUBKEY_URI, valid_nip05='old')
        user.reload_profile()
        self.assertIsNone(user.valid_nip05)
        self.assertIsNone(user.handle_pay_level_domain)

    @patch('secrets.token_urlsafe', return_value='towkin')
    @patch.object(util.session, 'get', return_value=requests_response({
        'names': {'alice': 'cba321'},
    }))
    def test_reload_profile_nip05_wrong_pubkey(self, mock_get, _):
        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({'nip05': 'alice@foo.com'}),
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'towkin', profile],
            ['EOSE', 'towkin'],
        ]

        user = Nostr(id=PUBKEY_URI, valid_nip05='old')
        user.reload_profile()

        self.assert_req(mock_get, 'https://foo.com/.well-known/nostr.json?name=alice')
        self.assertIsNone(user.valid_nip05)

    @patch('secrets.token_urlsafe', return_value='towkin')
    @patch.object(util.session, 'get', side_effect=OSError('nope'))
    def test_reload_profile_nip05_fetch_error(self, mock_get, _):
        profile = self.make_profile()
        FakeConnection.to_receive = [
            ['EVENT', 'towkin', profile],
            ['EOSE', 'towkin'],
        ]

        user = Nostr(id=PUBKEY_URI, valid_nip05='old')
        user.reload_profile()

        self.assert_req(mock_get, 'https://foo.com/.well-known/nostr.json?name=alice')
        self.assertIsNone(user.valid_nip05)

    @patch.object(util.session, 'get')
    def test_status(self, mock_get):
        self.assertEqual('no-profile', Nostr().status)
        self.assertEqual('no-profile', Nostr(valid_nip05='alice@foo.com').status)

        self.assertIsNone(Nostr(manual_opt_out=False).status)

        profile = self.make_profile()
        profile_obj = self.store_object(id=profile['id'], nostr=self.make_profile())
        user = Nostr(id=PUBKEY_URI, obj_key=profile_obj.key)
        self.assertEqual('no-nip05', user.status)
        self.assertIsNone(user.valid_nip05)

        user.valid_nip05 = 'nope@foo.com'
        self.assertEqual('no-nip05', user.status)

        user.valid_nip05 = 'alice@foo.com'
        self.assertIsNone(user.status)
        self.assertEqual('foo.com', user.handle_pay_level_domain)

        mock_get.assert_not_called()

    @patch.object(util.session, 'get', return_value=requests_response({
        'names': {'alice': PUBKEY_2},
    }))
    def test_update_profile_unsets_valid_nip05_on_other_users(self, mock_get):
        alice = self.make_user(id=PUBKEY_URI, cls=Nostr, valid_nip05='alice@foo.com')
        self.assertEqual('alice@foo.com', alice.valid_nip05)

        profile = self.make_profile(pubkey=PUBKEY_2, privkey=NSEC_URI_2,
                                    nip05='alice@foo.com')
        profile_obj = self.store_object(id=profile['id'], nostr=profile)
        bob = self.make_user(id=PUBKEY_URI_2, cls=Nostr)
        mock_get.assert_not_called()
        bob.update_profile(profile_obj)

        bob = bob.key.get()
        self.assertEqual(profile_obj.key, bob.obj_key)
        self.assertIsNone(bob.status)

        self.assertEqual('alice@foo.com', bob.valid_nip05)
        self.assertEqual('foo.com', bob.handle_pay_level_domain)
        self.assert_req(mock_get, 'https://foo.com/.well-known/nostr.json?name=alice')

        alice = alice.key.get()
        self.assertIsNone(alice.valid_nip05)
        self.assertIsNone(alice.handle_pay_level_domain)

    @patch.object(util.session, 'get')
    def test_update_profile_nip05_fetch_not_in_transaction(self, mock_get):
        def get(*args, **kwargs):
            self.assertFalse(ndb.in_transaction())
            return requests_response({'names': {'alice': PUBKEY}})
        mock_get.side_effect = get

        profile = self.make_profile()
        profile_obj = self.store_object(id=profile['id'], nostr=profile)
        user = self.make_user(id=PUBKEY_URI, cls=Nostr)
        user.update_profile(profile_obj)

        mock_get.assert_called_once()
        self.assertEqual('alice@foo.com', user.key.get().valid_nip05)

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_receive_repost_loads_original_authors_profile(self, _):
        note = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': PUBKEY_2,
            'content': 'hello',
        }, privkey=NSEC_URI_2)
        self.store_object(id='nostr:' + note['id'], nostr=note,
                          source_protocol='nostr')

        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY_2,
            'content': json_dumps({'name': 'Bob'}),
        }, privkey=NSEC_URI_2)
        FakeConnection.to_receive = [
            ['EVENT', 'towkin', profile],
            ['EOSE', 'towkin'],
        ]

        Fake.receive_as1({
            'id': 'fake:repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:alice',
            'object': 'nostr:' + note['id'],
        })

        user = Nostr.get_by_id(PUBKEY_URI_2, allow_opt_out=True)
        self.assertEqual(profile, user.obj_key.get().nostr)

    @patch('secrets.token_urlsafe', return_value='towkin')
    def test_receive_reloads_actor_profile_not_stored(self, _):
        user = self.make_user(PUBKEY_URI_2, cls=Nostr)
        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY_2,
            'content': json_dumps({'name': 'Bob'}),
        }, privkey=NSEC_URI_2)
        FakeConnection.to_receive = [
            ['EVENT', 'towkin', profile],
            ['EOSE', 'towkin'],
        ]

        like = id_and_sign({
            'kind': KIND_REACTION,
            'pubkey': PUBKEY_2,
            'content': '+',
            'tags': [['e', ID], ['p', PUBKEY]],
        }, privkey=NSEC_URI_2)
        obj = Object(id='nostr:' + like['id'], nostr=like, source_protocol='nostr')

        with app.test_request_context('/'):
            self.assertEqual(204, Nostr.receive(obj, authed_as=PUBKEY_URI_2)[1])

        self.assertEqual([
            ['REQ', 'towkin', {
                'authors': [PUBKEY_2],
                'kinds': [KIND_PROFILE, KIND_RELAYS],
                'limit': 20,
            }],
            ['CLOSE', 'towkin'],
        ], FakeConnection.sent[:2])
        self.assertEqual(profile, user.key.get().obj_key.get().nostr)
        self.assertEqual({
            'id': PUBKEY_URI_2,
            'objectType': 'person',
            'displayName': 'Bob',
            'urls': ['https://njump.me/nprofile1qqsgg39lu60dv6ktxdjvdvkgxw88gn36f2mwtaz2tf68cmk9459w06gqkjzvr'],
            'published': '2022-01-02T03:04:05+00:00',
        }, obj.as1['actor'])

    def test_check_supported(self):
        Nostr.check_supported(Object(our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': {'objectType': 'person'},
        }), 'send')

        Nostr.check_supported(Object(our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': {
                'objectType': 'article',
                'content': 'foo',
            },
        }), 'send')

        with self.assertRaises(NoContent) as e:
            Nostr.check_supported(Object(our_as1={
                'objectType': 'activity',
                'verb': 'update',
                'object': {'objectType': 'note'},
            }), 'send')

    @patch('protocol.DEBUG', False)
    def test_normalize_relay_uri(self):
        for uri, expected in (
            (None, None),
            ('', None),
            ('wss://re.lay', 'wss://re.lay/'),
            ('wss://re.lay/', 'wss://re.lay/'),
            ('wss://re.lay:443', 'wss://re.lay/'),
            ('wss://re.lay:443/', 'wss://re.lay/'),
            ('wss://re.lay:8443', 'wss://re.lay:8443/'),
            ('wss://re.lay:8443/foo', 'wss://re.lay:8443/foo'),
            ('wss://re.lay:443/foo', 'wss://re.lay/foo'),
            ('ws://re.lay', 'ws://re.lay/'),
            ('ws://re.lay/', 'ws://re.lay/'),
            ('ws://re.lay:80', 'ws://re.lay/'),
            ('ws://re.lay:80/', 'ws://re.lay/'),
            ('ws://re.lay:8080', 'ws://re.lay:8080/'),
            ('ws://re.lay:8080/foo', 'ws://re.lay:8080/foo'),
            ('ws://re.lay:80/foo', 'ws://re.lay/foo'),
            ('wss://re.lay/path/to/relay', 'wss://re.lay/path/to/relay'),
            ('wss://re.lay:443/path/to/relay', 'wss://re.lay/path/to/relay'),
            # blocklisted
            ('wss://localhost', None),
            ('wss://abc.onion/', None),
            ('wss://fed.brid.gy:443/', None),
        ):
            with self.subTest(uri=uri):
                self.assertEqual(expected, nostr.normalize_relay_uri(uri))
