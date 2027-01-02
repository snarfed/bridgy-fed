"""Unit tests for models.py."""
from datetime import timedelta
import itertools
from threading import Barrier, local, Thread
import time
from unittest.mock import patch

from arroba.datastore_storage import AtpRemoteBlob, AtpRepo
import arroba.server
from arroba.util import at_uri, dag_cbor_cid, parse_at_uri
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
  Encoding,
  NoEncryption,
  PrivateFormat,
  PublicFormat,
)
from google.cloud import ndb
from google.cloud.ndb import tasklets
from google.cloud.tasks_v2.types import Task
from google.protobuf import text_format
from granary import as2
from granary.bluesky import NO_UNAUTHENTICATED_LABEL
from granary.generated.farcaster.request_response_pb2 import MessagesResponse
from granary.tests.test_farcaster import message, user_data_message
from granary.tests.test_bluesky import ACTOR_AS, ACTOR_PROFILE_BSKY
import granary.nostr
from granary.nostr import KIND_NOTE, KIND_PROFILE
from markupsafe import Markup
from webutil.appengine_config import ndb_client, tasks_client
from webutil.testutil import NOW, requests_response
from webutil import util
from werkzeug.exceptions import BadRequest, Forbidden, Gone, NotFound

# import first so that Fake is defined before URL routes are registered
from .testutil import ExplicitFake, Fake, OtherFake, TestCase

from activitypub import ActivityPub
from atproto import ATProto
import common
import farcaster
from farcaster import Farcaster
from flask_app import app
import memcache
import models
from models import (
    DM,
    Follower,
    maybe_truncate_key_id,
    Object,
    OBJECT_EARLY_EXPIRE_AGE,
    OBJECT_LATE_EXPIRE_AGE,
    PROTOCOLS,
    Target,
    User,
)
from nostr import Nostr
import protocol
from protocol import Protocol
from web import Web

from granary.nostr import bech32_prefix_for, is_bech32
from granary.tests.test_nostr import (
    ID,
    NPUB,
    NPUB_2,
    NPUB_URI,
    NPUB_URI_2,
    NSEC_URI,
    PRIVKEY,
    PUBKEY,
    PUBKEY_2,
    PUBKEY_URI,
    PUBKEY_URI_2,
    URI,
    URI_NEVENT,
)
from .test_activitypub import ACTOR
from .test_atproto import DID_DOC
from . import testutil

EXTERNAL_ID_ACTOR = {
    'objectType': 'person',
    'urls': [{'value': 'efake:alice', 'rel': 'alternate'}],
}
CANONICAL_ID_ACTOR = {
    'objectType': 'person',
    'urls': [{'value': 'unknown:alice', 'rel': 'canonical'}],
}
ALICE_EXTERNAL_IDS_ACTOR = {
    'objectType': 'person',
    'urls': [
        {'value': 'at://did:plc:alice', 'rel': 'alternate'},
        {'value': NPUB_URI, 'rel': 'alternate'},
        {
            'value': 'http://ot.her/alice',
            'rel': 'alternate',
            'mimeType': 'application/activity+json',
        },
        {'value': 'farcaster://123', 'rel': 'alternate'},
        {'value': 'efake:alice-ext', 'rel': 'alternate'},
    ],
}


class UserTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('y.za', cls=Web,
                                   enabled_protocols=['activitypub'])

    def test_get_by_id_opted_out(self):
        self.assert_entities_equal(self.user, Web.get_by_id('y.za'))

        self.user.obj.our_as1 = {'summary': '#nobridge'}
        self.user.obj.put()
        self.user.put()

        self.assertIsNone(Web.get_by_id('y.za'))
        self.assert_entities_equal(self.user, Web.get_by_id('y.za', allow_opt_out=True))

    def test_get_by_id_use_instead_opted_out(self):
        self.user.obj.our_as1 = {'summary': '#nobridge'}
        self.user.obj.put()
        self.user.put()

        user = Fake.get_or_create('fake:a')
        user.use_instead = self.user.key
        user.put()

        self.assertIsNone(Fake.get_by_id('fake:a'))
        self.assert_entities_equal(self.user,
                                   Fake.get_by_id('fake:a', allow_opt_out=True))

    def test_get_by_id_use_instead_doesnt_exist(self):
        self.user.use_instead = Fake(id='fake:a').key
        self.user.put()
        self.assertIsNone(Web.get_by_id('y.za'))

    def test_get_or_create(self):
        user = Fake.get_or_create('fake:user')
        assert isinstance(user, Fake)
        self.assertEqual('fake:user', user.key.id())
        assert not user.existing

    def test_get_or_create_owns_id_false(self):
        self.assertIsNone(Fake.get_or_create('nope'))
        self.assertIsNone(Fake.get_by_id('nope'))

    def test_get_or_create_existing_merge_enabled_protocols(self):
        self.user.enabled_protocols = ['fake']
        self.user.put()

        user = Web.get_or_create('y.za', enabled_protocols=['other'])
        self.assertCountEqual(['fake', 'other'], user.enabled_protocols)

    @patch.object(Fake, 'DEFAULT_ENABLED_PROTOCOLS', ['other'])
    def test_get_or_create_propagate_fake_other(self):
        user = Fake.get_or_create('fake:user', propagate=True)
        self.assertEqual(['fake:user'], OtherFake.created_for)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_get_or_create_propagate_atproto(self, mock_post, mock_create_task):
        common.RUN_TASKS_INLINE = False

        Fake.fetchable = {
            'fake:profile:user': {
                **ACTOR_AS,
                'id': 'fake:profile:user',
                'image': None,  # don't try to fetch as blob
            },
        }
        user = Fake.get_or_create('fake:user', enabled_protocols=['atproto'],
                                  propagate=True)

        # check that profile was fetched remotely
        self.assertEqual(['fake:profile:user'], Fake.fetched)

        # check user, repo
        user = Fake.get_by_id('fake:user')
        self.assertEqual('fake:handle:user', user.handle)
        did = user.get_copy(ATProto)
        repo = arroba.server.storage.load_repo(did)

        # check profile records
        profile = {
            'displayName': 'Alice',
            'description': 'hi there\n\n🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
            'website': 'https://alice.com/',
            'bridgyOriginalDescription': 'hi there',
            'bridgyOriginalUrl': 'https://alice.com/',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'uri:fake:user', 'rel': 'canonical'}],
            },
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val' : 'bridged-from-bridgy-fed-fake'}],
            },
        }
        bsky_profile = repo.get_record('app.bsky.actor.profile', 'self')
        _, _, link_rkey = parse_at_uri(bsky_profile['links'][0]['uri'])
        link = repo.get_record('app.bsky.actor.link', link_rkey)
        self.assertEqual({
            '$type': 'app.bsky.actor.link',
            'url': 'https://alice.com/',
            'createdAt': '1970-01-01T00:00:00.000Z',
        }, link)
        self.assertEqual({
            **profile,
            '$type': 'app.bsky.actor.profile',
            'links': [{
                'uri': at_uri(did, 'app.bsky.actor.link', link_rkey),
                'cid': dag_cbor_cid(link).encode('base32'),
            }],
        }, bsky_profile)
        self.assertEqual({**profile, '$type': 'so.sprk.actor.profile'},
                         repo.get_record('so.sprk.actor.profile', 'self'))

        obj = Object.get_by_id('fake:profile:user')
        self.assertEqual([
            Target(protocol='atproto',
                   uri=at_uri(did, 'app.bsky.actor.profile', 'self')),
            Target(protocol='atproto',
                   uri=at_uri(did, 'so.sprk.actor.profile', 'self')),
            Target(protocol='atproto',
                   uri=at_uri(did, 'app.bsky.actor.link', link_rkey)),
            Target(protocol='other', uri='other:o:fa:fake:profile:user'),
        ], obj.copies)

        mock_create_task.assert_called()

    @patch('ids.COPIES_PROTOCOLS', ['efake', 'atproto'])
    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_get_or_create_propagate_not_enabled(self, mock_get, mock_post,
                                                 mock_create_task):
        mock_get.return_value = self.as2_resp(ACTOR)

        user = ActivityPub.get_or_create('https://mas.to/actor', propagate=True)

        mock_post.assert_not_called()
        mock_create_task.assert_not_called()

        user = ActivityPub.get_by_id('https://mas.to/actor')
        self.assertIsNone(user.get_copy(ATProto))
        self.assertEqual(0, AtpRepo.query().count())

    @patch.object(ExplicitFake, 'create_for', side_effect=ValueError('foo'))
    def test_get_or_create_propagate_create_for_fails_re_disable_protocol(self, _):
        user = Fake.get_or_create('fake:a', enabled_protocols=['efake'],
                                  propagate=True)
        self.assertEqual([], user.enabled_protocols)

    def test_get_or_create_existing_propagate_status_doesnt_enable(self):
        self.make_user('fake:a', cls=Fake, obj_as1={'movedTo': 'fake:b'})

        user = Fake.get_or_create('fake:a', enabled_protocols=['efake', 'other'],
                                  propagate=True, allow_opt_out=True)
        self.assertEqual('moved', user.status)
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], user.key.get().enabled_protocols)
        self.assertEqual([], ExplicitFake.created_for)

    def test_get_or_create_new_propagate_status_doesnt_enable(self):
        Fake.fetchable = {'fake:profile:a': {'movedTo': 'fake:b'}}

        user = Fake.get_or_create('fake:a', enabled_protocols=['efake', 'other'],
                                  propagate=True, allow_opt_out=True)
        self.assertEqual('moved', user.status)
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], user.key.get().enabled_protocols)
        self.assertEqual([], ExplicitFake.created_for)

    def test_get_or_create_propagate_external_id(self):
        self.make_user('fake:a', cls=Fake, obj_as1=EXTERNAL_ID_ACTOR)
        user = Fake.get_or_create('fake:a', enabled_protocols=['efake'],
                                  propagate=True)
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], ExplicitFake.created_for)

    def test_get_or_create_propagate_external_id_not_has_copies(self):
        self.make_user('fake:a', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{
                'value': 'http://in.st/alice',
                'rel': 'alternate',
                'mimeType': 'application/activity+json',
            }],
        })
        user = Fake.get_or_create('fake:a', enabled_protocols=['activitypub'],
                                  propagate=True)
        self.assertEqual([], user.enabled_protocols)

    def test_get_or_create_propagate_external_id_and_our_copy(self):
        self.make_user('fake:a', cls=Fake, obj_as1=EXTERNAL_ID_ACTOR,
                       enabled_protocols=['efake'],
                       copies=[Target(uri='efake:ours', protocol='efake')])
        user = Fake.get_or_create('fake:a', enabled_protocols=['efake'],
                                  propagate=True)
        self.assertEqual(['efake'], user.enabled_protocols)

    def test_get_or_create_external_id_and_our_copy_not_enabled(self):
        self.make_user('fake:a', cls=Fake, obj_as1=EXTERNAL_ID_ACTOR,
                       copies=[Target(uri='efake:ours', protocol='efake')])
        user = Fake.get_or_create('fake:a', enabled_protocols=['efake'])
        self.assertEqual([], user.enabled_protocols)

    def test_get_or_create_existing_canonical_external_id(self):
        self.make_user('fake:a', cls=Fake, obj_as1=CANONICAL_ID_ACTOR)

        user = Fake.get_or_create('fake:a', enabled_protocols=['efake', 'other'])

        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], user.key.get().enabled_protocols)

    def test_get_or_create_already_enabled_canonical_external_id(self):
        self.make_user('fake:a', cls=Fake, obj_as1=CANONICAL_ID_ACTOR,
                       enabled_protocols=['efake'])

        user = Fake.get_or_create('fake:a', enabled_protocols=['efake'])

        self.assertEqual(['efake'], user.enabled_protocols)

    def test_get_or_create_new_canonical_external_id(self):
        Fake.fetchable = {'fake:profile:a': CANONICAL_ID_ACTOR}

        user = Fake.get_or_create('fake:a', enabled_protocols=['efake'])

        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], user.key.get().enabled_protocols)

    def test_get_or_create_existing_external_id(self):
        self.make_user('fake:a', cls=Fake, obj_as1=EXTERNAL_ID_ACTOR)

        user = Fake.get_or_create('fake:a', enabled_protocols=['efake', 'other'])

        self.assertEqual(['other'], user.enabled_protocols)
        self.assertEqual(['other'], user.key.get().enabled_protocols)

    def test_get_or_create_new_external_id(self):
        Fake.fetchable = {'fake:profile:a': EXTERNAL_ID_ACTOR}

        user = Fake.get_or_create('fake:a', enabled_protocols=['efake', 'other'])

        self.assertEqual(['other'], user.enabled_protocols)
        self.assertEqual(['other'], user.key.get().enabled_protocols)

    def test_get_or_create_use_instead(self):
        user = Fake.get_or_create('fake:a')
        user.use_instead = self.user.key
        user.put()

        got = Fake.get_or_create('fake:a')
        self.assertEqual('y.za', got.key.id())
        assert got.existing

    def test_get_or_create_by_copies(self):
        other = self.make_user(id='other:ab', cls=OtherFake,
                               copies=[Target(uri='fake:ab', protocol='fake')])
        self.assert_entities_equal(other, Fake.get_or_create('fake:ab'))

    def test_get_or_create_allow_opt_out_ignores_copies(self):
        other = self.make_user(id='other:ab', cls=OtherFake,
                               copies=[Target(uri='fake:ab', protocol='fake')])
        got = Fake.get_or_create('fake:ab', allow_opt_out=True)
        self.assertTrue(isinstance(got, Fake))
        self.assertEqual('fake:ab', got.key.id())

    def test_get_or_create_existing_opted_out(self):
        user = self.make_user('fake:user', cls=Fake,
                              obj_as1={'summary': '#nobridge'})
        self.assertIsNone(Fake.get_or_create('fake:user'))

    def test_get_or_create_new_opted_out(self):
        self.assertIsNone(Fake.get_or_create('fake:user', manual_opt_out=True))

    @patch.object(Fake, 'put', side_effect=AssertionError('foo'))
    def test_get_or_create_new_put_asserts(self, _):
        with self.assertRaises(BadRequest):
            Fake.get_or_create('fake:a')

    def test_get_or_create_existing_put_asserts(self):
        ExplicitFake(id='fake:a').put()

        with patch.object(ExplicitFake, 'put', side_effect=AssertionError('foo')):
            with self.assertRaises(BadRequest):
                ExplicitFake.get_or_create('efake:a',
                                           obj_key=Object(id='efake:profile').put())
            with self.assertRaises(BadRequest):
                ExplicitFake.get_or_create('efake:a', propagate=True)

    def test_put_own_protocol_in_enabled_protocols_fails(self):
        with self.assertRaises(AssertionError):
            Fake(id='fake:a', enabled_protocols=['fake']).put()

        Fake(id='fake:a', enabled_protocols=['other']).put()

    def test_public_pem(self):
        user = Fake(id='fake:a')
        self.assertEqual([], user.keypairs)

        pem = user.public_pem()
        self.assertTrue(pem.decode().startswith('-----BEGIN PUBLIC KEY-----\n'), pem)
        self.assertTrue(pem.decode().endswith('-----END PUBLIC KEY-----\n'), pem)
        self.assertEqual(1, len(user.keypairs))
        self.assertEqual('activitypub', user.keypairs[0].protocol)
        self.assertEqual('rsa', user.keypairs[0].algorithm)
        self.assertTrue(user.keypairs[0].public_key_bytes.startswith(
            b'-----BEGIN PUBLIC KEY-----\n'))
        self.assertTrue(user.keypairs[0].private_key_bytes.startswith(
            b'-----BEGIN RSA PRIVATE KEY-----\n'))

        self.assertEqual(pem, user.key.get().public_pem())

    def test_private_pem(self):
        user = Fake(id='fake:a')
        self.assertEqual([], user.keypairs)

        pem = user.private_pem()
        self.assertTrue(pem.decode().startswith('-----BEGIN RSA PRIVATE KEY-----\n'), pem)
        self.assertTrue(pem.decode().endswith('-----END RSA PRIVATE KEY-----\n'), pem)
        self.assertEqual(1, len(user.keypairs))
        self.assertEqual('activitypub', user.keypairs[0].protocol)
        self.assertEqual('rsa', user.keypairs[0].algorithm)
        self.assertTrue(user.keypairs[0].public_key_bytes.startswith(
            b'-----BEGIN PUBLIC KEY-----\n'))
        self.assertTrue(user.keypairs[0].private_key_bytes.startswith(
            b'-----BEGIN RSA PRIVATE KEY-----\n'))

        self.assertEqual(pem, user.key.get().private_pem())

    def test_nsec(self):
        user = Fake(id='fake:a')
        self.assertEqual([], user.keypairs)

        nsec = user.nsec()
        self.assertTrue(is_bech32(nsec))
        self.assertEqual(1, len(user.keypairs))
        self.assertEqual('nostr', user.keypairs[0].protocol)
        self.assertEqual('secp256k1', user.keypairs[0].algorithm)
        self.assertIsNotNone(user.keypairs[0].public_key_bytes)
        self.assertEqual(user.keypairs[0].private_key_bytes,
                         user.key.get().keypairs[0].private_key_bytes)

    def test_npub(self):
        user = Fake(id='fake:a')
        self.assertEqual([], user.keypairs)

        npub = user.npub()
        self.assertTrue(is_bech32(npub))
        self.assertEqual(1, len(user.keypairs))
        self.assertEqual('nostr', user.keypairs[0].protocol)

    def test_hex_pubkey(self):
        user = Fake(id='fake:a')
        self.assertEqual(64, len(user.hex_pubkey()))

    def test_farcaster_key_new(self):
        user = Fake(id='fake:a')
        self.assertEqual([], user.keypairs)

        key = user.farcaster_key()
        self.assertIsInstance(key, Ed25519PrivateKey)
        self.assertEqual(1, len(user.keypairs))
        kp = user.keypairs[0]
        self.assertEqual('farcaster', kp.protocol)
        self.assertEqual('ed25519', kp.algorithm)
        self.assertEqual(32, len(kp.public_key_bytes))
        self.assertEqual(32, len(kp.private_key_bytes))
        self.assertEqual(
            key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            kp.public_key_bytes)
        # persisted
        self.assertEqual(kp.private_key_bytes,
                         user.key.get().keypairs[0].private_key_bytes)

    def test_farcaster_key_existing(self):
        first = self.user.farcaster_key()
        second = self.user.farcaster_key()
        raw = lambda k: k.private_bytes(Encoding.Raw, PrivateFormat.Raw,
                                        NoEncryption())
        self.assertEqual(raw(first), raw(second))
        self.assertEqual(1, sum(1 for kp in self.user.keypairs
                                if kp.protocol == 'farcaster'))

    def test_user_page_path(self):
        self.assertEqual('/web/y.za', self.user.user_page_path())
        self.assertEqual('/web/y.za/followers', self.user.user_page_path('followers'))

        fake_foo = self.make_user('fake:foo', cls=Fake)
        self.assertEqual('/fa/fake:handle:foo', fake_foo.user_page_path())
        self.assertEqual('/fa/fake:foo', fake_foo.user_page_path(prefer_id=True))

    def test_html_link_pictures_true(self):
        self.assert_multiline_equals(
            '<span class="logo" title="Web">🌐</span> <a class="h-card u-author mention" rel="me" href="https://y.za/" title="y.za"><span style="unicode-bidi: isolate">y.za</span></a>',
            self.user.html_link(pictures=True, handle=False))
        self.assertIsInstance(self.user.html_link(pictures=True), Markup)

        self.user.obj = Object(id='a', as2=ACTOR)
        self.assert_multiline_equals(
            '<span class="logo" title="Web">🌐</span> <a class="h-card u-author mention" rel="me" href="https://y.za/" title="Mrs. ☕ Foo"><img src="https://user.com/me.jpg" class="profile"> <span style="unicode-bidi: isolate">Mrs. ☕ Foo</span></a>',
            self.user.html_link(pictures=True, handle=False))

    def test_html_link_pictures_false(self):
        self.user.obj = Object(id='a', as2=ACTOR)
        self.assert_multiline_equals(
            '<a class="h-card u-author mention" rel="me" href="https://y.za/" title="Mrs. ☕ Foo"><span style="unicode-bidi: isolate">Mrs. ☕ Foo</span></a>',
            self.user.html_link(pictures=False, handle=False))

    def test_html_link_handle_true(self):
        self.user.obj = Object(id='a', as2=ACTOR)
        self.assert_multiline_equals(
            '<a class="h-card u-author mention" rel="me" href="https://y.za/" title="Mrs. ☕ Foo &middot; y.za"><span style="unicode-bidi: isolate">Mrs. ☕ Foo</span> &middot; y.za</a>',
            self.user.html_link(pictures=False, handle=True))

    def test_html_link_name_false(self):
        self.user.obj = Object(id='a', as2=ACTOR)
        self.assert_multiline_equals(
            '<a class="h-card u-author mention" rel="me" href="https://y.za/" title="y.za">y.za</a>',
            self.user.html_link(pictures=False, name=False))

    def test_html_link_dont_duplicate_handle_as_name(self):
        self.assert_multiline_equals(
            '<a class="h-card u-author mention" rel="me" href="https://y.za/" title="y.za">y.za</a>',
            self.user.html_link(pictures=False, name=True, handle=True))

    def test_html_link_proto(self):
        self.user.obj = Object(id='y.za', as2=ACTOR)
        self.assert_multiline_equals(
            '<a class="h-card u-author mention" rel="me" href="web:fake:y.za" title="Mrs. ☕ Foo &middot; fake:handle:y.za"><span style="unicode-bidi: isolate">Mrs. ☕ Foo</span> &middot; fake:handle:y.za</a>',
            self.user.html_link(proto=Fake, handle=True))

    def test_html_link_proto_activitypub_short(self):
        user = Fake(id='fake:x', enabled_protocols=['activitypub'])
        user.obj = Object(id='fake:profile:x', as2=ACTOR)
        self.assert_multiline_equals(
            '<a class="h-card u-author mention" rel="me" href="https://fa.brid.gy/ap/fake:x" title="@fake-handle-x@fa.brid.gy">@fake-handle-x</a>',
            user.html_link(proto=ActivityPub, handle='short', name=False))

    def test_html_link_proto_fallback(self):
        self.user.obj = Object(id='y.za', as2=ACTOR)
        self.assert_multiline_equals(
            '<a class="h-card u-author mention" rel="me" href="http://localhost/y.za" title="Mrs. ☕ Foo &middot; @y.za@web.brid.gy"><span style="unicode-bidi: isolate">Mrs. ☕ Foo</span> &middot; @y.za@web.brid.gy</a>',
            self.user.html_link(proto=ActivityPub, proto_fallback=True, handle=True))

    def test_html_link_escapes(self):
        user = self.make_user('fake:"><b>x', cls=Fake, obj_as1={
            'displayName': '<script>alert(1)</script>',
            'image': 'http://pic/"onerror="alert(1)',
        })
        self.assert_multiline_equals(
            '<span class="logo" title="Fake"><img src="fake-logo"></span> <a class="h-card u-author mention" rel="me" href="web:fake:&#34;&gt;&lt;b&gt;x" title="&lt;script&gt;alert(1)&lt;/script&gt; &middot; fake:handle:&#34;&gt;&lt;b&gt;x"><img src="http://pic/&#34;onerror=&#34;alert(1)" class="profile"> <span style="unicode-bidi: isolate">&lt;script&gt;alert(1)&lt;/script&gt;</span> &middot; fake:handle:&#34;&gt;&lt;b&gt;x</a>',
            user.html_link(pictures=True))

    def test_html_link_non_web_picture(self):
        user = self.make_user('fake:x', cls=Fake, obj_as1={
            'image': 'javascript:alert(1)',
        })
        self.assert_multiline_equals(
            '<span class="logo" title="Fake"><img src="fake-logo"></span> <a class="h-card u-author mention" rel="me" href="web:fake:x" title="fake:handle:x">fake:handle:x</a>',
            user.html_link(pictures=True))

    def test_html_link_proto_not_enabled(self):
        with self.assertRaises(AssertionError):
            self.user.html_link(proto=ExplicitFake)

    def test_is_web_url(self):
        for url in 'y.za', '//y.za', 'http://y.za', 'https://y.za':
            self.assertTrue(self.user.is_web_url(url), url)

        for url in (None, '', 'user', 'com', 'com.user', 'ftp://y.za',
                    'https://user', '://y.za'):
            self.assertFalse(self.user.is_web_url(url), url)

    def test_is_web_url_ignore_www(self):
        user = ActivityPub(id='https://mas.to/users/foo')
        self.assertFalse(user.is_web_url('https://www.mas.to/users/foo'))
        self.assertTrue(user.is_web_url('https://www.mas.to/users/foo',
                                        ignore_www=True))

    def test_name(self):
        self.assertEqual('y.za', self.user.name())

        self.user.obj = Object(id='a', as2={'id': 'abc'})
        self.assertEqual('y.za', self.user.name())

        self.user.obj = Object(id='a', as2={'name': 'alice'})
        self.assertEqual('alice', self.user.name())

    def test_handle(self):
        self.assertEqual('y.za', self.user.handle)

    def test_handle_pay_level_domain(self):
        self.assertEqual('foo.com', Web(id='foo.com').handle_pay_level_domain)
        self.assertEqual('foo.com', Web(id='bar.foo.com').handle_pay_level_domain)
        self.assertEqual('foo.com', Fake(id='fake:a@foo.com').handle_pay_level_domain)
        self.assertEqual('foo.com', Fake(id='fake:b.foo.com').handle_pay_level_domain)
        self.assertIsNone(Fake(id='fake:eve').handle_pay_level_domain)


    @patch.object(Fake, 'HANDLES_PER_PAY_LEVEL_DOMAIN', 2)
    def test_handles_per_pay_level_domain(self):
        alice = self.make_user(id='fake:alice.foo.com', cls=Fake, obj_as1={'x': 'y'})
        self.assertEqual('foo.com', alice.handle_pay_level_domain)
        self.assertIsNone(alice.status)

        frank = self.make_user(id='fake:frank.foo.com', cls=Fake, obj_as1={'x': 'y'},
                               manual_opt_out=True)
        self.assertEqual('foo.com', frank.handle_pay_level_domain)
        self.assertEqual('opt-out', frank.status)

        bob = self.make_user(id='fake:bob.foo.com', cls=Fake, obj_as1={'x': 'y'})
        self.assertEqual('foo.com', bob.handle_pay_level_domain)
        self.assertIsNone(bob.status)

        self.assertEqual(
            3, Fake.query(Fake.handle_pay_level_domain == 'foo.com').count())

        # new user over the max on this pay level domain
        eve = self.make_user(id='fake:eve.foo.com', cls=Fake, obj_as1={'x': 'y'})
        self.assertEqual(models.OVER_LIMIT, eve.handle_pay_level_domain)
        self.assertEqual('over-handle-domain-limit', eve.status)
        self.assertEqual("handle's domain has too many users on it",
                         eve.status_description())
        self.assertIsInstance(eve.status_description(), Markup)

        # original users should still be ok
        for user in alice, bob:
            user = user.key.get()
            self.assertEqual('foo.com', user.handle_pay_level_domain)
            self.assertIsNone(user.status)

        # TODO
        # changing frank's status should trigger recomputing handle_pay_level_domain
        #
        # frank.manual_opt_out = False
        # # ???
        # # frank.put()
        # # frank = frank.key.get()
        # self.assertEqual(models.OVER_LIMIT, frank.handle_pay_level_domain)
        # self.assertEqual('over-handle-domain-limit', frank.status)

    def test_handle_as_domain(self):
        self.assertEqual('fake-handle-user', Fake(id='fake:user').handle_as_domain)
        self.assertEqual('fake-handle-user', Fake(id='fake:uSeR').handle_as_domain)
        self.assertEqual('fake-handle-alice-bob',
                         Fake(id='fake:alice_bob').handle_as_domain)
        self.assertEqual('fake-handle-alice-bob-jones',
                         Fake(id='fake:alice~bob:jones').handle_as_domain)

        user = Fake(id='fake:alice', verified_domain='foo.com')
        self.assertEqual('foo.com', user.handle_as_domain)

    def test_id_as(self):
        user = self.make_user('fake:user', cls=Fake)
        self.assertEqual('fake:user', user.id_as(Fake))
        self.assertEqual('fake:user', user.id_as('fake'))

        self.assertEqual('https://fa.brid.gy/ap/fake:user', user.id_as('ap'))
        user.enabled_protocols = ['activitypub']
        user.put()
        self.assertEqual('https://fa.brid.gy/ap/fake:user', user.id_as('ap'))

    def test_all_ids(self):
        user = self.make_user('fake:user', cls=Fake)
        self.assertEqual(['uri:fake:user'], user.all_ids())
        self.assertEqual(['uri:fake:user', 'other:u:fake:user'],
                         user.all_ids(default_protocols=True))

        user.enabled_protocols = ['activitypub', 'atproto']
        user.copies = [Target(protocol='atproto', uri='did:plc:abc')]
        user.put()

        self.assert_equals([
            'uri:fake:user',
            'https://fa.brid.gy/ap/fake:user',
            'did:plc:abc',
        ], user.all_ids())
        self.assert_equals([
            'uri:fake:user',
            'https://fa.brid.gy/ap/fake:user',
            'did:plc:abc',
            'other:u:fake:user',
        ], user.all_ids(default_protocols=True))

        self.assert_equals(['uri:fake:user', 'did:plc:abc'],
                           user.all_ids(except_=ActivityPub))

    def test_handle_as(self):
        user = self.make_user('fake:user', cls=Fake)
        self.assertEqual('fake:handle:user', user.handle_as(Fake))
        self.assertEqual('fake:handle:user', user.handle_as('fake'))
        self.assertEqual('@fake-handle-user@fa.brid.gy', user.handle_as('ap'))
        self.assertEqual('@fake-handle-user', user.handle_as('ap', short=True))

    def test_handle_as_web_custom_username(self, *_):
        self.user.obj.our_as1 = {
            'objectType': 'person',
            'url': 'acct:alice@y.za',
        }
        self.assertEqual('alice', self.user.username())
        self.assertEqual('@y.za@web.brid.gy', self.user.handle_as('ap'))

    def test_handle_as_atproto_custom_handle(self, *_):
        self.assertEqual('y.za.web.brid.gy', self.user.handle_as(ATProto))

        self.user.copies = [Target(uri='did:plc:user', protocol='atproto')]
        self.assertEqual('y.za.web.brid.gy', self.user.handle_as(ATProto))

        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://ha.nl'],
        })
        self.assertEqual('ha.nl', self.user.handle_as(ATProto))

    def test_enable_protocol_activitypub_removes_movedTo(self):
        user = self.make_user('efake:user', cls=ExplicitFake,
                              obj_as1={'objectType': 'person', 'id': 'efake:user'})
        extra_as1 = {'movedTo': 'http://in.st/to', 'alsoKnownAs': ['http://in.st/to']}
        user.obj.update(extra_as1=extra_as1)

        user.enable_protocol(Fake)
        self.assertEqual(extra_as1, user.obj_key.get().extra_as1)

        user.enable_protocol(ActivityPub)
        self.assertEqual({'alsoKnownAs': ['http://in.st/to']},
                         user.obj_key.get().extra_as1)

    def test_enable_protocol_activitypub_already_enabled_keeps_movedTo(self):
        user = self.make_user('efake:user', cls=ExplicitFake,
                              enabled_protocols=['activitypub'],
                              obj_as1={'objectType': 'person', 'id': 'efake:user'})
        user.obj.update(extra_as1={'movedTo': 'http://in.st/to'})

        user.enable_protocol(ActivityPub)
        self.assertEqual({'movedTo': 'http://in.st/to'}, user.obj_key.get().extra_as1)

    @patch.object(Fake, 'handle', None)
    def test_enable_protocol_no_handle(self):
        user = self.make_user(cls=Fake, id='fake:user')
        with self.assertRaises(common.ErrorButDoNotRetryTask):
            user.enable_protocol(ExplicitFake)

    def test_enable_protocol_external_id(self):
        self.make_user('efake.brid.gy', cls=Web)
        user = self.make_user('other:user', cls=OtherFake,
                              obj_as1=EXTERNAL_ID_ACTOR)

        with self.assertRaises(common.ErrorButDoNotRetryTask):
            user.enable_protocol(ExplicitFake)

        user = user.key.get()
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], ExplicitFake.created_for)
        self.assertEqual([DM(protocol='efake', type='external-id')], user.sent_dms)
        self.assert_sent(ExplicitFake, user, 'external-id', "Hi! Your account can't be bridged to efake-phrase because it's already there as efake:alice.")

    def test_enable_protocol_external_id_and_our_copy(self):
        self.make_user('efake.brid.gy', cls=Web)
        user = self.make_user('other:user', cls=OtherFake,
                              obj_as1=EXTERNAL_ID_ACTOR,
                              enabled_protocols=['efake'],
                              copies=[Target(uri='efake:ours', protocol='efake')])

        user.enable_protocol(ExplicitFake)

        self.assertEqual(['efake'], user.key.get().enabled_protocols)
        self.assertEqual([DM(protocol='efake', type='welcome')],
                         user.key.get().sent_dms)

    def test_enable_protocol_canonical_external_id(self):
        self.make_user('efake.brid.gy', cls=Web)
        user = self.make_user('other:user', cls=OtherFake,
                              obj_as1=CANONICAL_ID_ACTOR)

        with self.assertRaises(common.ErrorButDoNotRetryTask):
            user.enable_protocol(ExplicitFake)

        user = user.key.get()
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], ExplicitFake.created_for)
        self.assertEqual([DM(protocol='efake', type='canonical-external-id')],
                         user.sent_dms)
        self.assert_sent(ExplicitFake, user, 'canonical-external-id', "Hi! Your account can't be bridged to efake-phrase because it's a copy of unknown:alice. Bridge that account instead!")

    def test_enable_protocol_canonical_external_id_already_enabled(self):
        self.make_user('efake.brid.gy', cls=Web)
        user = self.make_user('other:user', cls=OtherFake,
                              obj_as1=CANONICAL_ID_ACTOR,
                              enabled_protocols=['efake'],
                              copies=[Target(uri='efake:ours', protocol='efake')])

        user.enable_protocol(ExplicitFake)

        self.assertEqual(['efake'], user.key.get().enabled_protocols)

    def test_enable_protocol_external_id_escapes_uri(self):
        self.make_user('efake.brid.gy', cls=Web)
        user = self.make_user('other:user', cls=OtherFake, obj_as1={
            'objectType': 'person',
            'urls': [{'value': 'efake:<b>alice', 'rel': 'alternate'}],
        })

        with self.assertRaises(common.ErrorButDoNotRetryTask):
            user.enable_protocol(ExplicitFake)

        self.assert_sent(ExplicitFake, user, 'external-id', "Hi! Your account can't be bridged to efake-phrase because it's already there as efake:&lt;b&gt;alice.")

    def test_get_external_id(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'url': 'http://in.st/alice',
            'urls': [
                'http://in.st/alice',
                {'value': 'at://did:plc:alice', 'rel': 'alternate'},
                {'value': NPUB_URI, 'rel': 'alternate'},
                {
                    'value': 'http://ot.her/alice',
                    'rel': 'canonical',
                    'mimeType': 'application/activity+json',
                },
            ],
        })
        self.assertEqual('did:plc:alice', user.get_external_id(ATProto))
        self.assertEqual(PUBKEY_URI, user.get_external_id(Nostr))
        self.assertEqual('http://ot.her/alice', user.get_external_id(ActivityPub))
        self.assertIsNone(user.get_external_id(Farcaster))

    def test_get_external_id_in_url(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'url': {'value': 'did:plc:alice', 'rel': 'canonical'},
        })
        self.assertEqual('did:plc:alice', user.get_external_id(ATProto))

    def test_get_external_id_self(self):
        user = self.make_user('efake:alice', cls=ExplicitFake, obj_as1={
            'objectType': 'person',
            'id': 'efake:alice',
            'url': {'value': 'efake:alice', 'rel': 'canonical'},
        })
        self.assertIsNone(user.get_external_id(ExplicitFake))

    def test_get_external_id_no_profile(self):
        user = self.make_user('fake:user', cls=Fake)
        self.assertIsNone(user.get_external_id(ATProto))

    def test_get_external_id_not_proxy_link(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': ['at://did:plc:alice', {'value': 'at://did:plc:bob'}],
        })
        self.assertIsNone(user.get_external_id(ATProto))

    def test_get_external_id_other_did_method(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{'value': 'did:key:alice', 'rel': 'alternate'}],
        })
        self.assertIsNone(user.get_external_id(ATProto))

    def test_get_external_id_our_copy(self):
        user = self.make_user(
            'fake:user', cls=Fake,
            copies=[Target(uri='did:plc:alice', protocol='atproto')],
            obj_as1={
                'objectType': 'person',
                'urls': [
                    {'value': 'did:plc:alice', 'rel': 'alternate'},
                    {'value': 'at://did:plc:alice', 'rel': 'alternate'},
                ],
            })
        self.assertIsNone(user.get_external_id(ATProto))

    def test_get_external_id_our_copy_enabled(self):
        user = self.make_user(
            'fake:user', cls=Fake, enabled_protocols=['efake'],
            copies=[Target(uri='efake:ours', protocol='efake')],
            obj_as1=EXTERNAL_ID_ACTOR)
        self.assertIsNone(user.get_external_id(ExplicitFake))

    def test_get_external_id_our_copy_not_enabled(self):
        user = self.make_user(
            'fake:user', cls=Fake,
            copies=[Target(uri='efake:ours', protocol='efake')],
            obj_as1=EXTERNAL_ID_ACTOR)
        self.assertEqual('efake:alice', user.get_external_id(ExplicitFake))

    def test_get_external_id_enabled_no_copy(self):
        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['efake'],
                              copies=[], obj_as1=EXTERNAL_ID_ACTOR)
        self.assertEqual('efake:alice', user.get_external_id(ExplicitFake))

    def test_get_external_id_protocol_without_copies(self):
        actor = {
            'objectType': 'person',
            'urls': [{
                'value': 'http://in.st/alice',
                'rel': 'alternate',
                'mimeType': 'application/activity+json',
            }],
        }
        user = self.make_user('fake:user', cls=Fake, obj_as1=actor)
        self.assertEqual('http://in.st/alice', user.get_external_id(ActivityPub))

        user = self.make_user('fake:enabled', cls=Fake, obj_as1=actor,
                              enabled_protocols=['activitypub'])
        self.assertIsNone(user.get_external_id(ActivityPub))

    def test_get_external_id_enabled_but_has_status(self):
        """eg external-id or opted out, so we're not actually bridging them."""
        actor = {
            'objectType': 'person',
            'summary': '#nobridge',
            'urls': [{
                'value': 'http://in.st/alice',
                'rel': 'alternate',
                'mimeType': 'application/activity+json',
            }, {
                'value': 'efake:alice',
                'rel': 'alternate',
            }],
        }
        user = self.make_user(
            'fake:user', cls=Fake, obj_as1=actor,
            enabled_protocols=['activitypub', 'efake'],
            copies=[Target(uri='efake:ours', protocol='efake')])
        self.assertEqual('nobridge', user.status)
        self.assertEqual('http://in.st/alice', user.get_external_id(ActivityPub))
        self.assertEqual('efake:alice', user.get_external_id(ExplicitFake))

    def test_get_external_id_our_domain(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{
                'value': 'https://fa.brid.gy/ap/fake:user',
                'rel': 'alternate',
                'mimeType': 'application/activity+json',
            }, {
                'value': 'at://user.fake.brid.gy',
                'rel': 'alternate',
            }],
        })
        self.assertIsNone(user.get_external_id(ActivityPub))
        self.assertIsNone(user.get_external_id(ATProto))

    def test_get_external_id_our_copy_other_form(self):
        for proto, copy, link in (
            (ATProto, 'did:plc:alice', 'at://did:plc:alice/app.bsky.actor.profile/self'),
            (Nostr, PUBKEY_URI, NPUB_URI),
        ):
            with self.subTest(link=link):
                user = self.make_user(
                    f'fake:{proto.LABEL}', cls=Fake,
                    copies=[Target(uri=copy, protocol=proto.LABEL)],
                    obj_as1={
                        'objectType': 'person',
                        'urls': [{'value': link, 'rel': 'alternate'}],
                    })
                self.assertIsNone(user.get_external_id(proto))

    def test_get_external_id_similar_to_our_copy(self):
        user = self.make_user(
            'fake:user', cls=Fake,
            copies=[Target(uri='did:web:foo.com', protocol='atproto')],
            obj_as1={
                'objectType': 'person',
                'urls': [{'value': 'did:web:foo.com.evil.net', 'rel': 'alternate'}],
            })
        self.assertEqual('did:web:foo.com.evil.net', user.get_external_id(ATProto))

    def test_get_canonical_external_id(self):
        for i, uri in enumerate(('at://did:plc:other', 'nostr:npub1other',
                                 'unknown:other', 'https://twitter.com/alice')):
            with self.subTest(uri=uri):
                user = self.make_user(f'fake:user-{i}', cls=Fake, obj_as1={
                    'objectType': 'person',
                    'urls': [
                        'http://in.st/alice',
                        {'value': 'efake:alt', 'rel': 'alternate'},
                        {'value': uri, 'rel': 'canonical'},
                    ],
                })
                self.assertEqual(uri, user.get_canonical_external_id())

    def test_get_canonical_external_id_in_url(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'url': {'value': 'did:plc:other', 'rel': 'canonical'},
        })
        self.assertEqual('did:plc:other', user.get_canonical_external_id())

    def test_get_canonical_external_id_no_profile(self):
        user = self.make_user('fake:user', cls=Fake)
        self.assertIsNone(user.get_canonical_external_id())

    def test_get_canonical_external_id_alternate(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1=EXTERNAL_ID_ACTOR)
        self.assertIsNone(user.get_canonical_external_id())

    def test_get_canonical_external_id_self(self):
        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'url': {'value': 'fake:user', 'rel': 'canonical'},
        })
        self.assertIsNone(user.get_canonical_external_id())

    def test_get_canonical_external_id_our_copy_on_other_protocol(self):
        user = self.make_user(
            'fake:user', cls=Fake,
            copies=[Target(uri='did:plc:alice', protocol='atproto')],
            obj_as1={
                'objectType': 'person',
                'url': {'value': 'at://did:plc:alice', 'rel': 'canonical'},
            })
        self.assertIsNone(user.get_canonical_external_id())

    def test_get_canonical_external_id_same_host(self):
        user = self.make_user('https://in.st/users/alice', cls=ActivityPub, obj_as1={
            'objectType': 'person',
            'url': {'value': 'https://in.st/@alice', 'rel': 'canonical'},
        })
        self.assertEqual('https://in.st/@alice', user.get_canonical_external_id())

    def test_get_canonical_external_id_other_host(self):
        user = self.make_user('https://in.st/users/alice', cls=ActivityPub, obj_as1={
            'objectType': 'person',
            'url': {'value': 'https://ot.her/alice', 'rel': 'canonical'},
        })
        self.assertEqual('https://ot.her/alice', user.get_canonical_external_id())

    def test_get_canonical_external_id_self_other_form(self):
        self.store_object(id='did:plc:alice', raw={**DID_DOC, 'id': 'did:plc:alice'})
        user = self.make_user('did:plc:alice', cls=ATProto, obj_as1={
            'objectType': 'person',
            'url': {'value': 'at://did:plc:alice', 'rel': 'canonical'},
        })
        self.assertIsNone(user.get_canonical_external_id())

    def test_get_canonical_external_id_web_same_domain(self):
        user = self.make_user('foo.com', cls=Web, obj_as1={
            'objectType': 'person',
            'id': 'https://foo.com/',
            'urls': [{'value': 'https://foo.com/about', 'rel': 'canonical'}],
        })
        self.assertIsNone(user.get_canonical_external_id())

    def test_get_canonical_external_id_web_similar_domain(self):
        for uri in 'https://notfoo.com/', 'https://ot.her/foo.com':
            with self.subTest(uri=uri):
                user = self.make_user('foo.com', cls=Web, obj_as1={
                    'objectType': 'person',
                    'id': 'https://foo.com/',
                    'urls': [{'value': uri, 'rel': 'canonical'}],
                })
                self.assertEqual(uri, user.get_canonical_external_id())

    def test_get_canonical_external_id_our_copy_other_form(self):
        user = self.make_user(
            'fake:user', cls=Fake,
            copies=[Target(uri=PUBKEY_URI, protocol='nostr')],
            obj_as1={
                'objectType': 'person',
                'url': {'value': NPUB_URI, 'rel': 'canonical'},
            })
        self.assertIsNone(user.get_canonical_external_id())

    def test_get_canonical_external_id_similar_to_our_copy(self):
        user = self.make_user(
            'fake:user', cls=Fake,
            copies=[Target(uri='did:web:foo.com', protocol='atproto')],
            obj_as1={
                'objectType': 'person',
                'url': {'value': 'did:web:foo.com.evil.net', 'rel': 'canonical'},
            })
        self.assertEqual('did:web:foo.com.evil.net',
                         user.get_canonical_external_id())

    def test_get_canonical_external_id_our_domain(self):
        for i, uri in enumerate(('https://bsky.brid.gy/ap/did:plc:other',
                                 'https://fed.brid.gy/other.com')):
            with self.subTest(uri=uri):
                user = self.make_user(f'fake:user{i}', cls=Fake, obj_as1={
                    'objectType': 'person',
                    'url': {'value': uri, 'rel': 'canonical'},
                })
                self.assertIsNone(user.get_canonical_external_id())

    def test_load_multi(self):
        # obj_key is None
        alice = Fake(id='alice.com')
        alice.put()

        # obj_key points to nonexistent entity
        bob = Fake(id='bob.com', obj_key=Object(id='bob').key)
        bob.put()

        user = self.user.key.get(use_cache=False)
        self.assertFalse(hasattr(user, '_obj'))
        self.assertFalse(hasattr(alice, '_obj'))
        self.assertIsNone(bob._obj)

        User.load_multi([user, alice, bob])
        self.assertIsNotNone(user._obj)
        self.assertIsNone(alice._obj)
        self.assertIsNone(bob._obj)

    def test_status(self):
        self.assertIsNone(self.user.status)

        user = self.make_user('fake:user', cls=Fake, obj_as1={
            'summary': 'I like this',
        })
        self.assertIsNone(user.status)

        user.obj.our_as1.update({
            'summary': 'well #nobot yeah',
        })
        self.assertEqual('nobot', user.status)

        user.obj.our_as1.update({
            'summary': '🤷',
            # This is Mastodon's HTML around hashtags
            'displayName': '<a href="..." class="hashtag">#<span>nobridge</span></a>',
        })
        self.assertEqual('nobridge', user.status)

        user.obj.our_as1.update({
            'displayName': 'hi',
            'bridgeable': False,
        })
        self.assertEqual('opt-out', user.status)

        user = User(manual_opt_out=True)
        self.assertEqual('opt-out', user.status)

    def test_status_private(self):
        self.user.enabled_protocols = []
        self.user.obj.our_as1 = {
            'to': [{'objectType': 'group', 'alias': '@unlisted'}],
        }
        self.assertEqual('private', self.user.status)

    def test_status_movedTo(self):
        self.user.obj.our_as1 = {
            'movedTo': 'http://ot/her',
        }
        self.assertEqual('moved', self.user.status)

    def test_status_movedTo_extra_as1(self):
        # only the user's bridged account moved, not their native account
        self.user.obj.our_as1 = {'foo': 'bar'}
        self.user.obj.extra_as1 = {'movedTo': 'http://ot/her'}
        self.assertIsNone(self.user.status)

    def test_status_migrated_out_overrides_private_nobot(self):
        self.user.enabled_protocols = []
        self.user.obj.extra_as1 = {'movedTo': 'http://ot/her'}

        for our_as1, status in (
                ({'to': [{'objectType': 'group', 'alias': '@unlisted'}]}, None),
                ({'summary': '#nobot'}, None),
                ({'summary': '#nobridge'}, 'nobridge'),
        ):
            with self.subTest(our_as1=our_as1):
                self.user.obj.our_as1 = our_as1
                self.assertEqual(status, self.user.status)

    def test_status_nobridge_overrides_enabled_protocols(self):
        self.assertIsNone(self.user.status)

        self.user.obj.our_as1 = {'summary': '#nobridge'}
        self.user.obj.put()
        self.user.enabled_protocols = ['activitypub']
        self.assertEqual('nobridge', self.user.status)

    @patch.object(Fake, 'REQUIRES_AVATAR', True)
    def test_requires_avatar(self):
        user = self.make_user(id='fake:user', cls=Fake,
                              obj_as1={'displayName': 'Alice'})
        self.assertEqual('requires-avatar', user.status)

        user.enabled_protocols = ['efake']
        self.assertEqual('requires-avatar', user.status)

        user.obj.our_as1['image'] = 'http://pic'
        self.assertIsNone(user.status)

    @patch.object(Fake, 'REQUIRES_NAME', True)
    def test_requires_name(self):
        user = self.make_user(id='fake:user', cls=Fake,
                              obj_as1={'image': 'http://pic'})
        self.assertEqual('requires-name', user.status)

        user.obj.our_as1['displayName'] = 'fake:user'
        self.assertEqual('requires-name', user.status)

        user.obj.our_as1['displayName'] = 'fake:handle:user'
        self.assertEqual('requires-name', user.status)

        user.enabled_protocols = ['efake']
        self.assertEqual('requires-name', user.status)

        user.obj.our_as1['displayName'] = 'Alice'
        self.assertIsNone(user.status)

    @patch.object(Fake, 'REQUIRES_OLD_ACCOUNT', True)
    def test_requires_old_account(self):
        user = self.make_user(id='fake:user', cls=Fake, obj_as1={'foo': 'bar'})
        self.assertIsNone(user.status)

        too_young = util.now() - common.OLD_ACCOUNT_AGE + timedelta(minutes=1)
        user.obj.our_as1['published'] = too_young.isoformat()
        self.assertEqual('requires-old-account', user.status)

        user.enabled_protocols = ['efake']
        self.assertEqual('requires-old-account', user.status)

        # no time zone, assume UTC
        user.obj.our_as1['published'] = too_young.replace(tzinfo=None).isoformat()
        self.assertEqual('requires-old-account', user.status)

        user.obj.our_as1['published'] = 'not a date'
        self.assertIsNone(user.status)

        user.obj.our_as1['published'] = (too_young - timedelta(minutes=2)).isoformat()
        self.assertIsNone(user.status)

    def test_status_manual_opt_out_false_overrides_spam_filters(self):
        too_young = util.now() - common.OLD_ACCOUNT_AGE + timedelta(minutes=1)
        user = self.make_user(id='fake:user', cls=Fake, manual_opt_out=False,
                              obj_as1={'published': too_young.isoformat()})
        self.assertIsNone(user.status)

        with (patch.object(Fake, 'REQUIRES_OLD_ACCOUNT', True),
              patch.object(Fake, 'REQUIRES_NAME', True),
              patch.object(Fake, 'REQUIRES_AVATAR', True)):
            self.assertIsNone(user.status)

    def test_get_copy(self):
        user = Fake(id='x')
        self.assertEqual('x', user.get_copy(Fake))
        self.assertIsNone(user.get_copy(OtherFake))

        user.copies.append(Target(uri='fake:foo', protocol='fake'))
        self.assertIsNone(user.get_copy(OtherFake))

        self.assertIsNone(user.get_copy(OtherFake))
        user.copies = [Target(uri='other:foo', protocol='other')]
        self.assertEqual('other:foo', user.get_copy(OtherFake))

        self.assertIsNone(OtherFake().get_copy(Fake))

    def test_count_followers(self):
        self.assertEqual((0, 0), self.user.count_followers())

        Follower(from_=self.user.key, to=Fake(id='a').key).put()
        Follower(from_=self.user.key, to=Fake(id='b').key).put()
        Follower(from_=Fake(id='c').key, to=self.user.key).put()

        # cached in both memcache and memory
        user = Web.get_by_id('y.za')
        self.assertEqual((0, 0), user.count_followers())

        # clear memory cache, still cached in memcache
        user.count_followers.cache.clear()
        self.assertEqual((0, 0), user.count_followers())

        # clear both
        memcache.pickle_memcache.clear()
        user.count_followers.cache.clear()
        self.assertEqual((1, 2), user.count_followers())

    def test_count_followers_protocol_bot_user(self):
        bot = self.make_user(id='fa.brid.gy', cls=Web)
        Follower(from_=bot.key, to=Fake(id='b').key).put()
        Follower(from_=Fake(id='c').key, to=bot.key).put()
        self.assertEqual((0, 0), bot.count_followers())

    def test_is_enabled_default_enabled_protocols(self):
        web = self.make_user('a.com', cls=Web)

        self.assertTrue(ActivityPub(id='').is_enabled(Web))
        self.assertTrue(ActivityPub(id='').is_enabled(ActivityPub))
        self.assertTrue(Fake(id='').is_enabled(OtherFake))
        self.assertTrue(ATProto(id='').is_enabled(Web))

        self.assertFalse(ActivityPub(id='').is_enabled(ATProto))
        self.assertFalse(ATProto(id='').is_enabled(ActivityPub))
        self.assertFalse(web.is_enabled(ActivityPub))
        self.assertFalse(web.is_enabled(ATProto))
        self.assertFalse(ExplicitFake(id='').is_enabled(Fake))
        self.assertFalse(ExplicitFake(id='').is_enabled(OtherFake))
        self.assertFalse(ExplicitFake(id='').is_enabled(Web))
        self.assertFalse(Fake(id='').is_enabled(ExplicitFake))
        self.assertFalse(OtherFake(id='').is_enabled(ExplicitFake))

    def test_is_enabled_default_enabled_protocols_explicit(self):
        self.user.enabled_protocols = ['atproto']
        self.assertTrue(self.user.is_enabled(ATProto, explicit=True))

        assert 'other' in Web.DEFAULT_ENABLED_PROTOCOLS
        self.assertFalse(self.user.is_enabled(OtherFake, explicit=True))

    def test_is_enabled_enabled_protocols_overrides_nobot(self):
        user = self.make_user('efake:user', cls=ExplicitFake,
                              obj_as1={'summary': '#nobot'})
        self.assertFalse(user.is_enabled(Web))
        self.assertEqual('nobot', user.status)

        user.enabled_protocols = ['web']
        self.assertTrue(user.is_enabled(Web))
        self.assertIsNone(user.status)

        # manual opt out should still take precedence though
        user.manual_opt_out = True
        self.assertFalse(user.is_enabled(Web))
        self.assertEqual('opt-out', user.status)

    def test_is_enabled_enabled_protocols_overrides_non_public_profile_opt_out(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto,
                              obj_bsky={
                                  **ACTOR_PROFILE_BSKY,
                                  'labels': {
                                      'values': [{'val': NO_UNAUTHENTICATED_LABEL}],
                                  },
                              })
        self.assertFalse(user.is_enabled(Web))
        self.assertEqual('private', user.status)

        user.enabled_protocols = ['web']
        user.put()
        self.assertTrue(user.is_enabled(Web))
        self.assertIsNone(user.status)

    def test_is_enabled_manual_opt_out(self):
        user = self.make_user('user.com', cls=Web,
                              enabled_protocols=['activitypub'])
        self.assertTrue(user.is_enabled(ActivityPub))

        user.manual_opt_out = True
        user.put()
        self.assertFalse(user.is_enabled(ActivityPub))

        user.enabled_protocols = ['activitypub']
        user.put()
        self.assertFalse(user.is_enabled(ActivityPub))

    def test_is_enabled_enabled_protocols(self):
        user = self.make_user(id='efake:foo', cls=ExplicitFake)
        self.assertFalse(user.is_enabled(Fake))

        user.enabled_protocols = ['web']
        user.put()
        self.assertFalse(user.is_enabled(Fake))

        user.enabled_protocols = ['web', 'fake']
        user.put()
        self.assertTrue(user.is_enabled(Fake))

    def test_is_enabled_protocol_bot_users(self):
        # protocol bot users should always be enabled to *other* protocols
        self.assertTrue(Web(id='efake.brid.gy').is_enabled(Fake))
        self.assertTrue(Web(id='fa.brid.gy').is_enabled(ExplicitFake))
        self.assertTrue(Web(id='other.brid.gy').is_enabled(Fake))
        self.assertTrue(Web(id='ap.brid.gy').is_enabled(ATProto))
        self.assertTrue(Web(id='bsky.brid.gy').is_enabled(ActivityPub))

        # ...but not to their own protocol
        self.assertFalse(Web(id='ap.brid.gy').is_enabled(ActivityPub))
        self.assertFalse(Web(id='bsky.brid.gy').is_enabled(ATProto))

    def test_update_keeps_other_writers_changes(self):
        user = self.make_user('fake:user', cls=Fake)

        # another request enables a protocol after we've loaded the user
        other = user.key.get(use_cache=False, use_global_cache=False)
        other.enabled_protocols = ['efake']
        other.put(use_cache=False)

        dm = DM(protocol='efake', type='welcome')
        user.update(lambda u: u.add('sent_dms', dm))
        self.assertEqual([dm], user.sent_dms)

        stored = user.key.get(use_cache=False, use_global_cache=False)
        self.assertEqual([dm], stored.sent_dms)
        self.assertEqual(['efake'], stored.enabled_protocols)

    def test_update_props(self):
        user = self.make_user('fake:user', cls=Fake)
        self.modify_elsewhere(user, enabled_protocols=['efake'])

        got = user.update(send_notifs='none', is_donor=True)
        self.assertEqual('none', user.send_notifs)
        self.assertTrue(user.is_donor)

        for stored in got, user.key.get(use_cache=False, use_global_cache=False):
            self.assertEqual('none', stored.send_notifs)
            self.assertTrue(stored.is_donor)
            self.assertEqual(['efake'], stored.enabled_protocols)
            self.assertEqual(util.as_utc(stored.updated), util.as_utc(user.updated))

    def test_update_fn_and_props(self):
        with self.assertRaises(AssertionError):
            self.user.update(lambda u: None, send_notifs='none')

    def test_generate_keys_already_generated_elsewhere(self):
        for fn in (User.public_pem, User.private_pem, User.nsec, User.hex_pubkey,
                   lambda user: user.farcaster_key().private_bytes_raw()):
            with self.subTest(fn=fn):
                user = self.make_user('fake:user', cls=Fake, keypairs=[])
                other = user.key.get(use_cache=False, use_global_cache=False)
                expected = fn(other)
                memcache.memcache.flush_all()
                memcache.pickle_memcache.flush_all()

                self.assertEqual(expected, fn(user))
                stored = user.key.get(use_cache=False, use_global_cache=False)
                self.assertEqual(1, len(stored.keypairs))
                self.assertEqual(stored.keypairs, user.keypairs)

    def test_user_writes_keep_other_changes(self):
        actor = {
            'objectType': 'person',
            'id': 'fake:profile:user',
            'displayName': 'Ms User',
        }
        Fake.fetchable['fake:profile:user'] = actor
        self.store_object(id='https://exam.pl/list', csv='#domain\nbad.com',
                          source_protocol='web')
        self.make_user('fake:user', cls=Fake, enabled_protocols=['other'],
                       obj_id='fake:profile:user', obj_as1=actor,
                       blocks=[Object(id='https://exam.pl/list').key])

        for fn in (
                lambda user: user.reload_profile(),
                lambda user: user.enable_protocol(ExplicitFake),
                lambda user: user.disable_protocol(OtherFake),
                lambda user: user.remove_domain_blocklist('https://exam.pl/list'),
        ):
            with self.subTest(fn=fn):
                user = Fake.get_by_id('fake:user')
                self.modify_elsewhere(user, manual_opt_out=True)

                fn(user)
                stored = user.key.get(use_cache=False, use_global_cache=False)
                self.assertTrue(stored.manual_opt_out)

                self.modify_elsewhere(user, manual_opt_out=None)

    def test_get_or_create_keeps_other_changes(self):
        user = self.make_user('fake:user', cls=Fake)
        orig = Fake.get_canonical_external_id

        # another request opts the user out after get_or_create loads them
        def opt_out(self_):
            self.modify_elsewhere(user, manual_opt_out=True)
            return orig(self_)

        with patch.object(Fake, 'get_canonical_external_id', opt_out):
            Fake.get_or_create('fake:user', enabled_protocols=['efake'])

        stored = user.key.get(use_cache=False, use_global_cache=False)
        self.assertTrue(stored.manual_opt_out)
        self.assertEqual(['efake'], stored.enabled_protocols)

    def test_add_to_copies_updates_memcache(self):
        cache_key = memcache.memoize_key(
            models.get_original_user_key, 'other:x')
        self.assertIsNone(memcache.pickle_memcache.get(cache_key))

        user = Fake(id='fake:x')
        copy = Target(protocol='other', uri='other:x')
        user.add('copies', copy)

        self.assertEqual(user.key, memcache.pickle_memcache.get(cache_key))

        expire, _, _ = memcache.pickle_memcache._contents[cache_key]
        self.assertAlmostEqual(
            time.time() + models.GET_ORIGINAL_CACHE_EXP.total_seconds(),
            expire, delta=60)

    def test_add_to_copies_evicts_from_get_original_user_local_cache(self):
        self.assertIsNone(models.get_original_user_key('other:x'))

        user = Fake(id='fake:x')
        user.add('copies', Target(protocol='other', uri='other:x'))
        self.assertEqual(user.key, models.get_original_user_key('other:x'))

    def test_add_to_copies_doesnt_update_if_already_there(self):
        copy = Target(protocol='other', uri='other:x')
        user = Fake(id='fake:x', copies=[copy])
        user.add('copies', copy)

        cache_key = memcache.memoize_key(
            models.get_original_user_key, 'other:x')
        self.assertIsNone(memcache.pickle_memcache.get(cache_key))

    def test_remove(self):
        user = Fake(id='fake:x', enabled_protocols=['web', 'activitypub'])
        user.remove('enabled_protocols', 'web')
        self.assertEqual(['activitypub'], user.enabled_protocols)

    def test_remove_from_copies_deletes_from_get_original_user_memoize(self):
        copy = Target(protocol='other', uri='other:x')
        user = Fake(id='fake:x', copies=[copy])
        user.put()

        # check that it's memoized
        self.assertEqual(user.key, models.get_original_user_key('other:x'))
        cache_key = memcache.memoize_key(models.get_original_user_key, 'other:x')
        self.assertEqual(user.key, memcache.pickle_memcache.get(cache_key))

        user.remove('copies', copy)
        user.put()

        # check that it's no longer memoized
        self.assertIsNone(models.get_original_user_key('other:x'))

    def test_remove_nonexistent_value_noop(self):
        user = Fake(id='fake:x', enabled_protocols=[])
        user.remove('enabled_protocols', 'activitypub')
        self.assertEqual([], user.enabled_protocols)

        user.enabled_protocols = ['web']
        user.remove('enabled_protocols', 'activitypub')
        self.assertEqual(['web'], user.enabled_protocols)

    def test_remove_copies_on(self):
        user = Fake(id='fake:x', copies=[
            Target(protocol='other', uri='other:x'),
            Target(protocol='efake', uri='efake:y'),
            Target(protocol='other', uri='other:z'),
        ])
        user.put()

        self.assertEqual(user.key, models.get_original_user_key('other:x'))
        self.assertEqual(user.key, models.get_original_user_key('other:z'))

        user.remove_copies_on(OtherFake)
        self.assertEqual([Target(protocol='efake', uri='efake:y')], user.copies)
        user.put()

        self.assertIsNone(models.get_original_user_key('other:x'))
        self.assertIsNone(models.get_original_user_key('other:z'))

    def test_remove_copies_on_adjacent(self):
        user = Fake(id='fake:x', copies=[
            Target(protocol='other', uri='other:x'),
            Target(protocol='other', uri='other:y'),
            Target(protocol='efake', uri='efake:z'),
        ])
        user.remove_copies_on(OtherFake)
        self.assertEqual([Target(protocol='efake', uri='efake:z')], user.copies)

    def test_remove_copies_on_empty(self):
        user = Fake(id='fake:x', copies=[Target(protocol='fake', uri='fake:y')])
        user.remove_copies_on(OtherFake)
        self.assertEqual([Target(protocol='fake', uri='fake:y')], user.copies)

    def test_set_copy(self):
        user = Fake(id='fake:x', copies=[
            Target(protocol='other', uri='other:x'),
            Target(protocol='efake', uri='efake:y'),
            Target(protocol='other', uri='other:z'),
        ])
        user.set_copy(OtherFake, 'other:new')
        self.assertEqual([
            Target(protocol='efake', uri='efake:y'),
            Target(protocol='other', uri='other:new'),
        ], user.copies)

    def test_is_profile(self):
        user = Fake(id='fake:user')

        self.assertFalse(user.is_profile(Object(id='x')))
        self.assertFalse(user.is_profile(Object(id='fake:other')))
        self.assertFalse(user.is_profile(Object(id='other:user')))

        self.assertTrue(user.is_profile(Object(id='fake:user')))
        self.assertTrue(user.is_profile(Object(id='fake:profile:user')))

        user.obj_key = Object(id='my:profile').key
        self.assertTrue(user.is_profile(Object(id='my:profile')))

    def test_is_profile_no_key_uses_as1_id(self):
        user = Fake(id='fake:user')
        self.assertFalse(user.is_profile(Object(our_as1={'id': 'fake:other'})))
        self.assertTrue(user.is_profile(Object(our_as1={'id': 'fake:user'})))

    def test_is_profile_crud_activity(self):
        user = Fake(id='fake:user')
        self.assertFalse(user.is_profile(Object(id='fake:update', our_as1={
            'objectType': 'activity', 'verb': 'update',
            'object': {'id': 'fake:other', 'objectType': 'person'},
        })))
        self.assertTrue(user.is_profile(Object(id='fake:update', our_as1={
            'objectType': 'activity', 'verb': 'update',
            'object': {'id': 'fake:user', 'objectType': 'person'},
        })))

    def test_reload_profile(self):
        Fake.fetchable = {'fake:profile:user': {
            'objectType': 'person',
            'new': 'stuff',
        }}

        user = self.make_user('fake:user', cls=Fake, obj_key=Object(id='fake:old').key)

        user.reload_profile()
        self.assertEqual(['fake:profile:user'], Fake.fetched)

        user = user.key.get()
        self.assertEqual(Object(id='fake:profile:user').key, user.obj_key)
        self.assertEqual({
            'objectType': 'person',
            'id': 'fake:profile:user',
            'new': 'stuff',
        }, user.obj.as1)

    def test_reload_profile_not_actor(self):
        Fake.fetchable = {'fake:profile:post': {
            'objectType': 'note',
            'id': 'fake:post',
        }}
        user = Fake(id='fake:post')

        with self.assertRaises(AssertionError):
            user.reload_profile()

        self.assertEqual(['fake:profile:post'], Fake.fetched)
        self.assertIsNone(user.key.get())

    @patch.object(util.session, 'get', return_value=requests_response(
        'domain\nfoo\nbar', headers={'Content-Type': 'text/csv'}))
    def test_add_domain_blocklist(self, mock_get):
        self.assertEqual([], self.user.blocks)

        key1 = Object(id='https://exam.pl/1').key
        self.assertEqual(key1, self.user.add_domain_blocklist('https://exam.pl/1').key)
        self.assertEqual([key1], self.user.blocks)
        self.assert_req(mock_get, 'https://exam.pl/1')

        mock_get.reset_mock()
        key2 = Object(id='https://exam.pl/2').key
        self.assertEqual(key2, self.user.add_domain_blocklist('https://exam.pl/2').key)
        self.assertEqual([key1, key2], self.user.blocks)
        self.assert_req(mock_get, 'https://exam.pl/2')

        # add 1 again should be a noop
        mock_get.reset_mock()
        self.assertEqual(key1, self.user.add_domain_blocklist('https://exam.pl/1').key)
        self.assertEqual([key1, key2], self.user.blocks)
        mock_get.assert_not_called()

    @patch.object(util.session, 'get', return_value=requests_response('not found', status=404))
    def test_add_domain_blocklist_load_fails(self, mock_get):
        self.assertIsNone(self.user.add_domain_blocklist('https://exam.pl/list'))
        self.assert_req(mock_get, 'https://exam.pl/list')
        self.assertEqual([], self.user.blocks)

    @patch.object(util.session, 'get', return_value=requests_response(
        'domain\nfoo\nbar', headers={'Content-Type': 'text/csv'}))
    def test_remove_domain_blocklist(self, mock_get):
        self.assertEqual([], self.user.blocks)
        key1 = Object(id='https://exam.pl/1').key
        self.assertEqual(key1, self.user.remove_domain_blocklist('https://exam.pl/1').key)
        self.assertEqual([], self.user.blocks)

        key2 = Object(id='https://exam.pl/2').key
        self.user.blocks = [key2, key1]
        self.assertEqual(key1, self.user.remove_domain_blocklist('https://exam.pl/1').key)
        self.assertEqual([key2], self.user.blocks)

    def test_is_blocking_url(self):
        self.assertFalse(self.user.is_blocking('http://foo.com/bar'))

        blocklist = Object(id='https://list', csv='domain\nfoo.com\nphoo.com')
        self.user.blocks = [blocklist.put()]

        self.assertTrue(self.user.is_blocking('http://foo.com/bar'))
        self.assertTrue(self.user.is_blocking('http://phoo.com/bar'))
        self.assertTrue(self.user.is_blocking('https://foo.com'))

        self.assertTrue(self.user.is_blocking('http://sub.foo.com/page'))

        self.assertFalse(self.user.is_blocking('http://bar.com/page'))

        self.assertFalse(self.user.is_blocking('not-a-url'))
        self.assertFalse(self.user.is_blocking(''))
        self.assertFalse(self.user.is_blocking(None))

    def test_is_blocking_brid_gy_domain(self):
        blocklist = Object(id='https://list', csv='domain\nfoo.com\nap.brid.gy')
        self.user.blocks = [blocklist.put()]
        self.assertFalse(self.user.is_blocking('alice.in.st.ap.brid.gy'))

    def test_is_blocking_user(self):
        alice = self.make_user('fake:alice.com', cls=Fake)
        self.assertFalse(self.user.is_blocking(alice))

        blocklist = Object(id='https://list', csv='domain\nfoo.com\nphoo.com').put()
        self.user.blocks = [blocklist]

        self.assertFalse(self.user.is_blocking(alice))
        self.assertTrue(self.user.is_blocking(Fake(id='fake:a.phoo.com')))

        with patch.object(Fake, 'handle_as_domain', 'b.phoo.com'):
            self.assertTrue(self.user.is_blocking(alice))

        with patch.object(alice, 'target_for', return_value='c.d.phoo.com'):
            self.assertTrue(self.user.is_blocking(alice))

        with patch.object(alice, 'target_for', return_value=None):
            self.assertFalse(self.user.is_blocking(alice))

    @patch.object(util.session, 'get', return_value=requests_response('foo'))
    def test_load_user_web(self, _):
        self.assertEqual(self.user, models.load_user('y.za'))
        self.assertEqual(self.user, models.load_user('@y.za'))
        self.assertEqual(self.user, models.load_user('https://y.za/'))

        with self.assertRaises(RuntimeError):
            models.load_user('https://y.za/not/homepage')

        self.store_object(id='https://y.za/not/homepage', source_protocol='web')
        with self.assertRaises(RuntimeError):
            models.load_user('https://y.za/not/homepage')

    def test_load_user_object_id(self):
        # an object id isn't a user id, even though owns_id says it's ours, so
        # we shouldn't try to create a user for it
        # https://github.com/snarfed/bridgy-fed/issues/2281
        for create in False, True:
            with self.subTest(create=create):
                with self.assertRaises(RuntimeError):
                    models.load_user('at://did:plc:abc/app.bsky.feed.post/123',
                                     create=create)

    def test_load_user_atproto_profile_id(self):
        # ...but a profile object id normalizes to its user id
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto)
        self.assertEqual(user, models.load_user(
            'at://did:plc:user/app.bsky.actor.profile/self'))

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp(ACTOR))
    def test_load_user_activitypub_resolve_url_to_actor_id(self, _):
        user = models.load_user('https://mas.to/@foo', proto=ActivityPub,
                                create=True, resolve=True)
        self.assertEqual('https://mas.to/users/foo', user.key.id())
        self.assertEqual(['https://mas.to/users/foo'],
                         [u.key.id() for u in ActivityPub.query()])

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp(ACTOR))
    def test_load_user_activitypub_resolve_url_to_existing_user(self, _):
        user = self.make_user('https://mas.to/users/foo', cls=ActivityPub,
                              obj_as2=ACTOR)
        stored = models.load_user('https://mas.to/@foo', proto=ActivityPub,
                                  create=True, resolve=True)
        self.assert_entities_equal(user, stored)
        self.assertEqual(['https://mas.to/users/foo'],
                         [u.key.id() for u in ActivityPub.query()])

    @patch.object(util.session, 'get', return_value=requests_response('', status=404))
    def test_load_user_nostr_nip05_url_not_found(self, _):
        with self.assertRaises(RuntimeError):
            models.load_user('https://njump.me/alice@foo.com', create=True,
                             resolve=True)
        self.assertEqual([], Nostr.query().fetch())

    def test_load_user_handle_not_found(self):
        with self.assertRaisesRegex(
                RuntimeError, "^fake:handle:nope doesn't look like a handle on fake-phrase$"):
            models.load_user('fake:handle:nope', proto=Fake, create=True)

        # don't name the protocol if we guessed it
        with self.assertRaisesRegex(RuntimeError, "^Couldn't find fake:handle:nope$"):
            models.load_user('fake:handle:nope', create=True)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            'subject': 'acct:foo@mas.to',
            'links': [{
                'rel': 'self',
                'type': 'application/activity+json',
                'href': 'https://mas.to/@foo',
            }],
        }),
        TestCase.as2_resp(ACTOR),
        TestCase.as2_resp(ACTOR),
    ])
    def test_load_user_activitypub_resolve_handle_to_actor_id(self, _):
        user = models.load_user('@foo@mas.to', create=True, resolve=True)
        self.assertEqual('https://mas.to/users/foo', user.key.id())
        self.assertEqual(['https://mas.to/users/foo'],
                         [u.key.id() for u in ActivityPub.query()])


class ObjectTest(TestCase):

    def test_target_hashable(self):
        target = Target(protocol='ui', uri='http://foo')

        # just check that these don't crash
        assert isinstance(id(target), int)

    @patch('models._MAX_KEYPART_BYTES', 20)
    def test_get_by_id_truncate_id(self):
        id = 'http://my/long/url/ok/then'
        self.assertIsNone(Object.get_by_id(id))

        obj = Object.get_or_create(id, our_as1={'content': 'foo'})
        self.assert_entities_equal(obj, Object.get_by_id(id))
        self.assertEqual('http://my/long/url/o', obj.key.id())

    def test_get_or_create(self):
        def check(obj1, obj2):
            self.assert_entities_equal(obj1, obj2, ignore=['expire', 'updated'])

        self.assertEqual(0, Object.query().count())

        user = ndb.Key(Web, 'user.com')
        obj = Object.get_or_create(
            'fake:foo', our_as1={'author': 'fake:foo', 'content': 'foo'},
            source_protocol='fake', notify=[user])
        check([obj], Object.query().fetch())
        self.assertTrue(obj.new)
        self.assertFalse(obj.changed)
        self.assertEqual('fake:foo', obj.key.id())
        self.assertEqual({'author': 'fake:foo', 'content': 'foo', 'id': 'fake:foo'},
                         obj.as1)
        self.assertEqual('fake', obj.source_protocol)
        self.assertEqual([user], obj.notify)

        obj2 = Object.get_or_create('fake:foo', authed_as='fake:foo')
        self.assertFalse(obj2.new)
        self.assertFalse(obj2.changed)
        check(obj, obj2)
        check([obj2], Object.query().fetch())

        # non-null **props should be populated
        obj3 = Object.get_or_create(
            'fake:foo', authed_as='fake:foo', source_protocol=None,
            our_as1={'author': 'fake:foo', 'content': 'bar'}, notify=[])
        self.assertEqual('fake:foo', obj3.key.id())
        self.assertEqual({'author': 'fake:foo', 'content': 'bar', 'id': 'fake:foo'},
                         obj3.as1)
        self.assertEqual('fake', obj3.source_protocol)
        self.assertEqual([user], obj3.notify)
        self.assertFalse(obj3.new)
        self.assertTrue(obj3.changed)
        check([obj3], Object.query().fetch())
        check(obj3, Object.get_by_id('fake:foo'))

        obj4 = Object.get_or_create(
            'fake:foo', authed_as='fake:foo',
            our_as1={'author': 'fake:foo', 'content': 'bar'})
        self.assertEqual(
            {'author': 'fake:foo', 'content': 'bar', 'id': 'fake:foo'}, obj4.as1)
        self.assertFalse(obj4.new)
        self.assertFalse(obj4.changed)
        check(obj4, Object.get_by_id('fake:foo'))

        obj5 = Object.get_or_create('bar')
        self.assertTrue(obj5.new)
        self.assertFalse(obj5.changed)

        obj6 = Object.get_or_create('baz', notify=[ndb.Key(Web, 'other')])
        self.assertTrue(obj6.new)
        self.assertFalse(obj6.changed)

        self.assertEqual(3, Object.query().count())

        # if no data property is set, don't clear existing data properties
        obj7 = Object.get_or_create(
            'http://b.ee/ff', source_protocol='web',
            as2={'a': 'b', 'attributedTo': 'http://b.ee/ff'},
            mf2={'c': 'd'})
        Object.get_or_create('http://b.ee/ff', authed_as='http://b.ee/ff',
                             users=[ndb.Key(Web, 'me')],
                             copies=[Target(protocol='ui', uri='http://foo')])
        self.assert_object('http://b.ee/ff', source_protocol='web',
                           as2={'a': 'b', 'attributedTo': 'http://b.ee/ff'},
                           mf2={'c': 'd'}, users=[ndb.Key(Web, 'me')],
                           copies=[Target(protocol='ui', uri='http://foo')])

        # repeated properties should merge, not overwrite
        Object.get_or_create('http://b.ee/ff', authed_as='http://b.ee/ff',
                             users=[ndb.Key(Web, 'you')],
                             copies=[Target(protocol='ui', uri='http://bar')])
        self.assert_object('http://b.ee/ff', source_protocol='web', mf2={'c': 'd'},
                           as2={'a': 'b', 'attributedTo': 'http://b.ee/ff'},
                           users=[ndb.Key(Web, 'me'), ndb.Key(Web, 'you')],
                           copies=[Target(protocol='ui', uri='http://foo'),
                                   Target(protocol='ui', uri='http://bar')])

    def test_get_or_create_auth_check(self):
        Object(id='fake:foo', our_as1={'author': 'fake:alice'},
               source_protocol='fake').put()

        obj = Object.get_or_create('fake:foo', authed_as='fake:alice',
                                   source_protocol='fake',
                                   our_as1={'author': 'fake:alice', 'bar': 'baz'})

        expected = {
            'id': 'fake:foo',
            'bar': 'baz',
            'author': 'fake:alice',
        }
        self.assertEqual(expected, obj.as1)
        self.assertEqual(expected, Object.get_by_id('fake:foo').as1)

        with self.assertRaises(Forbidden):
            Object.get_or_create('fake:foo', authed_as='fake:eve',
                                 our_as1={'bar': 'biff'})

    def test_get_or_create_auth_check_inner_object_owner(self):
        Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': {'id': 'fake:foo', 'author': 'fake:alice'},
        }).put()

        with self.assertRaises(Forbidden):
            Object.get_or_create('fake:update', authed_as='fake:eve',
                                 our_as1={'bar': 'biff'})

    def test_check_owner_ownerless(self):
        obj = Object(id='fake:foo', source_protocol='fake', our_as1={'foo': 'bar'})

        with self.assertRaises(Forbidden):
            obj.check_owner('fake:eve')

        obj.check_owner(common.PRIMARY_DOMAIN)

    def test_get_or_create_auth_check_normalize_profile_id(self):
        Object(id='https://www.foo.com', source_protocol='web',
               our_as1={'objectType': 'person', 'foo': 'bar'}).put()
        obj = Object.get_or_create('https://www.foo.com', authed_as='foo.com',
                                   our_as1={'foo': 'baz'})
        self.assertEqual({
            'id': 'https://www.foo.com',
            'foo': 'baz',
        }, obj.as1)

    def test_get_or_create_auth_check_profile_id(self):
        # https://console.cloud.google.com/errors/detail/CMDC_cirnMT0FQ;time=P1D;locations=global?project=bridgy-federated
        Object(id='fake:profile:alice', source_protocol='fake',
               our_as1={'objectType': 'person', 'x': 'y'}).put()

        obj = Object.get_or_create('fake:profile:alice', authed_as='fake:alice',
                                   our_as1={'x': 'z'})
        self.assertEqual({'id': 'fake:profile:alice', 'x': 'z'}, obj.as1)

    def test_get_or_create_stale_cached_object_keeps_copies(self):
        orig_as1 = {'id': 'fake:post', 'author': 'fake:alice', 'content': 'x'}
        self.store_object(id='fake:post', source_protocol='fake', our_as1=orig_as1)
        obj = Object.get_by_id('fake:post')

        # another request adds a copy after we've cached the object
        copy = Target(uri='other:post', protocol='other')
        other = obj.key.get(use_cache=False, use_global_cache=False)
        other.copies = [copy]
        other.put(use_cache=False)

        new_as1 = {**orig_as1, 'content': 'y'}
        got = Object.get_or_create('fake:post', authed_as='fake:alice',
                                   our_as1=new_as1)
        self.assertFalse(got.new)
        self.assertTrue(got.changed)

        stored = obj.key.get(use_cache=False, use_global_cache=False)
        self.assertEqual(new_as1, stored.our_as1)
        self.assertEqual([copy], stored.copies)

        # our own later reads should see the change too
        self.assertEqual(new_as1, Object.get_by_id('fake:post').our_as1)

    def test_get_or_create_authed_as_different_protocol(self):
        obj = Object(id='https://si.te/x', source_protocol='activitypub',
                     our_as1={'foo': 'bar', 'author': 'alice'})
        obj.put()

        with self.assertRaises(Forbidden):
            Object.get_or_create('https://si.te/x', authed_as='si.te')

    def test_activity_changed(self):
        obj = Object()
        self.assertFalse(obj.activity_changed(None))
        self.assertFalse(obj.activity_changed({}))
        self.assertTrue(obj.activity_changed({'content': 'x'}))

        obj.our_as1 = {}
        self.assertFalse(obj.activity_changed(None))
        self.assertFalse(obj.activity_changed({}))
        self.assertTrue(obj.activity_changed({'content': 'x'}))

        obj.our_as1 = {'content': 'x'}
        self.assertTrue(obj.activity_changed(None))
        self.assertTrue(obj.activity_changed({}))
        self.assertFalse(obj.activity_changed({'content': 'x'}))

        obj.our_as1 = {'content': 'y'}
        self.assertTrue(obj.activity_changed(None))
        self.assertTrue(obj.activity_changed({}))
        self.assertTrue(obj.activity_changed({'content': 'x'}))

    def test_id_as(self):
        obj = Object(id='fake:post', source_protocol='fake')
        self.assertEqual('fake:post', obj.id_as(Fake))
        self.assertEqual('https://fa.brid.gy/convert/ap/fake:post',
                         obj.id_as(ActivityPub))

    def test_id_as_passes_owner_protocol_to_translate_object_id(self):
        alice = self.make_user('fake:alice', cls=Fake)
        obj = Object(id='ui:reply', source_protocol='ui', users=[alice.key])
        self.assertEqual('https://fa.brid.gy/convert/ap/ui:reply',
                         obj.id_as(ActivityPub))

    def test_actor_link(self):
        for expected, as2 in (
                ('', {}),
                ('href="http://foo">foo', {'actor': 'http://foo'}),
                ('href="http://foo">foo', {'actor': {'id': 'http://foo'}}),
                ('Alice', {'actor': {'name': 'Alice'}}),
                ('href="http://foo/">Alice', {'actor': {
                    'name': 'Alice',
                    'url': 'http://foo',
                }}),
                ("""\
        title="Alice">
          <img class="profile" src="http://pic/" />
          <span style="unicode-bidi: isolate">Alice</span>""", {
              'actor': {
                  'type': 'Person',
                  'name': 'Alice',
                  'icon': {'type': 'Image', 'url': 'http://pic'},
              },
          }),
        ):
            with self.subTest(expected=expected, as2=as2):
                obj = Object(id='x', as2=as2)
                self.assertIsInstance(obj.actor_link(), Markup)
                self.assert_multiline_in(expected, obj.actor_link(),
                                         ignore_blanks=True)

        self.assertEqual(
            '<a class="h-card u-author" href="http://foo">foo</a>',
            Object(id='x', our_as1={'actor': {'id': 'http://foo'}}).actor_link())

    def test_actor_link_user(self):
        self.user = Fake(id='fake:user', obj=Object(id='a', as2={"name": "Alice"}))
        obj = Object(id='x', source_protocol='ui', users=[self.user.key])

        got = obj.actor_link(user=self.user)
        self.assertIn('href="web:fake:user" title="Alice">', got)
        self.assertIn('Alice', got)

    def test_actor_link_object_in_datastore(self):
        Object(id='fake:profile:alice', as2={'name': 'Alice'}).put()
        obj = Object(id='fake:post', source_protocol='fake',
                     our_as1={'actor': 'fake:alice'})
        self.assertIn('Alice', obj.actor_link())

    def test_actor_link_no_image(self):
        obj = Object(id='x', our_as1={
            'actor': {
                'displayName': 'Alice',
                'image': 'foo.jpg',
            },
        })
        self.assert_multiline_equals(
            'Alice',
            obj.actor_link(image=False))

    def test_actor_link_sized(self):
        obj = Object(id='x', our_as1={
            'actor': {
                'displayName': 'Alice',
                'image': 'http://foo.jpg',
            },
        })
        self.assert_multiline_equals("""\
<a class="h-card u-author" href="" title="Alice">
  <img class="profile" src="http://foo.jpg" width="32"/>
  <span style="unicode-bidi: isolate">Alice</span>
</a>""", obj.actor_link(sized=True), ignore_blanks=True)

    def test_actor_link_escapes(self):
        obj = Object(id='x', our_as1={
            'actor': {
                'displayName': '<script>alert(1)</script>',
                'url': 'http://foo/"onmouseover="alert(1)',
                'image': 'http://pic/"onerror="alert(1)',
            },
        })
        self.assert_multiline_in("""\
<a class="h-card u-author" href="http://foo/&#34;onmouseover=&#34;alert(1)" title="&lt;script&gt;alert(1)&lt;/script&gt;">
  <img class="profile" src="http://pic/&#34;onerror=&#34;alert(1)" />
  <span style="unicode-bidi: isolate">&lt;script&gt;alert(1)&lt;/script&gt;</span>
</a>""", obj.actor_link(), ignore_blanks=True)

    def test_actor_link_non_web_urls(self):
        obj = Object(id='x', our_as1={
            'actor': {
                'displayName': 'Alice',
                'url': 'javascript:alert(1)',
                'image': 'javascript:alert(2)',
            },
        })
        self.assert_multiline_equals(
            'Alice', obj.actor_link())

        obj = Object(id='x', our_as1={'actor': {'id': 'javascript:<b>'}})
        self.assertEqual(Markup('javascript:&lt;b&gt;'), obj.actor_link())
        self.assertIsInstance(obj.actor_link(), Markup)

    def test_actor_link_composite_url(self):
        obj = Object(id='x', source_protocol='activitypub', our_as1={
            'actor': {
                'url': {
                    'value': 'https://mas.to/@foo',
                }
            },
        })
        self.assert_multiline_equals(
            '<a class="h-card u-author" href="https://mas.to/@foo">mas.to/@foo</a>',
            obj.actor_link(image=False))

    def test_computed_properties_without_as1(self):
        Object(id='a').put()

    def test_in_reply_to(self):
        self.assertEqual([], Object(id='a').in_reply_to)
        self.assertEqual([], Object(id='a', our_as1={'objectType': 'note'}
                                    ).in_reply_to)

        self.assertEqual([ndb.Key(Object, 'fake:post')], Object(id='a', our_as1={
            'objectType': 'note',
            'inReplyTo': 'fake:post',
        }).in_reply_to)

        self.assertEqual([ndb.Key(Object, 'fake:a'), ndb.Key(Object, 'fake:b')],
                         Object(id='a', our_as1={
                             'objectType': 'note',
                             'inReplyTo': ['fake:b', {'id': 'fake:a'}],
                         }).in_reply_to)

    def test_expire(self):
        obj = Object(id='a', our_as1={'objectType': 'activity', 'verb': 'update'})
        self.assertEqual(NOW + OBJECT_EARLY_EXPIRE_AGE, obj.expire)

        obj.our_as1['verb'] = 'like'
        self.assertEqual(NOW + OBJECT_LATE_EXPIRE_AGE, obj.expire)

        obj.our_as1['objectType'] = 'note'
        self.assertEqual(NOW + OBJECT_LATE_EXPIRE_AGE, obj.expire)
        obj.copies = [Target(protocol='fake', uri='fake:abc')]
        self.assertIsNone(obj.expire)

        obj.our_as1['objectType'] = 'person'
        self.assertIsNone(obj.expire)
        obj.copies = []
        self.assertIsNone(obj.expire)

        obj.deleted = True
        self.assertEqual(NOW + timedelta(days=1), obj.expire)

        self.assertIsNone(Object(id='internal:foo').expire)

        self.assertIsNone(Object(id='http://li/st', is_csv=True).expire)

        self.assertIsNone(Object(id='http://ra/w', raw={'x': 'y'}).expire)

        ui = Object(id='http://fol/low', source_protocol='ui',
                    our_as1={'objectType': 'activity', 'verb': 'follow'})
        self.assertIsNone(ui.expire)
        ui.deleted = True
        self.assertEqual(NOW + timedelta(days=1), ui.expire)

    def test_as1_from_as2(self):
        self.assert_equals({
            'objectType': 'person',
            'id': 'https://mas.to/users/foo',
            'displayName': 'Mrs. ☕ Foo',
            'image': [{'url': 'https://user.com/me.jpg'}],
            'inbox': 'http://mas.to/inbox',
        }, Object(as2=ACTOR).as1, ignore=['publicKey'])

    def test_as1_from_our_as1(self):
        self.assertEqual({'foo': 'bar'}, Object(our_as1={'foo': 'bar'}).as1)
        self.assertEqual({'id': 'x', 'foo': 'bar'},
                         Object(id='x', our_as1={'foo': 'bar'}).as1)

    def test_as1_from_our_as1_overrides_as2(self):
        obj = Object(our_as1={'foo': 'bar'}, as2={'x': 'y'})
        self.assertEqual({'foo': 'bar'}, obj.as1)

    def test_as1_from_our_as1_extra_as1(self):
        obj = Object(our_as1={'foo': 'bar'}, extra_as1={'x': 'y'})
        self.assertEqual({'foo': 'bar', 'x': 'y'}, obj.as1)

    def test_as1_extra_as1_merges_context(self):
        obj = Object(our_as1={'foo': 'bar', '@context': ['a', {'b': 'c'}]},
                     extra_as1={'x': 'y', '@context': [{'b': 'c'}, {'d': 'e'}]})
        self.assertEqual({
            'foo': 'bar',
            'x': 'y',
            '@context': ['a', {'b': 'c'}, {'d': 'e'}],
        }, obj.as1)

    def test_as1_extra_as1_merges_context_non_list(self):
        obj = Object(our_as1={'foo': 'bar', '@context': 'a'},
                     extra_as1={'@context': {'d': 'e'}})
        self.assertEqual({'foo': 'bar', '@context': ['a', {'d': 'e'}]}, obj.as1)

    def test_as1_extra_as1_context_only_in_extra(self):
        obj = Object(our_as1={'foo': 'bar'}, extra_as1={'@context': [{'d': 'e'}]})
        self.assertEqual({'foo': 'bar', '@context': [{'d': 'e'}]}, obj.as1)

    def test_as1_extra_as1_merges_alsoKnownAs(self):
        obj = Object(our_as1={'alsoKnownAs': ['http://a', 'http://b']},
                     extra_as1={'alsoKnownAs': ['http://b', 'http://c']})
        self.assertEqual({'alsoKnownAs': ['http://a', 'http://b', 'http://c']},
                         obj.as1)

    def test_as1_from_as2_extra_as1(self):
        obj = Object(as2={'foo': 'bar'}, extra_as1={'x': 'y'})
        self.assertEqual({'foo': 'bar', 'x': 'y'}, obj.as1)

    def test_as1_doesnt_modify_our_as1_or_extra_as1(self):
        obj = Object(id='http://a.example/post', source_protocol='web', our_as1={
            'objectType': 'note',
            'url': 'http://a.example/post',
            'author': {'url': 'http://a.example/'},
        }, extra_as1={
            'summary': 'extra',
            'alsoKnownAs': ['http://b.example/'],
        })

        got = obj.as1
        got['content'] = 'foo'
        got['alsoKnownAs'].append('http://c.example/')

        self.assertEqual({
            'objectType': 'note',
            'url': 'http://a.example/post',
            'author': {'url': 'http://a.example/'},
        }, obj.our_as1)
        self.assertEqual({
            'summary': 'extra',
            'alsoKnownAs': ['http://b.example/'],
        }, obj.extra_as1)

    @patch('granary.as2.to_as1', wraps=as2.to_as1)
    def test_as1_cached(self, mock_to_as1):
        obj = Object(id='http://a.example/post', as2={
            'type': 'Note',
            'content': 'foo',
        })
        expected = {
            'objectType': 'note',
            'id': 'http://a.example/post',
            'content': 'foo',
        }

        got = obj.as1
        self.assertEqual(expected, got)
        got['content'] = 'bar'
        num_calls = mock_to_as1.call_count

        self.assertEqual(expected, obj.as1)
        self.assertEqual(num_calls, mock_to_as1.call_count)

    def test_as1_cache_invalidated_by_data_changes(self):
        obj = Object(id='http://a.example/post', as2={
            'type': 'Note',
            'content': 'foo',
        })
        self.assertEqual('foo', obj.as1['content'])

        obj.as2['content'] = 'bar'
        self.assertEqual('bar', obj.as1['content'])

        obj.as2 = {'type': 'Note', 'content': 'baz'}
        self.assertEqual('baz', obj.as1['content'])

        obj.extra_as1 = {'summary': 'biff'}
        self.assertEqual('biff', obj.as1['summary'])

    def test_as1_from_as2_protocol_bot_user(self):
        self.assert_equals({
            'objectType': 'service',
            'id': 'fed.brid.gy',
            'url': 'https://fed.brid.gy/',
            'displayName': 'Bridgy Fed',
            'username': 'fed.brid.gy',
            'image': [{
                'displayName': 'Bridgy Fed',
                'url': 'https://fed.brid.gy/static/bridgy_logo_square.jpg',
            }, {
                'objectType': 'featured',
                'url': 'https://fed.brid.gy/static/bridgy_fed_banner.png',
            }],
            'alsoKnownAs': ['https://fed.brid.gy/'],
            'manuallyApprovesFollowers': False,
        }, Web.load('https://fed.brid.gy/').as1, ignore=['summary'])

    def test_atom_url_overrides_id(self):
        obj = Object(our_as1={
            'objectType': 'note',
            'id': 'bad',
            'url': 'good',
        }, source_protocol='web')
        self.assert_equals('good', obj.as1['id'])

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_as1_from_bsky(self, mock_get):
        like_bsky = {
            '$type': 'app.bsky.feed.like',
            'subject': {
                'uri': 'at://did:plc:alice/post/123',
                'cid': 'TODO',
            },
        }
        like_as1 = {
            'objectType': 'activity',
            'verb': 'like',
            'id': 'at://did:plc:foo/like/123',
            'actor': 'did:plc:foo',
            'object': 'at://did:plc:alice/post/123',
        }

        obj = Object(id='at://did:plc:foo/like/123', bsky=like_bsky)
        self.assert_equals(like_as1, obj.as1)

    def test_as1_from_bsky_image_blob(self):
        self.store_object(id='did:web:alice.com', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://alice.com'],
        })

        profile_id = 'at://did:web:alice.com/app.bsky.actor.profile/self'
        obj = Object(id=profile_id, bsky={
            **ACTOR_PROFILE_BSKY,
            'banner': None,
        })
        self.assert_equals({
            **ACTOR_AS,
            'id': profile_id,
            'username': 'alice.com',
            'url': 'https://bsky.app/profile/alice.com',
            'urls': ['https://bsky.app/profile/alice.com', 'https://alice.com/'],
            'image': [{
                'url': 'https://some.pds/xrpc/com.atproto.sync.getBlob?did=did:web:alice.com&cid=bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq',
            }],
        }, obj.as1)

    def test_as1_from_bsky_messageView(self):
        self.store_object(id='did:alice', raw=DID_DOC)
        obj = Object(id='at://did:alice/chat.bsky.convo.defs.messageView/123', bsky={
            '$type': 'chat.bsky.convo.defs#messageView',
            'id': '123',
            'rev': '456',
            'sender': {'did': 'did:bob'},
            'text': 'foo bar',
        })
        self.assert_equals({
            'author': 'did:bob',
            'content': 'foo bar',
            'id': 'at://did:alice/chat.bsky.convo.defs.messageView/123',
            'objectType': 'note',
            'to': ['?'],
        }, obj.as1)

    def test_as1_from_bsky_unsupported_type(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        obj = Object(id='at://did:plc:user/un.known/123', bsky={
            '$type': 'un.known',
            'foo': 'bar',
        })
        self.assertIsNone(obj.as1)

    def test_as1_from_bsky_blacksky_conversation(self):
        for did in 'did:plc:user', 'did:plc:alice', 'did:plc:bob', 'did:plc:eve':
            self.store_object(id=did, raw={**DID_DOC, 'id': did})
        conv_uri = 'at://did:plc:user/community.blacksky.assembly.conversation/c'

        self.store_object(
            id='at://did:plc:alice/community.blacksky.assembly.statement/a',
            bsky={
                '$type': 'community.blacksky.assembly.statement',
                'conversation': {'uri': conv_uri, 'cid': 'abc'},
                'text': 'a',
            })
        self.store_object(
            id='at://did:plc:bob/community.blacksky.assembly.statement/b',
            bsky={
                '$type': 'community.blacksky.assembly.statement',
                'conversation': {'uri': conv_uri, 'cid': 'abc'},
                'text': 'b',
            })
        # deleted
        self.store_object(
            id='at://did:plc:eve/community.blacksky.assembly.statement/e',
            bsky={
                '$type': 'community.blacksky.assembly.statement',
                'conversation': {'uri': conv_uri, 'cid': 'abc'},
                'text': 'deleted',
            }, deleted=True)

        # Object.as1 is high volume, so it shouldn't query statements.
        # atproto.hydrate_record populates options in extra_as1 instead.
        obj = Object(id=conv_uri, bsky={
            '$type': 'community.blacksky.assembly.conversation',
            'topic': 'which is best?',
            'createdAt': '2022-01-02T03:04:05.000Z',
        })
        self.assert_equals({
            'objectType': 'question',
            'id': conv_uri,
            'author': 'did:plc:user',
            'content': 'which is best?',
            'published': '2022-01-02T03:04:05.000Z',
        }, obj.as1)

    def test_as1_from_bsky_blacksky_vote(self):
        for did in 'did:plc:user', 'did:plc:bob':
            self.store_object(id=did, raw={**DID_DOC, 'id': did})
        conv_uri = 'at://did:plc:user/community.blacksky.assembly.conversation/c'
        statement_uri = 'at://did:plc:user/community.blacksky.assembly.statement/a'
        self.store_object(id=statement_uri, bsky={
            '$type': 'community.blacksky.assembly.statement',
            'conversation': {'uri': conv_uri, 'cid': 'abc'},
            'text': 'foo is best',
            'createdAt': '2022-01-02T04:00:00.000Z',
        })

        vote = {
            '$type': 'community.blacksky.assembly.vote',
            'subject': {'uri': statement_uri, 'cid': 'def'},
            'value': -1,
            'createdAt': '2022-01-02T05:00:00.000Z',
        }
        # we don't load the vote's statement, even though it's stored, so we can't
        # convert the vote
        vote_uri = 'at://did:plc:bob/community.blacksky.assembly.vote/v'
        self.assertIsNone(Object(id=vote_uri, bsky=vote).as1)

    @patch.object(util.session, 'get')
    def test_as1_from_bsky_profile_doesnt_load_links(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds
        self.store_object(id='at://did:plc:user/app.bsky.actor.link/a', bsky={
            '$type': 'app.bsky.actor.link',
            'url': 'https://a.com/',
            'title': 'A',
            'createdAt': '2022-01-02T03:04:05.000Z',
        })

        # Object.as1 is high volume, so it shouldn't load link records, stored
        # (a) or not (b)
        profile_uri = 'at://did:plc:user/app.bsky.actor.profile/self'
        self.assert_equals({
            'objectType': 'person',
            'id': profile_uri,
            'username': 'han.dull.fa.brid.gy',
            'url': 'https://bsky.app/profile/han.dull.fa.brid.gy',
        }, Object(id=profile_uri, bsky={
            '$type': 'app.bsky.actor.profile',
            'links': [{
                'uri': 'at://did:plc:user/app.bsky.actor.link/a',
                'cid': 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
            }, {
                'uri': 'at://did:plc:user/app.bsky.actor.link/b',
                'cid': 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
            }],
        }).as1, ignore=['image'])

        mock_get.assert_not_called()

    def test_as1_from_bsky_profile_merges_extra_as1_urls(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds

        home = {
            'objectType': 'link',
            'id': 'at://did:plc:user/app.bsky.actor.link/a',
            'value': 'https://han.dull.fa.brid.gy',
            'displayName': 'Home',
        }
        blog = {
            'objectType': 'link',
            'id': 'at://did:plc:user/app.bsky.actor.link/b',
            'value': 'https://alice.blog/',
            'displayName': 'Blog',
        }

        # home matches an existing URL, so it replaces it. blog is new, so it's
        # appended
        profile_uri = 'at://did:plc:user/app.bsky.actor.profile/self'
        self.assert_equals({
            'objectType': 'person',
            'id': profile_uri,
            'username': 'han.dull.fa.brid.gy',
            'url': 'https://bsky.app/profile/han.dull.fa.brid.gy',
            'urls': ['https://bsky.app/profile/han.dull.fa.brid.gy', home, blog],
        }, Object(id=profile_uri, bsky={'$type': 'app.bsky.actor.profile'},
                  extra_as1={'urls': [home, blog]}).as1, ignore=['image'])

    def test_as1_from_mf2_uses_url_as_id(self):
        mf2 = {
            'properties': {
                'url': ['http://x', 'http://y'],
                'author': [{'properties': {'url': ['http://a', 'http://b']}}],
                'repost-of': [{'properties': {'url': ['http://c', 'http://d']}}],
            },
            'url': 'http://z',
        }
        obj = Object(mf2=mf2)
        self.assertEqual('http://z', obj.as1['id'])
        self.assertEqual('http://a', obj.as1['actor']['id'])
        self.assertEqual('http://c', obj.as1['object']['id'])

        # fragment URL should override final fetched URL
        obj = Object(id='http://foo#123', mf2=mf2)
        self.assertEqual('http://foo#123', obj.as1['id'])

        # final fetched URL on the same domain
        obj = Object(id='http://z/old', mf2=mf2)
        self.assertEqual('http://z', obj.as1['id'])

        # ...but not on a different domain
        obj = Object(id='http://other/post', mf2=mf2)
        self.assertEqual('http://other/post', obj.as1['id'])

        obj = Object(mf2={
            'properties': {
                'author': ['a', 'b'],
                'repost-of': ['c', 'd'],
            },
        })
        self.assertNotIn('id', obj.as1)
        self.assertNotIn('id', obj.as1['actor'])
        self.assertEqual(['c', 'd'], obj.as1['object'])

        obj = Object(mf2={
            'properties': {
                'uid': ['z.com'],
                'url': ['http://x'],
            },
        })
        self.assertEqual('z.com', obj.as1['id'])

    def test_as1_from_mf2_no_author_uses_domain(self):
        obj = Object(id='https://user.com/post', mf2={
            'type': ['h-entry'],
            'properties': {'content': ['foo']},
        })
        self.assertEqual({
            'objectType': 'note',
            'id': 'https://user.com/post',
            'author': 'user.com',
            'content': 'foo',
        }, obj.as1)

    def test_as1_from_mf2_blog_redirect_domain_overrides_author_id(self):
        obj = Object(id='https://bsky.brid.gy/internal/snarfed.org/post', mf2={
            'properties': {
                'url': ['http://snarfed.org/post'],
                'author': [{'properties': {'url': ['http://snarfed.org/']}}],
            },
            'url': 'http://snarfed.org/post',
        })
        self.assertEqual({
            'objectType': 'note',
            'id': 'https://bsky.brid.gy/internal/snarfed.org/post',
            'url': 'https://bsky.brid.gy/internal/snarfed.org/post',
            'actor': 'bsky.brid.gy',
            'author': 'bsky.brid.gy',
        }, obj.as1)

    def test_as1_from_mf2_blog_redirect_drops_proxy_link(self):
        obj = Object(id='https://bsky.brid.gy/internal/snarfed.org/post', mf2={
            'properties': {
                'url': ['https://snarfed.org/post'],
                'author': [{'properties': {'url': ['https://snarfed.org/']}}],
            },
            'url': 'https://snarfed.org/post',
            'rel-urls': {
                'https://fed.brid.gy/r/https://snarfed.org/post': {
                    'rels': ['alternate'],
                    'type': 'application/activity+json',
                },
            },
        })
        self.assertEqual({
            'objectType': 'note',
            'id': 'https://bsky.brid.gy/internal/snarfed.org/post',
            'url': 'https://bsky.brid.gy/internal/snarfed.org/post',
            'actor': 'bsky.brid.gy',
            'author': 'bsky.brid.gy',
        }, obj.as1)

    def test_as1_from_nostr_note(self):
        obj = Object(id='nostr:note123', nostr={
            'kind': 1,
            'id': ID,
            'pubkey': PUBKEY,
            'content': 'Something to say',
            'created_at': 1641092645,
            'tags': [],
        })
        self.assert_equals({
            'objectType': 'note',
            'id': f'nostr:{ID}',
            'author': PUBKEY_URI,
            'content': 'Something to say',
            'content_is_html': False,
            'published': '2022-01-02T03:04:05+00:00',
            'url': f'https://njump.me/{URI.removeprefix("nostr:")}',
        }, obj.as1)

    def test_as1_from_farcaster_cast(self):
        msg = message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {
  text: "hello world"
}
""")
        obj = Object(id=f'farcaster://123/0x{msg.hash.hex()}',
                     farcaster=[msg.SerializeToString()])
        self.assert_equals({
            'objectType': 'note',
            'id': f'farcaster://123/0x{msg.hash.hex()}',
            'author': 'farcaster://123',
            'content': 'hello world',
            'content_is_html': False,
            'published': '2022-01-02T03:04:05+00:00',
            'url': f'https://farcaster.xyz/~/conversations/0x{msg.hash.hex()}',
        }, obj.as1)

    @patch('granary.farcaster.rpc_pb2_grpc.HubServiceStub')
    def test_as1_from_farcaster_cast_with_mention(self, mock_stub):
        farcaster._client = None
        mock_stub.return_value.GetUserDataByFid.return_value = MessagesResponse(
            messages=[user_data_message(456, 'USER_DATA_TYPE_USERNAME', 'alice')])

        msg = message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {
  text: "hi !"
  mentions: 456
  mentions_positions: 3
}
""")
        obj = Object(id=f'farcaster://123/0x{msg.hash.hex()}',
                     farcaster=[msg.SerializeToString()])
        self.assert_equals({
            'objectType': 'note',
            'id': f'farcaster://123/0x{msg.hash.hex()}',
            'author': 'farcaster://123',
            'content': 'hi @alice!',
            'content_is_html': False,
            'published': '2022-01-02T03:04:05+00:00',
            'url': f'https://farcaster.xyz/~/conversations/0x{msg.hash.hex()}',
            'tags': [{
                'objectType': 'mention',
                'url': 'farcaster://456',
                'startIndex': 3,
                'length': 6,
            }],
        }, obj.as1)

    def test_as1_from_farcaster_user_data(self):
        msgs = [
            user_data_message(123, 'USER_DATA_TYPE_DISPLAY', 'Alice'),
            user_data_message(123, 'USER_DATA_TYPE_USERNAME', 'alice'),
            user_data_message(123, 'USER_DATA_TYPE_BIO', 'hi'),
        ]
        obj = Object(id='farcaster://123',
                     farcaster=[m.SerializeToString() for m in msgs])
        self.assert_equals({
            'objectType': 'person',
            'id': 'farcaster://123',
            'url': 'https://farcaster.xyz/~/profiles/123',
            'displayName': 'Alice',
            'username': 'alice',
            'summary': 'hi',
        }, obj.as1)

    def test_as1_from_farcaster_single_user_data(self):
        msg = user_data_message(123, 'USER_DATA_TYPE_USERNAME', 'alice')
        obj = Object(id='farcaster://123', farcaster=[msg.SerializeToString()])
        self.assert_equals({
            'objectType': 'person',
            'id': 'farcaster://123',
            'url': 'https://farcaster.xyz/~/profiles/123',
            'username': 'alice',
        }, obj.as1)

    def test_to_from_request_farcaster(self):
        msg = message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {
  text: "hello world"
}
""")
        obj = Object(farcaster=[msg.SerializeToString()])

        form = obj.to_request()
        self.assertEqual(
            [r'''data { type: MESSAGE_TYPE_CAST_ADD fid: 123 timestamp: 31633445 network: FARCASTER_NETWORK_MAINNET cast_add_body { text: "hello world" } } hash: "\005\231fC8\303V\234\270\365\350\371\323XU1\316O2}" hash_scheme: HASH_SCHEME_BLAKE3 data_bytes: "\010\001\020{\030\245\340\212\017 \001*\r\"\013hello world"'''],
            form['fc'])

        with app.test_request_context('/', method='POST', data=form):
            got = Object.from_request()

        self.assertEqual(obj.farcaster, got.farcaster)

    def test_as1_image_proxy_domain(self):
        self.assert_equals({
            'id': 'https://www.threads.net/foo',
            'image': 'https://xaasg3w5.cloudimg.io/http://pic?x&y',
        }, Object(our_as1={
            'id': 'https://www.threads.net/foo',
            'image': 'http://pic?x&y',
        }).as1)

        self.assert_equals({
            'id': 'https://www.threads.net/foo',
            'image': [
                'https://xaasg3w5.cloudimg.io/http://pic/1',
                {'url': 'https://xaasg3w5.cloudimg.io/http://pic/2'},
            ],
        }, Object(our_as1={
            'id': 'https://www.threads.net/foo',
            'image': ['http://pic/1', {'url': 'http://pic/2'}],
        }).as1)

    def test_validate_id(self):
        # DID repo ids
        Object(id='at://did:plc:123/app.bsky.feed.post/abc',
               source_protocol='atproto').put()
        Object(id='at://did:plc:foo.com/app.bsky.actor.profile/self',
               source_protocol='atproto').put()

        with self.assertRaises(ValueError):
            # non-DID (bare handle) repo id
            Object(id='at://foo.com/app.bsky.feed.post/abc',
                   source_protocol='atproto').put()

    def test_put_strips_context(self):
        # no actor/object
        obj = Object(id='x', as2={
            '@context': ['baz', {'baj': 1}],
            'foo': 'bar'
        })
        obj.put()
        self.assertEqual({'foo': 'bar'}, obj.key.get().as2)

        # string actor/object
        obj.as2 = {
            '@context': ['baz', {'baj': 1}],
            'actor': 'baz',
            'object': 'baj',
            'foo': 'bar'
        }
        obj.put()
        self.assertEqual({
            'foo': 'bar',
            'actor': 'baz',
            'object': 'baj',
        }, obj.key.get().as2)

        # dict actor/object with @context
        obj.as2 = {
            '@context': ['baz', {'baj': 1}],
            'actor': {'@context': ['baz', {'baj': 1}]},
            'object': {'@context': ['baz', {'baj': 1}]},
            'foo': 'bar'
        }
        obj.put()
        self.assertEqual({
            'foo': 'bar',
            'actor': {},
            'object': {},
        }, obj.key.get().as2)

    def test_put_requires_protocol_owns_id(self):
        Object(id='asdf foo').put()  # ok, no source protocol
        Object(id='fake:foo', source_protocol='fake').put()  # ok, valid id

        with self.assertRaises(AssertionError):
            Object(id='not a fake', source_protocol='fake').put()

    def test_put_nostr_requires_hex_id_with_nostr_uri(self):
        Object(id=PUBKEY_URI, source_protocol='nostr').put()

        with self.assertRaises(AssertionError):
            Object(id=PUBKEY, source_protocol='nostr').put()

        with self.assertRaises(AssertionError):
            Object(id=NPUB_URI, source_protocol='nostr').put()

    def test_put_did_requires_raw(self):
        Object(id='did:plc:user', raw=DID_DOC).put()

        with self.assertRaises(AssertionError):
            Object(id='did:plc:user', source_protocol='atproto').put()

        with self.assertRaises(AssertionError):
            Object(id='did:web:user.com', copies=[Target(uri='fake:user', protocol='fake')]).put()

    def test_put_blocklisted_id(self):
        Object(id='asdf foo').put()  # ok, no source protocol
        Object(id='fake:foo', source_protocol='fake').put()  # ok, valid id

        with self.assertRaises(AssertionError):
            Object(id='not a fake', source_protocol='fake').put()

    def test_put_farcaster_multi_must_be_user_data(self):
        cast = message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "hi" }
""").SerializeToString()
        user_data = user_data_message(
            123, 'USER_DATA_TYPE_USERNAME', 'alice').SerializeToString()

        # unset / empty / single any-type / multi USER_DATA_ADD all fine
        Object(id='farcaster://123/0xabc').put()
        Object(id='farcaster://123/0xabc', farcaster=[]).put()
        Object(id='farcaster://123/0xabc', farcaster=[cast]).put()
        Object(id='farcaster://123', farcaster=[user_data, user_data]).put()

        # multi-element list with a non-USER_DATA_ADD is not
        with self.assertRaises(AssertionError):
            Object(id='farcaster://123', farcaster=[user_data, cast]).put()

    def test_resolve_ids_empty(self):
        obj = Object()
        obj.resolve_ids()
        self.assertIsNone(obj.as1)

    def test_resolve_ids_copies_follow(self):
        follow = {
            'id': 'fake:follow',
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'fake:alice',
            'object': 'fake:bob',
        }
        obj = Object(id='fake:follow', our_as1=follow, source_protocol='fake')

        # no matching copy users
        obj.resolve_ids()
        self.assert_equals(follow, obj.our_as1)

        models.get_original_user_key.cache_clear()
        models.get_original_object_key.cache_clear()
        memcache.pickle_memcache.clear()

        # matching copy users
        self.make_user('other:alice', cls=OtherFake,
                       copies=[Target(uri='fake:alice', protocol='fake')])
        self.make_user('other:bob', cls=OtherFake,
                       copies=[Target(uri='fake:bob', protocol='fa')])
        obj.resolve_ids()
        self.assert_equals({
            **follow,
            'actor': 'other:alice',
            'object': 'other:bob',
        }, obj.our_as1)

    @patch.object(util.session, 'get', return_value=requests_response({
        'names': {'alice': PUBKEY},
    }))
    def test_resolve_ids_remote_follow_other_protocol_profile_urls(self, _):
        for url, expected in (
                ('https://farcaster.xyz/~/profiles/123', 'farcaster://123'),
                (f'https://coracle.social/people/{NPUB}', PUBKEY_URI),
                ('https://njump.me/alice@foo.com', PUBKEY_URI),
        ):
            with self.subTest(url=url):
                follow = {
                    'id': 'https://user.com/follow',
                    'objectType': 'activity',
                    'verb': 'follow',
                    'actor': 'user.com',
                    'object': url,
                }
                obj = Object(id='https://user.com/follow', our_as1=follow,
                             source_protocol='web')
                obj.resolve_ids(remote=True)
                self.assert_equals({**follow, 'object': expected}, obj.our_as1)

    def test_resolve_ids_copies_block_of_object(self):
        # a block's object may be a user or an object, eg a blocklist. the id
        # format tells us which. https://github.com/snarfed/bridgy-fed/issues/2281
        list_uri = 'at://did:plc:abc/app.bsky.graph.list/123'
        block = {
            'id': 'at://did:plc:abc/app.bsky.graph.listblock/456',
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'did:plc:abc',
            'object': list_uri,
        }
        obj = Object(id=block['id'], our_as1=block, source_protocol='atproto')

        self.store_object(id='fake:list', source_protocol='fake',
                          copies=[Target(uri=list_uri, protocol='atproto')])
        obj.resolve_ids()
        self.assert_equals({**block, 'object': 'fake:list'}, obj.our_as1)

    def test_resolve_ids_copies_reply(self):
        reply = {
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'fake:reply',
                'objectType': 'note',
                'inReplyTo': 'fake:post',
                'author': {
                    'id': 'fake:alice',
                },
                'tags': [{
                    'objectType': 'mention',
                    'url': 'fake:bob',
                }],
            },
        }
        obj = Object(id='fake:reply', our_as1=reply, source_protocol='fake')

        # no matching copy users or objects
        obj.resolve_ids()
        self.assert_equals(reply, obj.our_as1)

        models.get_original_user_key.cache_clear()
        models.get_original_object_key.cache_clear()
        memcache.pickle_memcache.clear()

        # matching copies
        self.make_user('other:alice', cls=OtherFake,
                       copies=[Target(uri='fake:alice', protocol='fake')])
        self.make_user('other:bob', cls=OtherFake,
                       copies=[Target(uri='fake:bob', protocol='fake')])
        self.store_object(id='other:post',
                          copies=[Target(uri='fake:post', protocol='fa')])
        self.store_object(id='other:reply',
                          copies=[Target(uri='fake:reply', protocol='fake')])

        obj.resolve_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:reply',
            'object': {
                'id': 'other:reply',
                'objectType': 'note',
                'inReplyTo': 'other:post',
                'author': 'other:alice',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'other:bob',
                }],
            },
        }, obj.our_as1)

    def test_resolve_ids_keeps_empty_contentMap(self):
        self.store_object(id='other:post',
                          copies=[Target(uri='fake:post', protocol='fake')])

        obj = Object(id='fake:reply', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'fake:reply',
                'objectType': 'note',
                'inReplyTo': 'fake:post',
                'contentMap': {'da': ''},
            },
        })
        obj.resolve_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:reply',
            'object': {
                'id': 'fake:reply',
                'objectType': 'note',
                'inReplyTo': 'other:post',
                'contentMap': {'da': ''},
            },
        }, obj.our_as1)

    def test_resolve_ids_multiple_in_reply_to(self):
        note = {
            'id': 'fake:note',
            'objectType': 'note',
            'inReplyTo': ['fake:a', 'fake:b'],
        }
        obj = Object(id='fake:note', our_as1=note, source_protocol='fake')

        # no matching copy users or objects
        obj.resolve_ids()
        self.assert_equals(note, obj.our_as1)

        models.get_original_user_key.cache_clear()
        models.get_original_object_key.cache_clear()
        memcache.pickle_memcache.clear()

        # matching copies
        self.store_object(id='other:a',
                          copies=[Target(uri='fake:a', protocol='fa')])
        self.store_object(id='other:b',
                          copies=[Target(uri='fake:b', protocol='fake')])
        obj.resolve_ids()
        self.assert_equals({
            'id': 'fake:note',
            'objectType': 'note',
            'inReplyTo': ['other:a', 'other:b'],
        }, obj.our_as1)

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp({
        'type': 'Note',
        'id': 'https://mas.to/users/foo/statuses/123',
        'content': 'foo',
    }))
    def test_resolve_ids_remote_in_reply_to(self, _):
        reply = {
            'id': 'https://user.com/reply',
            'objectType': 'comment',
            'inReplyTo': 'https://mas.to/@foo/123',
        }
        obj = Object(id='https://user.com/reply', our_as1=reply,
                     source_protocol='web')

        # remote is False, so we don't fetch
        obj.resolve_ids()
        self.assert_equals(reply, obj.our_as1)

        obj.resolve_ids(remote=True)
        self.assert_equals({
            **reply,
            'inReplyTo': 'https://mas.to/users/foo/statuses/123',
        }, obj.our_as1)

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp({
        'type': 'Note',
        'id': 'https://mas.to/users/foo/statuses/123',
        'content': 'foo',
    }))
    def test_resolve_ids_remote_object(self, _):
        repost = {
            'id': 'https://user.com/repost',
            'objectType': 'activity',
            'verb': 'share',
            'object': 'https://mas.to/@foo/123',
        }
        obj = Object(id='https://user.com/repost', our_as1=repost,
                     source_protocol='web')

        obj.resolve_ids(remote=True)
        self.assert_equals({
            **repost,
            'object': 'https://mas.to/users/foo/statuses/123',
        }, obj.our_as1)

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp({
        'type': 'Note',
        'id': 'https://mas.to/users/foo/statuses/123',
        'content': 'foo',
    }))
    def test_resolve_ids_remote_quote_post_in_attachments(self, _):
        quote = {
            'id': 'https://user.com/quote',
            'objectType': 'note',
            'attachments': [{
                'objectType': 'note',
                'id': 'https://mas.to/@foo/123',
            }],
        }
        obj = Object(id='https://user.com/quote', our_as1=quote,
                     source_protocol='web')

        obj.resolve_ids(remote=True)
        self.assert_equals({
            **quote,
            'attachments': [{
                'objectType': 'note',
                'id': 'https://mas.to/users/foo/statuses/123',
            }],
        }, obj.our_as1)

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp({
        'type': 'Person',
        'id': 'https://mas.to/users/foo',
        'preferredUsername': 'foo',
    }))
    def test_resolve_ids_remote_mention(self, _):
        note = {
            'id': 'https://user.com/post',
            'objectType': 'note',
            'tags': [{
                'objectType': 'mention',
                'url': 'https://mas.to/@foo',
            }],
        }
        obj = Object(id='https://user.com/post', our_as1=note,
                     source_protocol='web')

        obj.resolve_ids(remote=True)
        self.assert_equals({
            **note,
            'tags': [{
                'objectType': 'mention',
                'url': 'https://mas.to/users/foo',
            }],
        }, obj.our_as1)

    @patch.object(util.session, 'get')
    def test_resolve_ids_remote_skips_actor_and_author(self, mock_get):
        # receive authenticates the owner before we run, so leave it alone
        share = {
            'id': 'https://user.com/repost',
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'https://mas.to/@foo',
            'author': 'https://mas.to/@bar',
        }
        obj = Object(id='https://user.com/repost', our_as1=share,
                     source_protocol='web')

        obj.resolve_ids(remote=True)
        self.assert_equals(share, obj.our_as1)
        mock_get.assert_not_called()

    @patch.object(util.session, 'get')
    def test_resolve_ids_remote_skips_crud_object(self, mock_get):
        # a create's object is our own content, not a reference to someone else's
        create = {
            'id': 'https://user.com/post#bridgy-fed-create',
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'https://user.com/post',
                'objectType': 'note',
                'content': 'foo',
            },
        }
        obj = Object(id='https://user.com/post#bridgy-fed-create',
                     our_as1=create, source_protocol='web')

        obj.resolve_ids(remote=True)
        self.assert_equals(create, obj.our_as1)
        mock_get.assert_not_called()

    def test_resolve_ids_multiple_objects(self):
        share = {
            'id': 'fake:share',
            'objectType': 'activity',
            'verb': 'share',
            'object': ['fake:a', 'fake:b'],
        }
        obj = Object(id='fake:share', our_as1=share, source_protocol='fake')

        # no matching copies
        obj.resolve_ids()
        self.assert_equals(share, obj.our_as1)

        models.get_original_user_key.cache_clear()
        models.get_original_object_key.cache_clear()
        memcache.pickle_memcache.clear()

        # matching copies
        self.store_object(id='other:a',
                          copies=[Target(uri='fake:a', protocol='fa')])
        self.store_object(id='other:b',
                          copies=[Target(uri='fake:b', protocol='fake')])
        obj.resolve_ids()
        self.assert_equals({
            **share,
            'object': ['other:a', 'other:b'],
        }, obj.our_as1)

    def test_resolve_ids_no_copies_keeps_dict_values(self):
        # ActivityPub doesn't have copies, so we don't resolve anything, but we
        # still unwrap subdomain URLs, and we shouldn't flatten dicts to bare ids
        obj = Object(id='https://mas.to/reply', source_protocol='ap', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://mas.to/reply',
            'object': {
                'id': 'https://ap.brid.gy/fa/fake:reply',
                'objectType': 'comment',
                'author': {
                    'id': 'https://mas.to/users/alice',
                    'displayName': 'Alice',
                },
                'inReplyTo': {
                    'id': 'https://mas.to/post',
                    'objectType': 'note',
                },
            },
        })

        obj.resolve_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://mas.to/reply',
            'object': {
                'id': 'fake:reply',
                'objectType': 'comment',
                'author': {
                    'id': 'https://mas.to/users/alice',
                    'displayName': 'Alice',
                },
                'inReplyTo': {
                    'id': 'https://mas.to/post',
                    'objectType': 'note',
                },
            },
        }, obj.our_as1)

    def test_resolve_ids_subdomain_urls(self):
        obj = Object(id='fake:mention', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://fa.brid.gy/web/foo.com',
            'object': {
                'id': 'https://web.brid.gy/fa/fake:reply',
                'inReplyTo': 'https://ap.brid.gy/fa/fake:post',
                'author': 'https://bsky.brid.gy/ap/did:plc:123',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'https://ap.brid.gy/atproto/http://inst.com/@me',
                }],
            },
        }, source_protocol='fake')

        obj.resolve_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://foo.com/',
            'object': {
                'id': 'fake:reply',
                'inReplyTo': 'fake:post',
                'author': 'did:plc:123',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'http://inst.com/@me',
                }],
            },
        }, obj.our_as1)

    def test_resolve_ids_quote_post_in_attachments(self):
        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'attachments': [{
                'objectType': 'note',
                'id': 'other:copy',
            }],
        })

        self.store_object(id='fake:orig',
                          copies=[Target(uri='other:copy', protocol='other')])

        obj.resolve_ids()
        self.assert_equals({
            'objectType': 'note',
            'id': 'fake:quote',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:orig',
            }],
        }, obj.our_as1)

    def test_normalize_ids_empty(self):
        obj = Object()
        obj.normalize_ids()
        self.assertIsNone(obj.as1)

    def test_normalize_ids_follow_atproto(self):
        # for ATProto handle resolution
        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://ha.nl'],
        })
        alice = self.make_user(id='did:plc:user', cls=ATProto)

        obj = Object(id='fake:follow', our_as1={
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'https://bsky.app/profile/did:plc:123',
            'object': 'https://bsky.app/profile/ha.nl',
        })
        obj.normalize_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'fake:follow',
            'actor': 'did:plc:123',
            'object': 'did:plc:user',
        }, obj.our_as1)

    def test_normalize_ids_follow_farcaster(self):
        # incoming AP follow of a bridged Farcaster user, whose actor id uses the
        # external farcaster:FID form; should normalize to internal farcaster://FID
        obj = Object(id='fake:follow', our_as1={
            'objectType': 'activity',
            'verb': 'follow',
            'actor': 'https://inst/alice',
            'object': 'farcaster:3341661',
        })
        obj.normalize_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'fake:follow',
            'actor': 'https://inst/alice',
            'object': 'farcaster://3341661',
        }, obj.our_as1)

    def test_normalize_ids_block(self):
        user = self.make_user('bob.com', cls=Web)

        obj = Object(id='fake:block', our_as1={
            'objectType': 'activity',
            'verb': 'block',
            'actor': 'fake:alice',
            'object': 'https://bob.com/',
        })
        obj.normalize_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'block',
            'id': 'fake:block',
            'actor': 'fake:alice',
            'object': 'bob.com',
        }, obj.our_as1)

    def test_normalize_ids_update_web(self):
        # update/post activities use translate_object_id, not translate_user_id, so
        # Web profile URL (eg object.id here) are preserved as is instead of being
        # converted to bare domains
        user = self.make_user('user.com', cls=Web)

        obj = Object(id='fake:update', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'https://user.com/',
            'object': {
                'id': 'https://user.com/',
                'objectType': 'person',
                'displayName': 'Alice',
            },
        })
        obj.normalize_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'update',
            'id': 'fake:update',
            'actor': 'user.com',
            'object': {
                'id': 'https://user.com/',
                'objectType': 'person',
                'displayName': 'Alice',
            },
        }, obj.our_as1)

    def test_normalize_ids_keeps_empty_contentMap(self):
        obj = Object(id='fake:note', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'https://bsky.app/profile/did:plc:user/post/456',
                'objectType': 'note',
                'contentMap': {'da': ''},
            },
        })
        obj.normalize_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:note',
            'object': {
                'id': 'at://did:plc:user/app.bsky.feed.post/456',
                'objectType': 'note',
                'contentMap': {'da': ''},
            },
        }, obj.our_as1)

    def test_normalize_ids_reply(self):
        # for ATProto handle resolution
        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://ha.nl'],
        })
        self.make_user(id='did:plc:user', cls=ATProto)

        obj = Object(id='fake:note', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'https://bsky.app/profile/ha.nl/post/456',
                'objectType': 'note',
                'inReplyTo': 'https://bsky.app/profile/did:plc:123/post/789',
                'author': 'https://bsky.app/profile/ha.nl',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'https://bsky.app/profile/did:plc:123',
                }],
            },
        })
        obj.normalize_ids()
        self.assert_equals({
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:note',
            'object': {
                'id': 'at://did:plc:user/app.bsky.feed.post/456',
                'objectType': 'note',
                'inReplyTo': 'at://did:plc:123/app.bsky.feed.post/789',
                'author': 'did:plc:user',
                'tags': [{
                    'objectType': 'mention',
                    'url': 'did:plc:123',
                }],
            },
        }, obj.our_as1)

    def test_get_original_user_key(self):
        self.assertIsNone(models.get_original_user_key('other:user'))
        models.get_original_user_key.cache_clear()
        memcache.pickle_memcache.clear()
        user = self.make_user('fake:user', cls=Fake,
                              copies=[Target(uri='other:user', protocol='other')])
        self.assertEqual(user.key, models.get_original_user_key('other:user'))

    def test_get_original_object_key(self):
        self.assertIsNone(models.get_original_object_key('other:post'))
        models.get_original_object_key.cache_clear()
        memcache.pickle_memcache.clear()
        obj = self.store_object(id='fake:post',
                                copies=[Target(uri='other:post', protocol='other')])
        self.assertEqual(obj.key, models.get_original_object_key('other:post'))

    def test_get_copies(self):
        obj = Object(id='x')
        self.assertEqual([], obj.get_copies(Fake))

        obj.source_protocol = 'other'
        self.assertEqual(['x'], obj.get_copies(OtherFake))

        obj.copies = [Target(uri='other:foo', protocol='other')]
        self.assertEqual([], obj.get_copies(Fake))

        obj.copies = [
            Target(uri='fake:foo', protocol='fake'),
            Target(uri='other:foo', protocol='other'),
            Target(uri='fake:bar', protocol='fake'),
        ]
        self.assertEqual(['fake:foo', 'fake:bar'], obj.get_copies(Fake))

    def test_get_copy(self):
        obj = Object(id='x')
        self.assertIsNone(obj.get_copy(Fake))

        obj.source_protocol = 'other'
        self.assertEqual('x', obj.get_copy(OtherFake))

        obj.copies = [Target(uri='other:foo', protocol='other')]
        self.assertIsNone(obj.get_copy(Fake))

        obj.copies.append(Target(uri='fake:foo', protocol='fake'))
        self.assertEqual('fake:foo', obj.get_copy(Fake))

    def test_get_external_id(self):
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)
        self.store_object(id='at://did:plc:alice/app.bsky.feed.post/123',
                          source_protocol='atproto',
                          our_as1={'objectType': 'note', 'author': 'did:plc:alice'})
        self.store_object(id=f'nostr:{ID}', source_protocol='nostr',
                          our_as1={'objectType': 'note', 'author': NPUB_URI})
        self.store_object(id='http://ot.her/post', source_protocol='activitypub',
                          our_as1={'objectType': 'note',
                                   'author': 'http://ot.her/alice'})
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'url': 'http://in.st/post',
            'urls': [
                'http://in.st/post',
                {'value': 'at://did:plc:alice/app.bsky.feed.post/123',
                 'rel': 'alternate'},
                {'value': URI, 'rel': 'alternate'},
                {
                    'value': 'http://ot.her/post',
                    'rel': 'canonical',
                    'mimeType': 'application/activity+json',
                },
            ],
        })
        self.assertEqual('at://did:plc:alice/app.bsky.feed.post/123',
                         obj.get_external_id(ATProto))
        self.assertEqual(f'nostr:{ID}', obj.get_external_id(Nostr))
        self.assertEqual('http://ot.her/post', obj.get_external_id(ActivityPub))
        self.assertIsNone(obj.get_external_id(Farcaster))

    def test_get_external_id_in_url(self):
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)
        self.store_object(id=f'nostr:{ID}', source_protocol='nostr',
                          our_as1={'objectType': 'note', 'author': NPUB_URI})
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'url': {'value': URI, 'rel': 'canonical'},
        })
        self.assertEqual(f'nostr:{ID}', obj.get_external_id(Nostr))

    def test_get_external_id_no_author(self):
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'urls': [{'value': URI, 'rel': 'alternate'}],
        })
        self.assertIsNone(obj.get_external_id(Nostr))

    def test_get_external_id_author_not_stored(self):
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': URI, 'rel': 'alternate'}],
        })
        self.assertIsNone(obj.get_external_id(Nostr))

    def test_get_external_id_author_not_stored_loads_profile(self):
        Fake.fetchable = {
            'fake:profile:alice': ALICE_EXTERNAL_IDS_ACTOR,
        }
        ExplicitFake.fetchable = {
            'efake:alices': {'objectType': 'note', 'author': 'efake:alice-ext'},
        }
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': 'efake:alices', 'rel': 'alternate'}],
        })
        self.assertEqual('efake:alices', obj.get_external_id(ExplicitFake))
        self.assertIsNone(Fake.get_by_id('fake:alice'))

    def test_get_external_id_nostr_author_not_stored(self):
        obj = Object(id=URI, source_protocol='nostr', our_as1={
            'objectType': 'note',
            'author': PUBKEY_URI,
            'urls': [{'value': 'efake:post', 'rel': 'alternate'}],
        })
        self.assertIsNone(obj.get_external_id(ExplicitFake))

    def test_get_external_id_author_has_no_external_id(self):
        self.make_user('fake:alice', cls=Fake, obj_as1={
            'objectType': 'person',
            'urls': [{'value': 'at://did:plc:alice', 'rel': 'alternate'}],
        })
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': URI, 'rel': 'alternate'}],
        })
        self.assertIsNone(obj.get_external_id(Nostr))

    def test_get_external_id_owned_by_author(self):
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)
        ExplicitFake.fetchable = {
            'efake:alices': {'objectType': 'note', 'author': 'efake:alice-ext'},
            'efake:eves': {'objectType': 'note', 'author': 'efake:eve'},
            'efake:no-author': {'objectType': 'note'},
        }

        for uri, expected in [
            ('efake:alices', 'efake:alices'),
            ('efake:eves', None),
            ('efake:no-author', None),
            ('efake:not-fetchable', None),
        ]:
            with self.subTest(uri=uri):
                obj = Object(id='fake:post', source_protocol='fake', our_as1={
                    'objectType': 'note',
                    'author': 'fake:alice',
                    'urls': [{'value': uri, 'rel': 'alternate'}],
                })
                self.assertEqual(expected, obj.get_external_id(ExplicitFake))

    def test_get_external_id_owner_links_back_to_author(self):
        """eg wafrn, where the AP actor may not link to its ATProto DID, but the
        DID doc's alsoKnownAs links back to the AP actor."""
        self.make_user('https://in.st.example/users/alice', cls=ActivityPub,
                       obj_as2={
                           'type': 'Person',
                           'id': 'https://in.st.example/users/alice',
                       })
        self.store_object(id='at://did:plc:alice/app.bsky.feed.post/123',
                          source_protocol='atproto',
                          our_as1={'objectType': 'note', 'author': 'did:plc:alice'})
        post = Object(id='https://in.st.example/post', source_protocol='activitypub',
                      our_as1={
                          'objectType': 'note',
                          'author': 'https://in.st.example/users/alice',
                          'urls': [{
                              'value': 'at://did:plc:alice/app.bsky.feed.post/123',
                              'rel': 'alternate',
                          }],
                      })

        for aka, expected in [
            ('https://in.st.example/users/alice',
             'at://did:plc:alice/app.bsky.feed.post/123'),
            ('https://in.st.example/users/eve', None),
        ]:
            with self.subTest(aka=aka):
                self.store_object(id='did:plc:alice', raw={
                    'id': 'did:plc:alice',
                    'alsoKnownAs': ['at://alice.example', aka],
                })
                self.make_user('did:plc:alice', cls=ATProto)
                self.assertEqual(expected, post.get_external_id(ATProto))

    def test_get_external_id_actor(self):
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)

        actor = Object(id='fake:alice', source_protocol='fake', our_as1={
            'objectType': 'person',
            'id': 'fake:alice',
            'urls': [{'value': 'efake:alice-ext', 'rel': 'alternate'}],
        })
        self.assertEqual('efake:alice-ext', actor.get_external_id(ExplicitFake))

        actor.our_as1['urls'] = [{'value': 'at://did:plc:alice', 'rel': 'alternate'}]
        self.assertEqual('did:plc:alice', actor.get_external_id(ATProto))

        actor.our_as1['urls'] = [{'value': 'efake:eve', 'rel': 'alternate'}]
        self.assertIsNone(actor.get_external_id(ExplicitFake))

        post = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': 'efake:alice-ext', 'rel': 'alternate'}],
        })
        self.assertIsNone(post.get_external_id(ExplicitFake))

    def test_get_external_id_actor_type_not_authors_profile(self):
        """eg Bluesky feed generators, which are services with authors."""
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)
        for uri, expected in [
            ('efake:alice-ext', None),
        ]:
            with self.subTest(uri=uri):
                feed = Object(id='fake:feed', source_protocol='fake', our_as1={
                    'objectType': 'service',
                    'id': 'fake:feed',
                    'author': 'fake:alice',
                    'urls': [{'value': uri, 'rel': 'alternate'}],
                })
                self.assertEqual(expected, feed.get_external_id(ExplicitFake))

    def test_get_external_id_author_opted_out(self):
        """We don't bridge the author, but we can still use their native posts."""
        self.make_user('fake:alice', cls=Fake, obj_as1={
            **ALICE_EXTERNAL_IDS_ACTOR,
            'summary': '#nobridge',
        })
        ExplicitFake.fetchable = {
            'efake:alices': {'objectType': 'note', 'author': 'efake:alice-ext'},
        }
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': 'efake:alices', 'rel': 'alternate'}],
        })
        self.assertEqual('efake:alices', obj.get_external_id(ExplicitFake))

    def test_get_external_id_tries_next_link(self):
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)
        ExplicitFake.fetchable = {
            'efake:eves': {'objectType': 'note', 'author': 'efake:eve'},
            'efake:alices': {'objectType': 'note', 'author': 'efake:alice-ext'},
        }
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [
                {'value': 'efake:eves', 'rel': 'alternate'},
                {'value': 'efake:alices', 'rel': 'alternate'},
            ],
        })
        self.assertEqual('efake:alices', obj.get_external_id(ExplicitFake))

    def test_get_external_id_remote_false(self):
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)
        ExplicitFake.fetchable = {
            'efake:alices': {'objectType': 'note', 'author': 'efake:alice-ext'},
        }
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': 'efake:alices', 'rel': 'alternate'}],
        })
        self.assertIsNone(obj.get_external_id(ExplicitFake, remote=False))

        self.store_object(id='efake:alices', source_protocol='efake',
                          our_as1={'objectType': 'note', 'author': 'efake:alice-ext'})
        self.assertEqual('efake:alices',
                         obj.get_external_id(ExplicitFake, remote=False))

    def test_get_external_id_web_author_same_domain(self):
        """eg WordPress ActivityPub plugin, Mastodon post pages."""
        self.make_user('user.com', cls=Web)

        for uri, expected in [
            ('https://user.com/?p=123', 'https://user.com/?p=123'),
            ('https://www.user.com/?p=123', 'https://www.user.com/?p=123'),
            ('https://blog.user.com/?p=123', None),
            ('https://ot.her/?p=123', None),
        ]:
            with self.subTest(uri=uri):
                obj = Object(id='https://user.com/post', source_protocol='web',
                             our_as1={
                    'objectType': 'note',
                    'author': 'https://user.com/',
                    'urls': [{
                        'value': uri,
                        'rel': 'alternate',
                        'mimeType': 'application/activity+json',
                    }],
                })
                self.assertEqual(expected,
                                 obj.get_external_id(ActivityPub, remote=False))

    def test_get_external_id_object_internal_on_our_domain(self):
        """eg blog redirects, https://bsky.brid.gy/internal/..."""
        self.make_user('fake:alice', cls=Fake, obj_as1=ALICE_EXTERNAL_IDS_ACTOR)
        ExplicitFake.fetchable = {
            'efake:alices': {'objectType': 'note', 'author': 'efake:alice-ext'},
        }
        obj = Object(id='https://bsky.brid.gy/internal/user.com/post', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'urls': [{'value': 'efake:alices', 'rel': 'alternate'}],
        })
        self.assertIsNone(obj.get_external_id(ExplicitFake))

    def test_get_external_id_no_as1(self):
        self.assertIsNone(Object(id='fake:post').get_external_id(ATProto))

    def test_get_external_id_not_proxy_link(self):
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'urls': ['nostr:note1a', {'value': 'nostr:note1b'}],
        })
        self.assertIsNone(obj.get_external_id(Nostr))

    def test_get_external_id_our_copy(self):
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'urls': [{'value': 'nostr:note1post', 'rel': 'alternate'}],
        }, copies=[Target(uri='nostr:note1ours', protocol='nostr')])
        self.assertIsNone(obj.get_external_id(Nostr))

    def test_get_external_id_source_protocol(self):
        obj = Object(id='nostr:note1post', source_protocol='nostr', our_as1={
            'objectType': 'note',
            'urls': [{'value': 'nostr:note1other', 'rel': 'alternate'}],
        })
        self.assertIsNone(obj.get_external_id(Nostr))

    def test_get_external_id_self(self):
        obj = Object(id='nostr:note1post', source_protocol='nostr', our_as1={
            'objectType': 'note',
            'id': 'nostr:note1post',
            'author': 'nostr:npub1alice',
            'url': {'value': 'nostr:note1post', 'rel': 'canonical'},
        })
        self.assertIsNone(obj.get_external_id(Nostr))

    def test_get_external_id_our_domain(self):
        obj = Object(id='at://did:plc:alice/app.bsky.feed.post/123',
                     source_protocol='atproto', our_as1={
            'objectType': 'note',
            'urls': [{
                'value': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
                'rel': 'alternate',
                'mimeType': 'application/activity+json',
            }],
        })
        self.assertIsNone(obj.get_external_id(ActivityPub))

    def test_get_copy_atproto_article_prefers_post(self):
        obj = Object(id='x', source_protocol='web', our_as1={'objectType': 'article'})
        obj.copies = [
            Target(uri='at://did:plc:foo/site.standard.document/123', protocol='atproto'),
            Target(uri='at://did:plc:foo/app.bsky.feed.post/123', protocol='atproto'),
        ]
        self.assertEqual('at://did:plc:foo/app.bsky.feed.post/123',
                         obj.get_copy(ATProto))

    def test_get_copy_atproto_person_prefers_profile(self):
        obj = Object(id='x', source_protocol='web', our_as1={'objectType': 'person'})
        obj.copies = [
            Target(uri='at://did:plc:foo/site.standard.publication/123', protocol='atproto'),
            Target(uri='at://did:plc:foo/app.bsky.actor.profile/self', protocol='atproto'),
        ]
        self.assertEqual('at://did:plc:foo/app.bsky.actor.profile/self',
                         obj.get_copy(ATProto))

    def test_get_copy_atproto_note_prefers_post(self):
        obj = Object(id='x', source_protocol='web', our_as1={'objectType': 'note'})
        obj.copies = [
            Target(uri='at://did:plc:foo/app.bsky.feed.post/123', protocol='atproto'),
            Target(uri='at://did:plc:foo/site.standard.document/123', protocol='atproto'),
        ]
        self.assertEqual('at://did:plc:foo/app.bsky.feed.post/123',
                         obj.get_copy(ATProto))

    def test_update_keeps_other_writers_changes(self):
        self.store_object(id='fake:post', source_protocol='fake',
                          our_as1={'author': 'fake:alice', 'content': 'x'})
        obj = Object.get_by_id('fake:post')

        # another request changes the stored object after we've loaded it
        new_as1 = {'author': 'fake:alice', 'content': 'y'}
        foo = Target(uri='other:foo', protocol='other')
        other = obj.key.get(use_cache=False, use_global_cache=False)
        other.our_as1 = new_as1
        other.copies = [foo]
        other.put(use_cache=False)

        bar = Target(uri='other:bar', protocol='other')
        got = obj.update(lambda o: o.add('copies', bar))
        self.assertEqual([foo, bar], got.copies)
        self.assertEqual(new_as1, got.our_as1)

        stored = obj.key.get(use_cache=False, use_global_cache=False)
        self.assertEqual([foo, bar], stored.copies)
        self.assertEqual(new_as1, stored.our_as1)

        # in memory object should only get our own change
        self.assertEqual([bar], obj.copies)
        self.assertEqual('x', obj.our_as1['content'])

    def test_update_not_stored(self):
        obj = Object(id='fake:post', source_protocol='fake',
                     our_as1={'author': 'fake:alice', 'content': 'x'})
        copy = Target(uri='other:post', protocol='other')

        self.assertIs(obj, obj.update(lambda o: o.add('copies', copy)))
        self.assertEqual([copy], obj.copies)

        stored = obj.key.get(use_cache=False, use_global_cache=False)
        self.assertEqual([copy], stored.copies)
        self.assertEqual({'author': 'fake:alice', 'content': 'x'}, stored.our_as1)

    def test_add_to_copies_updates_memcache(self):
        cache_key = memcache.memoize_key(
            models.get_original_object_key, 'other:x')
        self.assertIsNone(memcache.pickle_memcache.get(cache_key))

        obj = Object(id='x')
        copy = Target(protocol='other', uri='other:x')
        obj.add('copies', copy)

        self.assertEqual(obj.key, memcache.pickle_memcache.get(cache_key))

        expire, _, _ = memcache.pickle_memcache._contents[cache_key]
        self.assertAlmostEqual(
            time.time() + models.GET_ORIGINAL_CACHE_EXP.total_seconds(),
            expire, delta=60)

    def test_add_to_copies_evicts_from_get_original_object_local_cache(self):
        self.assertIsNone(models.get_original_object_key('other:x'))

        obj = Object(id='x')
        obj.add('copies', Target(protocol='other', uri='other:x'))
        self.assertEqual(obj.key, models.get_original_object_key('other:x'))

    def test_add_to_copies_doesnt_update_if_already_there(self):
        copy = Target(protocol='other', uri='other:x')
        user = Object(id='x', copies=[copy])
        user.add('copies', copy)

        cache_key = memcache.memoize_key(
            models.get_original_object_key, 'other:x')
        self.assertIsNone(memcache.pickle_memcache.get(cache_key))

    def test_remove(self):
        obj = Object(id='x', users=[ndb.Key(Web, 'user1'), ndb.Key(Web, 'user2')])
        obj.remove('users', ndb.Key(Web, 'user1'))
        self.assertEqual([ndb.Key(Web, 'user2')], obj.users)

    def test_remove_from_copies_deletes_from_get_original_object_memoize(self):
        copy = Target(protocol='other', uri='other:x')
        obj = Object(id='x', copies=[copy])
        obj.put()

        # check that it's memoized
        self.assertEqual(obj.key, models.get_original_object_key('other:x'))
        cache_key = memcache.memoize_key(models.get_original_object_key, 'other:x')
        self.assertEqual(obj.key, memcache.pickle_memcache.get(cache_key))

        obj.remove('copies', copy)
        obj.put()

        # check that it's no longer memoized
        self.assertIsNone(models.get_original_object_key('other:x'))

    def test_remove_nonexistent_value_noop(self):
        user = ndb.Key(Web, 'user')
        obj = Object(id='x', users=[])
        obj.remove('users', user)
        self.assertEqual([], obj.users)

        obj.users = [user]
        obj.remove('users', ndb.Key(Web, 'other'))
        self.assertEqual([user], obj.users)

    def test_hydrate_note(self):
        self.store_object(id='fake:profile:alice', our_as1=ACTOR_AS)

        note = {
            'objectType': 'note',
            'content': 'hello world',
            'author': 'fake:alice',
        }
        models.hydrate(note).wait()

        self.assertEqual({
            'objectType': 'note',
            'content': 'hello world',
            'author': ACTOR_AS,
        }, note)

    def test_hydrate_repost(self):
        self.store_object(id='fake:profile:alice', our_as1=ACTOR_AS)

        repost = {
            'objectType': 'activity',
            'verb': 'repost',
            'actor': 'fake:alice',
            'object': 'fake:post',
        }
        models.hydrate(repost).wait()

        self.assertEqual({
            'objectType': 'activity',
            'verb': 'repost',
            'actor': ACTOR_AS,
            'object': 'fake:post',
        }, repost)

    def test_hydrate_like(self):
        self.store_object(id='fake:post', our_as1={
            'objectType': 'note',
            'content': 'hello world',
        })

        like = {
            'objectType': 'activity',
            'verb': 'like',
            'object': 'fake:post',
        }
        models.hydrate(like).wait()

        self.assertEqual({
            'objectType': 'activity',
            'verb': 'like',
            'object': {
                'objectType': 'note',
                'id': 'fake:post',
                'content': 'hello world',
            },
        }, like)

    def test_hydrate_repost_object_with_author(self):
        self.store_object(id='fake:post', our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'content': 'hello world',
            'author': 'fake:bob',
        })
        self.store_object(id='fake:profile:bob', our_as1={
            'objectType': 'person',
            'id': 'fake:profile:bob',
            'displayName': 'Bob',
        })

        repost = {
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:alice',
            'object': {'id': 'fake:post', 'author': 'fake:bob'},
        }
        models.hydrate(repost).wait()

        self.assertEqual({
            'objectType': 'activity',
            'verb': 'share',
            'actor': 'fake:alice',
            'object': {
                'objectType': 'note',
                'id': 'fake:post',
                'content': 'hello world',
                'author': {
                    'objectType': 'person',
                    'id': 'fake:profile:bob',
                    'displayName': 'Bob',
                },
            },
        }, repost)

    def test_hydrate_repost_object_not_stored(self):
        self.store_object(id='fake:profile:bob', our_as1={
            'objectType': 'person',
            'id': 'fake:profile:bob',
            'displayName': 'Bob',
        })

        repost = {
            'objectType': 'activity',
            'verb': 'share',
            'object': {'id': 'fake:post', 'author': 'fake:bob'},
        }
        models.hydrate(repost).wait()

        self.assertEqual({
            'objectType': 'activity',
            'verb': 'share',
            'object': {
                'id': 'fake:post',
                'author': {
                    'objectType': 'person',
                    'id': 'fake:profile:bob',
                    'displayName': 'Bob',
                },
            },
        }, repost)

    def test_hydrate_nostr_author(self):
        profile = self.store_object(id='nostr:profile', our_as1={
            'objectType': 'person',
            'id': PUBKEY_URI_2,
            'displayName': 'Bob',
        })
        self.make_user(PUBKEY_URI_2, cls=Nostr, obj_key=profile.key)

        note = {
            'objectType': 'note',
            'content': 'hello world',
            'author': PUBKEY_URI_2,
        }
        models.hydrate(note).wait()

        self.assertEqual({
            'objectType': 'note',
            'content': 'hello world',
            'author': {
                'objectType': 'person',
                'id': PUBKEY_URI_2,
                'displayName': 'Bob',
            },
        }, note)

    def test_hydrate_quote_post(self):
        self.store_object(id='fake:quoted', our_as1={
            'objectType': 'note',
            'id': 'fake:quoted',
            'content': 'original',
            'author': 'fake:bob',
        })
        self.store_object(id='fake:profile:bob', our_as1={
            'objectType': 'person',
            'id': 'fake:profile:bob',
            'displayName': 'Bob',
        })

        note = {
            'objectType': 'note',
            'content': 'quoting',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:quoted',
                'url': 'http://quoted.example/',
                'author': 'fake:bob',
            }, {
                'objectType': 'link',
                'url': 'http://link.example/',
            }, {
                'objectType': 'note',
                'id': 'fake:unknown',
            }],
        }
        models.hydrate(note).wait()

        self.assertEqual({
            'objectType': 'note',
            'content': 'quoting',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:quoted',
                'content': 'original',
                'author': {
                    'objectType': 'person',
                    'id': 'fake:profile:bob',
                    'displayName': 'Bob',
                },
            }, {
                'objectType': 'link',
                'url': 'http://link.example/',
            }, {
                'objectType': 'note',
                'id': 'fake:unknown',
            }],
        }, note)

    def test_domain_blocklist_csv(self):
        obj = Object()
        self.assertEqual([], obj.domain_blocklist)

        obj.csv = """\
domain
foo.com
bar.org
"""
        del obj.domain_blocklist
        self.assertEqual(['foo.com', 'bar.org'], obj.domain_blocklist)

        obj.csv = """\
#domain
baz.net
canary.tier1.example.com
blah.io
"""
        del obj.domain_blocklist
        self.assertEqual(['baz.net', 'blah.io'], obj.domain_blocklist)

        obj.csv = """\
domain,#domain
foo.com,ignored.com
bar.org,another.org
"""
        del obj.domain_blocklist
        self.assertEqual(['foo.com', 'bar.org'], obj.domain_blocklist)

        obj.csv = """\
not_a_domain
foo.com
"""
        del obj.domain_blocklist
        self.assertEqual([], obj.domain_blocklist)

        obj.csv = """\
domain
foo.com
,
bar.org
"""
        del obj.domain_blocklist
        self.assertEqual(['foo.com', 'bar.org'], obj.domain_blocklist)

        # unparseable
        obj.csv = """\
"bad"csv
"""
        del obj.domain_blocklist
        self.assertEqual([], obj.domain_blocklist)

    def test_domain_blocklist_raw(self):
        obj = Object(raw=['foo.com', 'bar.org'])
        self.assertEqual(['foo.com', 'bar.org'], obj.domain_blocklist)

    def test_html_link(self):
        for obj in (
                Object(id='a', our_as1={'url': 'http://x'}),
                Object(id='http://x', csv='a\nb'),
                Object(id='http://x'),
        ):
            self.assertEqual('<a href="http://x">x</a>', obj.html_link())

        obj = Object(id='a', our_as1={'url': 'http://x', 'displayName': 'My obj'})
        self.assertEqual('<a href="http://x">My obj</a>', obj.html_link())
        self.assertEqual('a', Object(id='a').html_link())

        obj = Object(id='a', extra_as1={'displayName': 'b', 'url': 'c'})
        self.assertEqual('b', obj.html_link())

    def test_owner_protocol(self):
        for our_as1 in (
            None,
            {'foo': 'bar'},
            {'actor': 'unknown id type'},
        ):
            with self.subTest(our_as1=our_as1):
                self.assertIsNone(Object(our_as1=our_as1).owner_protocol())

        obj = Object(our_as1={'actor': 'fake:alice'})
        self.assertEqual(Fake, obj.owner_protocol())

        obj.source_protocol = 'ui'
        self.assertEqual(Fake, obj.owner_protocol())

    def test_owner_protocol_uses_users(self):
        # author id alone is ambiguous between Web and ActivityPub
        obj = Object(source_protocol='ui', our_as1={'actor': 'https://inst.com/alice'},
                     users=[ActivityPub(id='https://inst.com/alice').key])
        self.assertEqual(ActivityPub, obj.owner_protocol())

        obj.source_protocol = None
        self.assertEqual(ActivityPub, obj.owner_protocol())

        # source_protocol wins over users
        obj.source_protocol = 'web'
        self.assertEqual(Web, obj.owner_protocol())


class FollowerTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('fake:foo', cls=Fake)
        self.other_user = self.make_user('other:bar', cls=OtherFake)

    def test_from_to_same_type_fails(self):
        with self.assertRaises(AssertionError):
            Follower(from_=Web.key_for('foo.com'), to=Web.key_for('bar.com')).put()

        with self.assertRaises(AssertionError):
            Follower.get_or_create(from_=Web(id='foo.com'), to=Web(id='bar.com'))

    def test_get_or_create(self):
        follower = Follower.get_or_create(from_=self.user, to=self.other_user)

        self.assertEqual(self.user.key, follower.from_)
        self.assertEqual(self.other_user.key, follower.to)
        self.assertEqual(1, Follower.query().count())

        follower2 = Follower.get_or_create(from_=self.user, to=self.other_user)
        self.assert_entities_equal(follower, follower2, ignore=('created', 'updated'))
        self.assertEqual(1, Follower.query().count())

        Follower.get_or_create(to=self.user.key, from_=self.other_user.key)
        Follower.get_or_create(from_=self.user,
                               to=self.make_user('efake:baz', cls=ExplicitFake))
        self.assertEqual(3, Follower.query().count())

        # check that kwargs get set on existing entity
        follower = Follower.get_or_create(from_=self.user, to=self.other_user,
                                          status='inactive')
        got = follower.key.get()
        self.assertEqual('inactive', got.status)

    def test_get_or_create_concurrent(self):
        # make both threads run their queries before either one stores
        queried = Barrier(2, timeout=5)
        waited = local()
        orig_put = Follower._pre_put_hook

        def wait_then_put(follower):
            if not hasattr(waited, 'done'):  # only wait once if the tx retries
                waited.done = True
                queried.wait()
            orig_put(follower)

        def create():
            with ndb_client.context(**common.NDB_CONTEXT_KWARGS):
                Follower.get_or_create(from_=self.user.key, to=self.other_user.key)

        with patch.object(Follower, '_pre_put_hook', wait_then_put):
            threads = [Thread(target=create) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)

        self.assertEqual(1, Follower.query().count())

    def test_get_or_create_dormant_over_active_ignored(self):
        Follower.get_or_create(from_=self.user, to=self.other_user)

        # active => dormant is ignored
        follower = Follower.get_or_create(from_=self.user, to=self.other_user,
                                          status='dormant', reason='requested')
        self.assertEqual('active', follower.key.get().status)

        # inactive => dormant is allowed
        Follower.get_or_create(from_=self.user, to=self.other_user, status='inactive')
        follower = Follower.get_or_create(from_=self.user, to=self.other_user,
                                          status='dormant', reason='requested')
        self.assertEqual('dormant', follower.key.get().status)


class ModelsTest(TestCase):

    def test_maybe_truncate_key_id_short_ascii(self):
        id = 'https://example.com/foo'
        self.assertEqual(id, maybe_truncate_key_id(id))

    def test_maybe_truncate_key_id_long_ascii(self):
        id = 'https://example.com/' + 'x' * 1500
        result = maybe_truncate_key_id(id)
        self.assertEqual(1500, len(result.encode('utf-8')))

    def test_maybe_truncate_key_id_long_with_multibyte_unicode(self):
        # é is 2 bytes in UTF-8; 1500 of them = 3000 bytes, must be truncated
        id = 'https://example.com/' + 'é' * 1000
        result = maybe_truncate_key_id(id)
        self.assertLessEqual(len(result.encode('utf-8')), 1500)
        # result must be valid UTF-8 (no cut mid-character)
        result.encode('utf-8')

    def test_maybe_truncate_key_id_truncate_preserves_utf8_boundary(self):
        # Build a string that, when encoded, is just over 1500 bytes due to
        # multi-byte chars. The truncation must not split a character.
        # '—' is 3 bytes in UTF-8. Pad with enough to land mid-char at byte 1500.
        # 499 ASCII chars + 333 em-dashes + 1 more = 499 + 999 + 3 = 1501 bytes
        #
        # https://console.cloud.google.com/errors/detail/CO-fpZfMq_6ktgE;locations=global?project=bridgy-federated
        id = 'a' * 499 + '—' * 334
        self.assertGreater(len(id.encode('utf-8')), 1500)
        result = maybe_truncate_key_id(id)
        encoded = result.encode('utf-8')
        self.assertLessEqual(len(encoded), 1500)
        # must decode cleanly
        encoded.decode('utf-8')

    def store_bridged_to_objects(self):
        self.make_user('efake:alice', cls=ExplicitFake,
                       enabled_protocols=['activitypub'])
        self.make_user('efake:bob', cls=ExplicitFake,
                       enabled_protocols=['activitypub'])
        self.make_user('efake:eve', cls=ExplicitFake)
        self.make_user('efake:old', cls=ExplicitFake,
                       use_instead=ExplicitFake(id='efake:alice').key)
        self.make_user('efake:out', cls=ExplicitFake, manual_opt_out=True,
                       enabled_protocols=['activitypub'])

        self.bridged_to_object('efake:bob-post', objectType='note',
                               author='efake:bob')
        self.bridged_to_object('efake:bob-deleted', objectType='note',
                               author='efake:bob', deleted=True)
        self.bridged_to_object('efake:eve-post', objectType='note',
                               author='efake:eve')

        self.store_object(id='https://inst/unlisted', source_protocol='activitypub',
                          our_as1={
                              'objectType': 'note',
                              'author': 'https://inst/carol',
                              'to': [{'objectType': 'group', 'alias': '@unlisted'}],
                          })

    def bridged_to_object(self, id, deleted=False, **our_as1):
        return self.store_object(id=id, source_protocol='efake', deleted=deleted,
                                 our_as1={'author': 'efake:alice', **our_as1})

    def test_filter_for_proto(self):
        self.store_bridged_to_objects()

        bridged = [
            self.bridged_to_object('efake:note', objectType='note'),
            self.bridged_to_object('efake:reply-bob', objectType='comment',
                                   inReplyTo='efake:bob-post'),
            self.bridged_to_object('efake:reply-native', objectType='comment',
                                   inReplyTo='https://inst/unlisted'),
            self.bridged_to_object('efake:reply-missing', objectType='comment',
                                   inReplyTo='efake:missing'),
            self.bridged_to_object('efake:share-bob', objectType='activity',
                                   verb='share', object='efake:bob-post'),
            self.bridged_to_object('efake:old-note', objectType='note',
                                   author='efake:old'),
        ]
        not_bridged = [
            self.bridged_to_object('efake:deleted', objectType='note', deleted=True),
            self.bridged_to_object('efake:private', objectType='note',
                                   to=[{'objectType': 'group', 'alias': '@private'}]),
            self.bridged_to_object('efake:unlisted', objectType='note',
                                   to=[{'objectType': 'group', 'alias': '@unlisted'}]),
            # DMs can't be stored
            Object(id='efake:dm', source_protocol='efake', our_as1={
                'author': 'efake:alice', 'objectType': 'note', 'to': ['efake:bob']}),
            self.bridged_to_object('efake:eve-note', objectType='note',
                                   author='efake:eve'),
            self.bridged_to_object('efake:out-note', objectType='note',
                                   author='efake:out'),
            self.bridged_to_object('efake:nobody-note', objectType='note',
                                   author='efake:nobody'),
            self.bridged_to_object('efake:reply-eve', objectType='comment',
                                   inReplyTo='efake:eve-post'),
            self.bridged_to_object('efake:reply-deleted', objectType='comment',
                                   inReplyTo='efake:bob-deleted'),
            self.bridged_to_object('efake:share-eve', objectType='activity',
                                   verb='share', object='efake:eve-post'),
        ]

        # interleave so that we check that order is preserved
        objs = [obj for pair in itertools.zip_longest(not_bridged, bridged)
                for obj in pair if obj]
        self.assertEqual([obj.key for obj in bridged],
                         [obj.key for obj in models.filter_for_proto(
                             objs, to_proto=ActivityPub)])

    def test_filter_for_proto_empty(self):
        self.assertEqual([], models.filter_for_proto([], to_proto=ActivityPub))

    def test_filter_for_proto_has_copies(self):
        self.make_user('efake:alice', cls=ExplicitFake, enabled_protocols=['other'])
        objs = [
            self.bridged_to_object('efake:copy', objectType='note'),
            self.bridged_to_object('efake:no-copy', objectType='note'),
            self.bridged_to_object('efake:reply-copy', objectType='comment',
                                   inReplyTo='efake:copy'),
            self.bridged_to_object('efake:reply-no-copy', objectType='comment',
                                   inReplyTo='efake:no-copy'),
        ]
        for obj in objs[0], objs[2], objs[3]:
            obj.copies = [Target(protocol='other', uri=f'other:{obj.key.id()}')]
            obj.put()

        self.assertEqual(['efake:copy', 'efake:reply-copy'],
                         [obj.key.id() for obj in models.filter_for_proto(
                             objs, to_proto=OtherFake)])

    def test_filter_for_proto_raise(self):
        self.store_bridged_to_objects()

        note = self.bridged_to_object('efake:note', objectType='note')
        self.assertEqual([note], models.filter_for_proto(
            [note], to_proto=ActivityPub, raise_=True))

        for exc, obj in (
            (Gone, self.bridged_to_object('efake:deleted', objectType='note',
                                          deleted=True)),
            (Gone, self.bridged_to_object('efake:reply-deleted', objectType='comment',
                                          inReplyTo='efake:bob-deleted')),
            (NotFound, Object(id='efake:dm', source_protocol='efake', our_as1={
                'author': 'efake:alice', 'objectType': 'note', 'to': ['efake:bob']})),
            (NotFound, self.bridged_to_object('efake:eve-note', objectType='note',
                                              author='efake:eve')),
            (NotFound, self.bridged_to_object('efake:share-eve',
                                              objectType='activity', verb='share',
                                              object='efake:eve-post')),
        ):
            with self.subTest(obj=obj.key.id()), self.assertRaises(exc):
                models.filter_for_proto([note, obj], to_proto=ActivityPub,
                                        raise_=True)
