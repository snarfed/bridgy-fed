"""Unit tests for atproto.py."""
import base64
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Thread
from unittest import skip
from unittest.mock import ANY, call, MagicMock, patch

from arroba.datastore_storage import AtpBlock, AtpRemoteBlob, AtpRepo, DatastoreStorage
from arroba.did import encode_did_key
from arroba import firehose
from arroba.repo import Repo, Write
from arroba.storage import Action, DEACTIVATED, SUBSCRIBE_REPOS_NSID
import arroba.util
from dns.resolver import NXDOMAIN
import google.cloud.dns.client
from google.cloud.dns.zone import ManagedZone
from google.cloud import ndb
from google.cloud.tasks_v2.types import Task
from granary import bluesky
from granary.tests.test_bluesky import (
    ACTOR_AS,
    ACTOR_PROFILE_BSKY,
    NEW_BLOB,
    POST_AS,
    REPOST_BSKY,
)
import jwt
import lexrpc
from markupsafe import Markup
from multiformats import CID
from oauth_dropins.bluesky import BlueskyAuth
from webutil.appengine_config import ndb_client, tasks_client
from webutil import flask_util
from webutil.testutil import NOW, NOW_SECONDS, requests_response
from webutil import util
from webutil.util import json_dumps, json_loads, trim_nulls
from requests.exceptions import HTTPError
from requests.exceptions import ConnectionError as RequestsConnectionError
from werkzeug.exceptions import BadGateway

from activitypub import ActivityPub
import atproto
from atproto import (
    ATProto,
    DatastoreClient,
    DNS_GCP_PROJECT,
    DNS_ZONE,
    hydrate_record,
    postprocess_writes,
)
import common
import config
from flask_app import app
import hub
import ids
import memcache
from models import Follower, Object, PROTOCOLS, Target
from nostr import Nostr
import protocol
from .testutil import ATPROTO_KEY, ExplicitFake, Fake, OtherFake, TestCase
from . import test_activitypub
from . import test_web
from web import Web


DID_DOC = {
    'id': 'did:plc:user',
    'alsoKnownAs': ['at://han.dull.fa.brid.gy'],
    'verificationMethod': [{
        'id': 'did:plc:user#atproto',
        'type': 'Multikey',
        'controller': 'did:plc:user',
        'publicKeyMultibase': 'did:key:xyz',
    }],
    'service': [{
        'id': '#atproto_pds',
        'type': 'AtprotoPersonalDataServer',
        'serviceEndpoint': 'https://some.pds',
    }],
}
BLOB_CID = CID.decode('bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq')

NOTE_AS = {
    'objectType': 'note',
    'id': 'fake:post',
    'content': 'My original post',
    'author': 'fake:user',
    'published': '2007-07-07T03:04:05.000Z',
}
NOTE_BSKY = {
  '$type': 'app.bsky.feed.post',
  'text': 'My original post',
  'bridgyOriginalText': 'My original post',
  'bridgyOriginalUrl': 'fake:post',
  'community.lexicon.meta.links': {
    '$type': 'community.lexicon.meta.links',
    'links': [{'href': 'fake:post', 'rel': 'canonical'}],
  },
  'createdAt': '2007-07-07T03:04:05.000Z',
}
NOTE_BSKY_RECORD = {
    'uri': 'at://did:plc:user/co.l.l/post',
    'cid': 'my++sidd',
    'value': {
        **NOTE_BSKY,
        'cid': 'my++sidd',
    },
}
METAFORMATS_HTML = """\
<html>
<head>
  <title>A poast</title>
  <meta property="og:image" content="http://pi/c" />
  <meta property="og:title" content="Titull" />
  <meta property="og:description" content="Descrypshun" />
</head>
</html>"""

GET_CONVO_FOR_MEMBERS_OUTPUT = {
    'convo': {
        'id': 'convo123',
        'rev': '22222222fuozt',
        'members': [{
            'did': 'did:plc:alice',
            'handle': 'alice.bsky.social',
        }, {
            'did': 'did:plc:user',
            'handle': 'han.dull.fa.brid.gy',
        }],
        'muted': False,
        'unreadCount': 0,
    },
}
SEND_MESSAGE_OUTPUT = {  # sendMessage
    'id': 'chat456',
    'rev': '22222222tef2d',
    'sender': {'did': 'did:plc:user'},
    'text': 'hello world',
    'sentAt': '2022-01-02T03:04:05Z',
}

KEY_2 = arroba.util.new_key(seed=9999999999)
KEY_3 = arroba.util.new_key(seed=8888888888)


class RemoteSequencesTest(TestCase):

    def setUp(self):
        super().setUp()
        self.sequences = atproto.RemoteSequences('https://fed.brid.gy/')

    def check_call(self, mock, endpoint):
        params = ({'data': {'nsid': 'foo.bar'}} if endpoint == 'alloc'
                  else {'params': {'nsid': 'foo.bar'}})
        mock.assert_called_once_with(
            f'https://fed.brid.gy/admin/sequences/{endpoint}',
            headers={
                'Authorization': config.SECRET_KEY,
                'User-Agent': common.USER_AGENT,
            },
            timeout=15,
            stream=True,
            **params)

    @patch.object(util.session, 'post', return_value=requests_response('1'))
    def test_allocate(self, mock_post):
        result = self.sequences.allocate('foo.bar')
        self.assertEqual(1, result)
        self.check_call(mock_post, 'alloc')

    @patch.object(util.session, 'post', return_value=requests_response('42'))
    def test_allocate_strips_trailing_slash(self, mock_post):
        self.assertEqual(42, self.sequences.allocate('foo.bar'))
        self.check_call(mock_post, 'alloc')

    @patch.object(util.session, 'post', return_value=requests_response(status=404))
    def test_allocate_fails(self, mock_post):
        with self.assertRaises(HTTPError):
            self.sequences.allocate('foo.bar')

    @patch.object(util.session, 'get', return_value=requests_response('5'))
    def test_last(self, mock_get):
        self.assertEqual(5, self.sequences.last('foo.bar'))
        self.check_call(mock_get, 'last')

    @patch.object(util.session, 'get', return_value=requests_response('None'))
    def test_last_none(self, mock_get):
        self.assertIsNone(self.sequences.last('foo.bar'))
        self.check_call(mock_get, 'last')

    @patch.object(util.session, 'get', return_value=requests_response(''))
    def test_last_empty(self, mock_get):
        self.assertIsNone(self.sequences.last('foo.bar'))
        self.check_call(mock_get, 'last')

    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_last_fails(self, mock_post):
        with self.assertRaises(HTTPError):
            self.sequences.last('foo.bar')

@patch('ids.COPIES_PROTOCOLS', ['atproto'])
class ATProtoTest(TestCase):

    def setUp(self):
        super().setUp()
        self.storage = arroba.server.storage  # convenience
        common.RUN_TASKS_INLINE = False
        arroba.util.now = lambda tz=timezone.utc: NOW.replace(tzinfo=tz)

    def make_user_and_repo(self, cls=Fake, id='fake:user', did='did:plc:user',
                           **kwargs):
        atp_copy = Target(uri=did, protocol='atproto')
        self.user = self.make_user(id=id, cls=cls, copies=[atp_copy], **kwargs)

        did_doc = copy.deepcopy({**DID_DOC, 'id': did})
        did_doc['service'][0]['serviceEndpoint'] = ATProto.DEFAULT_TARGET
        self.store_object(id=did, raw=did_doc)
        self.repo = Repo.create(self.storage, did, handle='han.dull.fa.brid.gy',
                                signing_key=ATPROTO_KEY, rotation_key=ATPROTO_KEY)

        return self.user

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_put_validates_id(self, mock_get):
        for bad in (
            '',
            'not a did',
            'https://not.a/did',
            'at://not.a/did',
            'did:other:foo',
            'did:web:foo',  # not a domain
            'did:web:fed.brid.gy',
            'did:web:foo.ap.brid.gy',
            'did:plc:'  # blank
        ):
            with self.assertRaises(AssertionError):
                ATProto(id=bad).put()

        ATProto(id='did:web:foo.com').put()
        ATProto(id='did:plc:user').put()

    def test_handle(self):
        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://han.dull'],
        })
        self.assertEqual('han.dull', ATProto(id='did:plc:user').handle)

    def test_update_loads_did_doc_outside_transaction(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto)

        orig_get_by_id = Object.get_by_id
        in_transaction = []
        def get_by_id(id, **kwargs):
            in_transaction.append((id, ndb.in_transaction()))
            return orig_get_by_id(id, **kwargs)

        with patch.object(Object, 'get_by_id', side_effect=get_by_id):
            user.update()

        # handle and status
        self.assertEqual({('did:plc:user', False)}, set(in_transaction))

    def test_object_update_loads_did_doc_outside_transaction(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        obj = self.store_object(id='at://did:plc:user/app.bsky.feed.post/tid',
                                source_protocol='atproto', bsky=NOTE_BSKY)

        orig_get_by_id = Object.get_by_id
        in_transaction = []
        def get_by_id(id, **kwargs):
            in_transaction.append((id, ndb.in_transaction()))
            return orig_get_by_id(id, **kwargs)

        with patch.object(Object, 'get_by_id', side_effect=get_by_id):
            obj.update(deleted=True)

        self.assertEqual({('did:plc:user', False)}, set(in_transaction))

    @patch.object(util.session, 'get')
    def test_update_fetches_did_doc_outside_transaction(self, mock_get):
        def get(*args, **kwargs):
            self.assertFalse(ndb.in_transaction())
            return requests_response(DID_DOC)
        mock_get.side_effect = get

        ATProto(id='did:plc:user').update()

        mock_get.assert_called_once()
        self.assertEqual(DID_DOC, Object.get_by_id('did:plc:user').raw)
        self.assertEqual('han.dull.fa.brid.gy',
                         ATProto.get_by_id('did:plc:user').handle)

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_get_or_create(self, _):
        user = self.make_user('did:plc:user', cls=ATProto)
        self.assertEqual('han.dull.fa.brid.gy', user.key.get().handle)

    def test_owns_id(self):
        self.assertFalse(ATProto.owns_id('http://foo'))
        self.assertFalse(ATProto.owns_id('https://bar.baz/biff'))
        self.assertFalse(ATProto.owns_id('e45fab982'))
        self.assertFalse(ATProto.owns_id('did:plc:user/rss'))
        self.assertFalse(ATProto.owns_id('did:web:bar.com/collection'))

        self.assertTrue(ATProto.owns_id('at://did:plc:user/app.bsky.feed.post/123'))
        self.assertTrue(ATProto.owns_id('did:plc:user'))
        self.assertTrue(ATProto.owns_id('did:web:bar.com'))
        self.assertTrue(ATProto.owns_id(
            'https://bsky.app/profile/snarfed.org/post/3k62u4ht77f2z'))

    def test_id_type(self):
        # DIDs, repo-only at:// URIs, and bsky.app profile URLs identify users
        for id in (
            'did:plc:user',
            'did:web:bar.com',
            'at://did:plc:user',
            'https://bsky.app/profile/snarfed.org',
        ):
            with self.subTest(id=id):
                self.assertEqual(ids.IdType.USER, ATProto.id_type(id))

        for id in (
            'at://did:plc:user/app.bsky.feed.post/123',
            'at://did:web:user.com/app.bsky.feed.post/123',
            'at://did:plc:user/app.bsky.actor.profile/self',
            'https://bsky.app/profile/snarfed.org/post/3k62u4ht77f2z',
        ):
            with self.subTest(id=id):
                self.assertEqual(ids.IdType.OBJECT, ATProto.id_type(id))

        for id in ('', 'did:plc:user/rss', 'http://foo', 'e45fab982',
                   'https://bsky.app/hashtag/foo', 'https://bsky.app/search?bar'):
            with self.subTest(id=id):
                self.assertIsNone(ATProto.id_type(id))

    def test_owns_handle(self):
        self.assertIsNone(ATProto.owns_handle('foo.com'))
        self.assertIsNone(ATProto.owns_handle('foo.bar.com'))

        self.assertFalse(ATProto.owns_handle('foo'))
        self.assertFalse(ATProto.owns_handle('@foo'))
        self.assertFalse(ATProto.owns_handle('@foo.com'))
        self.assertFalse(ATProto.owns_handle('@foo@bar.com'))
        self.assertFalse(ATProto.owns_handle('foo@bar.com'))
        self.assertFalse(ATProto.owns_handle('localhost'))

        self.assertFalse(ATProto.owns_handle('_foo.com'))
        self.assertFalse(ATProto.owns_handle('-foo.com'))
        self.assertFalse(ATProto.owns_handle('foo_.com'))
        self.assertFalse(ATProto.owns_handle('foo-.com'))

        # TODO: this should be False
        self.assertIsNone(ATProto.owns_handle('web.brid.gy'))

    def test_supported_types_disjoint_with_supported_beta_types(self):
        self.assertFalse(ATProto.SUPPORTED_RECORD_TYPES
                         & ATProto.SUPPORTED_RECORD_TYPES_BETA_USERS)

    def test_handle_to_id(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.make_user('did:plc:user', cls=ATProto)
        self.assertEqual('did:plc:user', ATProto.handle_to_id('han.dull.fa.brid.gy'))

    def test_handle_to_id_bad(self):
        for bad in None, '', '.bsky.social':
            with self.subTest(bad=bad):
                self.assertIsNone(ATProto.handle_to_id(bad))

    def test_handle_to_id_first_opted_out(self):
        AtpRepo(id='did:plc:other', handles=['han.dull.fa.brid.gy'], head='',
                encrypted_signing_key=b'', status=arroba.util.TOMBSTONED).put()
        AtpRepo(id='did:plc:user', handles=['han.dull.fa.brid.gy'], head='',
                encrypted_signing_key=b'').put()
        self.assertEqual('did:plc:user', ATProto.handle_to_id('han.dull.fa.brid.gy'))

    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    # resolving handle, HTTPS method, not found
    @patch.object(util.session, 'get', return_value=requests_response('', status=404))
    def test_handle_to_id_not_found(self, *_):
        self.assertIsNone(ATProto.handle_to_id('han.dull.fa.brid.gy'))

    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),
        requests_response({
            'uri': 'at://did:plc:user/app.bsky.actor.profile/self',
            'cid': 'bafyreigd',
            'value': ACTOR_PROFILE_BSKY,
        }),
    ])
    def test_reload_profile(self, mock_get):
        user = ATProto(id='did:plc:user')
        user.reload_profile()

        expected_obj_key = Object(id='at://did:plc:user/app.bsky.actor.profile/self').key
        self.assertEqual(expected_obj_key, user.obj_key)
        self.assertEqual(expected_obj_key, user.key.get().obj_key)

        self.assertEqual({**ACTOR_PROFILE_BSKY, 'cid': 'bafyreigd'}, user.obj.bsky)
        obj = Object.get_by_id('did:plc:user')
        self.assertEqual(DID_DOC, obj.raw)
        self.assertIsNone(obj.bsky)
        self.assertIsNone(obj.our_as1)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({**DID_DOC, 'alsoKnownAs': ['at://new.handle']}),
        requests_response({
            'uri': 'at://did:plc:user/app.bsky.actor.profile/self',
            'cid': 'bafyreigd',
            'value': ACTOR_PROFILE_BSKY,
        }),
    ])
    def test_reload_profile_updates_handle(self, mock_get):
        """Test that reload_profile updates the ATProto object's handle when DID doc changes."""
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto)
        self.assertEqual('han.dull.fa.brid.gy', user.handle)

        user.reload_profile()

        # query by handle so that we check the stored value
        user = ATProto.query(ATProto.handle == 'new.handle').get()
        self.assertEqual('new.handle', user.handle)

    def test_bridged_web_url_for(self):
        self.assertIsNone(ATProto.bridged_web_url_for(ATProto(id='did:plc:foo')))

        fake = Fake(id='fake:user')
        self.assertIsNone(ATProto.bridged_web_url_for(fake))

        fake.copies = [Target(uri='did:plc:user', protocol='atproto')]
        did_doc = self.store_object(id='did:plc:user', raw=DID_DOC)
        self.assertEqual('https://bsky.app/profile/han.dull.fa.brid.gy',
                         ATProto.bridged_web_url_for(fake))

        # bsky.app doesn't fully support IDNs in profile URLs yet, so use punycode
        # https://github.com/snarfed/bridgy-fed/issues/2222
        did_doc.raw['alsoKnownAs'] = ['at://ꩰ.com']
        did_doc.put()
        self.assertEqual('https://bsky.app/profile/xn--8r9a.com',
                         ATProto.bridged_web_url_for(fake))

    def test_pds_for_did_no_doc(self):
        self.assertIsNone(ATProto.pds_for(Object(id='did:plc:user')))

    def test_pds_for_stored_did(self):
        obj = self.store_object(id='did:plc:user', raw=DID_DOC)
        got = ATProto.pds_for(obj)
        self.assertEqual('https://some.pds', got)

    def test_pds_for_record_stored_did(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        got = ATProto.pds_for(Object(id='at://did:plc:user/co.ll/123'))
        self.assertEqual('https://some.pds', got)

    def test_pds_for_bsky_record_stored_did(self):
        # check that we don't use Object.as1, which would cause an infinite loop
        self.assertIsNone(ATProto.pds_for(Object(id='at://did:bo:b/co.l.l/post', bsky={
            '$type': 'app.bsky.feed.post',
            'uri': 'at://did:bo:b/co.l.l/post',
            'cid': 'my++sidd',
        })))

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_pds_for_fetch_did(self, mock_get):
        got = ATProto.pds_for(Object(id='at://did:plc:user/co.ll/123'))
        self.assertEqual('https://some.pds', got)

    def test_pds_for_user_with_stored_did(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.make_user('fake:user', cls=Fake,
                       copies=[Target(uri='did:plc:user', protocol='atproto')])
        got = ATProto.pds_for(Object(id='fake:post', our_as1=NOTE_AS))
        self.assertEqual('https://some.pds', got)

    def test_pds_for_user_no_stored_did(self):
        self.make_user('fake:user', cls=Fake)
        self.assertIsNone(ATProto.pds_for(Object(id='fake:post', our_as1={
            **POST_AS,
            'actor': 'fake:user',
        })))

    def test_pds_for_bsky_app_url_did_stored(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.make_user('fake:user', cls=Fake,
                       copies=[Target(uri='did:plc:user', protocol='atproto')])

        got = ATProto.pds_for(Object(
            id='https://bsky.app/profile/did:plc:user/post/123'))
        self.assertEqual('https://some.pds', got)

    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    @patch.object(util.session, 'get', side_effect=[
        # resolving handle, HTTPS method
        requests_response('did:plc:user', content_type='text/plain'),
        # fetching DID doc
        requests_response(DID_DOC),
    ])
    def test_pds_for_bsky_app_url_resolve_handle(self, mock_get, _):
        got = ATProto.pds_for(Object(
            id='https://bsky.app/profile/baz.com/post/123'))
        self.assertEqual('https://some.pds', got)

        mock_get.assert_has_calls((
            self.req('https://baz.com/.well-known/atproto-did'),
            self.req('https://plc.invalid/did:plc:user'),
        ))

    def test_no_authenticated_label_opt_out(self):
        # !no-authenticated label is for users who disable logged out visibility,
        # ie only show their profile to users who are logged into Bluesky
        self.store_object(id='did:plc:user', raw=DID_DOC)
        obj = self.store_object(id='at://did:plc:user/app.bsky.actor.profile/self',
                                bsky={
                                    **ACTOR_PROFILE_BSKY,
                                    'labels': {
                                        'values': [{
                                            'val' : bluesky.NO_UNAUTHENTICATED_LABEL,
                                            'neg' : False,
                                        }],
                                    },
                                })
        user = self.make_user('did:plc:user', cls=ATProto, obj_key=obj.key)

        self.assertEqual('private', user.status)

    def test_status_external_id(self):
        """eg multi-protocol servers like wafrn that already bridge this account."""
        self.store_object(id='did:plc:user', raw=DID_DOC)
        obj = self.store_object(id='at://did:plc:user/app.bsky.actor.profile/self',
                                bsky=ACTOR_PROFILE_BSKY)
        user = self.make_user('did:plc:user', cls=ATProto, obj_key=obj.key,
                              enabled_protocols=['activitypub'])

        for aka, expected in [
            (['at://han.dull'], None),
            (['at://han.dull', 'https://bsky.brid.gy/ap/did:plc:user'], None),
            (['at://han.dull', 'https://in.st.example/users/alice'], 'external-id'),
        ]:
            with self.subTest(aka=aka):
                self.store_object(id='did:plc:user', raw={
                    **DID_DOC,
                    'alsoKnownAs': aka,
                })
                self.assertEqual(expected, user.status)

        user.manual_opt_out = False
        self.assertIsNone(user.status)

    def test_get_external_id_did_doc_also_known_as(self):
        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': [
                'at://han.dull',
                'https://bsky.brid.gy/ap/did:plc:user',
                'https://in.st.example/users/alice',
            ],
        })
        obj = self.store_object(id='at://did:plc:user/app.bsky.actor.profile/self',
                                bsky=ACTOR_PROFILE_BSKY)
        user = self.make_user('did:plc:user', cls=ATProto, obj_key=obj.key,
                              enabled_protocols=['activitypub'])

        self.assertEqual('https://in.st.example/users/alice',
                         user.get_external_id(ActivityPub))
        self.assertIsNone(user.get_external_id(Nostr))

        # admin override, we bridge them anyway
        user.manual_opt_out = False
        self.assertIsNone(user.get_external_id(ActivityPub))

    def test_target_for_user_no_stored_did(self):
        self.assertEqual('https://atproto.brid.gy', ATProto.target_for(
            Object(id='at://did:plc:foo/app.bsky.feed.post/123')))
        self.assertIsNone(ATProto.target_for(Object(id='fake:post')))

    @patch.object(util.session, 'get', return_value=requests_response({'foo': 'bar'}))
    def test_fetch_did_plc(self, mock_get):
        obj = Object(id='did:plc:123')
        self.assertTrue(ATProto.fetch(obj))
        self.assertEqual({'foo': 'bar'}, obj.raw)

        mock_get.assert_has_calls((
            self.req('https://plc.invalid/did:plc:123'),
        ))

    @patch.object(util.session, 'get', return_value=requests_response({'foo': 'bar'}))
    def test_fetch_did_web(self, mock_get):
        obj = Object(id='did:web:user.com')
        self.assertTrue(ATProto.fetch(obj))
        self.assertEqual({'foo': 'bar'}, obj.raw)

        mock_get.assert_has_calls((
            self.req('https://user.com/.well-known/did.json'),
        ))

    @patch.object(util.session, 'get', return_value=requests_response('not json'))
    def test_fetch_did_plc_not_json(self, mock_get):
        obj = Object(id='did:web:user.com')
        self.assertFalse(ATProto.fetch(obj))
        self.assertIsNone(obj.raw)

    @patch.object(util.session, 'get', return_value=requests_response({
        'uri': 'at://did:plc:abc/app.bsky.feed.post/123',
        'cid': 'bafyreigd',
        'value': {'foo': 'bar'},
    }))
    def test_fetch_at_uri_record(self, mock_get):
        obj = Object(id='at://did:plc:abc/app.bsky.feed.post/123')
        self.assertTrue(ATProto.fetch(obj))
        self.assertEqual({
            'foo': 'bar',
            'cid': 'bafyreigd',
        }, obj.bsky)
        # eg https://bsky.social/xrpc/com.atproto.repo.getRecord?repo=did:plc:s2koow7r6t7tozgd4slc3dsg&collection=app.bsky.feed.post&rkey=3jqcpv7bv2c2q
        mock_get.assert_called_once_with(
            'https://appview.invalid/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Aabc&collection=app.bsky.feed.post&rkey=123',
            json=None, data=None,
            headers={
                'Content-Type': 'application/json',
                'User-Agent': common.USER_AGENT,
            },
        )

    def test_hydrate_record_blacksky_conversation(self):
        for did in 'did:plc:alice', 'did:plc:bob', 'did:plc:eve':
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

        obj = Object(id=conv_uri, bsky={
            '$type': 'community.blacksky.assembly.conversation',
            'topic': 'which is best?',
            'createdAt': '2022-01-02T03:04:05.000Z',
        })
        hydrate_record(obj)

        expected = {
            'options': [{
                'objectType': 'note',
                'id': 'at://did:plc:alice/community.blacksky.assembly.statement/a',
                'author': 'did:plc:alice',
                'displayName': 'a',
                'inReplyTo': conv_uri,
            }, {
                'objectType': 'note',
                'id': 'at://did:plc:bob/community.blacksky.assembly.statement/b',
                'author': 'did:plc:bob',
                'displayName': 'b',
                'inReplyTo': conv_uri,
            }],
        }
        self.assertEqual(expected, obj.extra_as1)
        self.assertEqual(expected, obj.key.get().extra_as1)

    def test_hydrate_record_standard_site_document_publication_url(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.store_object(
            id='at://did:plc:user/site.standard.publication/p',
            bsky={
                '$type': 'site.standard.publication',
                'url': 'https://example.com',
                'name': 'My Blog',
            })

        obj = Object(id='at://did:plc:user/site.standard.document/d', bsky={
            '$type': 'site.standard.document',
            'site': 'at://did:plc:user/site.standard.publication/p',
            'path': '/post',
            'title': 'My Article',
            'publishedAt': '2022-01-02T03:04:05.000Z',
        })
        hydrate_record(obj, remote=False)

        self.assertEqual({'url': 'https://example.com/post'}, obj.extra_as1)
        self.assertEqual({'url': 'https://example.com/post'},
                         obj.key.get().extra_as1)
        self.assertEqual('https://example.com/post', obj.as1['url'])

    def test_hydrate_record_nothing_to_store(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)

        obj = Object(id='at://did:plc:user/app.bsky.actor.profile/self',
                     bsky=ACTOR_PROFILE_BSKY)
        hydrate_record(obj, remote=False)
        self.assertIsNone(obj.key.get())

    def test_hydrate_record_unchanged_doesnt_store(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        id = 'at://did:plc:user/app.bsky.actor.profile/self'
        profile = self.store_object(id=id, bsky=ACTOR_PROFILE_BSKY, extra_as1={
            'monetization': 'http://wal/let',
        })
        updated = profile.key.get(use_cache=False).updated

        wallet = Object(
            id='at://did:plc:user/community.lexicon.payments.webMonetization/self',
            bsky={
                '$type': 'community.lexicon.payments.webMonetization',
                'address': 'http://wal/let',
            })
        hydrate_record(wallet, remote=False)
        self.assertEqual(updated, profile.key.get(use_cache=False).updated)

    def test_hydrate_record_unchanged_updates_obj_in_memory(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.store_object(id='at://did:plc:user/site.standard.publication/p', bsky={
            '$type': 'site.standard.publication',
            'url': 'https://example.com',
        })

        id = 'at://did:plc:user/site.standard.document/d'
        doc = {
            '$type': 'site.standard.document',
            'site': 'at://did:plc:user/site.standard.publication/p',
            'title': 'My Article',
        }
        self.store_object(id=id, bsky=doc, extra_as1={'url': 'https://example.com'})

        # new Object, not the stored one, eg from ATProto.load(local=False)
        obj = Object(id=id, bsky=doc)
        hydrate_record(obj, remote=False)
        self.assertEqual({'url': 'https://example.com'}, obj.extra_as1)

    def test_hydrate_record_changed_obj_in_context_cache(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.store_object(id='at://did:plc:user/site.standard.publication/p', bsky={
            '$type': 'site.standard.publication',
            'url': 'https://new.example.com',
        })
        self.store_object(
            id='at://did:plc:user/site.standard.document/d',
            bsky={
                '$type': 'site.standard.document',
                'site': 'at://did:plc:user/site.standard.publication/p',
                'title': 'My Article',
            }, extra_as1={'url': 'https://old.example.com'})

        obj = Object.get_by_id('at://did:plc:user/site.standard.document/d')
        hydrate_record(obj, remote=False)
        self.assertEqual({'url': 'https://new.example.com'},
                         obj.key.get(use_cache=False).extra_as1)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            'uri': 'at://did:plc:user/app.bsky.actor.profile/self',
            'cid': 'bafyreigd',
            'value': {
                '$type': 'app.bsky.actor.profile',
                'links': [{
                    'uri': 'at://did:plc:user/app.bsky.actor.link/a',
                    'cid': 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
                }, {
                    'uri': 'at://did:plc:user/app.bsky.actor.link/b',
                    'cid': 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
                }],
            },
        }),
        requests_response({
            'uri': 'at://did:plc:user/app.bsky.actor.link/b',
            'cid': 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
            'value': {
                '$type': 'app.bsky.actor.link',
                'url': 'https://b.com/',
                'createdAt': '2022-01-02T03:04:05.000Z',
            },
        }),
    ])
    def test_fetch_profile_links_into_extra_as1(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.store_object(id='at://did:plc:user/app.bsky.actor.link/a', bsky={
            '$type': 'app.bsky.actor.link',
            'url': 'https://a.com/',
            'title': 'A',
            'createdAt': '2022-01-02T03:04:05.000Z',
        })

        # link a is stored, link b isn't, so we fetch it
        obj = Object(id='at://did:plc:user/app.bsky.actor.profile/self')
        self.assertTrue(ATProto.fetch(obj))

        expected = {
            'urls': [{
                'objectType': 'link',
                'id': 'at://did:plc:user/app.bsky.actor.link/a',
                'author': 'did:plc:user',
                'value': 'https://a.com/',
                'displayName': 'A',
                'published': '2022-01-02T03:04:05.000Z',
            }, {
                'objectType': 'link',
                'id': 'at://did:plc:user/app.bsky.actor.link/b',
                'author': 'did:plc:user',
                'value': 'https://b.com/',
                'published': '2022-01-02T03:04:05.000Z',
            }],
        }
        self.assertEqual(expected, obj.extra_as1)
        self.assertEqual(expected, obj.key.get().extra_as1)

    @patch.object(util.session, 'get', return_value=requests_response({
        'uri': 'at://did:plc:user/so.sprk.feed.post/123',
        'cid': 'bafyreigd',
        'value': {'foo': 'bar'},
    }))
    def test_fetch_at_uri_non_bsky_record_from_pds(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)

        obj = Object(id='at://did:plc:user/so.sprk.feed.post/123')
        self.assertTrue(ATProto.fetch(obj))
        self.assertEqual({
            'foo': 'bar',
            'cid': 'bafyreigd',
        }, obj.bsky)
        mock_get.assert_called_once_with(
            'https://some.pds/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=so.sprk.feed.post&rkey=123',
            json=None, data=None,
            headers={
                'Content-Type': 'application/json',
                'User-Agent': common.USER_AGENT,
            },
        )

    @patch.object(util.session, 'get')
    def test_fetch_at_uri_non_bsky_record_no_pds(self, mock_get):
        self.store_object(id='did:plc:user', raw={**DID_DOC, 'service': []})
        self.assertFalse(ATProto.fetch(
            Object(id='at://did:plc:user/so.sprk.feed.post/123')))
        mock_get.assert_not_called()

    @patch.object(util.session, 'get', return_value=requests_response({
        'error':'InvalidRequest',
        'message':'Could not locate record: at://did:plc:abc/app.bsky.feed.post/123',
    }, status=400))
    def test_fetch_at_uri_record_error(self, mock_get):
        obj = Object(id='at://did:plc:abc/app.bsky.feed.post/123')
        self.assertFalse(ATProto.fetch(obj))
        mock_get.assert_called_once_with(
            'https://appview.invalid/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Aabc&collection=app.bsky.feed.post&rkey=123',
            json=None, data=None, headers=ANY)

    @patch.object(util.session, 'get')
    def test_fetch_bad_at_uri(self, mock_get):
        for uri in ('at://did:plc:abc/app.bsky.feed.post',
                    'at://did:plc:abc/app.bsky.feed.post/',
                    'at://did:plc:abc//456',
                    'at://did:plc:abc/123/456',  # bad nsid
                    'at://did:plc:abc/123/a b',  # bad rkey
                    'at://did:plc:abc//',
                    # bad authority
                    # https://console.cloud.google.com/errors/detail/CI7V5rLOyaWBSg?project=bridgy-federated
                    'at://foo.bsky.social,[object%20Object]/app.bsky.actor.profile/self',
                    ):
            with self.subTest(uri=uri):
                self.assertFalse(ATProto.fetch(Object(id=uri)))
                mock_get.assert_not_called()

    def test_fetch_bsky_app_url_fails(self):
        for uri in ('https://bsky.app/profile/han.dull.fa.brid.gy',
                    'https://bsky.app/profile/han.dull.fa.brid.gy/post/789'):
            with self.assertRaises(AssertionError):
                ATProto.fetch(Object(id=uri))

    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_fetch_resolve_handle_fails(self, mock_get, _):
        obj = Object(id='at://bad.com/app.bsky.feed.post/789')
        self.assertFalse(ATProto.fetch(obj))

    def test_load_did_doc(self):
        obj = self.store_object(id='did:plc:user', raw=DID_DOC)
        self.assert_entities_equal(obj, ATProto.load('did:plc:user', raw=True))

    def test_load_profile(self):
        did_doc = self.store_object(id='did:plc:user', raw=DID_DOC)

        id = 'at://did:plc:user/app.bsky.actor.profile/self'
        profile = self.store_object(id=id, bsky=ACTOR_PROFILE_BSKY)
        self.assert_entities_equal(profile, ATProto.load(id))

    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    @patch.object(util.session, 'get', side_effect=[
        # resolving handle, HTTPS method
        requests_response('did:plc:user', content_type='text/plain'),
        # AppView getRecord
        requests_response({
            'uri': 'at://did:plc:user/app.bsky.actor.profile/self',
            'cid': 'bafyreigd',
            'value': {'$type': 'app.bsky.actor.profile', 'bar': 'baz'},
        }),
        # fetching DID doc
        requests_response(DID_DOC),
    ])
    def test_load_bsky_app_post_url(self, mock_get, _):
        obj = ATProto.load('https://bsky.app/profile/han.dull.fa.brid.gy/post/789')
        self.assertEqual('at://did:plc:user/app.bsky.feed.post/789', obj.key.id())
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'bar': 'baz',
            'cid': 'bafyreigd',
        }, obj.bsky)

        mock_get.assert_any_call(
            'https://appview.invalid/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=app.bsky.feed.post&rkey=789',
            json=None, data=None, headers={
                'Content-Type': 'application/json',
                'User-Agent': common.USER_AGENT,
            })
        self.assert_req(mock_get, 'https://plc.invalid/did:plc:user')

    @patch.object(util.session, 'get', return_value=requests_response({
        'uri': 'at://did:plc:user/app.bsky.actor.profile/self',
        'cid': 'bafyreigd',
        'value': {'$type': 'app.bsky.actor.profile', 'bar': 'baz'},
    }))
    def test_load_bsky_profile_url(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.make_user('did:plc:user', cls=ATProto)

        obj = ATProto.load('https://bsky.app/profile/han.dull.fa.brid.gy')
        self.assertEqual('at://did:plc:user/app.bsky.actor.profile/self', obj.key.id())
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'bar': 'baz',
            'cid': 'bafyreigd',
        }, obj.bsky)

        mock_get.assert_called_with(
            'https://appview.invalid/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=app.bsky.actor.profile&rkey=self',
            json=None, data=None, headers={
                'Content-Type': 'application/json',
                'User-Agent': common.USER_AGENT,
            },
        )

    def test_load_bad_bsky_app_url(self):
        for bad in (
                'https://bsky.app/profile/foo.bsky.social,[object%20Object]',
                'https://bsky.app/search?q=%23KEXP',
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(ATProto.load(bad))

    def test_convert_bsky_pass_through(self):
        self.store_object(id='did:plc:alice', raw=DID_DOC)
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'foo': 'bar',
        }, ATProto.convert(Object(id='at://did:plc:alice', bsky={
            '$type': 'app.bsky.actor.profile',
            'foo': 'bar',
        })))

    def test_convert_populate_cid(self):
        self.store_object(id='did:plc:bob', raw={
            **DID_DOC,
            'id': 'did:plc:bob',
        })
        post = self.store_object(id='at://did:plc:bob/app.bsky.feed.post/tid', bsky={
            '$type': 'app.bsky.feed.post',
            'cid': 'my++sidd',
        })

        self.assertEqual({
            '$type': 'app.bsky.feed.like',
            'subject': {
                'uri': 'at://did:plc:bob/app.bsky.feed.post/tid',
                'cid': 'my++sidd',
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'object': 'at://did:plc:bob/app.bsky.feed.post/tid',
        })))

        self.assertEqual({
            '$type': 'app.bsky.feed.repost',
            'subject': {
                'uri': 'at://did:plc:bob/app.bsky.feed.post/tid',
                'cid': 'my++sidd',
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'object': 'at://did:plc:bob/app.bsky.feed.post/tid',
        })))

        # reply
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'foo',
            'bridgyOriginalText': 'foo',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'root': {
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/tid',
                    'cid': 'my++sidd',
                },
                'parent': {
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/tid',
                    'cid': 'my++sidd',
                },
            },
        }, ATProto.convert(Object(our_as1={
            'objectType': 'comment',
            'content': 'foo',
            'inReplyTo': 'at://did:plc:bob/app.bsky.feed.post/tid',
        })))

        # reply to reply
        post.bsky['reply'] = {
            'parent': {
                'cid': 'parent sidd',
                'uri': 'at://did:plc:bob/app.bsky.feed.post/parent-tid',
            },
            'root': {
                'cid': 'root+sidd',
                'uri': 'at://did:plc:bob/app.bsky.feed.post/root-tid',
            },
        }
        post.put()

        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'foo',
            'bridgyOriginalText': 'foo',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'root': {
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/root-tid',
                    'cid': 'root+sidd',
                },
                'parent': {
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/tid',
                    'cid': 'my++sidd',
                },
            },
        }, ATProto.convert(Object(our_as1={
            'objectType': 'comment',
            'content': 'foo',
            'inReplyTo': 'at://did:plc:bob/app.bsky.feed.post/tid',
        })))

    @patch.object(util.session, 'get', return_value=requests_response(status=404))  # getRecord
    def test_convert_populate_cid_record_not_found(self, _):
        self.assertEqual({}, ATProto.convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'object': 'at://did:plc:bob/app.bsky.feed.post/tid',
        })))

    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    @patch.object(util.session, 'get', side_effect=[
        # appview resolveHandle
        requests_response({'did': 'did:plc:user'}),
        # AppView getRecord
        requests_response({
            'uri': 'at://did:plc:user/app.bsky.feed.post/tid',
            'cid': 'my++sidd',
            'value': {
                '$type': 'app.bsky.feed.post',
                'text': 'foo',
                'createdAt': '2022-01-02T03:04:05.000Z',
            },
        }),
    ])
    def test_convert_populate_cid_fetch_remote_record_handle(self, mock_get, _):
        self.store_object(id='did:plc:user', raw=DID_DOC)

        self.assertEqual({
            '$type': 'app.bsky.feed.like',
            'subject': {
                'uri': 'at://did:plc:user/app.bsky.feed.post/tid',
                'cid': 'my++sidd',
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'like',
            # handle here should be replaced with DID in returned record's URI
            'object': 'at://han.dull.fa.brid.gy/app.bsky.feed.post/tid',
        })))
        mock_get.assert_called_with(
            'https://appview.invalid/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=app.bsky.feed.post&rkey=tid',
            json=None, data=None, headers=ANY)

    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    # appview resolveHandle
    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_convert_populate_cid_fetch_remote_record_bad_handle(self, _, __):
        # skips getRecord because handle didn't resolve
        self.assertEqual({}, ATProto.convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'object': 'at://bob.net/app.bsky.feed.post/tid',
        })))

    def test_convert_generate_cid(self):
        # existing Object with post but missing cid
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.store_object(id='at://did:plc:user/app.bsky.feed.post/tid', bsky={
            '$type': 'app.bsky.feed.post',
            'cid': '',
        })

        self.assertEqual({
            '$type': 'app.bsky.feed.like',
            'subject': {
                'uri': 'at://did:plc:user/app.bsky.feed.post/tid',
                'cid': 'bafyreibxlmh4wviq5pgc2mllp7zjkjnnp3vhmjvh5r3qpyaonnoh2ylusm',
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'object': 'at://did:plc:user/app.bsky.feed.post/tid',
        })))

    def test_convert_fetch_blobs_false(self):
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed'}],
            },
            'bridgyOriginalUrl': 'did:web:alice.com',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'person',
            'id': 'did:web:alice.com',
            'displayName': 'Alice',
            'image': [{'url': 'http://my/pic'}],
        }), fetch_blobs=False))

    @patch.object(util.session, 'get', return_value=requests_response(
        'blob contents', content_type='image/png'))
    def test_convert_fetch_blobs_true(self, mock_get):
        user = self.make_user_and_repo()
        cid = CID.decode('bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq')
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'avatar': {
                '$type': 'blob',
                'ref': cid,
                'mimeType': 'image/png',
                'size': 13,
            },
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed'}],
            },
            'bridgyOriginalUrl': 'did:web:alice.com',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'person',
            'id': 'did:web:alice.com',
            'displayName': 'Alice',
            'image': [{'url': 'http://my/pic'}],
        }), fetch_blobs=True, from_user=user))

        mock_get.assert_has_calls([self.req('http://my/pic')])

        blob = AtpRemoteBlob.get_by_id('http://my/pic')
        self.assertEqual([AtpRepo(id='did:plc:user').key], blob.repos)

    @patch.object(util.session, 'get', return_value=requests_response(
        'blob contents', content_type='video/mp4'))
    def test_convert_fetch_blobs_true_video(self, mock_get):
        cid = CID.decode('bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq')
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'foo bar',
            'embed': {
                '$type': 'app.bsky.embed.video',
                'video': {
                    '$type': 'blob',
                    'mimeType': 'video/mp4',
                    'ref': cid,
                    'size': 13,
                },
                'alt': 'my alt',
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
            'bridgyOriginalText': 'foo bar',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'content': 'foo bar',
            'attachments': [{
                'objectType': 'video',
                'stream': {'url': 'https://my/vid'},
                'mimeType': 'video/mp4',
                'displayName': 'my alt',
            }],
        }), fetch_blobs=True))

        mock_get.assert_has_calls([self.req('https://my/vid')])

    @patch.dict(atproto.appview.defs, {
        'app.bsky.embed.video': {'properties': {'video': {'maxSize': 10}}},
    })
    @patch.object(util.session, 'get', return_value=requests_response(
        'blob contents', content_type='video/mp4'))
    def test_convert_fetch_blobs_true_video_over_maxSize(self, mock_get):
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'foo bar',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'bridgyOriginalText': 'foo bar',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'content': 'foo bar',
            'attachments': [{
                'objectType': 'video',
                'stream': {'url': 'https://my/vid'},
                'mimeType': 'video/mp4',
                'displayName': 'my alt',
            }],
        }), fetch_blobs=True))

        mock_get.assert_has_calls([self.req('https://my/vid')])

        self.assert_entities_equal([
            AtpRemoteBlob(
                id='https://my/vid',
                url='https://my/vid',
                cid='bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq',
                mime_type='video/mp4',
                size=13,
                last_fetched=NOW),
        ], AtpRemoteBlob.query().fetch(), ignore=['created', 'updated'])

    @patch.object(util.session, 'get', return_value=requests_response(
        'blob contents', content_type='not/ok'))
    def test_convert_fetch_blobs_true_video_type_not_in_accept(self, mock_get):
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'foo bar',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'bridgyOriginalText': 'foo bar',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'content': 'foo bar',
            'attachments': [{
                'objectType': 'video',
                'stream': {'url': 'https://my/vid'},
                'displayName': 'my alt',
            }],
        }), fetch_blobs=True))

        self.assert_entities_equal([
            AtpRemoteBlob(
                id='https://my/vid',
                url='https://my/vid',
                cid='bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq',
                mime_type='not/ok',
                size=13,
                last_fetched=NOW),
        ], AtpRemoteBlob.query().fetch(), ignore=['created', 'updated'])
        mock_get.assert_has_calls([self.req('https://my/vid')])

    @patch.object(util.session, 'get', return_value=requests_response(
        Path(__file__).with_name('activitypub_logo.png').read_bytes(),
        content_type='image/png'))
    def test_convert_fetch_blobs_true_image_aspect_ratio(self, mock_get):
        cid = CID.decode('bafkreiefedbx7vctqxskqog5o3x2s4hnkchx7ml5aqwdbccgkzuis2ptya')
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': '',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.images',
                'images': [{
                    '$type': 'app.bsky.embed.images#image',
                    'alt': '',
                    'image': {
                        '$type': 'blob',
                        'mimeType': 'image/png',
                        'ref': cid,
                        'size': 8644,
                    },
                    'aspectRatio': {
                        'width': 260,
                        'height': 164,
                    },
                }],
            },
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'image': [{'url': 'http://my/pic/1'}],
        }), fetch_blobs=True))
        mock_get.assert_has_calls([self.req('http://my/pic/1')])

    @patch.object(util.session, 'get', side_effect=[
        requests_response(status=404),
        requests_response('second blob contents', content_type='image/png')
    ])
    def test_convert_fetch_blobs_true_image_fetch_fails_then_succeeds(self, mock_get):
        cid = CID.decode('bafkreigapis7qpqslq2njkxnn6lgbrnf75byeilrt52ufhpr3uz2vrugfe')
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': '',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.images',
                'images': [{
                    '$type': 'app.bsky.embed.images#image',
                    'alt': '',
                    'image': {
                        '$type': 'blob',
                        'mimeType': 'image/png',
                        'ref': cid,
                        'size': 20,
                    },
                }],
            },
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'image': [
                {'url': 'http://my/pic/1'},
                {'url': 'http://my/pic/2'},
            ],
        }), fetch_blobs=True))
        mock_get.assert_has_calls([self.req('http://my/pic/1'), self.req('http://my/pic/2')])

    def test_convert_fetch_blobs_true_existing_atp_remote_blob(self):
        cid = 'bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq'
        AtpRemoteBlob(id='http://my/pic', cid=cid, size=8, mime_type='image/png',
                      last_fetched=NOW).put()

        self.assert_equals({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'avatar': {
                '$type': 'blob',
                'ref': CID.decode(cid),
                'mimeType': 'image/png',
                'size': 8,
            },
            'bridgyOriginalUrl': 'did:web:alice.com',
        }, ATProto.convert(Object(our_as1={
            'objectType': 'person',
            'id': 'did:web:alice.com',
            'displayName': 'Alice',
            'image': [{'url': 'http://my/pic'}],
        }), fetch_blobs=True), ignore=('labels',))

    # resolveHandle
    @patch.object(util.session, 'get', return_value=requests_response({'did': 'did:plc:user'}))
    def test_convert_resolve_mention_handle(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)

        content = 'hi <a href="https://bsky.app/profile/han.dull.fa.brid.gy">@han.dull.fa.brid.gy</a> hows it going'
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'text': 'hi @han.dull.fa.brid.gy hows it going',
            'bridgyOriginalText': content,
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:user',
                }],
                'index': {
                    'byteEnd': 23,
                    'byteStart': 3,
                },
            }],
        }, ATProto.convert(Object(our_as1={
            # this mention has the DID in url, and it will also be extracted
            # from the link in content. make sure we merge the two and don't end
            # up with a duplicate mention of the DID or a mention of the handle.
            'objectType': 'note',
            'content': content,
            'tags': [{
                'objectType': 'mention',
                'url': 'did:plc:user',
                'displayName': '@han.dull.fa.brid.gy'
            }],
        })))

    def test_convert_resolve_mention_handle_drop_server(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)

        content = 'hi <a href="https://bsky.app/profile/did:plc:user">@<span>han.dull.fa.brid.gy</span></a> hows it going'
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'text': 'hi @han.dull.fa.brid.gy hows it going',
            'bridgyOriginalText': content,
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:user',
                }],
                'index': {
                    'byteEnd': 23,
                    'byteStart': 3,
                },
            }],
        }, ATProto.convert(Object(our_as1={
            'objectType': 'comment',
            'content': content,
            'tags': [{
                'objectType': 'mention',
                'url': 'did:plc:user',
                # we should find the mentioned handle in the content text even
                # if it doesn't have @ser.ver
                # https://github.com/snarfed/bridgy-fed/issues/957
                'displayName': '@han.dull.fa.brid.gy@ser.ver'
            }],
        })))

    @patch.object(util.session, 'get')
    def test_send_note_mention_tag_doesnt_get_link_preview(self, mock_get):
        """URLs in mention tags should not be used for external embeds."""
        mock_get.return_value = requests_response(test_web.REPLY_HTML,
                                                  url='http://in.st/link')

        self.assert_equals({
            **NOTE_BSKY,
            'text': 'Check out alice',
            'bridgyOriginalText': 'Check out <a href="http://in.st/link">alice</a>',
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#link',
                    'uri': 'http://in.st/link',
                }],
                'index': {
                    'byteStart': 10,
                    'byteEnd': 15,
                },
            }],
        }, ATProto.convert(Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'Check out <a href="http://in.st/link">alice</a>',
            'tags': [{
                'objectType': 'mention',
                'url': 'http://in.st/link',
                'displayName': 'alice',
            }],
        })))

    @patch.object(util.session, 'get')
    def test_convert_mention_non_atproto_url_gets_link_facet(self, mock_get):
        """Mention tags with non-ATProto URLs should get #link facets."""
        mock_get.return_value = requests_response(
            test_web.REPLY_HTML, url='http://in.st/link')
        content = 'hi <a href="https://in.st/@alice">@alice</a> ok'

        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'text': 'hi @alice ok',
            'bridgyOriginalText': content,
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#link',
                    'uri': 'https://in.st/users/alice',
                }],
                'index': {
                    'byteStart': 3,
                    'byteEnd': 9,
                },
            }],
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'content': content,
            'tags': [{
                'objectType': 'mention',
                'url': 'https://in.st/users/alice',
                'displayName': '@alice@in.st',
            }],
        })))

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get')
    def test_send_note_mention_link_doesnt_get_link_preview(self, mock_get, _):
        mock_get.return_value = requests_response(
            test_web.ACTOR_HTML, url='http://in.st/@user')
        user = self.make_user_and_repo()

        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'Hi <a href="http://in.st/@user">@user</a>',
        })
        self.assertTrue(ATProto.send(obj, 'https://atproto.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'text': 'Hi @user',
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#link',
                    'uri': 'http://in.st/@user',
                }],
                'index': {
                    'byteStart': 3,
                    'byteEnd': 8,
                },
            }],
        }, repo.get_record('app.bsky.feed.post', last_tid),
        ignore=['bridgyOriginalText', 'bridgyOriginalUrl',
                'community.lexicon.meta.links'])

    def test_convert_quote_post_translate_attachment_url_with_copy_id(self):
        self.make_user_and_repo()

        self.store_object(id='fake:orig-post', copies=[
            Target(protocol='atproto', uri='at://did:plc:user/co.l.l/tid'),
        ])
        create = Write(action=Action.CREATE, collection='co.l.l', rkey='tid',
                       record=NOTE_BSKY)
        self.storage.commit(self.repo, create)

        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': '',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {
                    'uri': 'at://did:plc:user/co.l.l/tid',
                    'cid': arroba.util.dag_cbor_cid(NOTE_BSKY).encode('base32'),
                },
            },
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'attachments': [{
                'objectType': 'note',
                'url': 'fake:orig-post',
            }],
        })))

    def test_convert_quote_post_unbridged_uses_stored_url(self):
        self.store_object(id='https://inst.example/ap/note', source_protocol='activitypub', as2={
            'type': 'Note',
            'id': 'https://inst.example/ap/note',
            'url': 'https://inst.example/@bob/123',
            'content': 'original',
        })

        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'quoting',
            'bridgyOriginalText': 'quoting',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'https://inst.example/@bob/123',
                    'title': '',
                    'description': 'original',
                },
            },
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'content': 'quoting',
            'attachments': [{
                'objectType': 'note',
                'id': 'https://inst.example/ap/note',
                'url': 'https://inst.example/ap/note',
            }],
        })))

    @patch.object(util.session, 'get', return_value=requests_response('', status=406))
    def test_convert_quote_post_unbridged_stale_stored_doesnt_refetch(self, mock_get):
        too_old = (NOW.replace(tzinfo=None)
                   - protocol.OBJECT_REFRESH_AGE
                   - timedelta(days=1))
        with patch('models.Object.updated._now', return_value=too_old):
            self.store_object(id='https://inst.example/ap/note', source_protocol='activitypub', as2={
                'type': 'Note',
                'id': 'https://inst.example/ap/note',
                'url': 'https://inst.example/@bob/123',
                'content': 'original',
            })

        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'quoting',
            'bridgyOriginalText': 'quoting',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'https://inst.example/@bob/123',
                    'title': '',
                    'description': 'original',
                },
            },
        }, ATProto.convert(Object(our_as1={
            'objectType': 'note',
            'content': 'quoting',
            'attachments': [{
                'objectType': 'note',
                'id': 'https://inst.example/ap/note',
                'url': 'https://inst.example/ap/note',
            }],
        })))
        mock_get.assert_not_called()

    def test_convert_actor_from_atproto_doesnt_add_self_label(self):
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
        }, ATProto.convert(Object(source_protocol='atproto', our_as1={
            'objectType': 'person',
            'displayName': 'Alice',
        })))

    def test_convert_non_atproto_actor_adds_self_label(self):
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed-fake'}],
            },
            'bridgyOriginalUrl': 'fake:alice',
        }, ATProto.convert(Object(source_protocol='fake', our_as1={
            'objectType': 'person',
            'id': 'fake:alice',
            'displayName': 'Alice',
        })))

    def test_convert_non_atproto_actor_multiple_spark_profile(self):
        profile = {
            'displayName': 'Alice',
            'description': 'hi',
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bot'}, {'val': 'bridged-from-bridgy-fed-fake'}],
            },
            'bridgyOriginalUrl': 'fake:alice',
        }
        self.assertEqual([
            {**profile, '$type': 'app.bsky.actor.profile'},
            {**profile, '$type': 'so.sprk.actor.profile'},
        ], ATProto.convert(Object(source_protocol='fake', our_as1={
            'objectType': 'service',
            'id': 'fake:alice',
            'displayName': 'Alice',
            'summary': 'hi',
        }), multiple=True))

    def test_convert_non_atproto_actor_adds_source_links(self):
        self.make_user(cls=Web, id='efake.brid.gy',
                       copies=[Target(protocol='atproto', uri='did:efake')])
        user = self.make_user_and_repo(cls=ExplicitFake, id='efake:user')

        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': '🌉 bridged from 📣 web:efake:user, follow @efake.brid.gy to interact',
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed-efake'}],
            },
            'bridgyOriginalUrl': 'efake:user',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'uri:efake:user', 'rel': 'canonical'}],
            },
        }, ATProto.convert(Object(source_protocol='efake', our_as1={
            'objectType': 'person',
            'id': 'efake:user',
            'displayName': 'Alice',
        }), from_user=user))

    def test_convert_web_actor_source_links_link_to_user_page(self):
        user = self.make_user(id='user.com', cls=Web, obj_id='user.com',
                              last_webmention_in=None)
        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice [Unofficial]',
            'description': '🌉 bridged from 🌐 https://user.com/: https://fed.brid.gy/web/user.com',
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed-web'}],
            },
            'website': 'https://user.com/',
            'bridgyOriginalUrl': 'https://user.com/',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://user.com/',
                    'rel': 'canonical',
                    'mediaType': 'text/html',
                }],
            },
        }, ATProto.convert(Object(source_protocol='web', our_as1={
            'objectType': 'person',
            'id': 'user.com',
            'displayName': 'Alice',
        }), from_user=user))

    def test_convert_activitypub_note_canonical_link_is_ap_id(self):
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'text': 'hello',
            'bridgyOriginalText': 'hello',
            'bridgyOriginalUrl': 'https://inst.example/@alice/123',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst.example/users/alice/statuses/123',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, ATProto.convert(Object(
            id='https://inst.example/users/alice/statuses/123',
            source_protocol='activitypub', our_as1={
            'objectType': 'note',
            'id': 'https://inst.example/users/alice/statuses/123',
            'url': 'https://inst.example/@alice/123',
            'content': 'hello',
        })))

    def test_convert_non_atproto_update_actor_truncates_before_source_links(self):
        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='atproto', uri='did:fa')])
        user = self.make_user_and_repo()

        summary = """\
<p>Mauris laoreet dolor eu ligula vulputate aliquam.</p>
Aenean vel augue at ipsum vestibulum ultricies.<br>
Nam quis tristique elit.<br>
<br>
Sed tortor neque, aliquet quis posuere aliquam, imperdiet sitamet odio. In molestie, mi tincidunt maximus congue, sem risus comod."""

        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': """\
Mauris laoreet dolor eu ligula vulputate aliquam.

Aenean vel augue at ipsum vestibulum ultricies.
Nam quis tristique elit.

Sed tortor neque, aliquet quis posuere aliquam, imperdiet sitamet odio… 

🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/""",
            'bridgyOriginalDescription': summary,
            'bridgyOriginalUrl': 'fake:user',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'uri:fake:user', 'rel': 'canonical'}],
            },
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed-fake'}],
            },
        }, ATProto.convert(Object(source_protocol='fake', our_as1={
            'objectType': 'person',
            'id': 'fake:user',
            'displayName': 'Alice',
            # 255 chars when converted to plain text. the app.bsky.actor.profile
            # description limit is 256 graphemes.
            'summary': summary,
        }), from_user=user))

    def test_convert_non_atproto_actor_link_in_summary(self):
        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='atproto', uri='did:fa')])
        user = self.make_user_and_repo()

        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'bar\n\n🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed-fake'}],
            },
            'bridgyOriginalDescription': '<a href="http://foo">bar</a>',
            'bridgyOriginalUrl': 'fake:user',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'uri:fake:user', 'rel': 'canonical'}],
            },
        }, ATProto.convert(Object(source_protocol='fake', our_as1={
            'objectType': 'person',
            'id': 'fake:user',
            'displayName': 'Alice',
            'summary': '<a href="http://foo">bar</a>',
        }), from_user=user))

    @patch.object(util.session, 'post', side_effect=[
        requests_response({'operation': {'signed': 'op'}}),  # signPlcOperation
        requests_response(),  # plc.directory update
        requests_response(),  # deactivateAccount
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),  # resolve did:plc:user
    ])
    @patch.object(tasks_client, 'create_task')
    def test_migrate_in(self, mock_create_task, _, mock_post):
        self.make_user_and_repo()
        self.user.copies = self.user.enabled_protocols = []
        self.user.put()

        # add some old atproto copies that should be removed
        self.user.obj = self.store_object(id='fake:profile:user', our_as1={
            'objectType': 'person',
            'id': 'fake:user',
        }, copies=[
            Target(uri='at://did:plc:old/app.bsky.actor.profile/self', protocol='atproto'),
            Target(uri='other:copy', protocol='other'),
        ])

        repo = self.storage.load_repo('did:plc:user')
        self.storage.deactivate_repo(repo)
        orig_head = repo.head

        profile_as1 = {
            'objectType': 'person',
            'id': 'fake:user',
            'displayName': 'New Fake User',
        }
        Fake.fetchable = {'fake:profile:user': profile_as1}

        pds_client = lexrpc.Client('https://some.pds', requests_session=util.session)
        ATProto.migrate_in(self.user, 'did:plc:user', plc_code='kode',
                           pds_client=pds_client)

        # PLC update
        self.assertEqual(
            ('https://some.pds/xrpc/com.atproto.identity.signPlcOperation',),
            mock_post.call_args_list[0].args)
        kwargs = mock_post.call_args_list[0].kwargs
        did_key = encode_did_key(self.repo.rotation_key.public_key())
        self.assertEqual({
            'token': 'kode',
            'alsoKnownAs': ['at://han.dull.fa.brid.gy', 'uri:fake:user'],
            'rotationKeys': [did_key],
            'verificationMethods': {
                'atproto': did_key,
            },
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://atproto.brid.gy',
                },
            },
        }, kwargs['json'])

        self.assertEqual((f'https://plc.invalid/did:plc:user',),
                         mock_post.call_args_list[1].args)
        self.assertEqual({'signed': 'op'}, mock_post.call_args_list[1].kwargs['json'])

        # local repo
        repo = self.storage.load_repo('did:plc:user')
        self.assertIsNone(repo.status)
        self.assertNotEqual(orig_head, repo.head)
        self.assertGreater(repo.head.decoded['rev'], orig_head.decoded['rev'])

        # remote account
        self.assertEqual(
            ('https://some.pds/xrpc/com.atproto.server.deactivateAccount',),
            mock_post.call_args_list[2].args)

        # check that the user is enabled for atproto and we fully reloaded the profile
        self.assertEqual(['fake:profile:user'], Fake.fetched)
        self.user = self.user.key.get()
        self.assertEqual(['atproto'], self.user.enabled_protocols)
        self.assert_equals(profile_as1, self.user.obj.as1)
        self.assertEqual('fake:profile:user', self.user.obj.key.id())

        # check that old atproto copies were removed and new one added
        # but other protocol copies were preserved
        profile_at_uri = 'at://did:plc:user/app.bsky.actor.profile/self'
        obj = self.user.obj.key.get()
        self.assertCountEqual([
            Target(uri=profile_at_uri, protocol='atproto'),
            Target(uri='other:copy', protocol='other'),
        ], obj.copies)
        self.assert_task(mock_create_task, 'receive', authed_as='fake:user',
                         obj_id='fake:profile:user')

    @patch.object(util.session, 'post', side_effect=[
        requests_response({'operation': {'signed': 'op'}}),  # signPlcOperation
        requests_response(),  # plc.directory update
        requests_response(),  # deactivateAccount
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),  # resolve did:plc:user
    ])
    @patch.object(tasks_client, 'create_task')
    def test_migrate_in_also_known_as_other_protocols(self, mock_create_task, _,
                                                      mock_post):
        self.make_user_and_repo(enabled_protocols=['activitypub'])

        pds_client = lexrpc.Client('https://some.pds', requests_session=util.session)
        ATProto.migrate_in(self.user, 'did:plc:user', plc_code='kode',
                           pds_client=pds_client)

        self.assert_equals({
            'token': 'kode',
            'alsoKnownAs': [
                'at://han.dull.fa.brid.gy',
                'uri:fake:user',
                'https://fa.brid.gy/ap/fake:user'
            ],
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://atproto.brid.gy'
                }
            }
        }, mock_post.call_args_list[0].kwargs['json'],
        ignore=['rotationKeys', 'verificationMethods'])

    def test_migrate_in_bad_user_id(self, *_):
        eve = self.make_user('fake:eve', cls=Fake)
        with self.assertRaises(ValueError):
            ATProto.migrate_in(eve, 'https://foo/', plc_code='kode', pds_client=None)

    def test_migrate_in_user_enabled(self, *_):
        eve = self.make_user('fake:eve', cls=Fake, enabled_protocols=['atproto'])
        with self.assertRaises(ValueError):
            ATProto.migrate_in(eve, 'did:plc:xyz', plc_code='kode', pds_client=None)

    def test_migrate_in_atproto_user(self, *_):
        self.store_object(id='did:plc:eve', raw=DID_DOC)
        eve = self.make_user('did:plc:eve', cls=ATProto)
        with self.assertRaises(ValueError):
            ATProto.migrate_in(eve, 'did:plc:xyz', plc_code='kode', pds_client=None)

    def test_migrate_in_missing_repo(self, *_):
        eve = self.make_user('fake:eve', cls=Fake)
        with self.assertRaises(ValueError):
            ATProto.migrate_in(eve, 'did:plc:outside', plc_code='kode',
                               pds_client=None)

    @patch.object(util.session, 'post', side_effect=[
        requests_response({'operation': {'signed': 'op'}}),  # signPlcOperation
        requests_response(),  # plc.directory update
        requests_response(),  # deactivateAccount
    ])
    @patch.object(tasks_client, 'create_task')
    def test_migrate_in_reload_profile_fails(self, mock_create_task, mock_post):
        self.make_user_and_repo(obj_key=None)
        self.assertIsNotNone(self.user.copies)

        repo = self.storage.load_repo('did:plc:user')
        self.storage.deactivate_repo(repo)

        # profile fetch will fail
        Fake.fetchable = {}

        pds_client = lexrpc.Client('https://some.pds', requests_session=util.session)
        ATProto.migrate_in(self.user, 'did:plc:user', plc_code='kode',
                           pds_client=pds_client)

        # profile was fetched, got nothing, no profile update receive task
        self.assertIn('fake:profile:user', Fake.fetched)
        user = self.user.key.get()
        self.assertEqual(['atproto'], self.user.enabled_protocols)
        profile_at_uri = 'at://did:plc:user/app.bsky.actor.profile/self'
        self.assertEqual([Target(uri=profile_at_uri, protocol='atproto')],
                         user.obj.copies)
        self.assertIsNone(user.obj.as1)
        self.assert_task(mock_create_task, 'receive', authed_as='fake:user',
                         obj_id='fake:profile:user')

    @patch.object(util.session, 'post', side_effect=[
        requests_response({'operation': {'signed': 'op'}}),  # signPlcOperation
        requests_response(status=400),  # plc.directory update
    ])
    def test_migrate_in_plc_update_fails(self, mock_post):
        self.make_user_and_repo(obj_key=None)

        repo = self.storage.load_repo('did:plc:user')
        self.storage.deactivate_repo(repo)

        pds_client = lexrpc.Client('https://some.pds', requests_session=util.session)

        with self.assertRaises(BadGateway) as e:
            ATProto.migrate_in(self.user, 'did:plc:user', plc_code='kode',
                               pds_client=pds_client)

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get', side_effect=[
        requests_response({  # describeServer
            'did': 'did:web:pds',
            'availableUserDomains': ['.handulls.pds.com'],
        }),
    ])
    def test_create_account_for_migrate_out(self, mock_get, mock_post):
        self.make_user_and_repo(enabled_protocols=['atproto'])

        session = {
            'accessJwt': 'towken',
            'refreshJwt': 'refrush',
            'handle': 'aly.ce',
            'did': 'did:plc:user',
        }
        mock_post.return_value = requests_response(session)

        resp = ATProto.create_account_for_migrate_out(
            self.user, pds='https://new.pds.com',
            email='alice@pds.com', password='hunter2',
            handle='aly.ce', phone_number='fown',
            phone_verification_code='kowd')
        self.assertEqual(session, resp)

        # check createAccount
        self.assert_equals(
            ['https://new.pds.com/xrpc/com.atproto.server.createAccount'],
            mock_post.call_args_list[0].args)
        self.assert_equals({
            'handle': 'aly.ce',
            'did': 'did:plc:user',
            'email': 'alice@pds.com',
            'password': 'hunter2',
            'verificationPhone': 'fown',
            'verificationCode': 'kowd',
        }, mock_post.call_args_list[0].kwargs['json'])
        # raises if the JWT signature doesn't validate
        jwt.decode(
            mock_post.call_args[1]['headers']['Authorization'].removeprefix('Bearer '),
            self.repo.signing_key.public_key(), algorithms=['ES256K'],
            audience='did:web:new.pds.com', leeway=timedelta(weeks=9999))

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get', side_effect=[
        requests_response({  # describeServer
            'did': 'did:web:pds',
            'availableUserDomains': ['.handulls.pds.com'],
        }),
    ])
    def test_create_account_for_migrate_out_default_handle(self, mock_get, mock_post):
        self.make_user_and_repo(id='fake:userlongname', enabled_protocols=['atproto'])

        session = {
            'accessJwt': 'towken',
            'refreshJwt': 'refrush',
            # handle is converted from fake:handle:userlongname, then truncated
            'handle': 'fake-handle-userlong.handulls.pds.com',
            'did': 'did:plc:user',
        }
        mock_post.return_value = requests_response(session)

        resp = ATProto.create_account_for_migrate_out(
            self.user, pds='https://new.pds.com',
            email='alice@pds.com', password='hunter2')
        self.assertEqual(session, resp)

        # check describeServer
        self.assert_equals(
            ['https://new.pds.com/xrpc/com.atproto.server.describeServer'],
            mock_get.call_args_list[0].args)

        # check createAccount
        self.assert_equals(
            ['https://new.pds.com/xrpc/com.atproto.server.createAccount'],
            mock_post.call_args_list[0].args)
        self.assert_equals({
            'handle': 'fake-handle-userlo.handulls.pds.com',
            'did': 'did:plc:user',
            'email': 'alice@pds.com',
            'password': 'hunter2',
        }, mock_post.call_args_list[0].kwargs['json'])

    @patch.object(util.session, 'post', side_effect=[
        requests_response(),  # importRepo
        requests_response(),  # PLC directory update
        requests_response(),  # activateAccount
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response({  # checkAccountStatus
            'activated': False,
            'validDid': True,
            'repoCommit': BLOB_CID.encode('base32'),
            'repoRev': '123',
            'repoBlocks': 0,
            'indexedRecords': 0,
            'privateStateValues': 0,
            'expectedBlobs': 0,
            'importedBlobs': 0,
        }),
        requests_response({  # getRecommendedDidCredentials
            'rotationKeys': [encode_did_key(KEY_2.public_key())],
            'verificationMethods': {
                'atproto': encode_did_key(KEY_3.public_key()),
            },
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://new.pds.com',
                },
            },
        }),
        requests_response([{  # PLC audit log
            'cid': 'prev-cid',
            'operation': {
                'alsoKnownAs': ['at://han.dull.fa.brid.gy'],
                'rotationKeys': ['did:key:old'],
                'verificationMethods': {'atproto': 'did:key:old'},
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'https://atproto.brid.gy',
                    },
                },
            },
        }]),
    ])
    def test_migrate_out(self, mock_get, mock_post):
        user = self.make_user_and_repo(enabled_protocols=['atproto'])

        ATProto.migrate_out(self.user, 'did:plc:user', to_pds='https://new.pds.com',
                            access_token='towken', refresh_token='refrush')

        # checkAccountStatus
        self.assert_equals(
            ['https://new.pds.com/xrpc/com.atproto.server.checkAccountStatus'],
            mock_get.call_args_list[0].args)

        # importRepo
        self.assert_equals(
            ['https://new.pds.com/xrpc/com.atproto.repo.importRepo'],
            mock_post.call_args_list[0].args)

        # getRecommendedDidCredentials
        self.assert_equals(
            ['https://new.pds.com/xrpc/com.atproto.identity.getRecommendedDidCredentials'],
            mock_get.call_args_list[1].args)

        # PLC update
        self.assert_equals(['https://plc.invalid/did:plc:user/log/audit'],
                           mock_get.call_args_list[2].args)
        self.assert_equals(['https://plc.invalid/did:plc:user'],
                           mock_post.call_args_list[1].args)

        mock_post.call_args_list[1].kwargs['json'].pop('sig')
        self.assert_equals({
            'type': 'plc_operation',
            'did': 'did:plc:user',
            'rotationKeys': [encode_did_key(KEY_2.public_key())],
            'verificationMethods': {
                'atproto': encode_did_key(KEY_3.public_key()),
            },
            'alsoKnownAs': ['at://han.dull.fa.brid.gy'],
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://new.pds.com',
                },
            },
            'prev': 'prev-cid',
        }, mock_post.call_args_list[1].kwargs['json'])

        # activateAccount
        self.assert_equals(
            ['https://new.pds.com/xrpc/com.atproto.server.activateAccount'],
            mock_post.call_args_list[2].args)

        # our repo should be deactivated and user's bridging should be disabled
        self.assertEqual(DEACTIVATED, self.storage.load_repo('did:plc:user').status)
        user = user.key.get()
        self.assertFalse(user.is_enabled(ATProto))
        self.assertEqual([], user.copies)

    @patch.object(util.session, 'post', side_effect=[
        requests_response(),  # importRepo
        requests_response(),  # PLC directory update
        requests_response(),  # activateAccount
    ])
    # largely duplicated in test_integrations.py
    @patch.object(util.session, 'get', side_effect=[
        requests_response({  # checkAccountStatus
            'activated': False,
            'validDid': True,
            'repoCommit': BLOB_CID.encode('base32'),
            'repoRev': '123',
            'repoBlocks': 0,
            'indexedRecords': 0,
            'privateStateValues': 0,
            'expectedBlobs': 0,
            'importedBlobs': 0,
        }),
        requests_response({  # getRecommendedDidCredentials
            'rotationKeys': [encode_did_key(KEY_2.public_key())],
            'verificationMethods': {
                'atproto': encode_did_key(KEY_3.public_key()),
            },
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://new.pds.com',
                },
            },
        }),
        requests_response([{  # PLC audit log
            'cid': 'prev-cid',
            'operation': {
                'alsoKnownAs': ['at://han.dull.fa.brid.gy'],
                'rotationKeys': ['did:key:old'],
                'verificationMethods': {'atproto': 'did:key:old'},
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'https://atproto.brid.gy',
                    },
                },
            },
        }]),
    ])
    def test_migrate_out_handle(self, mock_get, mock_post):
        self.make_user_and_repo(enabled_protocols=['atproto'])

        ATProto.migrate_out(self.user, 'did:plc:user', to_pds='https://new.pds.com',
                            access_token='towken', refresh_token='refrush',
                            handle='new.handle.com')

        # PLC update should use the provided handle
        mock_post.call_args_list[1].kwargs['json'].pop('sig')
        self.assert_equals({
            'type': 'plc_operation',
            'did': 'did:plc:user',
            'rotationKeys': [encode_did_key(KEY_2.public_key())],
            'verificationMethods': {
                'atproto': encode_did_key(KEY_3.public_key()),
            },
            'alsoKnownAs': ['at://new.handle.com'],
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://new.pds.com',
                },
            },
            'prev': 'prev-cid',
        }, mock_post.call_args_list[1].kwargs['json'])

    @patch('oauth_dropins.bluesky.oauth_client_for_pds')
    @patch.object(util.session, 'post', return_value=requests_response({
        'blob': {'$type': 'blob', 'ref': {'$link': 'baf000'}, 'size': 99},
    }))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(b'blob one', headers={'Content-Type': 'image/jpeg'}),
        requests_response(b'', status=404),
        requests_response(b'blob two', headers={'Content-Type': 'video/mp4'}),
    ])
    def test_migrate_out_blobs_4xx_skipped(self, mock_get, mock_post, _):
        did = 'did:plc:user'
        user = self.make_user(id='fake:user', cls=Fake,
                              copies=[Target(uri=did, protocol='atproto')])
        auth = BlueskyAuth(
            id=did, pds_url='https://new.pds.com/',
            user_json=json_dumps({'did': did, 'handle': 'han.dull.fa.brid.gy'}),
            session={'accessJwt': 'towkin', 'refreshJwt': 'reefresh'})

        repo_key = ndb.Key(AtpRepo, did)
        AtpRemoteBlob(id='https://in.st/blob1', url='https://in.st/blob1',
                      mime_type='image/jpeg', repos=[repo_key]).put()
        AtpRemoteBlob(id='https://in.st/blob2', mime_type='image/png',
                      repos=[repo_key]).put()
        AtpRemoteBlob(id='https://in.st/blob3', mime_type='video/mp4',
                      repos=[repo_key]).put()

        ATProto.migrate_out_blobs(user, auth)

        self.assertEqual(3, mock_get.call_count)
        self.assertEqual(2, mock_post.call_count)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds')
    @patch.object(util.session, 'post', return_value=requests_response({
        'blob': {'$type': 'blob', 'ref': {'$link': 'baf000'}, 'size': 99},
    }))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(b'blob one', headers={'Content-Type': 'image/jpeg'}),
        requests_response(b'blob two', headers={'Content-Type': 'video/mp4'}),
    ])
    def test_migrate_out_blobs(self, mock_get, mock_post, _):
        did = 'did:plc:user'
        user = self.make_user(id='fake:user', cls=Fake,
                              copies=[Target(uri=did, protocol='atproto')])
        auth = BlueskyAuth(
            id=did, pds_url='https://new.pds.com/',
            user_json=json_dumps({'did': did, 'handle': 'han.dull.fa.brid.gy'}),
            session={'accessJwt': 'towkin', 'refreshJwt': 'reefresh'})

        repo_key = ndb.Key(AtpRepo, did)
        AtpRemoteBlob(id='https://in.st/blob1', url='https://in.st/blob1',
                      mime_type='image/jpeg', repos=[repo_key]).put()
        AtpRemoteBlob(id='https://in.st/blob2', mime_type='video/mp4',
                      repos=[repo_key]).put()
        AtpRemoteBlob(id='https://in.st/blob3', mime_type='image/png',
                      repos=[repo_key], status='inactive').put()

        ATProto.migrate_out_blobs(user, auth)

        self.assertEqual(2, mock_get.call_count)
        mock_get.assert_has_calls([
            call('https://in.st/blob1', stream=True, timeout=15, headers=ANY),
            call('https://in.st/blob2', stream=True, timeout=15, headers=ANY),
        ], any_order=True)

        self.assertEqual(2, mock_post.call_count)
        self.assertEqual([
            call('https://new.pds.com/xrpc/com.atproto.repo.uploadBlob',
                 json=None, data=b'blob one', headers={
                     'Content-Type': 'image/jpeg',
                     'User-Agent': common.USER_AGENT,
                     'Authorization': 'Bearer towkin',
                 }, auth=None, timeout=60),
            call('https://new.pds.com/xrpc/com.atproto.repo.uploadBlob',
                 json=None, data=b'blob two', headers={
                     'Content-Type': 'video/mp4',
                     'User-Agent': common.USER_AGENT,
                     'Authorization': 'Bearer towkin',
                 }, auth=None, timeout=60),
        ], mock_post.call_args_list)

    @patch.object(util.session, 'get', return_value=requests_response('', status=404))
    def test_web_url(self, mock_get):
        user = self.make_user('did:plc:user', cls=ATProto)
        self.assertEqual('https://bsky.app/profile/did:plc:user', user.web_url())

        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.assertEqual('https://bsky.app/profile/han.dull.fa.brid.gy', user.web_url())

    @patch.object(util.session, 'get', return_value=requests_response('', status=404))
    def test_handle_or_id(self, mock_get):
        user = self.make_user('did:plc:user', cls=ATProto)
        self.assertIsNone(user.handle)
        self.assertEqual('did:plc:user', user.handle_or_id())

        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.assertEqual('han.dull.fa.brid.gy', user.handle)
        self.assertEqual('han.dull.fa.brid.gy', user.handle_or_id())

    @patch.object(util.session, 'get', return_value=requests_response('', status=404))
    def test_handle_as(self, mock_get):
        user = self.make_user('did:plc:user', cls=ATProto)

        # TODO? or remove?
        # self.assertEqual('@did:plc:user@bsky.brid.gy',
        #                  user.handle_as('activitypub'))

        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://han.dull'],
        })
        self.assertEqual('@han.dull@bsky.brid.gy', user.handle_as('activitypub'))

    def test_handle_as_domain(self):
        did_doc = self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://alice.bsky.social'],
        })
        user = ATProto(id='did:plc:user')
        self.assertEqual('alice.bsky.social', user.handle)
        self.assertEqual('alice.bsky.social', user.handle_as_domain)

        # underscore
        did_doc.raw['alsoKnownAs'] = ['at://alice_bob.bsky.social']
        self.assertEqual('alice_bob.bsky.social', user.handle)
        self.assertEqual('alice-bob.bsky.social', user.handle_as_domain)

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_profile_id(self, mock_get):
        self.assertEqual('at://did:plc:user/app.bsky.actor.profile/self',
                         self.make_user('did:plc:user', cls=ATProto).profile_id())

    @patch('atproto.DEBUG', new=False)
    @patch.object(atproto.dns_discovery_api, 'resourceRecordSets')
    @patch('google.cloud.dns.client.ManagedZone')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_create_for(self, mock_post, mock_create_task, mock_zone, mock_rrsets):
        mock_zone.return_value = zone = MagicMock()
        zone.resource_record_set = MagicMock()
        mock_rrsets.return_value = rrsets = MagicMock()
        rrsets.list.return_value = list_ = MagicMock()
        list_.execute.return_value = {'rrsets': []}

        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='atproto', uri='did:fa')])
        Fake.fetchable = {'fake:profile:us_er': {
            **ACTOR_AS,
            'id': 'fake:profile:us_er',
        }}
        user = Fake(id='fake:us_er')
        AtpRemoteBlob(id='https://alice.com/alice.jpg', mime_type='image/png',
                      cid=BLOB_CID.encode('base32'), size=8, last_fetched=NOW).put()

        ATProto.create_for(user)

        # check user, repo
        did = user.key.get().get_copy(ATProto)
        self.assertIn(Target(uri=did, protocol='atproto'), user.copies)
        repo = self.storage.load_repo(did)

        # check DNS record
        zone.resource_record_set.assert_called_with(
            name='_atproto.fake-handle-us-er.fa.brid.gy.', record_type='TXT',
            ttl=atproto.DNS_TTL, rrdatas=[f'"did={did}"'])

        # check profile, link, and chat declaration records
        profile = repo.get_record('app.bsky.actor.profile', 'self')
        _, _, link_rkey = arroba.util.parse_at_uri(profile['links'][0]['uri'])
        link = repo.get_record('app.bsky.actor.link', link_rkey)
        self.assertEqual({
            '$type': 'app.bsky.actor.link',
            'url': 'https://alice.com/',
            'createdAt': '1970-01-01T00:00:00.000Z',
        }, link)

        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'hi there\n\n🌉 bridged from 🤡 web:fake:us_er by https://fed.brid.gy/',
            'website': 'https://alice.com/',
            'bridgyOriginalDescription': 'hi there',
            'bridgyOriginalUrl': 'https://alice.com/',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'uri:fake:us_er', 'rel': 'canonical'}],
            },
            'avatar': {
                '$type': 'blob',
                'mimeType': 'image/png',
                'ref': BLOB_CID,
                'size': 8,
            },
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val' : 'bridged-from-bridgy-fed-fake'}],
            },
            'links': [{
                'uri': f'at://{did}/app.bsky.actor.link/{link_rkey}',
                'cid': arroba.util.dag_cbor_cid(link).encode('base32'),
            }],
        }, profile)

        self.assertEqual({
            "$type" : "chat.bsky.actor.declaration",
            "allowIncoming" : "none"
        }, repo.get_record('chat.bsky.actor.declaration', 'self'))

        uri = arroba.util.at_uri(did, 'app.bsky.actor.profile', 'self')
        self.assertIn(Target(uri=uri, protocol='atproto'),
                      Object.get_by_id(id='fake:profile:us_er').copies)

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    # create DID on PLC
    @patch.object(util.session, 'post', return_value=requests_response('OK'))
    def test_create_for_also_known_as_other_protocols(self, mock_post, _):
        Fake.fetchable = {'fake:profile:us_er': {
            **ACTOR_AS,
            'image': [],
            'id': 'fake:profile:us_er',
        }}
        user = Fake(id='fake:us_er', enabled_protocols=['activitypub'])
        ATProto.create_for(user)
        self.assertEqual(
            ['uri:fake:us_er', 'https://fa.brid.gy/ap/fake:us_er'],
            mock_post.call_args_list[0].kwargs['json']['alsoKnownAs'][1:])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    # create DID on PLC
    @patch.object(util.session, 'post', return_value=requests_response('OK'))
    def test_create_for_with_pinned_post(self, mock_post, mock_create_task):
        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='atproto', uri='did:fa')])
        Fake.fetchable = {
            'fake:profile:user': {
                **ACTOR_AS,
                'id': 'fake:profile:user',
                'featured': {'items': ['fake:pinned']},
                'image': [],
            },
            'fake:pinned': {
                'objectType': 'note',
                'id': 'fake:pinned',
                'author': 'fake:user',
                'content': 'My pinned post',
            },
        }
        user = Fake(id='fake:user')

        ATProto.create_for(user)

        # check user, repo
        did = user.key.get().get_copy(ATProto)
        self.assertEqual([Target(uri=did, protocol='atproto')], user.copies)
        repo = self.storage.load_repo(did)

        # check profile, pinned post
        pinned_uri = Object.get_by_id('fake:pinned').get_copy(ATProto)
        _, _, pinned_rkey = arroba.util.parse_at_uri(pinned_uri)
        self.assert_equals({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'hi there\n\n🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
            'website': 'https://alice.com/',
            'pinnedPost': {
                'uri': pinned_uri,
                'cid': arroba.util.dag_cbor_cid(repo.get_record(
                    'app.bsky.feed.post', pinned_rkey)).encode('base32'),
            },
        }, repo.get_record('app.bsky.actor.profile', 'self'),
        ignore=['bridgyOriginalDescription', 'bridgyOriginalUrl',
                'community.lexicon.meta.links', 'labels', 'links'])

        self.assert_equals({
            '$type': 'app.bsky.feed.post',
            'text': 'My pinned post',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, repo.get_record('app.bsky.feed.post', pinned_rkey),
        ignore=['bridgyOriginalText', 'bridgyOriginalUrl',
                'community.lexicon.meta.links'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_create_for_cant_convert_pinned_post(self, mock_post, mock_create_task):
        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='atproto', uri='did:fa')])
        Fake.fetchable = {
            'fake:profile:user': {
                **ACTOR_AS,
                'id': 'fake:profile:user',
                'featured': {'items': ['fake:pinned']},
                'image': [],
            },
            # can't convert because it has an an inReplyTo
            'fake:pinned': {
                'objectType': 'note',
                'id': 'fake:pinned',
                'inReplyTo': 'fake:orig',
                'content': 'My pinned post',
            },
        }
        user = Fake(id='fake:user')

        ATProto.create_for(user)

        # check user, repo
        did = user.key.get().get_copy(ATProto)
        self.assertEqual([Target(uri=did, protocol='atproto')], user.copies)
        repo = self.storage.load_repo(did)

        # check profile, pinned post
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'hi there\n\n🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
            'website': 'https://alice.com/',
        }, repo.get_record('app.bsky.actor.profile', 'self'),
        ignore=['bridgyOriginalDescription', 'bridgyOriginalUrl',
                'community.lexicon.meta.links', 'labels', 'links'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_create_for_with_web_monetization(self, mock_post, mock_create_task):
        self.make_user(cls=Web, id='fa.brid.gy',
                       copies=[Target(protocol='atproto', uri='did:fa')])
        Fake.fetchable = {
            'fake:profile:user': {
                **ACTOR_AS,
                'id': 'fake:profile:user',
                'image': [],
                'monetization': 'http://wal/let',
            },
        }
        user = Fake(id='fake:user')
        ATProto.create_for(user)

        # check user, repo
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)

        # check profile, webMonetization records
        self.assert_equals({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'hi there\n\n🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
            'website': 'https://alice.com/',
        }, repo.get_record('app.bsky.actor.profile', 'self'),
        ignore=['bridgyOriginalDescription', 'bridgyOriginalUrl',
                'community.lexicon.meta.links', 'labels', 'links'])
        self.assert_equals({
            '$type': 'community.lexicon.payments.webMonetization',
            'address': 'http://wal/let',
        }, repo.get_record('community.lexicon.payments.webMonetization', 'self'))

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_create_for_long_user_id(self, _, __):
        """User id is longer than memcache's max key length."""
        id = 'https://inst.example/' + 'x' * memcache.KEY_MAX_LEN
        user = self.make_user(id=id, cls=ActivityPub, obj_as2={
            'type': 'Person',
            'id': id,
            'preferredUsername': 'alice',
        })
        ATProto.create_for(user)
        self.assertIsNotNone(user.key.get().get_copy(ATProto))

    def test_create_for_bad_handle(self):
        # underscores gets translated to dashes, trailing/leading aren't allowed
        for bad in 'fake:user_', '_fake:user':
            with self.assertRaises(ValueError):
                ATProto.create_for(Fake(id=bad))

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))
    def test_create_for_status_nobot(self, mock_post, mock_create_task):
        """User with status='nobot' should be able to create profile.

        Reproduces https://github.com/snarfed/bridgy-fed/issues/XXXX where
        user has status='nobot' but hasn't enabled ATProto yet. When
        create_for tries to create their profile, actor_key returns None
        because allow_opt_out=False, and the error logging at line 804 crashes.
        """
        Fake.fetchable = {
            'fake:profile:user': {
                **ACTOR_AS,
                'id': 'fake:profile:user',
                'summary': 'I am a bot #nobot',
            },
        }
        # Create user with obj already set (with #nobot), save to datastore
        AtpRemoteBlob(id='https://alice.com/alice.jpg', mime_type='image/png',
                      cid=BLOB_CID.encode('base32'), size=8, last_fetched=NOW).put()
        user = Fake(id='fake:user')
        user.obj = Object(id='fake:profile:user', our_as1=Fake.fetchable['fake:profile:user'])
        user.obj.put()
        user.put()

        # Verify user has nobot status
        user_reloaded = user.key.get()
        self.assertEqual('nobot', user_reloaded.status)
        # Verify user is NOT enabled for ATProto yet
        self.assertNotIn('atproto', user_reloaded.enabled_protocols or [])

        # Should succeed without crashing, even though user has status='nobot'
        ATProto.create_for(user)

        # Verify user was created successfully
        did = user.key.get().get_copy(ATProto)
        self.assertTrue(did)
        self.assertTrue(did.startswith('did:plc:'))

        # Verify profile was created
        repo = self.storage.load_repo(did)
        self.assertIsNotNone(repo)
        profile = repo.get_record('app.bsky.actor.profile', 'self')
        self.assertIsNotNone(profile)

    def store_chat_declaration_and_profile(self):
        self.storage.commit(self.repo, [
            Write(action=Action.CREATE, collection=record['$type'], rkey='self',
                  record=record)
            for record in (
                {'$type': 'app.bsky.actor.profile'},
                {'$type': 'chat.bsky.actor.declaration', 'allowIncoming': 'none'},
            )
        ])

    def test_create_for_already_exists_active(self):
        self.make_user_and_repo(obj_as1=ACTOR_AS)
        self.store_chat_declaration_and_profile()
        orig_seq = self.storage.sequences.last(SUBSCRIBE_REPOS_NSID)

        # should be a noop
        ATProto.create_for(self.user)

        # check that we didn't generate an #account event or anything else
        self.assertEqual(orig_seq, self.storage.sequences.last(SUBSCRIBE_REPOS_NSID))

    @patch('atproto.DEBUG', new=False)
    @patch.object(atproto.dns_discovery_api, 'resourceRecordSets')
    @patch('google.cloud.dns.client.ManagedZone')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_create_for_already_exists_inactive(self, mock_create_task, mock_zone,
                                                mock_rrsets):
        """Should emit an active: True #account event and (re)create DNS."""
        mock_zone.return_value = zone = MagicMock()
        zone.resource_record_set = MagicMock()
        mock_rrsets.return_value = rrsets = MagicMock()
        rrsets.list.return_value = list_ = MagicMock()
        list_.execute.return_value = {'rrsets': []}

        self.make_user_and_repo()
        self.store_chat_declaration_and_profile()
        repo = self.storage.load_repo('did:plc:user')
        self.storage.deactivate_repo(repo)

        ATProto.create_for(self.user)

        # check repo
        repo = self.storage.load_repo('did:plc:user')
        self.assertIsNone(repo.status)

        # check #account event
        seq = self.storage.sequences.last(SUBSCRIBE_REPOS_NSID)
        self.assertEqual({
            '$type': 'com.atproto.sync.subscribeRepos#account',
            'seq': seq,
            'did': 'did:plc:user',
            'time': NOW.isoformat(),
            'active': True,
        }, next(self.storage.read_events_by_seq(seq)))

        # check DNS
        zone.resource_record_set.assert_called_with(
            name='_atproto.han.dull.fa.brid.gy.', record_type='TXT',
            ttl=atproto.DNS_TTL, rrdatas=[f'"did=did:plc:user"'])

        mock_create_task.assert_called()  # atproto-commit

    @patch('atproto.DEBUG', new=False)
    @patch('google.cloud.dns.client.ManagedZone')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_create_for_already_exists_custom_handle(self, mock_create_task,
                                                     mock_zone):
        """Shouldn't try to create DNS for custom handle's domain."""
        self.make_user_and_repo()
        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://han.dull'],
        })
        repo = self.storage.load_repo('did:plc:user')
        repo.handle = 'han.dull'
        self.storage.store_repo(repo)

        ATProto.create_for(self.user)

        # shouldn't set DNS
        mock_zone.assert_not_called()

        # check repo
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('han.dull', repo.handle)

    @skip
    @patch('atproto.DEBUG', new=False)
    @patch.object(atproto.dns_discovery_api, 'resourceRecordSets')
    @patch('google.cloud.dns.client.ManagedZone')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    @patch.object(util.session, 'get', return_value=requests_response(status=404))  # profile pic
    def test_create_for_tombstoned(self, mock_get, mock_post, mock_create_task,
                                   mock_zone, mock_rrsets):
        """Should wipe existing copies and start from scratch with a new DID."""
        mock_zone.return_value = zone = MagicMock()
        zone.resource_record_set = MagicMock()
        mock_rrsets.return_value = rrsets = MagicMock()
        rrsets.list.return_value = list_ = MagicMock()
        list_.execute.return_value = {'rrsets': []}

        Fake.fetchable = {'fake:profile:user': {
            **ACTOR_AS,
            'id': 'fake:profile:user',
        }}

        user = self.make_user_and_repo()
        orig_did = user.get_copy(ATProto)
        assert orig_did

        user.obj.copies = [Target(uri='at://orig', protocol='atproto')]
        user.obj.put()

        repo = self.storage.load_repo('did:plc:user')
        self.storage.tombstone_repo(repo)

        ATProto.create_for(self.user)

        # check user and repo
        user = self.user.key.get()
        did = user.key.get().get_copy(ATProto)
        self.assertNotEqual(orig_did, did)
        self.assertEqual([Target(uri=did, protocol='atproto')], user.copies)

        self.assertEqual(f'at://{did}/app.bsky.actor.profile/self',
                         user.obj.get_copy(ATProto))

        repo = self.storage.load_repo(did)
        self.assertIsNone(repo.status)

        # check #account and #sync events
        seq = self.storage.sequences.last(SUBSCRIBE_REPOS_NSID)
        events = list(self.storage.read_events_by_seq(seq - 1))
        self.assertEqual({
            '$type': 'com.atproto.sync.subscribeRepos#account',
            'seq': seq - 1,
            'did': did,
            'time': NOW.isoformat(),
            'active': True,
        }, events[0])

        events[1].pop('blocks')
        self.assertEqual({
            '$type': 'com.atproto.sync.subscribeRepos#sync',
            'seq': seq,
            'did': did,
            'time': NOW.isoformat(),
            'rev': '2222222222a22',
        }, events[1])

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(Repo, 'create', side_effect=AssertionError('nope'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_create_for_error_doesnt_add_to_copies(self, _, __, ___):
        user = self.make_user(id='fake:user', cls=Fake)
        assert not user.obj.as1

        with self.assertRaises(AssertionError):
            ATProto.create_for(user)

        self.assertEqual([], user.copies)
        self.assertEqual([], user.key.get().copies)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch('atproto.Write', side_effect=AssertionError('nope'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_create_for_error_after_creating_repo_keeps_did(self, _, __, ___):
        user = self.make_user(id='fake:user', cls=Fake, obj_as1=ACTOR_AS)

        with self.assertRaises(AssertionError):
            ATProto.create_for(user)

        repo = AtpRepo.query().get()
        self.assertEqual([Target(uri=repo.key.id(), protocol='atproto')],
                         user.key.get().copies)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post')
    def test_create_for_finishes_incomplete_setup(self, mock_post, _):
        self.make_user_and_repo(obj_as1={
            'objectType': 'person',
            'displayName': 'Alice',
        })

        ATProto.create_for(self.user)

        mock_post.assert_not_called()  # no new DID
        self.assertEqual([Target(uri='did:plc:user', protocol='atproto')],
                         self.user.key.get().copies)

        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual({
            '$type': 'chat.bsky.actor.declaration',
            'allowIncoming': 'none',
        }, repo.get_record('chat.bsky.actor.declaration', 'self'))
        self.assertEqual('Alice', repo.get_record('app.bsky.actor.profile', 'self')
                         ['displayName'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_create_for_concurrent(self, mock_post, _):
        user = self.make_user(id='fake:user', cls=Fake, obj_as1={
            'objectType': 'person',
            'displayName': 'Alice',
        })
        other = Fake.get_by_id('fake:user', use_cache=False)

        def create_other():
            with (ndb_client.context(**common.NDB_CONTEXT_KWARGS),
                  app.test_request_context('/')):
                ATProto.create_for(other)

        # while we're waiting for the lease, another request creates the account
        orig_acquire = memcache.Lease.acquire
        creates = [Thread(target=create_other)]

        def acquire(lease):
            if creates:
                thread = creates.pop()
                thread.start()
                thread.join(timeout=30)
            orig_acquire(lease)

        with patch.object(memcache.Lease, 'acquire', acquire):
            ATProto.create_for(user)

        mock_post.assert_called_once()
        repo = AtpRepo.query().get()
        copies = [Target(uri=repo.key.id(), protocol='atproto')]
        self.assertEqual(copies, user.copies)
        self.assertEqual(copies, Fake.get_by_id('fake:user', use_cache=False).copies)

    @patch('atproto.DEBUG', new=False)
    @patch.object(google.cloud.dns.client.ManagedZone, 'changes')
    @patch.object(atproto.dns_discovery_api, 'resourceRecordSets')
    def test_set_dns_new(self, mock_rrsets, mock_changes):
        mock_changes.return_value = changes = MagicMock()
        mock_rrsets.return_value = rrsets = MagicMock()
        rrsets.list.return_value = list_ = MagicMock()
        list_.execute.return_value = {  # no existing record
            'rrsets': [],
            'kind': 'dns#resourceRecordSetsListResponse',
        }

        ATProto.set_dns('han.dull.fa.brid.gy.fa.brid.gy', 'did:foo')

        # the call to see if this record already exists
        name = '_atproto.han.dull.fa.brid.gy.fa.brid.gy.'
        rrsets.list.assert_called_with(
            project=DNS_GCP_PROJECT, managedZone=DNS_ZONE, type='TXT', name=name)

        # the changeset: add, no delete
        changes.delete_record_set.assert_not_called()
        changes.add_record_set.assert_called_once()
        rrset = changes.add_record_set.call_args[0][0]
        self.assertEqual(DNS_ZONE, rrset.zone.name)
        self.assertEqual(name, rrset.name)
        self.assertEqual('TXT', rrset.record_type)
        self.assertEqual(atproto.DNS_TTL, rrset.ttl)
        self.assertEqual(['"did=did:foo"'], rrset.rrdatas)

    @patch('atproto.DEBUG', new=False)
    @patch.object(google.cloud.dns.client.ManagedZone, 'changes')
    @patch.object(atproto.dns_discovery_api, 'resourceRecordSets')
    def test_set_dns_existing(self, mock_rrsets, mock_changes):
        name = '_atproto.han.dull.fa.brid.gy.fa.brid.gy.'

        mock_changes.return_value = changes = MagicMock()
        mock_rrsets.return_value = rrsets = MagicMock()
        rrsets.list.return_value = list_ = MagicMock()
        list_.execute.return_value = {  # existing record
            'rrsets': [{
                'name': name,
                'type': 'TXT',
                'ttl': 300,
                'rrdatas': ['"did=did:abc:xyz"'],
                'kind': 'dns#resourceRecordSet',
            }],
            'kind': 'dns#resourceRecordSetsListResponse',
        }

        ATProto.set_dns('han.dull.fa.brid.gy.fa.brid.gy', 'did:foo')

        # the call to see if this record already exists
        rrsets.list.assert_called_with(
            project=DNS_GCP_PROJECT, managedZone=DNS_ZONE, type='TXT', name=name)

        # the changeset: delete and add
        changes.delete_record_set.assert_called_once()
        rrset = changes.delete_record_set.call_args[0][0]
        self.assertEqual(DNS_ZONE, rrset.zone.name)
        self.assertEqual(name, rrset.name)
        self.assertEqual('TXT', rrset.record_type)
        self.assertEqual(300, rrset.ttl)
        self.assertEqual(['"did=did:abc:xyz"'], rrset.rrdatas)

        changes.add_record_set.assert_called_once()
        rrset = changes.add_record_set.call_args[0][0]
        self.assertEqual(DNS_ZONE, rrset.zone.name)
        self.assertEqual(name, rrset.name)
        self.assertEqual('TXT', rrset.record_type)
        self.assertEqual(atproto.DNS_TTL, rrset.ttl)
        self.assertEqual(['"did=did:foo"'], rrset.rrdatas)

    # resolve handle, DNS method, not found
    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', side_effect=[
        # resolve handle, HTTPS method
        requests_response('did:plc:user', content_type='text/plain'),
        # fetch PLC operation log
        requests_response([{
            'cid': 'orig',
            'operation': {'alsoKnownAs': ['at://ol.d', 'http://ol.d']},
        }]),
        # fetch updated DID doc
        requests_response({
            **DID_DOC,
            'alsoKnownAs': ['at://ne.w'],
        }),
    ])
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # update DID on PLC
    def test_set_username(self, mock_post, mock_get, mock_create_task, _):
        user = self.make_user_and_repo(enabled_protocols=['atproto'])
        ATProto.set_username(user, 'ne.w')

        mock_get.assert_has_calls([
            call('https://ne.w/.well-known/atproto-did',
                 timeout=15, stream=True, headers=ANY),
            call('https://plc.invalid/did:plc:user/log/audit',
                 timeout=15, stream=True, headers=ANY),
        ])

        mock_post.call_args.kwargs['json'].pop('sig')
        did_key = encode_did_key(ATPROTO_KEY.public_key())
        mock_post.assert_called_with('https://plc.invalid/did:plc:user', json={
            'type': 'plc_operation',
            'rotationKeys': [did_key],
            'verificationMethods': {'atproto': did_key},
            'alsoKnownAs': ['at://ne.w', 'http://ol.d'],
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://pds.invalid',
                },
            },
            'prev': 'orig',
            'did': 'did:plc:user',
        }, timeout=15, stream=True, headers=ANY)

        self.assertEqual('ne.w', user.handle_as(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('ne.w', repo.handle)

        # check #identity event
        seq = self.storage.sequences.last(SUBSCRIBE_REPOS_NSID)
        self.assertEqual({
            '$type': 'com.atproto.sync.subscribeRepos#identity',
            'seq': seq,
            'did': 'did:plc:user',
            'handle': 'ne.w',
            'time': NOW.isoformat(),
        }, next(self.storage.read_events_by_seq(seq)))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(ATProto, 'set_dns')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', side_effect=[
        # fetch PLC operation log
        requests_response([{
            'cid': 'orig',
            'operation': {'alsoKnownAs': ['at://ol.d', 'http://ol.d']},
        }]),
        # fetch updated DID doc
        requests_response({
            **DID_DOC,
            'alsoKnownAs': ['at://fake-handle-user.fa.brid.gy'],
        }),
    ])
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # update DID on PLC
    def test_set_username_own_default_domain(self, mock_post, mock_get,
                                             mock_create_task, mock_set_dns):
        """The user's own default *.brid.gy handle sets DNS instead of resolving."""
        user = self.make_user_and_repo(enabled_protocols=['atproto'])
        ATProto.set_username(user, 'fake-handle-user.fa.brid.gy')

        mock_set_dns.assert_called_once_with(handle='fake-handle-user.fa.brid.gy',
                                             did='did:plc:user')

        mock_post.call_args.kwargs['json'].pop('sig')
        did_key = encode_did_key(ATPROTO_KEY.public_key())
        mock_post.assert_called_with('https://plc.invalid/did:plc:user', json={
            'type': 'plc_operation',
            'rotationKeys': [did_key],
            'verificationMethods': {'atproto': did_key},
            'alsoKnownAs': ['at://fake-handle-user.fa.brid.gy', 'http://ol.d'],
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://pds.invalid',
                },
            },
            'prev': 'orig',
            'did': 'did:plc:user',
        }, timeout=15, stream=True, headers=ANY)

        self.assertEqual('fake-handle-user.fa.brid.gy', user.handle_as(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('fake-handle-user.fa.brid.gy', repo.handle)

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(ATProto, 'set_dns')
    # resolve handle, DNS method, not found
    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    # resolve handle, HTTPS method, not found
    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_set_username_someone_elses_brid_gy_domain(self, _, __, mock_set_dns):
        """Can't claim a *.brid.gy handle that isn't our own default one."""
        user = self.make_user_and_repo(enabled_protocols=['atproto'])

        for username in ('bsky.brid.gy', 'alice.inst.ap.brid.gy',
                         'other-handle-user.fa.brid.gy'):
            with self.assertRaises(RuntimeError) as e:
                ATProto.set_username(user, username)
            self.assertIn("You'll need to connect that domain", str(e.exception))

        mock_set_dns.assert_not_called()

        self.assertEqual('han.dull.fa.brid.gy', user.handle_as(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('han.dull.fa.brid.gy', repo.handle)

    # resolve handle, DNS method, not found
    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    # resolve handle, HTTPS method, not found
    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_set_username_handle_doesnt_resolve(self, _, __):
        user = self.make_user_and_repo(enabled_protocols=['atproto'])
        with self.assertRaises(RuntimeError) as e:
            ATProto.set_username(user, 'ne.w')

        msg = e.exception.args[0]
        self.assertIsInstance(msg, Markup)
        self.assertIn("You'll need to connect that domain", msg)
        self.assertIn('<code>did:plc:user</code>', msg)
        self.assertIn('<a href="https://bsky-debug.app/handle?handle=ne.w">', msg)

        self.assertEqual('han.dull.fa.brid.gy', user.handle_as(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('han.dull.fa.brid.gy', repo.handle)

    # resolve handle, DNS method, not found
    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    # resolve handle, HTTPS method, wrong did
    @patch.object(util.session, 'get', return_value=requests_response(
        'did:plc:nope', content_type='text/plain'))
    def test_set_username_handle_resolves_to_wrong_did(self, _, __):
        user = self.make_user_and_repo(enabled_protocols=['atproto'])
        with self.assertRaises(RuntimeError) as e:
            ATProto.set_username(user, 'ne.w')

        self.assertIn("You'll need to connect that domain", str(e.exception))

        self.assertEqual('han.dull.fa.brid.gy', user.handle_as(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('han.dull.fa.brid.gy', repo.handle)

    def test_set_username_atproto_not_enabled(self):
        user = self.make_user_and_repo()

        with self.assertRaises(ValueError) as e:
            ATProto.set_username(user, 'new.org')

        self.assertEqual("First, you'll need to bridge your account into the Atmosphere (Bluesky) by following this account.", str(e.exception))

    def test_set_username_deactivated_repo(self):
        user = self.make_user_and_repo(enabled_protocols=['atproto'])
        repo = self.storage.load_repo('did:plc:user')
        self.storage.deactivate_repo(repo)

        with self.assertRaises(RuntimeError):
            ATProto.set_username(user, 'new.org')

    def test_set_username_not_domain(self):
        user = self.make_user_and_repo(enabled_protocols=['atproto'])

        with self.assertRaises(ValueError) as e:
            ATProto.set_username(user, 'bad nope')

        self.assertEqual("bad nope isn't a valid ATProto (Bluesky) handle", str(e.exception))

        self.assertEqual('han.dull.fa.brid.gy', user.handle_as(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('han.dull.fa.brid.gy', repo.handle)

    def test_set_username_bad_character(self):
        user = self.make_user_and_repo(enabled_protocols=['atproto'])

        with self.assertRaises(ValueError) as e:
            ATProto.set_username(user, 'x_y.com')

        self.assertEqual("x_y.com isn't a valid ATProto (Bluesky) handle", str(e.exception))

        self.assertEqual('han.dull.fa.brid.gy', user.handle_as(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual('han.dull.fa.brid.gy', repo.handle)

    def test_set_username_unchanged_still_runs(self):
        orig_create = Repo.create

        def repo_create(*args, **kwargs):
            kwargs['handle'] = 'ne.w'
            return orig_create(*args, **kwargs)

        with patch.object(Repo, 'create', side_effect=repo_create) as mock_create:
            self.test_set_username()

    @patch('google.cloud.dns.client.ManagedZone')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_send_new_repo(self, mock_post, mock_create_task, _):
        user = self.make_user(id='fake:user', cls=Fake, enabled_protocols=['atproto'])
        obj = Object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)

        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy/'))

        # check DID doc
        user = user.key.get()
        did = user.get_copy(ATProto)
        assert did
        self.assertIn(Target(uri=did, protocol='atproto'), user.copies)
        did_obj = ATProto.load(did, raw=True)
        self.assertEqual('http://localhost',
                         did_obj.raw['service'][0]['serviceEndpoint'])

        # check repo, record
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.post', last_tid)
        self.assertEqual(NOTE_BSKY, record)

        at_uri = f'at://{did}/app.bsky.feed.post/{last_tid}'
        self.assertEqual([Target(uri=at_uri, protocol='atproto')],
                         Object.get_by_id(id='fake:post').copies)

        # check PLC directory call to create did:plc
        self.assertEqual((f'https://plc.invalid/{did}',), mock_post.call_args.args)
        genesis_op = mock_post.call_args.kwargs['json']
        self.assertEqual(did, genesis_op.pop('did'))
        genesis_op['sig'] = base64.urlsafe_b64decode(
            genesis_op['sig'] + '=' * (4 - len(genesis_op['sig']) % 4))  # padding
        assert arroba.util.verify_sig(genesis_op, repo.rotation_key.public_key())

        del genesis_op['sig']
        self.assertEqual({
                'type': 'plc_operation',
                'verificationMethods': {
                    'atproto': encode_did_key(repo.signing_key.public_key()),
                },
                'rotationKeys': [encode_did_key(repo.rotation_key.public_key())],
                'alsoKnownAs': [
                    'at://fake-handle-user.fa.brid.gy',
                    'uri:fake:user',
                ],
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'http://localhost',
                    }
                },
                'prev': None,
            }, genesis_op)

        # check atproto-commit task
        self.assertEqual(7, mock_create_task.call_count)
        self.assert_task(mock_create_task, 'atproto-commit')

    @patch.object(util.session, 'get', return_value=requests_response(
        'blob contents', content_type='image/png'))  # image blob fetch
    @patch('google.cloud.dns.client.ManagedZone')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID on PLC
    def test_send_new_repo_includes_user_profile(self, mock_get, mock_create_task,
                                                 _, __):
        user = self.make_user(id='fake:user', cls=Fake, enabled_protocols=['atproto'],
                              obj_as1={})
        Fake.fetchable = {'fake:profile:user': {
            **ACTOR_AS,
            'id': 'fake:profile:user',
        }}

        obj = Object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy/'))

        # check profile, record
        user = Fake.get_by_id('fake:user')
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        profile = repo.get_record('app.bsky.actor.profile', 'self')
        _, _, link_rkey = arroba.util.parse_at_uri(profile['links'][0]['uri'])
        link = repo.get_record('app.bsky.actor.link', link_rkey)
        self.assertEqual({
            '$type': 'app.bsky.actor.link',
            'url': 'https://alice.com/',
            'createdAt': '1970-01-01T00:00:00.000Z',
        }, link)

        self.assertEqual({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'hi there\n\n🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
            'website': 'https://alice.com/',
            'bridgyOriginalDescription': 'hi there',
            'bridgyOriginalUrl': 'https://alice.com/',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'uri:fake:user', 'rel': 'canonical'}],
            },
            'avatar': {
                '$type': 'blob',
                'ref': BLOB_CID,
                'mimeType': 'image/png',
                'size': 13,
            },
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val' : 'bridged-from-bridgy-fed-fake'}],
            },
            'links': [{
                'uri': f'at://{did}/app.bsky.actor.link/{link_rkey}',
                'cid': arroba.util.dag_cbor_cid(link).encode('base32'),
            }],
        }, profile)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.post', last_tid)
        self.assertEqual(NOTE_BSKY, record)

        at_uri = f'at://{did}/app.bsky.feed.post/{last_tid}'
        self.assertEqual([Target(uri=at_uri, protocol='atproto')],
                         Object.get_by_id(id='fake:post').copies)

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_bare_note_existing_repo(self, mock_create_task):
        user = self.make_user_and_repo()
        obj = Object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.post', last_tid)
        self.assertEqual(NOTE_BSKY, record)

        at_uri = f'at://{did}/app.bsky.feed.post/{last_tid}'
        self.assertEqual([Target(uri=at_uri, protocol='atproto')],
                         Object.get_by_id(id='fake:post').copies)

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_create_note_existing_repo(self, mock_create_task):
        user = self.make_user_and_repo()
        obj = Object(id='fake:create', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'actor': 'fake:user',
            'object': NOTE_AS,
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.post', last_tid)
        self.assertEqual(NOTE_BSKY, record)

        at_uri = f'at://{did}/app.bsky.feed.post/{last_tid}'
        self.assertEqual([Target(uri=at_uri, protocol='atproto')],
                         Object.get_by_id(id='fake:post').copies)
        self.assertIsNone(Object.get_by_id(id='fake:create'))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_create_multiple(self, mock_create_task):
        user = self.make_user_and_repo()

        obj = Object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)
        with patch.object(ATProto, '_convert', return_value=[NOTE_BSKY, REPOST_BSKY]),\
             patch('atproto.next_tid', side_effect=['a', 'b']):
            self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        repo = self.storage.load_repo('did:plc:user')
        self.assert_equals({
            'app.bsky.feed.post': {'a': NOTE_BSKY},
            'app.bsky.feed.repost': {'b': REPOST_BSKY},
        }, repo.get_contents())

        self.assertEqual([
            Target(uri='at://did:plc:user/app.bsky.feed.post/a', protocol='atproto'),
            Target(uri='at://did:plc:user/app.bsky.feed.repost/b', protocol='atproto'),
        ], obj.key.get().copies)

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(METAFORMATS_HTML, url='http://orig.co/post'),
        requests_response('blob contents', content_type='image/png'),
    ])
    def test_send_note_first_link_preview_embed(self, _, __):
        user = self.make_user_and_repo()

        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'My <a href="http://orig.co/post">original</a> post',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'bridgyOriginalText': 'My <a href="http://orig.co/post">original</a> post',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'description': 'Descrypshun',
                    'title': 'Titull',
                    'uri': 'http://orig.co/post',
                    'thumb': {
                        '$type': 'blob',
                        'mimeType': 'image/png',
                        'ref': BLOB_CID,
                        'size': 13,
                    },
                },
            },
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get')
    def test_send_note_first_link_preview_embed_html_content(self, mock_get, __):
        mock_get.return_value = requests_response(
            test_web.REPLY_HTML, url='http://orig.co/post')
        user = self.make_user_and_repo()

        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'My <a href="http://orig.co/post">original</a> post',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'bridgyOriginalText': 'My <a href="http://orig.co/post">original</a> post',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'description': 'foo ☕ bar',
                    'title': 'foo ☕ bar',
                    'uri': 'http://orig.co/post',
                },
            },
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_note_link_preview_existing_object_no_data(self, _):
        user = self.make_user_and_repo()

        # no data!
        Object(id='http://orig.co/post', source_protocol='web').put()

        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'My <a href="http://orig.co/post">original</a> post',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'bridgyOriginalText': 'My <a href="http://orig.co/post">original</a> post',
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(f'<html><head><title>A poast</title></head></html>',
                          url='http://orig.co/post'),
    ])
    def test_send_note_link_preview_non_web_url(self, mock_get, mock_create_task):
        user = self.make_user_and_repo()

        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'My <a href="http://foo/bar">original</a> post',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'bridgyOriginalText': 'My <a href="http://foo/bar">original</a> post',
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', return_value=requests_response(
        ' <html><body class="h-entry"><p class="u-url">not a url</p></body></html>',
        url='http://orig.co/post'))
    def test_send_note_link_preview_bad_mf2_u_url(self, mock_get, mock_create_task):
        user = self.make_user_and_repo()

        content = 'My <a href="http://orig.co/post">original</a> post'
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': content,
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record. should use fetched URL, not bad u-url
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'bridgyOriginalText': content,
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'description': '',
                    'title': 'not a url',
                    'uri': 'http://orig.co/post',
                },
            },
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_note_link_preview_bad_stored_object(self, mock_create_task):
        user = self.make_user_and_repo()

        content = 'My <a href="http://orig.co/post">original</a> post'
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': content,
        })
        # we ended up with some stored Objects like this due to bad mf2
        Object(id='http://orig.co/post', source_protocol='web', our_as1={
            'url': 'not a url',
            'content': 'foo bar',
        }).put()
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record. should use fetched URL, not bad u-url
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'bridgyOriginalText': content,
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'description': 'foo bar',
                    'title': '',
                    'uri': 'http://orig.co/post',
                },
            },
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get')
    def test_send_note_link_preview_blocklisted_domain(self, mock_get, __):
        user = self.make_user_and_repo()

        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'My <a href="http://x.com/foo">original</a> post',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'bridgyOriginalText': 'My <a href="http://x.com/foo">original</a> post',
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(METAFORMATS_HTML, url='http://orig.co/post'),
        requests_response('blob contents', content_type='image/png'),
    ])
    @patch.dict(
        bluesky.LEXRPC.defs['app.bsky.feed.post']['record']['properties']['text'],
        maxGraphemes=16)
    def test_send_note_truncated_original_post_embed_overrides_first_link_preview(
            self, _, __):
        user = self.make_user_and_repo()

        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            **NOTE_AS,
            'content': 'My <a href="http://orig.co/post">original</a> poaaast',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            **NOTE_BSKY,
            'text': 'My original […]',
            'bridgyOriginalText': 'My <a href="http://orig.co/post">original</a> poaaast',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'description': '',
                    'title': 'Original post on fake',
                    'uri': 'fake:post',
                },
            },
        }, repo.get_record('app.bsky.feed.post', last_tid), ignore=['facets'])

    @patch.object(tasks_client, 'create_task')
    def test_send_note_with_existing_copy_updates(self, mock_create_task):
        self.test_send_bare_note_existing_repo()
        mock_create_task.reset_mock()

        obj = Object.get_by_id('fake:post')
        obj.our_as1['content'] = 'new stuff'
        obj.put()

        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        repo = self.storage.load_repo('did:plc:user')
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            'app.bsky.feed.post': {last_tid: {
                **NOTE_BSKY,
                'text': 'new stuff',
                'bridgyOriginalText': 'new stuff',
            }},
        }, repo.get_contents())

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task')
    def test_send_concurrent_doesnt_duplicate(self, _):
        self.make_user_and_repo()
        self.store_object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)

        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {**NOTE_AS, 'content': 'new stuff'},
        })

        def send_create():
            with ndb_client.context(**common.NDB_CONTEXT_KWARGS):
                obj = Object.get_by_id('fake:post')
                self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # while the update is waiting for the repo's lease, the create finishes
        orig_acquire = memcache.Lease.acquire
        creates = [Thread(target=send_create)]

        def acquire(lease):
            if creates:
                thread = creates.pop()
                thread.start()
                thread.join(timeout=30)
            orig_acquire(lease)

        with patch.object(memcache.Lease, 'acquire', acquire):
            self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy'))

        contents = self.storage.load_repo('did:plc:user').get_contents()
        self.assertEqual(['app.bsky.feed.post'], list(contents))
        ((rkey, record),) = contents['app.bsky.feed.post'].items()
        self.assertEqual('new stuff', record['text'])
        self.assertEqual(
            [Target(uri=f'at://did:plc:user/app.bsky.feed.post/{rkey}',
                    protocol='atproto')],
            Object.get_by_id('fake:post', use_cache=False).copies)

    @patch.object(tasks_client, 'create_task')
    def test_send_create_after_update_doesnt_revert(self, _):
        self.make_user_and_repo()
        self.store_object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)

        for verb, content, expected in (
                ('update', 'new stuff', True),
                ('post', 'old stuff', False),
        ):
            obj = Object(id=f'fake:{verb}', source_protocol='fake', our_as1={
                'objectType': 'activity',
                'verb': verb,
                'actor': 'fake:user',
                'object': {**NOTE_AS, 'content': content},
            })
            self.assertEqual(expected, ATProto.send(obj, 'https://bsky.brid.gy'))

        contents = self.storage.load_repo('did:plc:user').get_contents()
        self.assertEqual(['new stuff'], [
            record['text'] for record in contents['app.bsky.feed.post'].values()])

    @patch.object(tasks_client, 'create_task')
    def test_send_create_retries_as_update_on_conflict(self, mock_create_task):
        # self.test_send_bare_note_existing_repo()

        self.make_user_and_repo()#obj_as1={'objectType': 'person', 'foo': 'bar'})

        # store profile record
        create = Write(action=Action.CREATE, collection='app.bsky.actor.profile',
                       rkey='self', record=ACTOR_PROFILE_BSKY)
        self.storage.commit(self.repo, create)

        # mock_create_task.reset_mock()

        # obj = Object.get_by_id('fake:post')
        # last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        # # remove copy so send treats it as a new CREATE
        # obj.copies = []
        # obj.put()

        # # patch next_tid to return the same rkey to force a conflict
        # obj.our_as1
        # with patch('atproto.next_tid', return_value=last_tid):
        obj = self.store_object(id='fake:profile:user', our_as1={
            'objectType': 'person',
            'displayName': 'updated',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy', from_user=self.user))

        # should update record
        repo = self.storage.load_repo('did:plc:user')
        profile = repo.get_record('app.bsky.actor.profile', 'self')
        self.assert_equals('updated', profile['displayName'])

    @patch.object(tasks_client, 'create_task')
    def test_send_create_retries_as_update_on_multiple_conflicts(self, mock_create_task):
        self.make_user_and_repo()

        self.storage.commit(self.repo, [
            Write(action=Action.CREATE, collection=collection, rkey='self',
                  record={**ACTOR_PROFILE_BSKY, '$type': collection})
            for collection in ('app.bsky.actor.profile', 'so.sprk.actor.profile')
        ])

        obj = self.store_object(id='fake:profile:user', our_as1={
            'objectType': 'person',
            'displayName': 'updated',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy', from_user=self.user))

        repo = self.storage.load_repo('did:plc:user')
        for collection in ('app.bsky.actor.profile', 'so.sprk.actor.profile'):
            self.assert_equals('updated',
                               repo.get_record(collection, 'self')['displayName'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_article(self, mock_create_task):
        user = self.make_user_and_repo()
        obj = Object(id='fake://art/icle', source_protocol='fake', our_as1={
            'objectType': 'article',
            'id': 'fake://art/icle',
            'author': 'fake:user',
            'displayName': 'Foo bar',
            'content': "it's a big'un",
        })

        with patch('atproto.next_tid', side_effect=['a', 'b']):
            self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check records
        # (no publication record because user doesn't have verified_domain set)
        repo = self.storage.load_repo('did:plc:user')
        post = {
            '$type': 'app.bsky.feed.post',
            'text': '',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'fake://art/icle',
                    'title': 'Foo bar',
                    'description': "it's a big'un",
                },
            },
            'bridgyOriginalText': "it's a big'un",
            'bridgyOriginalUrl': 'fake://art/icle',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'fake://art/icle', 'rel': 'canonical'}],
            },
        }
        self.assert_equals({
            'app.bsky.feed.post': {'a': post},
            'site.standard.document': {'b': {
                '$type': 'site.standard.document',
                'site': 'fake://art',
                'path': '/icle',
                'title': 'Foo bar',
                'textContent': "it's a big'un",
                'publishedAt': '2022-01-02T03:04:05.000Z',
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{'href': 'fake://art/icle', 'rel': 'canonical'}],
                },
                'bskyPostRef': {
                    'uri': 'at://did:plc:user/app.bsky.feed.post/a',
                    'cid': arroba.util.dag_cbor_cid(post).encode('base32'),
                },
            }},
        }, repo.get_contents())

        self.assertEqual([
            Target(uri='at://did:plc:user/app.bsky.feed.post/a', protocol='atproto'),
            Target(uri='at://did:plc:user/site.standard.document/b', protocol='atproto'),
        ], Object.get_by_id(id='fake://art/icle').copies)

        # we shouldn't have made a site.standard.publication
        self.assertIsNone(user.obj.get_copy(ATProto))

        mock_create_task.assert_called()  # atproto-commit

    def test_postprocess_writes_grain_gallery_items(self):
        self.make_user_and_repo()

        gallery = {
            '$type': 'social.grain.gallery',
            'title': 'My gallery',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        photo = {
            '$type': 'social.grain.photo',
            'photo': NEW_BLOB,
            'aspectRatio': {'width': 1, 'height': 1},
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        item = {
            '$type': 'social.grain.gallery.item',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        writes = [
            Write(action=Action.CREATE, collection='social.grain.gallery',
                  rkey='g', record=copy.deepcopy(gallery)),
            Write(action=Action.CREATE, collection='social.grain.photo',
                  rkey='p0', record=copy.deepcopy(photo)),
            Write(action=Action.CREATE, collection='social.grain.photo',
                  rkey='p1', record=copy.deepcopy(photo)),
            Write(action=Action.CREATE, collection='social.grain.gallery.item',
                  rkey='i1', record={**item, 'position': 1}),
            Write(action=Action.CREATE, collection='social.grain.gallery.item',
                  rkey='i0', record={**item, 'position': 0}),
        ]
        postprocess_writes(writes, self.user)

        self.assertEqual([gallery, photo, photo, {
            **item,
            'gallery': 'at://did:plc:user/social.grain.gallery/g',
            'item': 'at://did:plc:user/social.grain.photo/p1',
            'position': 1,
        }, {
            **item,
            'gallery': 'at://did:plc:user/social.grain.gallery/g',
            'item': 'at://did:plc:user/social.grain.photo/p0',
            'position': 0,
        }], [write.record for write in writes])

    def test_postprocess_writes_assembly_statement(self):
        self.make_user_and_repo()

        conversation = {
            '$type': 'community.blacksky.assembly.conversation',
            'topic': 'Foo bar',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        statement = {
            '$type': 'community.blacksky.assembly.statement',
            'conversation': {'uri': '', 'cid': ''},
            'text': 'Baz',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        writes = [
            Write(action=Action.CREATE, rkey='c',
                  collection='community.blacksky.assembly.conversation',
                  record=copy.deepcopy(conversation)),
            Write(action=Action.CREATE, rkey='s',
                  collection='community.blacksky.assembly.statement',
                  record=copy.deepcopy(statement)),
            Write(action=Action.CREATE, rkey='t',
                  collection='community.blacksky.assembly.statement',
                  record=copy.deepcopy(statement)),
        ]
        postprocess_writes(writes, self.user)

        ref = {
            'uri': 'at://did:plc:user/community.blacksky.assembly.conversation/c',
            'cid': arroba.util.dag_cbor_cid(conversation).encode('base32'),
        }
        self.assertEqual([
            conversation,
            {**statement, 'conversation': ref},
            {**statement, 'conversation': ref},
        ], [write.record for write in writes])

    def test_postprocess_writes_profile_links(self):
        self.make_user_and_repo()

        profile = {
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'links': [
                {'uri': '', 'cid': ''},
                {'uri': '', 'cid': ''},
                {'uri': '', 'cid': ''},
            ],
        }
        link_a = {
            '$type': 'app.bsky.actor.link',
            'url': 'https://a.com/',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        link_b = {
            '$type': 'app.bsky.actor.link',
            'url': 'https://b.com/',
            'title': 'B',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        writes = [
            Write(action=Action.UPDATE, collection='app.bsky.actor.profile',
                  rkey='self', record=copy.deepcopy(profile)),
            Write(action=Action.UPDATE, collection='app.bsky.actor.link',
                  rkey='a', record=copy.deepcopy(link_a)),
            Write(action=Action.CREATE, collection='app.bsky.actor.link',
                  rkey='b', record=copy.deepcopy(link_b)),
        ]
        postprocess_writes(writes, self.user)

        # the third blank ref has no link record, so it's dropped
        self.assertEqual([{
            **profile,
            'links': [{
                'uri': 'at://did:plc:user/app.bsky.actor.link/a',
                'cid': arroba.util.dag_cbor_cid(link_a).encode('base32'),
            }, {
                'uri': 'at://did:plc:user/app.bsky.actor.link/b',
                'cid': arroba.util.dag_cbor_cid(link_b).encode('base32'),
            }],
        }, link_a, link_b], [write.record for write in writes])

    def test_postprocess_writes_assembly_statement_existing_conversation(self):
        self.make_user_and_repo()

        statement = {
            '$type': 'community.blacksky.assembly.statement',
            'conversation': {
                'uri': 'at://did:plc:other/community.blacksky.assembly.conversation/c',
                'cid': 'abc123',
            },
            'text': 'Something',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        writes = [Write(action=Action.UPDATE, rkey='s',
                        collection='community.blacksky.assembly.statement',
                        record=copy.deepcopy(statement))]
        postprocess_writes(writes, self.user)
        self.assertEqual(statement, writes[0].record)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_note(self, mock_create_task):
        self.test_send_bare_note_existing_repo()
        mock_create_task.reset_mock()

        note = Object.get_by_id('fake:post')
        note.our_as1['content'] = 'something new'
        note.put()

        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': note.our_as1,
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy'))

        # check repo, record
        did = self.user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.post', last_tid)
        self.assertEqual('something new', record['text'])

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_multiple_creates_if_doesnt_exist(self, mock_create_task):
        self.test_send_bare_note_existing_repo()
        mock_create_task.reset_mock()

        post_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)

        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': NOTE_AS,
        })
        with patch.object(ATProto, '_convert', return_value=[NOTE_BSKY, REPOST_BSKY]):
            self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy'))

        # check repo, records
        repo = self.storage.load_repo('did:plc:user')
        repost_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            'app.bsky.feed.post': {post_tid: NOTE_BSKY},
            'app.bsky.feed.repost': {repost_tid: REPOST_BSKY},
        }, repo.get_contents())

        self.assertEqual([
            Target(uri=f'at://did:plc:user/app.bsky.feed.post/{post_tid}',
                   protocol='atproto'),
            Target(uri=f'at://did:plc:user/app.bsky.feed.repost/{repost_tid}',
                   protocol='atproto'),
        ], Object.get_by_id('fake:post').copies)

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_actor(self, mock_create_task):
        user = self.make_user_and_repo(obj_as1={'objectType': 'person', 'foo': 'bar'})

        # create profile object, set copy
        create = Write(action=Action.CREATE, collection='app.bsky.actor.profile',
                       rkey='self', record=ACTOR_PROFILE_BSKY)
        self.storage.commit(self.repo, create)
        user.obj.copies = [Target(uri='at://did:plc:user/app.bsky.actor.profile/self',
                                  protocol='atproto')]
        user.obj.put()

        # update profile
        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                'objectType': 'person',
                'id': 'fake:profile:user',
                'updated': '2024-06-24T01:02:03+00:00',
                'displayName': 'fooey',
            },
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy/', from_user=user))

        repo = self.storage.load_repo('did:plc:user')
        self.assert_equals({
            '$type': 'app.bsky.actor.profile',
            'displayName': 'fooey',
            'description': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
        }, repo.get_record('app.bsky.actor.profile', 'self'),
        ignore=['bridgyOriginalUrl', 'community.lexicon.meta.links', 'labels'])

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_actor_web_monetization(self, mock_create_task):
        user = self.make_user_and_repo(obj_as1={'objectType': 'person', 'foo': 'bar'})

        # create profile object and Web Monetization wallet records, set copies
        creates = [
            Write(action=Action.CREATE, collection='app.bsky.actor.profile',
                  rkey='self', record=ACTOR_PROFILE_BSKY),
            Write(action=Action.CREATE,
                  collection='community.lexicon.payments.webMonetization',
                  rkey='self', record={
                      '$type': 'community.lexicon.payments.webMonetization',
                      'address': 'http://or/ig',
                  }),
        ]
        self.storage.commit(self.repo, creates)
        user.obj.copies = [
            Target(uri='at://did:plc:user/app.bsky.actor.profile/self',
                   protocol='atproto'),
            Target(uri='at://did:plc:user/community.lexicon.payments.webMonetization/self',
                   protocol='atproto'),
        ]
        user.obj.put()

        # update profile
        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                'objectType': 'person',
                'id': 'fake:profile:user',
                'updated': '2024-06-24T01:02:03+00:00',
                'monetization': 'http://wal/let',
            },
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy/', from_user=user))

        repo = self.storage.load_repo('did:plc:user')
        self.assert_equals({
            '$type': 'community.lexicon.payments.webMonetization',
            'address': 'http://wal/let',
        }, repo.get_record('community.lexicon.payments.webMonetization', 'self'))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_actor_links(self, mock_create_task):
        user = self.make_user_and_repo(obj_as1={'objectType': 'person', 'foo': 'bar'})

        # create profile and link records, set copies
        old_link = {
            '$type': 'app.bsky.actor.link',
            'url': 'https://old.com/',
            'createdAt': '1970-01-01T00:00:00.000Z',
        }
        self.storage.commit(self.repo, [
            Write(action=Action.CREATE, collection='app.bsky.actor.profile',
                  rkey='self', record=ACTOR_PROFILE_BSKY),
            Write(action=Action.CREATE, collection='app.bsky.actor.link',
                  rkey='a', record=old_link),
            Write(action=Action.CREATE, collection='app.bsky.actor.link',
                  rkey='b', record=old_link),
        ])
        user.obj.copies = [
            Target(uri='at://did:plc:user/app.bsky.actor.profile/self',
                   protocol='atproto'),
            Target(uri='at://did:plc:user/app.bsky.actor.link/a', protocol='atproto'),
            Target(uri='at://did:plc:user/app.bsky.actor.link/b', protocol='atproto'),
        ]
        user.obj.put()

        # update profile with three links
        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                'objectType': 'person',
                'id': 'fake:profile:user',
                'updated': '2024-06-24T01:02:03+00:00',
                'url': 'https://x.com/',
                'urls': [
                    'https://x.com/',
                    {'displayName': 'Why', 'value': 'https://y.com/'},
                    'https://z.com/',
                ],
            },
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy/', from_user=user))

        # existing link records are updated in place, the third is new
        repo = self.storage.load_repo('did:plc:user')
        refs = repo.get_record('app.bsky.actor.profile', 'self')['links']
        _, _, new_rkey = arroba.util.parse_at_uri(refs[2]['uri'])
        self.assertNotIn(new_rkey, ('a', 'b'))

        new_link = {
            '$type': 'app.bsky.actor.link',
            'createdAt': '1970-01-01T00:00:00.000Z',
        }
        links = {
            'a': {**new_link, 'url': 'https://x.com/'},
            'b': {**new_link, 'url': 'https://y.com/', 'title': 'Why'},
            new_rkey: {**new_link, 'url': 'https://z.com/'},
        }
        self.assertEqual(links, repo.get_contents()['app.bsky.actor.link'])
        self.assertEqual([{
            'uri': f'at://did:plc:user/app.bsky.actor.link/{rkey}',
            'cid': arroba.util.dag_cbor_cid(link).encode('base32'),
        } for rkey, link in links.items()], refs)

        self.assertEqual([
            'at://did:plc:user/app.bsky.actor.profile/self',
            'at://did:plc:user/app.bsky.actor.link/a',
            'at://did:plc:user/app.bsky.actor.link/b',
            'at://did:plc:user/so.sprk.actor.profile/self',
            f'at://did:plc:user/app.bsky.actor.link/{new_rkey}',
        ], user.obj.key.get().get_copies(ATProto))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_actor_creates_pinned_post(self, mock_create_task):
        user = self.make_user_and_repo(obj_as1={'objectType': 'person', 'foo': 'bar'})

        # create profile object, set copy
        create = Write(action=Action.CREATE, collection='app.bsky.actor.profile',
                       rkey='self', record=ACTOR_PROFILE_BSKY)
        self.storage.commit(self.repo, create)
        user.obj.copies = [Target(uri='at://did:plc:user/app.bsky.actor.profile/self',
                                  protocol='atproto')]
        user.obj.put()

        Fake.fetchable = {
            'fake:pinned': {
                'objectType': 'note',
                'id': 'fake:pinned',
                'content': 'My pinned post',
                'author': 'fake:user',
            },
        }

        # update profile
        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                'objectType': 'person',
                'id': 'fake:profile:user',
                'updated': '2024-06-24T01:02:03+00:00',
                'displayName': 'fooey',
                'featured': {'items': ['fake:pinned']},
            },
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy/', from_user=user))

        repo = self.storage.load_repo('did:plc:user')
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({
            'app.bsky.actor.profile': {
                'self': {
                    '$type': 'app.bsky.actor.profile',
                    'displayName': 'fooey',
                    'description': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
                    'pinnedPost': {
                        'uri': f'at://did:plc:user/app.bsky.feed.post/{last_tid}',
                    },
                },
            },
            'so.sprk.actor.profile': {
                'self': {
                    '$type': 'so.sprk.actor.profile',
                    'displayName': 'fooey',
                    'description': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
                },
            },
            'app.bsky.feed.post': {
                last_tid: {
                    '$type': 'app.bsky.feed.post',
                    'text': 'My pinned post',
                },
            },
        }, repo.get_contents(), ignore=[
            'bridgyOriginalText', 'bridgyOriginalUrl',
            'community.lexicon.meta.links', 'createdAt', 'labels', 'cid',
        ])

        ndb.context.get_context().clear_cache()
        self.assertIsNotNone(Object.get_by_id('fake:pinned').get_copy(ATProto))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_actor_skips_already_bridged_pinned_post(self, mock_create_task):
        user = self.make_user_and_repo(obj_as1={'objectType': 'person', 'foo': 'bar'})

        # create profile object, set copy
        create = Write(action=Action.CREATE, collection='app.bsky.actor.profile',
                       rkey='self', record=ACTOR_PROFILE_BSKY)
        self.storage.commit(self.repo, create)
        user.obj.copies = [Target(uri='at://did:plc:user/app.bsky.actor.profile/self',
                                  protocol='atproto')]
        user.obj.put()

        # create pinned post with ATProto copy already
        pinned_obj = self.store_object(id='fake:pinned', our_as1={
            'objectType': 'note',
            'id': 'fake:pinned',
            'content': 'My pinned post',
        })
        pinned_obj.add('copies', Target(
            uri='at://did:plc:user/app.bsky.feed.post/existing', protocol='atproto'))
        pinned_obj.put()

        # create the actual pinned post record in the repo
        pinned_post = {
            '$type': 'app.bsky.feed.post',
            'text': 'My pinned post',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        create = Write(action=Action.CREATE, collection='app.bsky.feed.post',
                       rkey='existing', record=pinned_post)
        self.storage.commit(self.repo, create)

        Fake.fetchable = {
            'fake:pinned': pinned_obj.as1,
        }

        # update profile with pinned post
        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                'objectType': 'person',
                'id': 'fake:profile:user',
                'updated': '2024-06-24T01:02:03+00:00',
                'displayName': 'fooey',
                'featured': {'items': ['fake:pinned']},
            },
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy/', from_user=user))

        # should only have profile and existing pinned post, not a new one
        repo = self.storage.load_repo('did:plc:user')
        self.assert_equals({
            'app.bsky.actor.profile': {
                'self': {
                    '$type': 'app.bsky.actor.profile',
                    'displayName': 'fooey',
                    'description': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
                    'pinnedPost': {
                        'uri': 'at://did:plc:user/app.bsky.feed.post/existing',
                    },
                },
            },
            'so.sprk.actor.profile': {
                'self': {
                    '$type': 'so.sprk.actor.profile',
                    'displayName': 'fooey',
                    'description': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
                },
            },
            'app.bsky.feed.post': {
                'existing': {
                    '$type': 'app.bsky.feed.post',
                    'text': 'My pinned post',
                    'createdAt': '2022-01-02T03:04:05.000Z',
                },
            },
        }, repo.get_contents(), ignore=[
            'bridgyOriginalUrl', 'community.lexicon.meta.links', 'labels', 'cid',
        ])

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_update_actor_skips_pinned_post_with_no_as1(self, mock_create_task):
        user = self.make_user_and_repo(obj_as1={'objectType': 'person', 'foo': 'bar'})

        # create profile object, set copy
        create = Write(action=Action.CREATE, collection='app.bsky.actor.profile',
                       rkey='self', record=ACTOR_PROFILE_BSKY)
        self.storage.commit(self.repo, create)
        user.obj.copies = [Target(uri='at://did:plc:user/app.bsky.actor.profile/self',
                                  protocol='atproto')]
        user.obj.put()

        # pinned post exists in the datastore as an empty stub, eg because it
        # was referenced but never successfully fetched
        self.store_object(id='fake:pinned')

        # update profile with pinned post
        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                'objectType': 'person',
                'id': 'fake:profile:user',
                'updated': '2024-06-24T01:02:03+00:00',
                'displayName': 'fooey',
                'featured': {'items': ['fake:pinned']},
            },
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy/', from_user=user))

        # should only have profile, no pinned post
        repo = self.storage.load_repo('did:plc:user')
        self.assert_equals({
            'app.bsky.actor.profile': {
                'self': {
                    '$type': 'app.bsky.actor.profile',
                    'displayName': 'fooey',
                    'description': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
                },
            },
            'so.sprk.actor.profile': {
                'self': {
                    '$type': 'so.sprk.actor.profile',
                    'displayName': 'fooey',
                    'description': '🌉 bridged from 🤡 web:fake:user by https://fed.brid.gy/',
                },
            },
        }, repo.get_contents(), ignore=['bridgyOriginalUrl', 'community.lexicon.meta.links', 'labels', 'cid'])

        mock_create_task.assert_called()  # atproto-commit

    def test_send_update_doesnt_exist(self):
        self.test_send_bare_note_existing_repo()
        user = self.make_user_and_repo()

        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'actor': 'fake:user',
            'object': {
                'id': 'fake:post',
                'foo': 'bar',
            },
        })
        self.assertFalse(ATProto.send(update, 'https://bsky.brid.gy'))

    def test_send_update_wrong_repo(self):
        self.test_send_bare_note_existing_repo()

        orig = Object.get_by_id('fake:post')
        _, _, rkey = arroba.util.parse_at_uri(orig.copies[0].uri)
        orig.copies[0].uri = orig.copies[0].uri.replace('did:plc:user', 'did:plc:eve')
        orig.put()
        ndb.context.get_context().cache.clear()

        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': {
                **NOTE_AS,
                'content': 'nope',
            },
        })
        self.assertFalse(ATProto.send(update, 'https://bsky.brid.gy',
                                      from_user=self.user))

        # check repo, record
        did = self.user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        record = repo.get_record('app.bsky.feed.post', rkey)
        self.assertEqual(orig.as1['content'], record['text'])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_delete_note(self, mock_create_task):
        self.test_send_bare_note_existing_repo()
        mock_create_task.reset_mock()

        delete = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertTrue(ATProto.send(delete, 'https://bsky.brid.gy/'))

        # check repo, record
        did = self.user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assertIsNone(repo.get_record('app.bsky.feed.post', last_tid))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_delete_multiple(self, mock_create_task):
        self.test_send_bare_note_existing_repo()
        mock_create_task.reset_mock()

        obj = Object.get_by_id('fake:post')
        orig_copy = obj.copies[0]
        obj.copies = []
        obj.put()

        second = Object(id='fake:post', source_protocol='fake',
                        our_as1={**NOTE_AS, 'text': 'other'})
        self.assertTrue(ATProto.send(second, 'https://bsky.brid.gy'))
        mock_create_task.reset_mock()

        obj = obj.key.get()
        obj.copies.append(orig_copy)
        obj.put()

        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual(2, len(repo.get_contents()['app.bsky.feed.post']))

        delete = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertTrue(ATProto.send(delete, 'https://bsky.brid.gy/'))

        # both records should be deleted
        repo = self.storage.load_repo('did:plc:user')
        self.assertEqual({}, repo.get_contents().get('app.bsky.feed.post', {}))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', return_value=requests_response(
        'blob contents', content_type='image/png'))
    def test_send_update_note_with_more_images(self, _, __):
        self.make_user_and_repo()

        note = {**NOTE_AS, 'image': ['http://pic/0']}
        self.assertTrue(ATProto.send(Object(id='fake:post', source_protocol='fake',
                                            our_as1=note), 'https://bsky.brid.gy'))
        orig_copies = Object.get_by_id('fake:post').get_copies(ATProto)
        self.assertEqual([
            'app.bsky.feed.post',
            'so.sprk.feed.post',
        ], [arroba.util.parse_at_uri(copy)[1] for copy in orig_copies])

        update = Object(id='fake:update', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': {**note, 'image': ['http://pic/0', 'http://pic/1']},
        })
        self.assertTrue(ATProto.send(update, 'https://bsky.brid.gy'))

        # existing records should be updated in place
        copies = Object.get_by_id('fake:post').get_copies(ATProto)
        self.assertEqual(orig_copies, copies)

        contents = self.storage.load_repo('did:plc:user').get_contents()
        self.assertCountEqual(
            copies,
            [f'at://did:plc:user/{coll}/{rkey}'
             for coll, records in contents.items() for rkey in records])

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', return_value=requests_response(
        'blob contents', content_type='image/png'))
    def test_send_delete_note_with_images(self, _, __):
        self.make_user_and_repo()

        note = {**NOTE_AS, 'image': ['http://pic/0', 'http://pic/1']}
        self.assertTrue(ATProto.send(Object(id='fake:post', source_protocol='fake',
                                            our_as1=note), 'https://bsky.brid.gy'))
        self.assertEqual(2, len(Object.get_by_id('fake:post').copies))

        delete = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertTrue(ATProto.send(delete, 'https://bsky.brid.gy/'))

        contents = self.storage.load_repo('did:plc:user').get_contents()
        self.assertEqual({}, {coll: records for coll, records in contents.items()
                              if records})

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_delete_reply_cant_convert_object(self, _):
        self.make_user_and_repo()

        reply = Object(id='fake:reply', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:reply',
            'content': 'My pinned post',
            'author': 'fake:user',
        })
        self.assertTrue(ATProto.send(reply, 'https://bsky.brid.gy'))

        _, _, rkey = arroba.util.parse_at_uri(reply.copies[0].uri)
        repo = self.storage.load_repo('did:plc:user')
        self.assertIsNotNone(repo.get_record('app.bsky.feed.post', rkey))

        reply.our_as1['inReplyTo'] = 'fake:orig'
        reply.put()

        delete = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:reply',
        })
        self.assertTrue(ATProto.send(delete, 'https://bsky.brid.gy/'))

        repo = self.storage.load_repo('did:plc:user')
        self.assertIsNone(repo.get_record('app.bsky.feed.post', rkey))

    @patch.object(tasks_client, 'create_task')
    def test_send_delete_no_original(self, mock_create_task):
        self.make_user_and_repo()

        obj = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy/'))
        mock_create_task.assert_not_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task')
    def test_send_delete_already_deleted(self, mock_create_task):
        self.test_send_delete_note()

        delete = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertFalse(ATProto.send(delete, 'https://bsky.brid.gy/'))

        # should have created task with lost_seq since delete failed
        last_seq = self.storage.sequences.last(SUBSCRIBE_REPOS_NSID)
        self.assert_task(mock_create_task, 'atproto-commit', lost_seq=str(last_seq))

    @patch.object(tasks_client, 'create_task')
    def test_send_delete_original_no_copy(self, mock_create_task):
        self.make_user_and_repo()
        obj = self.store_object(id='fake:post', source_protocol='fake',
                                our_as1=NOTE_AS)

        obj = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:post',
        })
        self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy/'))
        mock_create_task.assert_not_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_like(self, mock_create_task):
        user = self.make_user_and_repo()
        self.store_object(id='did:plc:bob', raw={
            **DID_DOC,
            'id': 'did:plc:bob',
        })

        post_obj = self.store_object(id='at://did:plc:bob/app.bsky.feed.post/tid',
                                     source_protocol='atproto', bsky={
            '$type': 'app.bsky.feed.post',
            'cid': 'bafy+CID',
        })

        like_obj = Object(id='fake:like', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'id': 'fake:like',
            'actor': 'fake:user',
            'object': 'at://did:plc:bob/app.bsky.feed.post/tid',
        })
        self.assertTrue(ATProto.send(like_obj, 'https://bsky.brid.gy/'))

        # check repo, record
        did = user.get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.like', last_tid)
        self.assertEqual({
            '$type': 'app.bsky.feed.like',
            'subject': {
                'uri': 'at://did:plc:bob/app.bsky.feed.post/tid',
                'cid': 'bafy+CID',
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, record)

        at_uri = f'at://{did}/app.bsky.feed.like/{last_tid}'
        self.assertEqual([Target(uri=at_uri, protocol='atproto')],
                         Object.get_by_id(id='fake:like').copies)

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_send_like_did_doc_not_found(self, _):
        user = self.make_user_and_repo()
        Object(id=user.get_copy(ATProto)).key.delete()

        self.store_object(id='did:plc:bob', raw={
            **DID_DOC,
            'id': 'did:plc:bob',
        })
        self.store_object(id='at://did:plc:bob/app.bsky.feed.post/tid', bsky=NOTE_BSKY)

        like_obj = Object(id='fake:like', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'id': 'fake:like',
            'actor': 'fake:user',
            'object': 'at://did:plc:bob/app.bsky.feed.post/tid',
        })

        with patch('requests.get', side_effect=RequestsConnectionError()):
            self.assertFalse(ATProto.send(like_obj, 'https://bsky.brid.gy/'))

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_undo_like(self, mock_create_task):
        self.test_send_like()
        mock_create_task.reset_mock()

        undo = Object(id='fake:undo', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:user',
            'object': Object.get_by_id('fake:like').as1,
        })
        self.assertTrue(ATProto.send(undo, 'https://bsky.brid.gy/'))

        # check repo, record
        did = self.user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assertIsNone(repo.get_record('app.bsky.feed.post', last_tid))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'get', return_value=requests_response({
        'uri': 'at://did:bo:b/app.bsky.feed.post/tid',
        'cid': 'my++sidd',
        'value': {
            '$type': 'app.bsky.feed.post',
            'text': 'foo',
            'createdAt': '2022-01-02T03:04:05.000Z',
        },
    }))
    def test_send_repost(self, mock_get, mock_create_task):
        user = self.make_user_and_repo()
        obj = Object(id='fake:repost', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': 'fake:repost',
            'actor': 'fake:user',
            'object': 'at://did:bo:b/app.bsky.feed.post/tid',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        did = user.get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.repost', last_tid)
        self.assertEqual({
            '$type': 'app.bsky.feed.repost',
            'subject': {
                'uri': 'at://did:bo:b/app.bsky.feed.post/tid',
                'cid': 'my++sidd',
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, record)

        at_uri = f'at://{did}/app.bsky.feed.repost/{last_tid}'
        self.assertEqual([Target(uri=at_uri, protocol='atproto')],
                         Object.get_by_id(id='fake:repost').copies)

        mock_get.assert_called_with(
            'https://appview.invalid/xrpc/com.atproto.repo.getRecord?repo=did%3Abo%3Ab&collection=app.bsky.feed.post&rkey=tid',
            json=None, data=None, headers=ANY)
        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_undo_repost(self, mock_create_task):
        self.test_send_repost()
        mock_create_task.reset_mock()

        undo = Object(id='fake:undo', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:user',
            'object': Object.get_by_id('fake:repost').as1,
        })
        self.assertTrue(ATProto.send(undo, 'https://bsky.brid.gy/'))

        # check repo, record
        did = self.user.key.get().get_copy(ATProto)
        repo = self.storage.load_repo(did)
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assertIsNone(repo.get_record('app.bsky.feed.post', last_tid))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_follow(self, mock_create_task):
        user = self.make_user_and_repo()
        obj = Object(id='fake:follow', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'fake:follow',
            'actor': 'fake:user',
            'object': 'did:plc:bob',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, records
        did = user.get_copy(ATProto)
        repo = self.storage.load_repo(did)
        bsky_uri, sprk_uri = Object.get_by_id(id='fake:follow').get_copies(ATProto)

        _, _, rkey = arroba.util.parse_at_uri(bsky_uri)
        self.assertEqual({
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:bob',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }, repo.get_record('app.bsky.graph.follow', rkey))

        _, _, rkey = arroba.util.parse_at_uri(sprk_uri)
        self.assertEqual({
            '$type': 'so.sprk.graph.follow',
            'subject': 'did:plc:bob',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'fake:follow', 'rel': 'canonical'}],
            },
        }, repo.get_record('so.sprk.graph.follow', rkey))

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_unfollow(self, mock_create_task):
        user = self.make_user_and_repo()
        self.store_object(id='did:plc:bob', raw={
            **DID_DOC,
            'id': 'did:plc:bob',
        })
        bob = self.make_user('did:plc:bob', cls=ATProto)

        # store follow objects and Follower
        self.storage.commit(self.repo, Write(
            action=Action.CREATE,
            collection='app.bsky.graph.follow',
            rkey='123',
            record={
                '$type': 'app.bsky.graph.follow',
                'subject': 'did:plc:bob',
                'createdAt': '2022-01-02T03:04:05.000Z',
            }))
        self.assertIsNotNone(self.repo.get_record('app.bsky.graph.follow', '123'))

        copy = Target(uri='at://did:plc:user/app.bsky.graph.follow/123',
                      protocol='atproto')
        follow = self.store_object(id='fake:follow', source_protocol='fake',
                                   copies=[copy],
                                   our_as1={
                                       'objectType': 'activity',
                                       'verb': 'follow',
                                       'id': 'fake:follow',
                                       'actor': 'fake:user',
                                       'object': 'did:plc:bob',
                                   })
        follower = Follower.get_or_create(from_=user, to=bob, status='active',
                                          follow=follow.key)

        # send stop-following
        obj = Object(id='fake:unfollow', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'stop-following',
            'id': 'fake:unfollow',
            'actor': 'fake:user',
            'object': 'did:plc:bob',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy', from_user=self.user))

        # follow record should be deleted, Follower deactivated
        repo = self.storage.load_repo('did:plc:user')
        self.assertIsNone(repo.get_record('app.bsky.graph.follow', '123'))
        mock_create_task.assert_called()  # atproto-commit

    def test_send_unfollow_no_from_user(self):
        obj = Object(id='fake:unfollow', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'stop-following',
            'id': 'fake:unfollow',
            'actor': 'fake:user',
            'object': 'did:plc:bob',
        })
        self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy'))

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_undo_block_without_id_deletes_all_blocks(self, mock_create_task):
        """Undo of block without id deletes all block records for that subject."""
        user = self.make_user_and_repo()

        # three block records with the same subject
        repo = self.storage.load_repo('did:plc:user')
        self.storage.commit(repo, [
            Write(action=Action.CREATE, collection='app.bsky.graph.block', rkey='a',
                  record={
                      '$type': 'app.bsky.graph.block',
                      'subject': 'did:plc:bob',
                      'createdAt': '2022-01-01T00:00:00.000Z',
                  }),
            Write(action=Action.CREATE, collection='app.bsky.graph.block', rkey='b',
                  record={
                      '$type': 'app.bsky.graph.block',
                      'subject': 'did:plc:bob',
                      'createdAt': '2022-01-02T00:00:00.000Z',
                  }),
            Write(action=Action.CREATE, collection='so.sprk.graph.block', rkey='c',
                  record={
                      '$type': 'so.sprk.graph.block',
                      'subject': 'did:plc:bob',
                      'createdAt': '2022-01-02T00:00:00.000Z',
                  }),
        ])

        # undo of block without id. this is the shape dms.unblock sends
        undo = Object(id='fake:undo', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:user',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': 'fake:user',
                'object': 'did:plc:bob',
            },
        })
        self.assertTrue(ATProto.send(undo, 'https://bsky.brid.gy/'))

        # all block records should be deleted
        repo = self.storage.load_repo('did:plc:user')
        self.assertIsNone(repo.get_record('app.bsky.graph.block', 'a'))
        self.assertIsNone(repo.get_record('app.bsky.graph.block', 'b'))
        self.assertIsNone(repo.get_record('so.sprk.graph.block', 'c'))
        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_undo_block_without_id_no_blocks_exist(self, mock_create_task):
        """Undo of block without id when no block records exist is a noop."""
        user = self.make_user_and_repo()
        self.store_object(id='did:plc:bob', raw={
            **DID_DOC,
            'id': 'did:plc:bob',
        })
        bob = self.make_user('did:plc:bob', cls=ATProto)

        undo = Object(id='fake:undo', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:user',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': 'fake:user',
                'object': 'did:plc:bob',
            },
        })

        self.assertTrue(ATProto.send(undo, 'https://bsky.brid.gy/'))

        repo = self.storage.load_repo('did:plc:user')
        self.assertNotIn('app.bsky.graph.block', repo.get_contents())
        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_undo_block_of_non_atproto_account(self, mock_create_task):
        """Undo of block of non-ATProto user bridged into ATProto.

        Should still delete matching stored block records, if any.
        """
        alice = self.make_user_and_repo(cls=Fake, id='fake:alice', did='did:plc:alice',
                                        enabled_protocols=['atproto'])
        bob = self.make_user_and_repo(cls=OtherFake, id='other:bob', did='did:plc:bob',
                                      enabled_protocols=['atproto'])

        repo = self.storage.load_repo('did:plc:alice')
        self.storage.commit(repo, [
            Write(action=Action.CREATE, collection='app.bsky.graph.block', rkey='123',
                  record={
                      '$type': 'app.bsky.graph.block',
                      'subject': 'did:plc:bob',
                      'createdAt': '2022-01-02T00:00:00.000Z',
                  }),
        ])

        # undo of block without id. this is the shape dms.unblock sends
        undo = Object(id='fake:undo', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:alice',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': 'fake:user',
                'object': 'other:bob',
            },
        })
        self.assertTrue(ATProto.send(undo, 'https://bsky.brid.gy/'))

        # block record should be deleted
        repo = self.storage.load_repo('did:plc:alice')
        self.assertIsNone(repo.get_record('app.bsky.graph.block', '123'))
        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_undo_block_of_list_without_id_deletes_all_listblocks(self, mock_create_task):
        """Undo of block without id deletes all listblock records for that subject."""
        user = self.make_user_and_repo()

        # two listblock records with the same subject
        repo = self.storage.load_repo('did:plc:user')
        self.storage.commit(repo, [
            Write(action=Action.CREATE, collection='app.bsky.graph.listblock',
                  rkey='a', record={
                      '$type': 'app.bsky.graph.listblock',
                      'subject': 'at://did:plc:bob/app.bsky.graph.list/foo',
                      'createdAt': '2022-01-01T00:00:00.000Z',
                  }),
            Write(action=Action.CREATE, collection='app.bsky.graph.listblock',
                  rkey='b', record={
                      '$type': 'app.bsky.graph.listblock',
                      'subject': 'at://did:plc:bob/app.bsky.graph.list/foo',
                      'createdAt': '2022-01-02T00:00:00.000Z',
                  }),
        ])

        # undo of block of list without id. this is the shape dms.unblock sends
        undo = Object(id='fake:undo', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'actor': 'fake:user',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': 'fake:user',
                'object': 'at://did:plc:bob/app.bsky.graph.list/foo',
            },
        })
        self.assertTrue(ATProto.send(undo, 'https://bsky.brid.gy/'))

        # both block records should be deleted
        repo = self.storage.load_repo('did:plc:user')
        self.assertIsNone(repo.get_record('app.bsky.graph.listblock', 'a'))
        self.assertIsNone(repo.get_record('app.bsky.graph.listblock', 'b'))
        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_block_of_list_at_uri(self, mock_create_task):
        user = self.make_user_and_repo()
        obj = Object(id='fake:follow', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'block',
            'id': 'fake:block-list',
            'object': 'at://did:plc:alice/app.bsky.graph.list/456',
            'actor': 'fake:user',
        })
        self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check repo, record
        repo = self.storage.load_repo('did:plc:user')
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assertEqual({
            'app.bsky.graph.listblock': {
                last_tid: {
                    '$type': 'app.bsky.graph.listblock',
                    'subject': 'at://did:plc:alice/app.bsky.graph.list/456',
                    'createdAt': '2022-01-02T03:04:05.000Z',
                },
            },
        }, repo.get_contents())

        mock_create_task.assert_called()  # atproto-commit

    @patch.object(tasks_client, 'create_task')
    def test_send_not_our_repo(self, mock_create_task):
        self.assertFalse(ATProto.send(Object(id='fake:post'), 'http://other.pds/'))
        self.assertEqual(0, AtpBlock.query().count())
        self.assertEqual(0, AtpRepo.query().count())
        mock_create_task.assert_not_called()

    @patch.object(tasks_client, 'create_task')
    def test_send_did_doc_not_our_repo(self, mock_create_task):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds
        user = self.make_user(id='fake:user', cls=Fake,
                              copies=[Target(uri='did:plc:user', protocol='atproto')])
        obj = Object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)
        self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy/'))
        self.assertEqual(0, AtpBlock.query().count())
        self.assertEqual(0, AtpRepo.query().count())
        mock_create_task.assert_not_called()

    def test_send_repo_deactivated(self):
        user = self.make_user_and_repo()
        self.storage.deactivate_repo(self.repo)

        note = Object(id='fake:follow', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'follow',
            'id': 'fake:follow',
            'actor': 'fake:user',
            'object': 'did:plc:bob',
        })
        self.assertFalse(ATProto.send(note, 'https://bsky.brid.gy'))

    @patch.object(tasks_client, 'create_task')
    @patch.object(ATProto, '_convert', return_value=[])
    def test_send_skips_bad_convert(self, _, mock_create_task):
        self.make_user_and_repo()

        obj = Object(id='fake:bad', source_protocol='fake', our_as1={
            'actor': 'fake:user',
            'foo': 'bar',
        })
        self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy/'))
        mock_create_task.assert_not_called()

    @patch.object(tasks_client, 'create_task')
    def test_send_skips_question(self, mock_create_task):
        question = {
            'type': 'Question',
            'id': 'fake:q',
            'inReplyTo': 'user.com',
        }

        for input in (question, {'type': 'Update', 'object': question}):
            with self.subTest(input=input):
                obj = Object(id='fake:q', source_protocol='fake', as2=input)
                self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy/'))
                self.assertEqual(0, AtpBlock.query().count())
                self.assertEqual(0, AtpRepo.query().count())
                mock_create_task.assert_not_called()

    @patch.object(tasks_client, 'create_task')
    def test_send_skips_add_to_collection(self, mock_create_task):
        obj = Object(id='fake:add', source_protocol='fake', as2={
            'type': 'Add',
            'object': 'did:bo:b',
            'target': 'at://did:bo:b/li.s.t/foo',
        })
        self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy/'))
        self.assertEqual(0, AtpBlock.query().count())
        self.assertEqual(0, AtpRepo.query().count())
        mock_create_task.assert_not_called()

    @patch('atproto.DEBUG', new=False)
    @patch.object(google.cloud.dns.client.ManagedZone, 'changes')
    @patch.object(atproto.dns_discovery_api, 'resourceRecordSets')
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_delete_actor(self, mock_create_task, mock_rrsets, mock_changes):
        user = self.make_user_and_repo()

        mock_changes.return_value = changes = MagicMock()
        mock_rrsets.return_value = rrsets = MagicMock()
        rrsets.list.return_value = list_ = MagicMock()

        dns_name = '_atproto.han.dull.fa.brid.gy.'
        list_.execute.return_value = {
            'rrsets': [{
                'name': dns_name,
                'type': 'TXT',
                'ttl': 300,
                'rrdatas': ['"did=did:abc:xyz"'],
                'kind': 'dns#resourceRecordSet',
            }],
            'kind': 'dns#resourceRecordSetsListResponse',
        }

        delete = Object(id='fake:delete', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:user',
        })
        self.assertTrue(ATProto.send(delete, 'https://bsky.brid.gy/',
                                     from_user=user))

        self.assertFalse(self.user.is_enabled(ATProto))
        did = self.user.key.get().get_copy(ATProto)
        assert did

        seq = self.storage.sequences.last(SUBSCRIBE_REPOS_NSID)
        self.assertEqual({
            '$type': 'com.atproto.sync.subscribeRepos#account',
            'seq': seq,
            'did': did,
            'time': NOW.isoformat(),
            'active': False,
            'status': 'deactivated',
        }, next(self.storage.read_events_by_seq(seq)))

        mock_create_task.assert_called()  # atproto-commit

        rrsets.list.assert_called_with(
            project=DNS_GCP_PROJECT, managedZone=DNS_ZONE, type='TXT', name=dns_name)
        changes.delete_record_set.assert_called_once()
        rrset = changes.delete_record_set.call_args[0][0]
        self.assertEqual(DNS_ZONE, rrset.zone.name)
        self.assertEqual(dns_name, rrset.name)
        self.assertEqual('TXT', rrset.record_type)
        self.assertEqual(300, rrset.ttl)
        self.assertEqual(['"did=did:abc:xyz"'], rrset.rrdatas)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_from_deleted_actor(self, mock_create_task):
        self.make_user_and_repo()
        self.storage.tombstone_repo(self.repo)

        obj = Object(id='fake:post', source_protocol='fake', our_as1=NOTE_AS)
        self.assertFalse(ATProto.send(obj, 'https://bsky.brid.gy'))

        self.assertEqual({}, self.repo.get_contents()['app.bsky.feed.post'])
        mock_create_task.assert_not_called()

    @patch.object(tasks_client, 'create_task')
    def test_send_translates_ids(self, mock_create_task):
        user = self.make_user_and_repo()
        alice = self.make_user(id='fake:alice', cls=Fake,
                               copies=[Target(uri='did:al:ice', protocol='atproto')])
        self.store_object(id='at://did:bo:b/co.l.l/post', bsky={
            '$type': 'app.bsky.feed.post',
            'uri': 'at://did:bo:b/co.l.l/post',
            'cid': 'my++sidd',
        })
        self.store_object(
            id='fake:post', source_protocol='fake',
            copies=[Target(uri='at://did:bo:b/co.l.l/post', protocol='atproto')])

        reply_as1 = {
            'id': 'fake:reply',
            'objectType': 'note',
            'inReplyTo': 'fake:post',
            'author': 'fake:user',
            'content': 'foo',
            'tags': [{
                'objectType': 'mention',
                'url': 'fake:alice',
            }, {
                'objectType': 'mention',
                'url': 'fake:bob',  # no ATProto user, should be dropped
            }],
        }
        reply = self.store_object(id='fake:reply', source_protocol='fake',
                                  our_as1=reply_as1)

        create_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'object': reply_as1,
        }
        create = self.store_object(id='fake:reply:post', source_protocol='fake',
                                   our_as1=create_as1)

        self.assertTrue(ATProto.send(create, 'https://bsky.brid.gy/'))

        repo = self.storage.load_repo(user.get_copy(ATProto))
        last_tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = repo.get_record('app.bsky.feed.post', last_tid)
        self.assertEqual({
            '$type': 'app.bsky.feed.post',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'text': 'foo',
            'bridgyOriginalText': 'foo',
            'bridgyOriginalUrl': 'fake:reply',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{'href': 'fake:reply', 'rel': 'canonical'}],
            },
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'root': {
                    'uri': 'at://did:bo:b/co.l.l/post',
                    'cid': 'my++sidd',
                },
                'parent': {
                    'uri': 'at://did:bo:b/co.l.l/post',
                    'cid': 'my++sidd',
                },
            },
        }, record)

        at_uri = f'at://did:plc:user/app.bsky.feed.post/{last_tid}'
        self.assertEqual([], Object.get_by_id(id='fake:reply:post').copies)
        self.assertEqual([Target(uri=at_uri, protocol='atproto')],
                         Object.get_by_id(id='fake:reply').copies)

        mock_create_task.assert_called()  # atproto-commit

    # createReport
    @patch.object(util.session, 'post', return_value=requests_response({
        'id': 3,
        'reasonType': 'com.atproto.moderation.defs#reasonSpam',
        'reason': '',
        'subject': {
            '$type': 'com.atproto.admin.defs#repoRef',
            'did': 'did:plc:eve',
        },
        'reportedBy': 'did:plc:bob',
        'createdAt': NOW.isoformat(),
    }))
    # did:plc:eve
    @patch.object(util.session, 'get', return_value=requests_response({
            **DID_DOC,
            'id': 'did:plc:eve',
        }))
    def test_send_flag_createReport(self, _, mock_post):
        user = self.make_user_and_repo()

        uri = 'at://did:plc:eve/app.bsky.feed.post/123'
        self.store_object(id=uri, source_protocol='bsky', bsky={
            '$type': 'app.bsky.feed.post',
            'cid': 'bafyreigd',
        })
        flag = Object(id='fake:flag', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'flag',
            'actor': 'fake:user',
            'object': uri,
            'content': 'foo bar',
        })

        self.assertTrue(ATProto.send(flag, 'https://bsky.brid.gy/'))

        repo = self.storage.load_repo(user.get_copy(ATProto))
        self.assertEqual({}, repo.get_contents())

        mock_post.assert_called_with(
            'https://mod.service.invalid/xrpc/com.atproto.moderation.createReport',
            json={
                '$type': 'com.atproto.moderation.createReport#input',
                'reasonType': 'com.atproto.moderation.defs#reasonOther',
                'reason': 'foo bar',
                'subject': {
                    '$type': 'com.atproto.repo.strongRef',
                    'uri': uri,
                    'cid': 'bafyreigd',
                },
            }, data=None, headers={
                'Content-Type': 'application/json',
                'User-Agent': common.USER_AGENT,
                'Authorization': ANY,
            })

    @patch.object(util.session, 'post', return_value=requests_response(SEND_MESSAGE_OUTPUT))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(GET_CONVO_FOR_MEMBERS_OUTPUT),
        requests_response(DID_DOC),
    ])
    def test_send_dm_chat(self, mock_get, mock_post):
        user = self.make_user_and_repo()

        dm = Object(id='fake:dm', source_protocol='fake', our_as1={
            'objectType': 'note',
            'actor': user.key.id(),
            'content': 'hello world',
            'to': ['did:plc:alice'],
        })
        self.assertTrue(ATProto.send(dm, 'https://bsky.brid.gy/'))

        headers = {
            'Content-Type': 'application/json',
            'User-Agent': common.USER_AGENT,
            'Authorization': ANY,
        }
        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getConvoForMembers?members=did%3Aplc%3Aalice',
            json=None, data=None, headers=headers)
        mock_post.assert_called_with(
            'https://chat.invalid/xrpc/chat.bsky.convo.sendMessage',
            json={
                'convoId': 'convo123',
                'message': {
                    '$type': 'chat.bsky.convo.defs#messageInput',
                    'text': 'hello world',
                    # unused
                    'createdAt': '2022-01-02T03:04:05.000Z',
                    'bridgyOriginalText': 'hello world',
                    'bridgyOriginalUrl': 'fake:dm',
                },
            }, data=None, headers=headers)

    @patch.object(util.session, 'post', return_value=requests_response(SEND_MESSAGE_OUTPUT))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(GET_CONVO_FOR_MEMBERS_OUTPUT),
        requests_response(DID_DOC),
    ])
    def test_send_dm_chat_reply(self, mock_get, mock_post):
        user = self.make_user_and_repo()

        dm = Object(id='fake:dm', source_protocol='fake', our_as1={
            'objectType': 'note',
            'actor': user.key.id(),
            'content': 'hello world',
            # should be ignored
            'inReplyTo': 'at://did:plc:abc/chat.bsky.convo.defs.messageView/123',
            'to': ['did:plc:alice'],
        })
        self.assertTrue(ATProto.send(dm, 'https://bsky.brid.gy/'))

        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getConvoForMembers?members=did%3Aplc%3Aalice',
            json=None, data=None, headers=ANY)
        mock_post.assert_called_with(
            'https://chat.invalid/xrpc/chat.bsky.convo.sendMessage',
            json={
                'convoId': 'convo123',
                'message': {
                    '$type': 'chat.bsky.convo.defs#messageInput',
                    'text': 'hello world',
                    # unused
                    'createdAt': '2022-01-02T03:04:05.000Z',
                    'bridgyOriginalText': 'hello world',
                    'bridgyOriginalUrl': 'fake:dm',
                },
            }, data=None, headers=ANY)

    # getConvoForMembers
    @patch.object(util.session, 'get', return_value=requests_response({
        'error': 'InvalidRequest',
        'message': 'recipient has disabled incoming messages',
    }, status=400))
    def test_send_chat_recipient_disabled(self, mock_get):
        user = self.make_user_and_repo()

        dm = Object(id='fake:dm', source_protocol='fake', our_as1={
            'objectType': 'note',
            'actor': user.key.id(),
            'content': 'hello world',
            'to': ['did:plc:alice'],
        })
        self.assertFalse(ATProto.send(dm, 'https://bsky.brid.gy/'))

        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getConvoForMembers?members=did%3Aplc%3Aalice',
            json=None, data=None, headers=ANY)

    @patch.object(util.session, 'get', return_value=requests_response({
        'error': 'NotFollowedBySender',
        'message': 'recipient requires incoming messages to come from someone they follow',
    }, status=400))
    def test_send_chat_recipient_not_followed_by_sender(self, mock_get):
        user = self.make_user_and_repo()

        dm = Object(id='fake:dm', source_protocol='fake', our_as1={
            'objectType': 'note',
            'actor': user.key.id(),
            'content': 'hello world',
            'to': ['did:plc:alice'],
        })
        self.assertFalse(ATProto.send(dm, 'https://bsky.brid.gy/'))

        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getConvoForMembers?members=did%3Aplc%3Aalice',
            json=None, data=None, headers=ANY)

    def test_send_object_without_id(self):
        user = self.make_user_and_repo()

        # got an activity like this from Pandacap
        # https://github.com/IsaacSchemm/Pandacap
        dm = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': [{
                'Item1': 'id',
                'Item2': 'https://pandacap.azurewebsites.net/#transient-abc-123',
            }],
        })
        self.assertFalse(ATProto.send(dm, 'https://bsky.brid.gy/'))

    def test_datastore_client_get_record_datastore_object(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'foo',
        }
        self.store_object(id='at://did:plc:user/co.l.l/post', bsky=post)

        client = DatastoreClient()
        self.assertEqual({
            'uri': 'at://did:plc:user/co.l.l/post',
            'cid': 'bafyreigdjrzqmcj4i3zcj3fzcfgod52ty7lfvw57ienlu4yeet3dv6zdpy',
            'value': post,
        }, client.com.atproto.repo.getRecord(repo='did:plc:user',
                                             collection='co.l.l', rkey='post'))

    def test_datastore_client_get_record_datastore_repo(self):
        self.make_user_and_repo()
        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'foo',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        create = Write(action=Action.CREATE, collection='co.l.l', rkey='post',
                       record=post)
        self.storage.commit(self.repo, create)

        client = DatastoreClient()
        self.assertEqual({
            'uri': 'at://did:plc:user/co.l.l/post',
            'cid': 'bafyreiam6fisrctmj7uv6is5wkk4fqw6bxzlooepaapxntuv45j3mu34p4',
            'value': post,
        }, client.com.atproto.repo.getRecord(repo='did:plc:user',
                                             collection='co.l.l', rkey='post'))

    @patch.object(util.session, 'get', return_value=requests_response(NOTE_BSKY_RECORD))
    def test_datastore_client_get_record_pass_through(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds

        client = DatastoreClient()
        self.assertEqual(NOTE_BSKY_RECORD, client.com.atproto.repo.getRecord(
            repo='did:plc:user', collection='co.l.l', rkey='post'))

        mock_get.assert_called_with(
            'https://some.pds/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=co.l.l&rkey=post',
            json=None, data=None, headers=ANY)

    @patch.object(util.session, 'get', return_value=requests_response(NOTE_BSKY_RECORD))
    def test_datastore_client_get_record_pass_through_if_bsky_unset(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds
        self.store_object(id='at://did:plc:user/co.l.l/post', our_as1={'foo': 'bar'})

        client = DatastoreClient()
        self.assertEqual(NOTE_BSKY_RECORD, client.com.atproto.repo.getRecord(
            repo='did:plc:user', collection='co.l.l', rkey='post'))
        self.assert_object('at://did:plc:user/co.l.l/post',
                           bsky=NOTE_BSKY_RECORD['value'],
                           source_protocol='atproto')

        mock_get.assert_called_with(
            'https://some.pds/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=co.l.l&rkey=post',
            json=None, data=None, headers=ANY)

    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_datastore_client_get_record_pass_through_bsky_unset_no_record(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds
        self.store_object(id='at://did:plc:user/co.l.l/post', our_as1={'foo': 'bar'})

        client = DatastoreClient()
        self.assertEqual({}, client.com.atproto.repo.getRecord(
            repo='did:plc:user', collection='co.l.l', rkey='post'))

        mock_get.assert_called_with(
            'https://some.pds/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=co.l.l&rkey=post',
            json=None, data=None, headers=ANY)

    @patch.object(util.session, 'get', side_effect=HTTPError(
        response=requests_response(status=500)))
    def test_datastore_client_get_record_pass_through_fails(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)  # uses https://some.pds

        client = DatastoreClient()
        self.assertEqual({}, client.com.atproto.repo.getRecord(
            repo='did:plc:user', collection='co.l.l', rkey='post'))

        mock_get.assert_called_with(
            'https://some.pds/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Auser&collection=co.l.l&rkey=post',
            json=None, data=None, headers=ANY)

    @patch.object(util.session, 'get')
    def test_datastore_client_get_record_web_monetization_not_remote(self, mock_get):
        self.store_object(id='did:plc:user', raw=DID_DOC)

        client = DatastoreClient()
        self.assertEqual({}, client.com.atproto.repo.getRecord(
            repo='did:plc:user', rkey='self',
            collection='community.lexicon.payments.webMonetization'))
        mock_get.assert_not_called()

        wallet = {
            '$type': 'community.lexicon.payments.webMonetization',
            'address': 'http://wal/let',
        }
        self.store_object(
            id='at://did:plc:user/community.lexicon.payments.webMonetization/self',
            bsky=wallet)
        self.assertEqual(wallet, client.com.atproto.repo.getRecord(
            repo='did:plc:user', rkey='self',
            collection='community.lexicon.payments.webMonetization')['value'])

    def test_datastore_client_resolve_handle_datastore_user(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.make_user('did:plc:user', cls=ATProto)

        client = DatastoreClient()
        self.assertEqual({'did': 'did:plc:user'},
                         client.com.atproto.identity.resolveHandle(handle='han.dull.fa.brid.gy'))

    def test_datastore_client_resolve_handle_datastore_repo(self):
        self.make_user_and_repo()

        client = DatastoreClient()
        self.assertEqual({'did': 'did:plc:user'},
                         client.com.atproto.identity.resolveHandle(handle='han.dull.fa.brid.gy'))

        # tombstone first repo, make a new one, we should get the new one
        self.storage.tombstone_repo(self.repo)
        Repo.create(self.storage, 'did:plc:user-new', handle='han.dull.fa.brid.gy',
                    signing_key=ATPROTO_KEY, rotation_key=ATPROTO_KEY)

        self.assertEqual({'did': 'did:plc:user-new'},
                         client.com.atproto.identity.resolveHandle(handle='han.dull.fa.brid.gy'))

    @patch.object(util.session, 'get', return_value=requests_response({'did': 'did:dy:d'}))
    def test_datastore_client_resolve_handle_pass_through(self, mock_get):
        client = DatastoreClient()
        self.assertEqual({'did': 'did:dy:d'},
                         client.com.atproto.identity.resolveHandle(handle='han.dull.fa.brid.gy'))

        mock_get.assert_called_with(
            'https://appview.invalid/xrpc/com.atproto.identity.resolveHandle?handle=han.dull.fa.brid.gy',
            json=None, data=None, headers=ANY)

    @patch.object(util.session, 'get')
    def test_datastore_client_other_call_pass_through(self, mock_get):
        output = {
            'handle': 'y.z',
            'did': 'did:y:z',
            'didDoc': '',
            'collections': [],
            'handleIsCorrect': True,
        }
        mock_get.return_value = requests_response(output)
        client = DatastoreClient()
        self.assertEqual(output, client.com.atproto.repo.describeRepo(repo='y.z'))

        mock_get.assert_called_with(
            'https://appview.invalid/xrpc/com.atproto.repo.describeRepo?repo=y.z',
            json=None, data=None, headers=ANY)

    def test_datastore_client_remote_False_get_record(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)

        client = DatastoreClient(remote=False)
        self.assertEqual({}, client.com.atproto.repo.getRecord(
            repo='did:plc:user', collection='co.l.l', rkey='post'))

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'foo',
        }
        self.store_object(id='at://did:plc:user/co.l.l/post', bsky=post)
        self.assertEqual(post, client.com.atproto.repo.getRecord(
            repo='did:plc:user', collection='co.l.l', rkey='post')['value'])

    def test_datastore_client_remote_False_resolve_handle(self):
        client = DatastoreClient(remote=False)
        self.assertIsNone(client.com.atproto.identity.resolveHandle(
            handle='han.dull.fa.brid.gy'))

        self.make_user_and_repo()
        self.assertEqual(
            {'did': 'did:plc:user'},
            client.com.atproto.identity.resolveHandle(handle='han.dull.fa.brid.gy'))

    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'get', side_effect=[
        requests_response({'logs': [], 'cursor': 'neckst'}),
    ])
    def test_poll_atproto_chat_empty(self, mock_get, mock_create_task):
        fa = self.make_user_and_repo(cls=Web, id='fa.brid.gy',
                                     atproto_last_chat_log_cursor='kursur')
        resp = self.get('/cron/atproto-poll-chat?proto=fake')
        self.assert_equals(200, resp.status_code)

        mock_get.assert_called_with(
            'https://chat.invalid/xrpc/chat.bsky.convo.getLog?cursor=kursur',
            json=None, data=None, headers=ANY)
        self.assertEqual('neckst', fa.key.get().atproto_last_chat_log_cursor)
        mock_create_task.assert_not_called()

    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            'cursor': 'neckst',
            'logs': [{
                '$type': 'chat.bsky.convo.defs#logBeginConvo',
                'convoId': 'abc',
                'rev': '123',
            }, {
                '$type': 'chat.bsky.convo.defs#logLeaveConvo',
                'convoId': 'def',
                'rev': '456',
            }, {
                '$type': 'chat.bsky.convo.defs#logDeleteMessage',
                'convoId': 'ghi',
                'message': {
                    '$type': 'chat.bsky.convo.defs#deletedMessageView',
                    'id': 'abc',
                    'rev': '000',
                    'sender': {'did': 'did:plc:user'},
                    'sentAt': NOW.isoformat(),
                },
                'rev': '789',
            }],
        }),
        requests_response({
            'cursor': 'dunn',
            'logs': [],
        }),
    ])
    def test_poll_atproto_chat_no_messages(self, mock_get, mock_create_task):
        fa = self.make_user_and_repo(cls=Web, id='fa.brid.gy',
                                     atproto_last_chat_log_cursor='kursur')
        resp = self.get('/cron/atproto-poll-chat?proto=fake')
        self.assert_equals(200, resp.status_code)

        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getLog?cursor=kursur',
            json=None, data=None, headers=ANY)
        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getLog?cursor=neckst',
            json=None, data=None, headers=ANY)
        self.assertEqual('dunn', fa.key.get().atproto_last_chat_log_cursor)
        mock_create_task.assert_not_called()

    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'get')
    def test_poll_atproto_chat_messages(self, mock_get, mock_create_task):
        msg_alice = {
            '$type': 'chat.bsky.convo.defs#messageView',
            'id': 'uvw',
            'text': 'foo bar',
            'sender': {'did': 'did:al:ice'},
            'rev': '123',
            'sentAt': '1900-01-01T00:01:01Z',
        }
        # note that order matters in these for the assert_task calls below!
        msg_alice_as1 = {
            'objectType': 'note',
            'id': 'at://did:al:ice/chat.bsky.convo.defs.messageView/uvw',
            'content': 'foo bar',
            'published': '1900-01-01T00:01:01Z',
            'author': 'did:al:ice',
            'to': ['fa.brid.gy'],
        }
        msg_bob = {
            '$type': 'chat.bsky.convo.defs#messageView',
            'id': 'xyz',
            'text': 'baz biff',
            'sender': {'did': 'did:bo:b'},
            'rev': '456',
            'sentAt': '1900-02-02T00:02:02Z',
        }
        msg_bob_as1 = {
            'objectType': 'note',
            'id': 'at://did:bo:b/chat.bsky.convo.defs.messageView/xyz',
            'content': 'baz biff',
            'published': '1900-02-02T00:02:02Z',
            'author': 'did:bo:b',
            'to': ['fa.brid.gy'],
        }
        msg_from_bot = {
            '$type': 'chat.bsky.convo.defs#messageView',
            'id': 'lmno',
            'text': 'beep boop this should not be received',
            'sender': {'did': 'did:plc:user'},
            'rev': '789',
            'sentAt': '1900-03-03T00:03:03Z',
        }
        msg_eve = {
            '$type': 'chat.bsky.convo.defs#messageView',
            'id': 'rst',
            'text': 'boff',
            'sender': {'did': 'did:ev:e'},
            'rev': '000',
            'sentAt': '1900-04-04T00:04:04Z',
        }
        msg_eve_as1 = {
            'objectType': 'note',
            'id': 'at://did:ev:e/chat.bsky.convo.defs.messageView/rst',
            'content': 'boff',
            'published': '1900-04-04T00:04:04Z',
            'author': 'did:ev:e',
            'to': ['fa.brid.gy'],
        }

        mock_get.side_effect = [
            requests_response({
                'cursor': 'neckst',
                'logs': [{
                    '$type': 'chat.bsky.convo.defs#logCreateMessage',
                    'convoId': 'abc',
                    'message': msg_alice,
                    'rev': '123',
                }, {
                    '$type': 'chat.bsky.convo.defs#logCreateMessage',
                    'convoId': 'def',
                    'message': msg_bob,
                    'rev': '456',
                }],
                'cursor': 'neckst',
            }),
            requests_response({
                'cursor': 'moar',
                'logs': [{
                    '$type': 'chat.bsky.convo.defs#logCreateMessage',
                    'convoId': 'ghi',
                    'message': msg_from_bot,
                    'rev': '123',
                }, {
                    '$type': 'chat.bsky.convo.defs#logCreateMessage',
                    'convoId': 'jkl',
                    'message': msg_eve,
                    'rev': '456',
                }],
            }),
            requests_response({
                'cursor': 'dunn',
                'logs': [],
            }),
        ]

        fa = self.make_user_and_repo(cls=Web, id='fa.brid.gy',
                                     atproto_last_chat_log_cursor='kursur')
        resp = self.get('/cron/atproto-poll-chat?proto=fake')
        self.assert_equals(200, resp.status_code)

        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getLog?cursor=kursur',
            json=None, data=None, headers=ANY)
        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getLog?cursor=neckst',
            json=None, data=None, headers=ANY)
        mock_get.assert_any_call(
            'https://chat.invalid/xrpc/chat.bsky.convo.getLog?cursor=moar',
            json=None, data=None, headers=ANY)

        self.assertEqual(3, mock_create_task.call_count)

        id = 'at://did:al:ice/chat.bsky.convo.defs.messageView/uvw'
        self.assert_task(mock_create_task, 'receive', authed_as='did:al:ice',
                         id=id, source_protocol='atproto',
                         bsky=msg_alice, our_as1=msg_alice_as1,
                         received_at='1900-01-01T00:01:01Z')

        id = 'at://did:bo:b/chat.bsky.convo.defs.messageView/xyz'
        self.assert_task(mock_create_task, 'receive', authed_as='did:bo:b',
                         id=id, source_protocol='atproto',
                         bsky=msg_bob, our_as1=msg_bob_as1,
                         received_at='1900-02-02T00:02:02Z')

        id = 'at://did:plc:user/chat.bsky.convo.defs.messageView/lmno'
        self.assertIsNone(Object.get_by_id(id))

        id = 'at://did:ev:e/chat.bsky.convo.defs.messageView/rst'
        self.assert_task(mock_create_task, 'receive', authed_as='did:ev:e',
                         id=id, source_protocol='atproto',
                         bsky=msg_eve, our_as1=msg_eve_as1,
                         received_at='1900-04-04T00:04:04Z')

        self.assertEqual('dunn', fa.key.get().atproto_last_chat_log_cursor)

    def test_hashtag_redirect(self):
        resp = self.get('/hashtag/foo', base_url='https://bsky.brid.gy')
        self.assert_equals(302, resp.status_code)
        self.assert_equals('https://bsky.app/search?q=%23foo',
                           resp.headers['Location'])

        # only on bsky subdomain
        resp = self.get('/hashtag/foo')
        self.assert_equals(404, resp.status_code)

        resp = self.get('/hashtag/foo', base_url='https://web.brid.gy')
        self.assert_equals(404, resp.status_code)

    def test_hashtag_with_newlines_error(self):
        # https://console.cloud.google.com/errors/detail/COugjNSr9oCtfg;time=PT1H;locations=global?project=bridgy-federated
        resp = self.get('/hashtag/x%0Ay', base_url='https://bsky.brid.gy')
        self.assert_equals(404, resp.status_code)

    def test_atproto_did_id(self):
        user = self.make_user_and_repo()
        resp = self.get('/.well-known/atproto-did?protocol=fake&id=fake:user')
        self.assert_equals(200, resp.status_code)
        self.assert_equals('text/plain', resp.headers['Content-Type'])
        self.assert_equals('did:plc:user', resp.get_data(as_text=True))

    def test_atproto_did_handle(self):
        user = self.make_user_and_repo()
        resp = self.get('/.well-known/atproto-did?protocol=fake&id=fake:handle:user')
        self.assert_equals(200, resp.status_code)
        self.assert_equals('text/plain', resp.headers['Content-Type'])
        self.assert_equals('did:plc:user', resp.get_data(as_text=True))

    @patch('ids.ATPROTO_HANDLE_DOMAINS', ('b.c',))
    def test_atproto_did_ap_id_lower_case_handle_as_domain(self):
        copy = Target(uri='did:plc:alice', protocol='atproto')
        user = self.make_user(id='http://a.b.c/users/AlIcE', cls=ActivityPub,
                              copies=[copy], webfinger_addr='@AlIcE@b.c')
        self.assertEqual('alice.b.c', user.handle_as_domain)

        resp = self.get('/.well-known/atproto-did?protocol=ap&id=http://b.c/users/alice')
        self.assert_equals(200, resp.status_code)
        self.assert_equals('text/plain', resp.headers['Content-Type'])
        self.assert_equals('did:plc:alice', resp.get_data(as_text=True))

    @patch('ids.ATPROTO_HANDLE_DOMAINS', ('b.c',))
    def test_atproto_did_ap_id_split_domain(self):
        copy = Target(uri='did:plc:alice', protocol='atproto')
        user = self.make_user(id='http://a.b.c/users/AlIcE', cls=ActivityPub,
                              copies=[copy], webfinger_addr='@AlIcE@b.c')
        self.assertEqual('alice.b.c', user.handle_as_domain)

        resp = self.get('/.well-known/atproto-did?protocol=ap&id=http://a.b.c/users/alice')
        self.assert_equals(200, resp.status_code)
        self.assert_equals('text/plain', resp.headers['Content-Type'])
        self.assert_equals('did:plc:alice', resp.get_data(as_text=True))

    def test_atproto_did_missing_params(self):
        resp = self.get('/.well-known/atproto-did')
        self.assert_equals(400, resp.status_code)

    def test_atproto_did_missing_protocol(self):
        resp = self.get('/.well-known/atproto-did?id=fake:user')
        self.assert_equals(400, resp.status_code)

    def test_atproto_did_bad_protocol(self):
        resp = self.get('/.well-known/atproto-did?protocol=foo&id=fake:user')
        self.assert_equals(400, resp.status_code)

    def test_atproto_did_not_found(self):
        resp = self.get('/.well-known/atproto-did?protocol=fake&id=fake:eve')
        self.assert_equals(404, resp.status_code)

    def test_site_standard_publication(self):
        user = self.make_user_and_repo(verified_domain='fake.com')
        uri = 'at://did:plc:user/site.standard.publication/123'
        user.obj.add('copies', Target(uri=uri, protocol='atproto'))
        user.obj.put()

        record = {
            '$type': 'site.standard.publication',
            'url': 'https://fake.com',
            'name': 'Ms User',
        }
        create = Write(action=Action.CREATE, collection='site.standard.publication',
                       rkey='123', record=record)
        self.storage.commit(self.repo, create)

        resp = self.get('/.well-known/site.standard.publication?protocol=fake&domain=fake.com')
        self.assert_equals(200, resp.status_code)
        self.assert_equals('application/json', resp.headers['Content-Type'])
        self.assert_equals(record, resp.json)

    def test_site_standard_publication_not_found(self):
        user = self.make_user_and_repo()
        resp = self.get('/.well-known/site.standard.publication?protocol=fake&domain=fake.com')
        self.assert_equals(404, resp.status_code)

    def test_site_standard_publication_not_bridged_to_atproto(self):
        user = self.make_user('fake:user', cls=Fake, verified_domain='fake.com')
        resp = self.get('/.well-known/site.standard.publication?protocol=fake&domain=fake.com')
        self.assert_equals(404, resp.status_code)

    def test_site_standard_publication_copy_id_has_wrong_did(self):
        user = self.make_user_and_repo(verified_domain='fake.com')
        user.obj.add('copies', Target(
            protocol='atproto', uri='at://did:plc:wrong/site.standard.publication/123'))
        user.obj.put()

        resp = self.get('/.well-known/site.standard.publication?protocol=fake&domain=fake.com')
        self.assert_equals(404, resp.status_code)

    def test_site_standard_publication_missing_params(self):
        resp = self.get('/.well-known/site.standard.publication')
        self.assert_equals(400, resp.status_code)

    def test_oauth_client_metadata(self):
        self._test_oauth_client_metadata()

    def test_oauth_client_metadata_forged_host(self):
        resp = self.get('/oauth/bluesky/client-metadata.json',
                        headers={'Host': 'evil.example'})
        self.assertEqual(301, resp.status_code)
        self.assertEqual(
            'http://fed.brid.gy/oauth/bluesky/client-metadata.json',
            resp.headers['Location'])

    def test_oauth_client_metadata_pinned_to_primary_domain(self):
        """Always uses PRIMARY_DOMAIN, even on other prod subdomains, so that
        there's a single ATProto OAuth client id and tokens work everywhere,
        eg for callers like mastodon_oauth's proxy login that don't canonicalize
        their route to PRIMARY_DOMAIN.
        """
        self.request_context.pop()
        self.request_context = app.test_request_context(
            base_url='https://bsky.brid.gy')
        self.request_context.push()

        self._test_oauth_client_metadata()

    @patch('domains.DEBUG', False)
    @patch('domains.LOCAL_SERVER', False)
    def _test_oauth_client_metadata(self, **kwargs):
        resp = self.get('/oauth/bluesky/client-metadata.json', **kwargs)
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            'application_type': 'web',
            'client_id': 'https://fed.brid.gy/oauth/bluesky/client-metadata.json',
            'client_name': 'Bridgy Fed',
            'client_uri': 'https://fed.brid.gy/',
            'dpop_bound_access_tokens': True,
            'grant_types': ['authorization_code', 'refresh_token'],
            'redirect_uris': [
                'https://fed.brid.gy/oauth/bluesky/finish',
                'https://fed.brid.gy/oauth/authorize/atproto/finish',
            ],
            'response_types': ['code'],
            'scope': atproto.OAUTH_WRITE_SCOPE,
            'token_endpoint_auth_method': 'none',
        }, resp.json)

    def test_check_supported(self):
        self.store_object(id='did:plc:bob', raw=DID_DOC)
        self.make_user('did:plc:bob', cls=ATProto)

        # sending DMs should be allowed
        dm = Object(source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:dm',
            'actor': 'fake:alice',
            'to': ['did:plc:bob'],
            'content': 'hi',
        })

        with self.assertRaises(flask_util.NoContent):
            ATProto.check_supported(dm, 'receive')

        ATProto.check_supported(dm, 'send')

    def test_hub_atproto_commit_handler(self):
        client = hub.app.test_client()

        def post(**data):
            resp = client.post('/queue/atproto-commit', data=data,
                               headers={flask_util.CLOUD_TASKS_TASK_HEADER: 'x'})
            self.assertEqual(200, resp.status_code)

        post(lost_seq='2')
        self.assertEqual({2}, firehose.lost_seqs)

        def wait_for_event():
            with firehose.new_events:
                firehose.new_events.wait()

        waiter = Thread(target=wait_for_event)
        waiter.start()
        post()
        waiter.join()
        self.assertEqual({2}, firehose.lost_seqs)

        post(lost_seq='4')
        self.assertEqual({2, 4}, firehose.lost_seqs)

    def test_hub_modern_headers(self):
        resp = hub.app.test_client().get('/liveness_check')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(flask_util.MODERN_HEADERS, {
            name: resp.headers.get(name) for name in flask_util.MODERN_HEADERS})

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_article_creates_publication(self, mock_create_task):
        user = self.make_user_and_repo(verified_domain='fake.com', obj_as1={
            'objectType': 'person',
            'id': 'fake:user',
            'url': 'https://foo.com/user',
            'displayName': 'Ms User',
            'summary': 'hi there',
        })

        obj = Object(id='fake://art/icle', source_protocol='fake', our_as1={
            'objectType': 'article',
            'id': 'fake://art/icle',
            'author': 'fake:user',
            'displayName': 'My Article',
            'content': 'article content',
        })

        with patch('atproto.next_tid', side_effect=['a', 'b', 'c']):
            self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check that a publication was created
        repo = self.storage.load_repo('did:plc:user')
        pubs = repo.get_contents()['site.standard.publication']
        self.assert_equals({'c': {
            '$type': 'site.standard.publication',
            'url': 'https://fake.com',
            'name': 'Ms User',
            'description': 'hi there',
        }}, pubs)
        self.assertEqual(['at://did:plc:user/site.standard.publication/c'],
                         user.obj.key.get().get_copies(ATProto))

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_send_article_publication_already_exists(self, mock_create_task):
        user = self.make_user_and_repo(verified_domain='fake.com', obj_as1={
            'objectType': 'person',
            'id': 'fake:user',
            'url': 'https://foo.com/user',
            'displayName': 'Ms User',
        })
        existing = 'at://did:plc:user/site.standard.publication/existing'
        user.obj.add('copies', Target(uri=existing, protocol='atproto'))
        user.obj.put()

        obj = Object(id='fake://art/icle', source_protocol='fake', our_as1={
            'objectType': 'article',
            'id': 'fake://art/icle',
            'author': 'fake:user',
            'displayName': 'My Article',
            'content': 'article content',
        })

        with patch('atproto.next_tid', side_effect=['a', 'b']):
            self.assertTrue(ATProto.send(obj, 'https://bsky.brid.gy'))

        # check that no new publication was created
        self.assertEqual([existing], user.obj.key.get().get_copies(ATProto))
        repo = self.storage.load_repo('did:plc:user')
        self.assertNotIn('site.standard.publication', repo.get_contents())
