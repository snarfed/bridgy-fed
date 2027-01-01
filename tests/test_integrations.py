"""Integration tests."""
import copy
from datetime import datetime, timedelta, timezone
from unittest import skip
from unittest.mock import ANY, patch

from arroba.datastore_storage import AtpRemoteBlob, AtpRepo, DatastoreStorage
from arroba.did import encode_did_key
from arroba import firehose
from arroba.repo import Repo
from arroba.storage import SUBSCRIBE_REPOS_NSID
import arroba.util
from dns.resolver import NXDOMAIN
import google.cloud.dns.client
from google.cloud import ndb
from google.protobuf.text_encoding import CEscape
from granary import as2, bluesky
import granary.nostr
from granary.nostr import (
    bech32_encode,
    KIND_ARTICLE,
    KIND_CONTACTS,
    KIND_DELETE,
    KIND_NOTE,
    KIND_PROFILE,
    KIND_RELAYS,
    id_and_sign,
    id_to_uri,
    uri_for,
    uri_to_id,
)
import granary.farcaster
from granary.generated.farcaster.hub_event_pb2 import (
    HUB_EVENT_TYPE_MERGE_MESSAGE,
    HubEvent,
    MergeMessageBody,
)
from granary.generated.farcaster.request_response_pb2 import (
    BulkMessageResponse,
    MessagesResponse,
    SubmitBulkMessagesResponse,
)
from granary.generated.farcaster.username_proof_pb2 import UserNameProof
from granary.tests.test_farcaster import message as fc_message, user_data_message
from granary.tests.test_bluesky import ACTOR_PROFILE_BSKY, POST_BSKY
from granary.tests.test_nostr import (
    FakeConnection,
    ID,
    NPUB,
    NPUB_URI,
    NSEC_URI,
    PRIVKEY,
    PUBKEY,
    PUBKEY_URI,
    NPUB_2,
    NPUB_3,
    NPUB_URI_2,
    NSEC_URI_2,
    PRIVKEY_2,
    PRIVKEY_3,
    PUBKEY_2,
    PUBKEY_3,
    PUBKEY_URI_2,
)
from multiformats import CID
from webutil.flask_util import NoContent
from webutil.testutil import NOW, NOW_SECONDS, requests_response
from webutil import util
from webutil.util import json_dumps, json_loads

from activitypub import ActivityPub, FEP044F_QUOTE_POST_CONTEXT, INTERACTION_POLICY
import app
from atproto import ATProto
import atproto_firehose
import common
import farcaster
from farcaster import Farcaster
import farcaster_hub
import models
from models import Cursor, DM, Follower, Object, Target
from nostr import Nostr, NostrRelay
import nostr_hub
import protocol
from web import Web

from .testutil import ATPROTO_KEY, TestCase
from .test_activitypub import ACTOR, add_key, sign
from .test_atproto_firehose import A_CID, FakeWebsocketClient, setup_firehose
from . import test_atproto
from . import test_web


DID_DOC = {
    **test_atproto.DID_DOC,
    'id': 'did:plc:alice',
    'alsoKnownAs': ['at://alice.com'],
}
PROFILE_GETRECORD = {
    'uri': 'at://did:plc:alice/app.bsky.actor.profile/self',
    'cid': 'alice+sidd',
    'value': test_atproto.ACTOR_PROFILE_BSKY,
}
BOB_WEBMENTION_REL_LINK = requests_response(
    '<html><head><link rel="webmention" href="/webmention"></html>',
    url='https://bob.com/')
BSKY_GET_CONVO_RESP = requests_response({  # getConvoForMembers
    'convo': {
        'id': 'convo123',
        'rev': '22222222fuozt',
        'members': [],
        'muted': False,
        'unreadCount': 0,
    },
})
BSKY_SEND_MESSAGE_RESP = requests_response({  # sendMessage
    'id': 'chat456',
    'rev': '22222222tef2d',
    'text': 'foo bar',
    'sender': {'did': 'did:plc:unused'},
    'sentAt': '2022-01-02T03:04:06+00:00',
})
NEW_ALICE_MOVE_TARGET_RESP = requests_response({
    '@context': 'https://www.w3.org/ns/activitystreams',
    'type': 'Person',
    'id': 'https://inst2/new-alice',
    'preferredUsername': 'alice',
    'inbox': 'https://inst2/new-alice/inbox',
    'alsoKnownAs': ['https://inst/alice'],
}, content_type=as2.CONTENT_TYPE)
IMAGE_RESP = requests_response('blob', headers={'Content-Type': 'image/jpeg'})


class IntegrationTests(TestCase):

    def setUp(self):
        super().setUp()
        self.storage = arroba.server.storage  # convenience

        def fc_submit(req):
            return SubmitBulkMessagesResponse(messages=[
                BulkMessageResponse(message=msg) for msg in req.messages
            ])

        fc_stub_patch = patch('granary.farcaster.rpc_pb2_grpc.HubServiceStub')
        self.mock_fc_stub = fc_stub_patch.start()
        self.mock_fc_stub.return_value.SubmitBulkMessages.side_effect = fc_submit
        self.addCleanup(fc_stub_patch.stop)

        farcaster_hub.fids = set()
        farcaster_hub.bridged_fids = set()
        farcaster_hub.fids_loaded_at = datetime(1900, 1, 1)
        farcaster_hub.fids_initialized.clear()
        farcaster_hub.cursor = None
        farcaster._client = None

    def make_ap_user(self, ap_id, did=None, nostr_key_bytes=None, **props):
        actor = {
            'type': 'Person',
            'id': ap_id,
            'name': 'My Name',
            'image': 'http://pic',
            'inbox': f'{ap_id}/inbox',
            'preferredUsername': did.split(':')[-1] if did else 'alice',
        }
        user = self.make_user(id=ap_id, cls=ActivityPub,
                              obj_as2=add_key(actor), **props)
        if did:
            self.make_atproto_copy(user, did)
        if 'nostr' in props.get('enabled_protocols', []):
            self.make_nostr_copy(user, key_bytes=nostr_key_bytes)

        return user

    def make_atproto_user(self, did, handle='alice.com', nostr_key_bytes=None,
                          enabled_protocols=['activitypub'], raw=None, **props):
        self.store_object(id=did, raw=raw or {
            **DID_DOC,
            'id': did,
            'alsoKnownAs': ['at://' + handle],
        })
        user = self.make_user(id=did, cls=ATProto,
                              obj_bsky=test_atproto.ACTOR_PROFILE_BSKY,
                              enabled_protocols=enabled_protocols,
                              **props)
        if 'nostr' in enabled_protocols:
            self.make_nostr_copy(user, key_bytes=nostr_key_bytes)
        return user

    def make_web_user(self, domain, did=None, enabled_protocols=['activitypub'],
                      nostr_key_bytes=None):
        ap_subdomain = (domain.removesuffix('.brid.gy')
                        if domain.endswith('.brid.gy')
                        else None)

        user = self.make_user(id=domain, cls=Web, ap_subdomain=ap_subdomain,
                              enabled_protocols=enabled_protocols, obj_as1={
                                  'objectType': 'person',
                                  'id': f'https://{domain}/',
                              })

        if did:
            self.make_atproto_copy(user, did)
        if 'nostr' in enabled_protocols:
            self.make_nostr_copy(user, key_bytes=nostr_key_bytes)

        return user

    def make_nostr_user(self, nip05='bob@nos.tr', did=None, **props):
        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({
                'name': nip05.split('@')[0].capitalize(),
                'about': 'Nostr user',
                'picture': 'http://pic',
                'nip05': nip05,
            }),
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        relays = id_and_sign({
            'kind': KIND_RELAYS,
            'pubkey': PUBKEY,
            'tags': [['r', 'reelaay']],
            'content': '',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)
        relays_key = Object(id=relays['id'], nostr=relays).put()

        props.setdefault('valid_nip05', nip05)
        user = self.make_user(id=PUBKEY_URI, cls=Nostr, obj_nostr=profile,
                              obj_id='nostr:' + profile['id'],
                              # no nostr_key_bytes because we don't own this user
                              relays=relays_key, **props)

        if 'atproto' in props.get('enabled_protocols', []):
            assert did
        if did:
            self.make_atproto_copy(user, did)

        return user

    def make_atproto_copy(self, user, did):
        user.add('enabled_protocols', 'atproto')
        user.add('copies', Target(uri=did, protocol='atproto'))
        user.put()

        Repo.create(self.storage, did, signing_key=ATPROTO_KEY)

        handle = did.split(':')[-1] + '.com'
        did_doc = copy.deepcopy({
            **DID_DOC,
            'alsoKnownAs': ['at://' + handle],
        })
        did_doc['service'][0]['serviceEndpoint'] = ATProto.DEFAULT_TARGET
        did_doc['id'] = did
        did_doc['alsoKnownAs'] = ['at://' + user.handle_as(ATProto)]

        self.store_object(id=did, raw=did_doc)
        if user.obj.as1:
            profile_id = f'at://{did}/app.bsky.actor.profile/self'
            self.store_object(id=profile_id, bsky=bluesky.from_as1(user.obj.as1))
            user.obj.add('copies', Target(uri=profile_id, protocol='atproto'))
            user.obj.put()

    def make_nostr_copy(self, user, key_bytes=None):
        priv = key_bytes or bytes.fromhex(PRIVKEY_2)
        user.keypairs = [kp for kp in user.keypairs if kp.protocol != 'nostr']
        user.keypairs.append(models.KeyPair(
            protocol='nostr', algorithm='secp256k1',
            public_key_bytes=bytes.fromhex(
                granary.nostr.pubkey_from_privkey(priv.hex())),
            private_key_bytes=priv))
        assert not user.get_copy(Nostr)
        user.add('copies', Target(uri='nostr:' + user.hex_pubkey(), protocol='nostr'))
        user.put()

        if user.obj and user.obj.as1:
            profile = Nostr.convert(user.obj, from_user=user)
            id = 'nostr:' + profile['id']
            self.store_object(id=id, nostr=profile)
            user.obj.add('copies', Target(uri=id, protocol='nostr'))
            user.obj.put()

    def make_farcaster_user(self, fid, username='bob',
                            enabled_protocols=['activitypub'], **props):
        id = granary.farcaster.uri(fid)
        profile = Object(id=id, source_protocol='farcaster', farcaster=[
            user_data_message(fid, 'USER_DATA_TYPE_DISPLAY',
                              username.capitalize()).SerializeToString(),
            user_data_message(fid, 'USER_DATA_TYPE_USERNAME',
                              username).SerializeToString(),
            user_data_message(fid, 'USER_DATA_TYPE_PFP',
                              'http://pic').SerializeToString(),
        ])
        profile.put()
        return self.make_user(id=id, cls=Farcaster, obj_key=profile.key,
                              enabled_protocols=enabled_protocols, **props)

    def make_farcaster_copy(self, user, fid):
        farcaster._client = None
        user.add('enabled_protocols', 'farcaster')
        fid_uri = granary.farcaster.uri(fid)
        user.add('copies', Target(uri=fid_uri, protocol='farcaster'))
        user.put()

        if user.obj:
            user.obj.add('copies', Target(uri=fid_uri, protocol='farcaster'))
            user.obj.put()

    @staticmethod
    def fc_merge_event(msg, id=1):
        return HubEvent(id=id, type=HUB_EVENT_TYPE_MERGE_MESSAGE,
                        timestamp=granary.farcaster.to_timestamp(NOW),
                        merge_message_body=MergeMessageBody(message=msg))

    def assert_farcaster_sent(self, expected):
        """Asserts the messages submitted to the hub, ignoring signatures."""
        actual = self.mock_fc_stub.return_value.SubmitBulkMessages.call_args[0][0]
        for msg in actual.messages:
            msg.ClearField('signature')
            msg.ClearField('signer')
            msg.ClearField('signature_scheme')
        self.assertEqual(list(expected), list(actual.messages))

    def firehose(self, limit=1, **event):
        setup_firehose()
        FakeWebsocketClient.setup_receive(atproto_firehose.Event(**event))
        atproto_firehose.load_dids()
        atproto_firehose.subscribe()
        if limit:
            atproto_firehose.handle(limit=limit)
        assert atproto_firehose.events.empty()

    @patch.object(util.session, 'post')
    def test_atproto_post_to_activitypub(self, mock_post):
        """ATProto post, from firehose to ActivityPub.

        ATProto original post at://did:plc:alice/app.bsky.feed.post/123
        ActivityPub follower http://inst/bob
        """
        self.store_object(id='did:plc:alice', raw=DID_DOC)
        alice = self.make_user(
            id='did:plc:alice',
            cls=ATProto,
            enabled_protocols=['activitypub'],
            obj_bsky=test_atproto.ACTOR_PROFILE_BSKY,
            # make sure we handle our_as1 with profile id ok
            obj_as1={
                **test_atproto.ACTOR_AS,
                'id': 'at://did:plc:alice/app.bsky.actor.profile/self',
            })

        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'I hereby post',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.feed.post/123', record=post)

        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, data={
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
                'url': ['http://localhost/r/https://bsky.app/profile/did:plc:alice/post/123', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/app.bsky.feed.post/123',
                }],
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'content': '<p>I hereby post</p>',
                'contentMap': {'en': '<p>I hereby post</p>'},
                'published': '2022-01-02T03:04:05.000Z',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2FwcC5ic2t5LmZlZWQucG9zdC8xMjM=',
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        })

    @patch.object(util.session, 'post')
    def test_atproto_post_link_preview_to_activitypub(self, mock_post):
        """ATProto post with external embed, from firehose to ActivityPub.

        https://github.com/snarfed/bridgy-fed/issues/2286

        ATProto original post at://did:plc:alice/app.bsky.feed.post/123
        ActivityPub follower http://inst/bob
        """
        self.store_object(id='did:plc:alice', raw=DID_DOC)
        alice = self.make_user(id='did:plc:alice', cls=ATProto,
                               enabled_protocols=['activitypub'],
                               obj_bsky=test_atproto.ACTOR_PROFILE_BSKY)

        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'check this out',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'https://example.com/article',
                    'title': 'An Article',
                    'description': 'All about it',
                    'thumb': {
                        '$type': 'blob',
                        'ref': test_atproto.BLOB_CID,
                        'mimeType': 'image/jpeg',
                        'size': 13,
                    },
                },
            },
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.feed.post/123', record=post)

        thumb = {
            'type': 'Image',
            'url': f'https://some.pds/xrpc/com.atproto.sync.getBlob?did=did:plc:alice&cid={test_atproto.BLOB_CID.encode("base32")}',
        }
        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, data={
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
                'url': ['http://localhost/r/https://bsky.app/profile/did:plc:alice/post/123', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/app.bsky.feed.post/123',
                }],
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'content': '<p>check this out<br><br><a href="https://example.com/article">An Article</a></p>',
                'contentMap': {'en': '<p>check this out<br><br><a href="https://example.com/article">An Article</a></p>'},
                'published': '2022-01-02T03:04:05.000Z',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2FwcC5ic2t5LmZlZWQucG9zdC8xMjM=',
                'attachment': [{
                    'type': 'Link',
                    'href': 'https://example.com/article',
                    'name': 'An Article',
                    'preview': {
                        'type': 'Article',
                        'name': 'An Article',
                        'summary': 'All about it',
                        'image': thumb,
                    },
                }],
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        })

    @patch.object(util.session, 'post')
    def test_atproto_event_to_activitypub(self, mock_post):
        """ATProto event, from firehose to ActivityPub.

        ATProto original event at://did:plc:alice/community.lexicon.calendar.event/123
        ActivityPub follower http://inst/bob
        """
        self.store_object(id='did:plc:alice', raw=DID_DOC)
        alice = self.make_user(id='did:plc:alice', cls=ATProto,
                               enabled_protocols=['activitypub'],
                               obj_bsky=test_atproto.ACTOR_PROFILE_BSKY)

        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        event = {
            '$type': 'community.lexicon.calendar.event',
            'name': 'My party',
            'description': 'Come on down',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'startsAt': '2022-02-03T18:00:00.000Z',
            'endsAt': '2022-02-03T20:00:00.000Z',
            'uris': [{'uri': 'http://my/party'}],
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='community.lexicon.calendar.event/123', record=event)

        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, data={
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/community.lexicon.calendar.event/123#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Event',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/community.lexicon.calendar.event/123',
                'url': ['http://localhost/r/http://my/party', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/community.lexicon.calendar.event/123',
                }],
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2NvbW11bml0eS5sZXhpY29uLmNhbGVuZGFyLmV2ZW50LzEyMw==',
                'name': 'My party',
                'content': '<p>Come on down</p>',
                'contentMap': {'en': '<p>Come on down</p>'},
                'published': '2022-01-02T03:04:05.000Z',
                'startTime': '2022-02-03T18:00:00.000Z',
                'endTime': '2022-02-03T20:00:00.000Z',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        })

    @patch.object(util.session, 'post')
    def test_atproto_standard_site_document_to_activitypub(self, mock_post):
        """ATProto site.standard.document, from firehose to ActivityPub Article.

        ATProto original doc at://did:plc:alice/site.standard.document/123
        ActivityPub follower http://inst/bob
        """
        self.store_object(id='did:plc:alice', raw=DID_DOC)
        alice = self.make_user(id='did:plc:alice', cls=ATProto,
                               enabled_protocols=['activitypub'],
                               obj_bsky=test_atproto.ACTOR_PROFILE_BSKY)

        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        doc = {
            '$type': 'site.standard.document',
            'site': 'https://alice.com',
            'path': '/my-article',
            'title': 'My Great Article',
            'description': 'All about it',
            'textContent': 'Lots of words',
            'publishedAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='site.standard.document/123', record=doc)

        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, data={
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/site.standard.document/123#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Article',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/site.standard.document/123',
                'url': ['http://localhost/r/https://alice.com/my-article', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/site.standard.document/123',
                }],
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL3NpdGUuc3RhbmRhcmQuZG9jdW1lbnQvMTIz',
                'name': 'My Great Article',
                'summary': 'All about it',
                'content': '<p>Lots of words</p>',
                'contentMap': {'en': '<p>Lots of words</p>'},
                'published': '2022-01-02T03:04:05.000Z',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
                'interactionPolicy': INTERACTION_POLICY,
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        })

    # the quoted post isn't bridged; its fetch should fail and we deliver to
    # alice's followers
    @patch.object(util.session, 'post')
    def test_atproto_quote_post_to_activitypub(self, mock_post):
        """ATProto quote post, from firehose to ActivityPub.

        The inline RE: ... quote link should only appear once, even though
        postprocess_as2 renders the wrapped object twice.
        https://github.com/snarfed/bridgy-fed/issues/2521
        """
        alice = self.make_atproto_user('did:plc:alice')
        eve = self.make_atproto_user('did:plc:eve')
        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        # the quoted post, stored so we don't try to fetch it over the network
        self.store_object(id='at://did:plc:eve/app.bsky.feed.post/456',
                          source_protocol='atproto', bsky={
            '$type': 'app.bsky.feed.post',
            'text': 'quoted',
            'createdAt': '2022-01-02T03:04:05.000Z',
        })

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'Ok',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {
                    'cid': 'bafyreiam6fisrctmj7uv6is5wkk4fqw6bxzlooepaapxntuv45j3mu34p4',
                    'uri': 'at://did:plc:eve/app.bsky.feed.post/456',
                },
            },
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.feed.post/123', record=post)

        re_link = '<span class="quote-inline"><br><br>RE: <a href="https://bsky.app/profile/did:plc:eve/post/456">https://bsky.app/profile/did:plc:eve/post/456</a></span>'
        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, ignore=['@context', 'to'], data={
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
                'url': ['http://localhost/r/https://bsky.app/profile/did:plc:alice/post/123', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/app.bsky.feed.post/123',
                }],
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'content': f'<p>Ok{re_link}</p>',
                'contentMap': {'en': f'<p>Ok{re_link}</p>'},
                'published': '2022-01-02T03:04:05.000Z',
                'quoteUrl': 'https://bsky.brid.gy/convert/ap/at://did:plc:eve/app.bsky.feed.post/456',
                'quote': 'https://bsky.brid.gy/convert/ap/at://did:plc:eve/app.bsky.feed.post/456',
                'quoteAuthorization': 'https://bsky.brid.gy/ap/did:plc:eve/stamp/quote/aHR0cHM6Ly9ic2t5LmJyaWQuZ3kvY29udmVydC9hcC9hdDovL2RpZDpwbGM6ZXZlL2FwcC5ic2t5LmZlZWQucG9zdC80NTY=/aHR0cHM6Ly9ic2t5LmJyaWQuZ3kvY29udmVydC9hcC9hdDovL2RpZDpwbGM6YWxpY2UvYXBwLmJza3kuZmVlZC5wb3N0LzEyMw==',
                '_misskey_quote': 'https://bsky.brid.gy/convert/ap/at://did:plc:eve/app.bsky.feed.post/456',
                'tag': [{
                    'type': 'Link',
                    'mediaType': as2.CONTENT_TYPE_LD_PROFILE,
                    'href': 'https://bsky.brid.gy/convert/ap/at://did:plc:eve/app.bsky.feed.post/456',
                    'name': 'RE: https://bsky.app/profile/did:plc:eve/post/456',
                }],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2FwcC5ic2t5LmZlZWQucG9zdC8xMjM=',
            },
        })

    @patch.object(util.session, 'post', return_value=requests_response(''))
    def test_atproto_quote_of_activitypub_post_quote_request_and_accept(
            self, mock_post):
        """ATProto quote of a native fediverse post, FEP-044f request and approval.

        ATProto user alice (did:plc:alice)
        ActivityPub user https://inst/eve , bridged to did:plc:eve
        ActivityPub follower http://inst/bob
        """
        alice = self.make_atproto_user('did:plc:alice')
        eve = self.make_ap_user('https://inst/eve', did='did:plc:eve')
        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        self.store_object(
            id='https://inst/post', source_protocol='activitypub',
            copies=[Target(uri='at://did:plc:eve/app.bsky.feed.post/456',
                           protocol='atproto')],
            as2={
                'type': 'Note',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/eve',
                'content': 'quoted',
            })

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'Ok',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {
                    'cid': 'bafyreiam6fisrctmj7uv6is5wkk4fqw6bxzlooepaapxntuv45j3mu34p4',
                    'uri': 'at://did:plc:eve/app.bsky.feed.post/456',
                },
            },
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.feed.post/123', record=post)

        quote_id = 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123'
        content = '<p>Ok<span class="quote-inline"><br><br>RE: <a href="https://bsky.app/profile/did:plc:eve/post/456">https://bsky.app/profile/did:plc:eve/post/456</a></span></p>'
        note = {
            'type': 'Note',
            'id': quote_id,
            'url': ['http://localhost/r/https://bsky.app/profile/did:plc:alice/post/123', {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'at://did:plc:alice/app.bsky.feed.post/123',
            }],
            'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
            'content': content,
            'contentMap': {'en': content},
            'published': '2022-01-02T03:04:05.000Z',
            'quote': 'https://inst/post',
            'quoteUrl': 'https://inst/post',
            '_misskey_quote': 'https://inst/post',
            'tag': [{
                'type': 'Link',
                'mediaType': as2.CONTENT_TYPE_LD_PROFILE,
                'href': 'https://inst/post',
                'name': 'RE: https://bsky.app/profile/did:plc:eve/post/456',
            }],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2FwcC5ic2t5LmZlZWQucG9zdC8xMjM=',
        }

        self.assertEqual(
            ['https://inst/eve/inbox', 'http://inst/bob/inbox', 'https://inst/eve/inbox'],
            [call.args[0] for call in mock_post.call_args_list])
        quote_request, create, _ = [json_loads(call.kwargs['data'])
                                    for call in mock_post.call_args_list]
        self.assert_equals({
            'type': 'QuoteRequest',
            'id': f'{quote_id}#quote-request',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'object': 'https://inst/post',
            'instrument': note,
        }, quote_request, ignore=['to'])
        self.assert_equals({
            'type': 'Create',
            'id': f'{quote_id}#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': note,
        }, create, ignore=['to'])

        # eve's instance accepts
        mock_post.reset_mock()
        body = json_dumps({
            'type': 'Accept',
            'id': 'https://inst/accept',
            'actor': 'https://inst/eve',
            'object': quote_request,
            'result': 'https://inst/stamp',
        })
        headers = sign('/ap/atproto/did:plc:alice/inbox', body,
                       key_id='https://inst/eve')
        resp = self.client.post('/ap/atproto/did:plc:alice/inbox', data=body,
                                headers=headers)
        self.assertEqual(202, resp.status_code)

        quote = Object.get_by_id('at://did:plc:alice/app.bsky.feed.post/123')
        self.assertEqual({
            '@context': [FEP044F_QUOTE_POST_CONTEXT],
            'quoteAuthorization': 'https://inst/stamp',
        }, quote.extra_as1)

        self.assert_ap_deliveries(
            mock_post, ['http://inst/bob/inbox', 'https://inst/eve/inbox'],
            from_user=alice, ignore=['to'], data={
                'type': 'Update',
                'id': f'{quote_id}#bridgy-fed-update-2022-01-02T03:04:05+00:00',
                'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
                'object': {
                    **note,
                    'quoteAuthorization': 'https://inst/stamp',
                    'updated': '2022-01-02T03:04:05+00:00',
                },
            })

    @patch.object(util.session, 'post')
    def test_atproto_profile_update_to_activitypub(self, mock_post):
        """ATProto profile update, from firehose to ActivityPub.

        ATProto user did:plc:alice
        ActivityPub follower http://inst/bob
        """
        alice = self.make_atproto_user('did:plc:alice')

        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        link = {
            '$type': 'app.bsky.actor.link',
            'url': 'https://alice.blog/',
            'title': 'My blog',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=122,
                      path='app.bsky.actor.link/123', record=link)

        new_profile = {
            **ACTOR_PROFILE_BSKY,
            'displayName': 'Ms New Alice',
            'links': [{
                'uri': 'at://did:plc:alice/app.bsky.actor.link/123',
                'cid': arroba.util.dag_cbor_cid(link).encode('base32'),
            }],
        }
        self.firehose(repo='did:plc:alice', action='update', seq=123,
                      path='app.bsky.actor.profile/self', record=new_profile)

        expected_actor = ActivityPub.convert(
            Object(id='at://did:plc:alice/app.bsky.actor.profile/self',
                   bsky=new_profile, source_protocol='atproto'),
            from_user=alice)

        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, data={
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Update',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.actor.profile/self#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'object': {
                **expected_actor,
                'updated': '2022-01-02T03:04:05+00:00',
                'url': [
                    'http://localhost/r/https://bsky.app/profile/alice.com',
                    'http://localhost/r/https://alice.blog/',
                    {'type': 'Link', 'rel': 'canonical', 'href': 'did:plc:alice'},
                ],
                'attachment': [{
                    'type': 'PropertyValue',
                    'name': 'Web site',
                    'value': '<a rel="me" href="https://bsky.app/profile/alice.com"><span class="invisible">https://</span>bsky.app/profile/alice.com</a>',
                }, {
                    'type': 'PropertyValue',
                    'name': 'My blog',
                    'value': '<a rel="me" href="https://alice.blog"><span class="invisible">https://</span>alice.blog</a>',
                }, {
                    'type': 'Image',
                    'url': 'https://some.pds/xrpc/com.atproto.sync.getBlob?did=did:plc:alice&cid=bafyjrot',
                }, {
                    'type': 'Image',
                    'url': 'https://some.pds/xrpc/com.atproto.sync.getBlob?did=did:plc:alice&cid=bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq',
                }],
            },
        }, ignore=('publicKey', 'to'))

    @patch.object(util.session, 'post')
    def test_atproto_profile_update_twice_to_activitypub(self, mock_post):
        """ATProto profile updated twice, from firehose to ActivityPub.

        ATProto user did:plc:alice
        ActivityPub follower http://inst/bob

        https://github.com/snarfed/bridgy-fed/issues/2686
        """
        alice = self.make_atproto_user('did:plc:alice')

        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        for seq, name in (123, 'Ms New Alice'), (124, 'Ms Newer Alice'):
            with self.subTest(name=name):
                mock_post.reset_mock()

                new_profile = {
                    **ACTOR_PROFILE_BSKY,
                    'displayName': name,
                }
                self.firehose(repo='did:plc:alice', action='update', seq=seq,
                              path='app.bsky.actor.profile/self',
                              record=new_profile)

                expected_actor = ActivityPub.convert(
                    Object(id='at://did:plc:alice/app.bsky.actor.profile/self',
                           bsky=new_profile, source_protocol='atproto'),
                    from_user=alice)

                self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                          from_user=alice, data={
                    '@context': 'https://www.w3.org/ns/activitystreams',
                    'type': 'Update',
                    'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.actor.profile/self#bridgy-fed-update-2022-01-02T03:04:05+00:00',
                    'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
                    'object': {
                        **expected_actor,
                        'name': name,
                        'updated': '2022-01-02T03:04:05+00:00',
                        'url': ['http://localhost/r/https://bsky.app/profile/alice.com', {
                            'type': 'Link',
                            'rel': 'canonical',
                            'href': 'did:plc:alice',
                        }],
                    },
                }, ignore=('attachment', 'publicKey', 'to'))

    @patch.object(util.session, 'post')
    def test_atproto_reply_to_activitypub(self, mock_post):
        """ATProto reply, from firehose to ActivityPub.

        ActivityPub original post http://inst/post by bob
        ATProto reply 123 by alice.com (did:plc:alice)

        https://github.com/snarfed/bridgy-fed/issues/720
        """
        alice = self.make_atproto_user('did:plc:alice')
        bob = self.make_ap_user('http://inst/bob', 'did:plc:bob')

        self.store_object(
            id='http://inst/post', source_protocol='activitypub',
            our_as1={'objectType': 'note', 'author': 'http://inst/bob',},
            copies=[Target(uri='at://did:plc:bob/app.bsky.feed.post/123',
                           protocol='atproto')])

        reply = {
            '$type': 'app.bsky.feed.post',
            'text': 'I hereby reply',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {
                'root': {
                    'cid': A_CID.encode(),
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                },
                'parent': {
                    'cid': A_CID.encode(),
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                },
            },
        }
        self.firehose(repo='did:plc:alice', action='create', seq=456,
                      path='app.bsky.feed.post/456', record=reply)

        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, data={
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/456#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/456',
                'url': ['http://localhost/r/https://bsky.app/profile/did:plc:alice/post/456', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/app.bsky.feed.post/456',
                }],
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'content': '<p>I hereby reply</p>',
                'contentMap': {'en': '<p>I hereby reply</p>'},
                'published': '2022-01-02T03:04:05.000Z',
                'inReplyTo': 'http://inst/post',
                'tag': [{'type': 'Mention', 'href': 'http://inst/bob'}],
                'cc': ['http://inst/bob'],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2FwcC5ic2t5LmZlZWQucG9zdC80NTY=',
            },
            'cc': ['http://inst/bob'],
        }, ignore=['@context', 'to'])

    @patch.object(util.session, 'post')
    def test_atproto_spark_reply_to_activitypub(self, mock_post):
        """ATProto Spark reply, from firehose to ActivityPub.

        ActivityPub original post http://inst/post by bob, bridged to Spark
        ATProto Spark reply 456 by alice.com (did:plc:alice)
        """
        alice = self.make_atproto_user('did:plc:alice')
        bob = self.make_ap_user('http://inst/bob', 'did:plc:bob')

        self.store_object(
            id='http://inst/post', source_protocol='activitypub',
            our_as1={'objectType': 'note', 'author': 'http://inst/bob',},
            copies=[Target(uri='at://did:plc:bob/so.sprk.feed.post/123',
                           protocol='atproto')])

        ref = {
            'cid': A_CID.encode(),
            'uri': 'at://did:plc:bob/so.sprk.feed.post/123',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=456,
                      path='so.sprk.feed.reply/456', record={
            '$type': 'so.sprk.feed.reply',
            'text': 'I hereby reply',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {'root': ref, 'parent': ref},
        })

        self.assert_ap_deliveries(mock_post, ['http://inst/bob/inbox'],
                                  from_user=alice, data={
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/so.sprk.feed.reply/456#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/so.sprk.feed.reply/456',
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'content': '<p>I hereby reply</p>',
                'contentMap': {'en': '<p>I hereby reply</p>'},
                'published': '2022-01-02T03:04:05.000Z',
                'inReplyTo': 'http://inst/post',
                'tag': [{'type': 'Mention', 'href': 'http://inst/bob'}],
                'cc': ['http://inst/bob'],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL3NvLnNwcmsuZmVlZC5yZXBseS80NTY=',
                'url': {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/so.sprk.feed.reply/456',
                },
            },
            'cc': ['http://inst/bob'],
        }, ignore=['@context', 'to'])

    @patch.object(util.session, 'post', return_value=BSKY_SEND_MESSAGE_RESP)
    @patch.object(util.session, 'get', return_value=BSKY_GET_CONVO_RESP)
    def test_atproto_not_bridged_reply_to_activitypub(self, mock_get, mock_post):
        """ATProto reply from a non-bridged user, from firehose to ActivityPub.

        Should be enqueued, shouldn't be delivered, should send a DM notif to
        the non-bridged user, should enqueue a notif task (which is run inline).

        ActivityPub original post http://inst/post by bob
        ATProto reply 123 by alice.com (did:plc:alice)
        """
        alice = self.make_atproto_user('did:plc:alice', enabled_protocols=[])
        bob = self.make_ap_user('http://inst/bob', 'did:plc:bob')
        self.make_web_user('ap.brid.gy', did='did:plc:ap')
        self.make_web_user('bsky.brid.gy')

        self.store_object(
            id='http://inst/post', source_protocol='activitypub',
            our_as1={'objectType': 'note', 'author': 'http://inst/bob'},
            copies=[Target(uri='at://did:plc:bob/app.bsky.feed.post/123',
                           protocol='atproto')]
        )

        reply = {
            '$type': 'app.bsky.feed.post',
            'text': 'I hereby reply',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {
                'root': {
                    'cid': A_CID.encode(),
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                },
                'parent': {
                    'cid': A_CID.encode(),
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                },
            },
        }
        self.firehose(limit=1, repo='did:plc:alice', action='create', seq=456,
                      path='app.bsky.feed.post/456', record=reply)

        self.assertEqual(2, len(mock_post.call_args_list))

        # DM notif to bob of reply
        args, kwargs = mock_post.call_args_list[0]
        self.assertEqual(('http://inst/bob/inbox',), args)
        content = json_loads(kwargs['data'])['object']['content']
        self.assertTrue(content.startswith("""\
<p>Hi! Here are your recent interactions from people who aren't bridged into the fediverse. Each <em>respond</em> link shows the full post and lets you reply, like, repost, or block it.
<ul>
<li><a class="h-card u-author mention" rel="me" href="https://bsky.app/profile/alice.com" title="Alice &middot; alice.com"><span style="unicode-bidi: isolate">Alice</span> &middot; alice.com</a>: <a href="https://bsky.app/profile/did:plc:alice/post/456">I hereby reply</a>"""), content)

        # "you replied to a bridged user" DM to alice
        args, kwargs = mock_post.call_args_list[1]
        self.assertEqual(('https://chat.invalid/xrpc/chat.bsky.convo.sendMessage',), args)
        text = kwargs['json']['message']['text']
        self.assertTrue(text.startswith("""Hi! You recently replied to My Name · @bob@inst, who's bridged here from the fediverse."""), text)

    @patch.object(util.session, 'post', return_value=requests_response(''))
    @patch.object(util.session, 'get', return_value=BOB_WEBMENTION_REL_LINK)
    def test_atproto_follow_of_web(self, mock_get, mock_post):
        """ATProto follow to Web.

        ATProto user alice.com (did:plc:alice)
        ATProto follow at://did:plc:alice/app.bsky.graph.follow/123
        Web user bob.com
        """
        # setup
        alice = self.make_atproto_user('did:plc:alice', enabled_protocols=['web'])

        Repo.create(self.storage, 'did:plc:bob', signing_key=ATPROTO_KEY)
        bob = self.make_user(id='bob.com', cls=Web, obj_as1={'x': 'y'},
                             copies=[Target(uri='did:plc:bob', protocol='atproto')],
                             enabled_protocols=['atproto'])

        follow = {
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:bob',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.graph.follow/123', record=follow)

        self.assert_req(mock_get, 'https://bob.com/')
        self.assert_req(mock_post, 'https://bob.com/webmention', data={
            'source': 'https://bsky.brid.gy/convert/web/at://did:plc:alice/app.bsky.graph.follow/123',
            'target': 'https://bob.com/',
        }, allow_redirects=False, headers={'Accept': '*/*'})

    @patch.object(util.session, 'post', return_value=requests_response(''))
    @patch.object(util.session, 'get', side_effect=[
        BOB_WEBMENTION_REL_LINK,
    ])
    def test_atproto_quote_to_web(self, mock_get, mock_post):
        """ATProto quote post to Web.

        ATProto user alice.com (did:plc:alice)
        ATProto quote at://did:plc:alice/app.bsky.feed.post/456
        Web user bob.com's post https://bob.com/post
        """
        alice = self.make_atproto_user('did:plc:alice')

        Repo.create(self.storage, 'did:plc:bob', signing_key=ATPROTO_KEY)
        bob = self.make_user(id='bob.com', cls=Web,
                             copies=[Target(uri='did:plc:bob', protocol='atproto')],
                             enabled_protocols=['atproto'])

        # bob's original post
        self.store_object(id='https://bob.com/post', source_protocol='web',
                          our_as1={
                              'objectType': 'note',
                              'author': 'https://bob.com/',
                              'content': 'Original post content',
                          },
                          copies=[
            Target(uri='at://did:plc:bob/app.bsky.feed.post/123', protocol='atproto'),
        ])

        quote = {
            '$type': 'app.bsky.feed.post',
            'text': 'I quote this post',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                    'cid': A_CID.encode(),
                },
            },
        }
        self.firehose(repo='did:plc:alice', action='create', seq=456,
                      path='app.bsky.feed.post/456', record=quote)

        self.assert_req(mock_get, 'https://bob.com/post')
        self.assert_req(mock_post, 'https://bob.com/webmention', data={
            'source': 'https://bsky.brid.gy/convert/web/at://did:plc:alice/app.bsky.feed.post/456%23bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'target': 'https://bob.com/post',
        }, allow_redirects=False, headers={'Accept': '*/*'})

    @patch.object(util.session, 'post', return_value=requests_response(''))
    @patch.object(util.session, 'get', return_value=BOB_WEBMENTION_REL_LINK)
    def test_atproto_rsvp_to_web(self, mock_get, mock_post):
        """ATProto RSVP to Web.

        ATProto user alice.com (did:plc:alice)
        ATProto RSVP at://did:plc:alice/community.lexicon.calendar.rsvp/456
        Web user bob.com's event https://bob.com/event
        """
        self.make_atproto_user('did:plc:alice')

        Repo.create(self.storage, 'did:plc:bob', signing_key=ATPROTO_KEY)
        self.make_user(id='bob.com', cls=Web,
                       copies=[Target(uri='did:plc:bob', protocol='atproto')],
                       enabled_protocols=['atproto'])

        self.store_object(id='https://bob.com/event', source_protocol='web',
                          our_as1={
                              'objectType': 'event',
                              'author': 'https://bob.com/',
                              'displayName': 'My party',
                          },
                          copies=[
            Target(uri='at://did:plc:bob/community.lexicon.calendar.event/123',
                   protocol='atproto'),
        ])

        rsvp = {
            '$type': 'community.lexicon.calendar.rsvp',
            'subject': {
                'uri': 'at://did:plc:bob/community.lexicon.calendar.event/123',
                'cid': A_CID.encode(),
            },
            'status': 'community.lexicon.calendar.rsvp#going',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=456,
                      path='community.lexicon.calendar.rsvp/456', record=rsvp)

        self.assert_req(mock_get, 'https://bob.com/event')
        self.assert_req(mock_post, 'https://bob.com/webmention', data={
            'source': 'https://bsky.brid.gy/convert/web/at://did:plc:alice/community.lexicon.calendar.rsvp/456',
            'target': 'https://bob.com/event',
        }, allow_redirects=False, headers={'Accept': '*/*'})

    @patch('dns.resolver.resolve', side_effect=NXDOMAIN())
    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(util.session, 'post', side_effect=[
           requests_response('OK'),  # create DID
    ])
    @patch.object(util.session, 'get', side_effect = [
        # webmention source page, follow HTML
        requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://bob.com/follow"></a>
<a class="u-follow-of" href="https://bsky.app/profile/alice.com"></a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
        # https://bob.com/ , for authorship
        requests_response("""\
<html>
<body class="h-card">
<a class="p-name u-url" rel="me" href="https://bob.com/">Bob</a>
</body>
</html>
"""),
        # alice.com handle resolution, HTTPS method
        requests_response('did:plc:alice', content_type='text/plain'),
        # alice DID
        requests_response(DID_DOC),
        # alice profile
        requests_response(PROFILE_GETRECORD),
    ])
    def test_web_follow_of_atproto(self, mock_get, mock_post, _, __):
        """Incoming webmention for a web follow of an ATProto bsky.app profile URL.

        Web user bob.com (did:plc:bob)
        ATProto user alice.com (did:plc:alice)
        Follow is HTML with mf2 u-follow-of of https://bsky.app/profile/alice.com
        """
        bob = self.make_web_user('bob.com', enabled_protocols=['atproto'],
                                 did='did:plc:bob')

        # send webmention
        resp = self.post('/webmention', data={
            'source': 'https://bob.com/follow',
            'target': 'http://localhost',
        })
        self.assertEqual(202, resp.status_code)

        # check results
        bob = bob.key.get()
        self.assertTrue(bob.is_enabled(ATProto))
        bob_did = bob.get_copy(ATProto)
        assert bob_did

        self.assertEqual({
            'type': ['h-entry'],
            'properties': {
                'url': ['https://bob.com/follow'],
                'follow-of': ['https://bsky.app/profile/alice.com'],
                'name': [''],
                'author': [{
                    'type': ['h-card'],
                    'properties': {
                        'name': ['Bob'],
                        'url': ['https://bob.com/'],
                    },
                }],
            },
        }, Object.get_by_id('https://bob.com/follow').mf2)

        repo = self.storage.load_repo('did:plc:bob')
        self.assertEqual([{
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:alice',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }], list(repo.get_contents()['app.bsky.graph.follow'].values()))

    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(util.session, 'get', return_value=requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://bob.com/rsvp"></a>
<data class="p-rsvp" value="yes">I'm going!</data>
<a class="u-author h-card" href="https://bob.com/">Bob</a>
<a class="u-in-reply-to" href="https://bsky.brid.gy/convert/web/at://did:plc:alice/community.lexicon.calendar.event/123"></a>
<a href="http://localhost/"></a>
</body>
</html>
""", url='https://bob.com/rsvp'))
    def test_web_rsvp_to_atproto(self, mock_get, _):
        """Web RSVP to an ATProto event.

        Web user bob.com (did:plc:bob)
        ATProto user alice.com (did:plc:alice)
        ATProto event at://did:plc:alice/community.lexicon.calendar.event/123
        """
        self.make_atproto_user('did:plc:alice')
        self.make_web_user('bob.com', enabled_protocols=['atproto'],
                           did='did:plc:bob')

        event = {
            '$type': 'community.lexicon.calendar.event',
            'name': 'My party',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'startsAt': '2022-02-03T18:00:00.000Z',
        }
        self.store_object(id='at://did:plc:alice/community.lexicon.calendar.event/123',
                          bsky=event)

        resp = self.post('/queue/webmention', data={
            'source': 'https://bob.com/rsvp',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, resp.status_code)

        repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({tid: {
            '$type': 'community.lexicon.calendar.rsvp',
            'subject': {
                'uri': 'at://did:plc:alice/community.lexicon.calendar.event/123',
                'cid': arroba.util.dag_cbor_cid(event).encode('base32'),
            },
            'status': 'community.lexicon.calendar.rsvp#going',
        }}, repo.get_contents()['community.lexicon.calendar.rsvp'])

    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(util.session, 'get', side_effect=[
        # getRecord of original post
        requests_response({
            'uri': 'at://did:plc:alice/app.bsky.feed.post/123',
            'cid': 'sydd',
            'value': POST_BSKY,
        }),
    ])
    def test_activitypub_like_of_atproto(self, mock_get, _):
        """AP inbox delivery of a Like of an ATProto bsky.app profile URL.

        ActivityPub user @bob@inst , https://inst/bob
        ATProto user alice.com (did:plc:alice)
        Like is https://inst/like
        """
        self.make_atproto_user('did:plc:alice')
        self.make_ap_user('https://inst/bob', 'did:plc:bob')

        # existing Object with original post, *without* cid. we should generate.
        Object(id='at://did:plc:alice/app.bsky.feed.post/123', bsky=POST_BSKY).put()

        # inbox delivery
        like = {
            'type': 'Like',
            'id': 'http://inst/like',
            'actor': 'https://inst/bob',
            'object': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
        }
        body = json_dumps(like)
        headers = sign('/ap/atproto/did:plc:alice/inbox', body,
                       key_id='https://inst/bob')
        resp = self.client.post('/ap/atproto/did:plc:alice/inbox', data=body,
                                headers=headers)
        self.assertEqual(202, resp.status_code)

        # check results
        self.assertEqual(like, Object.get_by_id('http://inst/like').as2)

        repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({tid: {
            '$type': 'app.bsky.feed.like',
            'subject': {
                'uri': 'at://did:plc:alice/app.bsky.feed.post/123',
                'cid': arroba.util.dag_cbor_cid(POST_BSKY).encode('base32'),
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }}, repo.get_contents()['app.bsky.feed.like'])

    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(util.session, 'post', return_value=BSKY_SEND_MESSAGE_RESP)
    @patch.object(util.session, 'get', return_value=BSKY_GET_CONVO_RESP)
    def test_activitypub_not_bridged_reply_to_atproto(self, mock_get, mock_post,
                                                      mock_create_task):
        """AP inbox delivery of a reply from an unbridged user to an ATProto post.

        ActivityPub user @bob@inst , https://inst/bob
        ATProto user alice.com (did:plc:alice)
        Reply is https://inst/reply
        """
        self.make_atproto_user('did:plc:alice')
        self.make_ap_user('https://inst/bob')
        self.make_web_user('ap.brid.gy', did='did:plc:ap')
        self.make_web_user('bsky.brid.gy')

        # existing Object with original post, with cid
        Object(id='at://did:plc:alice/app.bsky.feed.post/123', bsky={
            **POST_BSKY,
            'cid': 'bafyfoo',
        }).put()

        # inbox delivery
        reply = {
            'type': 'Note',
            'id': 'http://inst/reply',
            'attributedTo': 'https://inst/bob',
            'inReplyTo': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
            'content': 'I hereby reply',
        }
        body = json_dumps(reply)
        headers = sign('/ap/atproto/did:plc:alice/inbox', body,
                       key_id='https://inst/bob')
        resp = self.client.post('/ap/atproto/did:plc:alice/inbox', data=body,
                                headers=headers)
        self.assertEqual(204, resp.status_code)

        # check that we didn't create a repo for bob
        repos = self.storage.load_repos()
        self.assertEqual(1, len(repos))
        self.assertEqual('did:plc:ap', repos[0].did)

        self.assertEqual(2, mock_post.call_count)
        self.assertEqual(('https://chat.invalid/xrpc/chat.bsky.convo.sendMessage',),
                         mock_post.call_args_list[0][0])

        # unbridged reply notif
        message = mock_post.call_args_list[0][1]['json']['message']
        respond_uri = message['facets'][2]['features'][0].pop('uri')
        expected_prefix = 'https://fed.brid.gy/bsky/alice.com/respond?obj_id=http://inst/reply&token='
        self.assertTrue(respond_uri.startswith(expected_prefix), respond_uri)
        self.assertNotEqual(respond_uri.removeprefix(expected_prefix), '')
        self.assert_equals({
            '$type': 'chat.bsky.convo.defs#messageInput',
            'text': "Hi! Here are your recent interactions from people who aren't bridged into the Atmosphere (Bluesky). Each _respond_ link shows the full post and lets you reply, like, repost, or block it.\n\n  * My Name · @alice@inst: I hereby reply (respond)\n\n\n\nTo disable these messages, reply with the text 'mute'.",
            'createdAt': '2022-01-02T03:04:05.000Z',
            'facets': [
                {
                    '$type': 'app.bsky.richtext.facet',
                    'index': {'byteStart': 192, 'byteEnd': 214},
                    'features': [{
                        '$type': 'app.bsky.richtext.facet#link',
                        'uri': 'https://inst/bob',
                    }]
                },
                {
                    '$type': 'app.bsky.richtext.facet',
                    'index': {'byteStart': 216, 'byteEnd': 230},
                    'features': [{
                        '$type': 'app.bsky.richtext.facet#link',
                        'uri': 'http://inst/reply',
                    }]
                },
                {
                    '$type': 'app.bsky.richtext.facet',
                    'index': {'byteStart': 232, 'byteEnd': 239},
                    'features': [{
                        '$type': 'app.bsky.richtext.facet#link',
                        # 'uri': ..., # checked above
                    }]
                }
            ],
        }, message, ignore=['bridgyOriginalText', 'bridgyOriginalUrl',
                            'community.lexicon.meta.links'])

        self.assertEqual(('https://inst/bob/inbox',), mock_post.call_args_list[1][0])
        self.assertEqual("""<p>Hi! You <a href="http://inst/reply">recently replied to</a> <a class="h-card u-author mention" rel="me" href="https://bsky.app/profile/alice.com" title="Alice &middot; alice.com"><span style="unicode-bidi: isolate">Alice</span> &middot; alice.com</a>, who's bridged here from the Atmosphere (Bluesky). To make sure they see your replies, you can bridge your account into the Atmosphere (Bluesky) by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.</p>""",
            json_loads(mock_post.call_args_list[1][1]['data'])['object']['content'])


    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # create DID
    @patch.object(util.session, 'get')
    def test_activitypub_follow_bsky_bot_enables_protocol(self, mock_get, mock_post):
        """AP follow of @bsky.brid.gy@bsky.brid.gy bridges the account into Bluesky.

        ActivityPub user @alice@inst , https://inst/alice
        ATProto bot user bsky.brid.gy (did:plc:bsky)
        Follow is https://inst/follow
        """
        actor = mock_get.return_value = self.as2_resp(add_key({
            'type': 'Person',
            'id': 'https://inst/alice',
            'name': 'Mrs. ☕ Alice',
            'preferredUsername': 'alice',
            'inbox': 'http://inst/inbox',
            'image': 'http://pic',
        }))
        mock_get.side_effect = [
            # twice: once with the AS2 + HTML conneg headers, once AS2 only, so
            # they're separate request-local HTTP cache entries
            actor,
            actor,
            # webfingers
            requests_response({'subject': 'alice@wf.com'}),
            requests_response({
                'subject': 'alice@wf.com',
                'links': [{'rel': 'self', 'href': 'https://inst/alice'}],
            }),
            # webfingers
            requests_response({'subject': 'alice@wf.com'}),
            requests_response({
                'subject': 'alice@wf.com',
                'links': [{'rel': 'self', 'href': 'https://inst/alice'}],
            }),
            requests_response('blob', headers={'Content-Type': 'image/jpeg'}),
        ]

        self.make_user(id='bsky.brid.gy', cls=Web, ap_subdomain='bsky')

        # deliver follow
        body = json_dumps({
            'type': 'Follow',
            'id': 'http://inst/follow',
            'actor': 'https://inst/alice',
            'object': 'https://bsky.brid.gy/bsky.brid.gy',
        })
        headers = sign('/bsky.brid.gy/inbox', body, key_id='https://inst/alice')
        resp = self.client.post('/bsky.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        # check results
        user = ActivityPub.get_by_id('https://inst/alice')
        self.assertTrue(user.is_enabled(ATProto))
        self.assertEqual([DM(protocol='atproto', type='welcome')], user.sent_dms)

        self.assertEqual(1, len(user.copies))
        self.assertEqual('atproto', user.copies[0].protocol)
        did = user.copies[0].uri

        repo = self.storage.load_repo('alice.wf.com.ap.brid.gy')
        self.assertEqual(did, repo.did)

        records = repo.get_contents()
        self.assertEqual(['app.bsky.actor.profile', 'chat.bsky.actor.declaration',
                          'so.sprk.actor.profile'],
                         list(records.keys()))
        self.assertEqual(['self'], list(records['app.bsky.actor.profile'].keys()))

        # bot user DM
        args, kwargs = mock_post.call_args_list[1]
        self.assert_equals(('http://inst/inbox',), args)
        message = """\
<p>Welcome to Bridgy Fed! Your account will soon be bridged to the Atmosphere (Bluesky) at <a class="h-card u-author mention" rel="me" href="https://bsky.app/profile/alice.wf.com.ap.brid.gy" title="alice.wf.com.ap.brid.gy">alice.wf.com.ap.brid.gy</a>. <a href="https://fed.brid.gy/docs">See the docs</a> and <a href="https://fed.brid.gy/ap/@alice@wf.com">your user page</a> for more information. To disable this and delete your bridged profile, block this account.</p>"""
        self.assert_equals({
            'type': 'Create',
            'id': 'https://bsky.brid.gy/#bridgy-fed-dm-welcome-https://inst/alice-2022-01-02T03:04:05+00:00-create',
            'actor': 'https://bsky.brid.gy/bsky.brid.gy',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/#bridgy-fed-dm-welcome-https://inst/alice-2022-01-02T03:04:05+00:00',
                'attributedTo': 'https://bsky.brid.gy/bsky.brid.gy',
                'content': message,
                'contentMap': {'en': message},
                    'tag': [{
                    'type': 'Mention',
                    'href': 'https://inst/alice',
                }],
                'published': '2022-01-02T03:04:05+00:00',
                'to': ['https://inst/alice'],
            },
            'published': '2022-01-02T03:04:05+00:00',
            'to': ['https://inst/alice'],
        }, json_loads(kwargs['data']), ignore=['@context'])

        # bot user follows back
        args, kwargs = mock_post.call_args_list[2]
        self.assert_equals(('http://inst/inbox',), args)
        self.assert_equals({
            'type': 'Follow',
            'id': 'https://bsky.brid.gy/#follow-back-https://inst/alice-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/bsky.brid.gy',
            'object': 'https://inst/alice',
        }, json_loads(kwargs['data']), ignore=['to', '@context'])

        # accept user's follow
        args, kwargs = mock_post.call_args_list[3]
        self.assert_equals(('http://inst/inbox',), args)
        self.assert_equals({
            'type': 'Accept',
            'id': 'https://bsky.brid.gy/r/bsky.brid.gy/followers#accept-http://inst/follow',
            'actor': 'https://bsky.brid.gy/bsky.brid.gy',
            'object': {
                'actor': 'https://inst/alice',
                'id': 'http://inst/follow',
                'url': 'https://inst/alice#followed-bsky.brid.gy',
                'type': 'Follow',
                'object': 'https://bsky.brid.gy/bsky.brid.gy',
            },
        }, json_loads(kwargs['data']), ignore=['to', '@context'])

    @patch('ids.ATPROTO_HANDLE_DOMAINS', ('in.st',))
    @patch('atproto.DEBUG', new=False)
    @patch.object(google.cloud.dns.client.ManagedZone, 'changes')
    # PLC directory create DID, welcome DM AP inbox delivery
    @patch.object(util.session, 'post', return_value=requests_response('OK'))
    @patch.object(util.session, 'get', side_effect=[
        # alice profile picture
        requests_response('blob', headers={'Content-Type': 'image/jpeg'}),
    ])
    def test_activitypub_enable_atproto_custom_handle_domain(
            self, mock_get, mock_post, mock_dns_changes):
        """AP user from an instance in atproto_handle_domains.txt enables ATProto.

        ActivityPub user @alice@in.st, https://in.st/alice
        """
        self.make_web_user('bsky.brid.gy')
        alice = self.make_ap_user('https://in.st/alice', webfinger_addr='@alice@in.st')

        alice.enable_protocol(ATProto)  # eg from web UI

        # check results
        alice = alice.key.get()
        self.assertTrue(alice.is_enabled(ATProto))
        self.assertEqual('alice.in.st', alice.handle_as(ATProto))

        self.assertEqual(1, len(alice.copies))
        self.assertEqual('atproto', alice.copies[0].protocol)
        did = alice.copies[0].uri

        repo = self.storage.load_repo('alice.in.st')
        self.assertEqual(did, repo.did)
        self.assertEqual('alice.in.st', repo.handle)

        seq = self.storage.sequences.last(SUBSCRIBE_REPOS_NSID)
        self.assertIn({
            '$type': 'com.atproto.sync.subscribeRepos#identity',
            'seq': ANY,
            'did': did,
            'handle': 'alice.in.st',
            'time': ANY,
        }, list(self.storage.read_events_by_seq()))

        # shouldn't have set DNS, we're using HTTP for handle resolution
        mock_dns_changes.assert_not_called()

    @patch.object(util.session, 'post')  # for Reject, DM explaining why not
    @patch.object(util.session, 'get')
    def test_activitypub_follow_bsky_bot_bad_username_error(self, mock_get, mock_post):
        """AP follow of @bsky.brid.gy@bsky.brid.gy from bad username fails.

        ActivityPub user @_alice_@inst , https://inst/_alice_
        ATProto bot user bsky.brid.gy (did:plc:bsky)
        Follow is https://inst/follow
        """
        mock_get.return_value = self.as2_resp(add_key({
            'type': 'Person',
            'id': 'https://inst/_alice_',
            'name': 'Mrs. ☕ Alice',
            'preferredUsername': '_alice_',
            'image': 'http://pic',
            'inbox': 'http://inst/inbox',
        }))
        bsky_bot = self.make_user(id='bsky.brid.gy', cls=Web, ap_subdomain='bsky')

        # deliver follow
        body = json_dumps({
            'type': 'Follow',
            'id': 'http://inst/follow',
            'actor': 'https://inst/_alice_',
            'object': 'https://bsky.brid.gy/bsky.brid.gy',
        })
        headers = sign('/bsky.brid.gy/inbox', body, key_id='https://inst/_alice_')
        resp = self.client.post('/bsky.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(299, resp.status_code)

        # check results
        user = ActivityPub.get_by_id('https://inst/_alice_', allow_opt_out=True)
        self.assertFalse(user.is_enabled(ATProto))
        self.assertEqual(0, len(user.copies))

    @patch.object(util.session, 'post')  # for Reject, DM explaining why not
    @patch.object(util.session, 'get')
    def test_activitypub_follow_bsky_bot_external_id_declines(self, mock_get, mock_post):
        """AP follow of the Bluesky bot from an account that's already on Bluesky.

        https://github.com/snarfed/bridgy-fed/issues/800

        ActivityPub user @alice@inst , https://inst/alice , on a multi-protocol
          server that's also on Bluesky as did:plc:native
        ATProto bot user bsky.brid.gy (did:plc:bsky)
        Follow is https://inst/follow
        """
        mock_get.return_value = self.as2_resp(add_key({
            'type': 'Person',
            'id': 'https://inst/alice',
            'name': 'Mrs. ☕ Alice',
            'preferredUsername': 'alice',
            'image': 'http://pic',
            'inbox': 'http://inst/inbox',
            'url': [
                'https://inst/@alice',
                {'type': 'Link', 'rel': 'alternate', 'href': 'at://did:plc:native'},
            ],
        }))
        self.make_user(id='bsky.brid.gy', cls=Web, ap_subdomain='bsky')

        # deliver follow
        body = json_dumps({
            'type': 'Follow',
            'id': 'http://inst/follow',
            'actor': 'https://inst/alice',
            'object': 'https://bsky.brid.gy/bsky.brid.gy',
        })
        headers = sign('/bsky.brid.gy/inbox', body, key_id='https://inst/alice')
        resp = self.client.post('/bsky.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(299, resp.status_code)

        # check results
        user = ActivityPub.get_by_id('https://inst/alice', allow_opt_out=True)
        self.assertFalse(user.is_enabled(ATProto))
        self.assertEqual([], user.copies)
        self.assertEqual([DM(protocol='atproto', type='external-id')], user.sent_dms)
        self.assertIsNone(self.storage.load_repo('alice.inst.ap.brid.gy'))

        sent = [json_loads(kwargs['data']) for _, kwargs in mock_post.call_args_list]
        self.assertEqual(['Create', 'Reject'], [a['type'] for a in sent])
        self.assertIn('did:plc:native', sent[0]['object']['content'])
        self.assertEqual('http://inst/follow', sent[1]['object']['id'])

    def _setup_post_with_atproto_proxy_link(self, proxy_link):
        """Shared setup for the AP proxy link tests.

        ActivityPub user @alice@inst , https://inst/alice , bridged to did:plc:alice
        ActivityPub user @charlie@inst , https://inst/charlie , not bridged, also
          on Bluesky as did:plc:charlie
        Charlie's post is https://inst/charlie/post , with proxy link proxy_link
        """
        self.make_ap_user('https://inst/alice', 'did:plc:alice')
        for did in 'did:plc:charlie', 'did:plc:eve':
            self.store_object(id=did, raw={
                **DID_DOC,
                'id': did,
                'alsoKnownAs': [f'at://{did.split(":")[-1]}.com'],
            })
        self.make_user('https://inst/charlie', cls=ActivityPub, obj_as2=add_key({
            'type': 'Person',
            'id': 'https://inst/charlie',
            'preferredUsername': 'charlie',
            'inbox': 'https://inst/charlie/inbox',
            'url': {'type': 'Link', 'rel': 'alternate', 'href': 'at://did:plc:charlie'},
        }))
        self.store_object(id='https://inst/charlie/post', source_protocol='activitypub',
                          as2={
            'type': 'Note',
            'id': 'https://inst/charlie/post',
            'attributedTo': 'https://inst/charlie',
            'content': 'hello world',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
            'url': {'type': 'Link', 'rel': 'alternate', 'href': proxy_link},
        })

    def _deliver(self, activity):
        body = json_dumps({
            '@context': 'https://www.w3.org/ns/activitystreams',
            **activity,
        })
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        return self.client.post('/ap/sharedInbox', data=body, headers=headers)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({  # getRecord, for Charlie's Bluesky post
            'uri': 'at://did:plc:charlie/app.bsky.feed.post/123',
            'cid': A_CID.encode('base32'),
            'value': {
                '$type': 'app.bsky.feed.post',
                'text': 'hello world',
                'createdAt': '2022-01-01T00:00:00.000Z',
            },
        }),
    ])
    def test_activitypub_reply_to_post_with_atproto_proxy_link(self, mock_get):
        """AP reply to a post that's also on Bluesky, by a user we don't bridge.

        We should reply to the Bluesky post as is, not bridge Charlie or their post.
        https://github.com/snarfed/bridgy-fed/issues/800

        Reply is https://inst/alice/reply
        """
        self._setup_post_with_atproto_proxy_link(
            'at://did:plc:charlie/app.bsky.feed.post/123')

        resp = self._deliver({
            'type': 'Create',
            'id': 'https://inst/alice/reply#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/alice/reply',
                'attributedTo': 'https://inst/alice',
                'inReplyTo': 'https://inst/charlie/post',
                'content': 'nice post',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        })
        self.assertEqual(202, resp.status_code)

        repo = self.storage.load_repo('did:plc:alice')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        charlies_post = {
            'uri': 'at://did:plc:charlie/app.bsky.feed.post/123',
            'cid': A_CID.encode('base32'),
        }
        self.assert_equals({tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'nice post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'root': charlies_post,
                'parent': charlies_post,
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
            'bridgyOriginalText': 'nice post',
            'bridgyOriginalUrl': 'https://inst/alice/reply',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst/alice/reply',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
        }}, repo.get_contents()['app.bsky.feed.post'])

        # we didn't bridge Charlie or their post
        charlie = ActivityPub.get_by_id('https://inst/charlie', allow_opt_out=True)
        self.assertEqual([], charlie.copies)
        self.assertEqual([], charlie.enabled_protocols)
        self.assertEqual([], Object.get_by_id('https://inst/charlie/post').copies)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({  # getRecord, for Eve's Bluesky post
            'uri': 'at://did:plc:eve/app.bsky.feed.post/123',
            'cid': A_CID.encode('base32'),
            'value': {
                '$type': 'app.bsky.feed.post',
                'text': 'something else',
                'createdAt': '2022-01-01T00:00:00.000Z',
            },
        }),
    ])
    def test_activitypub_repost_of_post_with_spoofed_atproto_proxy_link(self, mock_get):
        """AP repost of a post whose proxy link points to someone else's post.

        Charlie is on Bluesky as did:plc:charlie, but their post's proxy link
        points to Eve's post, so we don't trust it.
        https://github.com/snarfed/bridgy-fed/issues/800
        """
        self._setup_post_with_atproto_proxy_link(
            'at://did:plc:eve/app.bsky.feed.post/123')

        self._deliver({
            'type': 'Announce',
            'id': 'https://inst/alice/repost',
            'actor': 'https://inst/alice',
            'object': 'https://inst/charlie/post',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        })

        repo = self.storage.load_repo('did:plc:alice')
        self.assertNotIn('app.bsky.feed.repost', repo.get_contents())

        charlie = ActivityPub.get_by_id('https://inst/charlie', allow_opt_out=True)
        self.assertEqual([], charlie.copies)
        self.assertEqual([], Object.get_by_id('https://inst/charlie/post').copies)

    @patch.object(util.session, 'get', side_effect=[
        # https://inst/alice/post
        requests_response({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Note',
            'id': 'https://other/bob/post',
            'attributedTo': 'https://other/bob',
            'content': 'not really bob',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, content_type=as2.CONTENT_TYPE),
        # refetch of https://other/bob/post from its origin
        requests_response({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Note',
            'id': 'https://other/bob/post',
            'attributedTo': 'https://other/bob',
            'content': 'the real post',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, content_type=as2.CONTENT_TYPE),
    ])
    def test_activitypub_create_object_fetch_returns_other_domain_id(self, mock_get):
        """AP Create of an id-only object whose fetch returns another domain's id.

        Alice shouldn't be able to make her post a copy of Bob's.

        ActivityPub user @alice@inst , https://inst/alice , bridged to did:plc:alice
        Bob's post is https://other/bob/post
        """
        self.make_ap_user('https://inst/alice', 'did:plc:alice')
        self.store_object(id='https://other/bob/post', source_protocol='activitypub',
                          as2={
            'type': 'Note',
            'id': 'https://other/bob/post',
            'attributedTo': 'https://other/bob',
            'content': 'the real post',
        })

        self._deliver({
            'type': 'Create',
            'id': 'https://inst/alice/create',
            'actor': 'https://inst/alice',
            'object': 'https://inst/alice/post',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        })

        repo = self.storage.load_repo('did:plc:alice')
        self.assertNotIn('app.bsky.feed.post', repo.get_contents())
        self.assertEqual([], Object.get_by_id('https://other/bob/post').copies)

    @patch.object(util.session, 'post', return_value=requests_response(''))
    @patch.object(util.session, 'get')
    def test_atproto_unfollow_of_activitypub_expired_follow(self, _, mock_post):
        """ATProto unfollow of an ActivityPub user, stored follow has expired.

        ATProto user alice.com, did:plc:alice
        ActivityPub user bob@inst, https://inst/bob, did:plc:bob
        """
        alice = self.make_atproto_user('did:plc:alice')
        bob = self.make_ap_user('https://inst/bob', did='did:plc:bob')

        follow_id = 'at://did:plc:alice/app.bsky.graph.follow/123'
        follower = Follower.get_or_create(from_=alice, to=bob,
                                          follow=Object(id=follow_id).key)

        self.firehose(repo='did:plc:alice', action='delete', seq=123,
                      path='app.bsky.graph.follow/123')

        self.assertEqual('inactive', follower.key.get().status)
        self.assert_ap_deliveries(mock_post, ['https://inst/bob/inbox'],
                                  from_user=alice, data={
            'type': 'Undo',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.graph.follow/123#stop-following',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'at://did:plc:alice/app.bsky.graph.follow/123#stop-following',
            },
            'object': {
                'type': 'Follow',
                'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
                'object': 'https://inst/bob',
            },
        }, ignore=['@context', 'contentMap', 'to', 'cc'])

    @patch.object(util.session, 'post', return_value=BSKY_SEND_MESSAGE_RESP)
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),  # alice DID
        requests_response(PROFILE_GETRECORD),  # alice profile
        requests_response(PROFILE_GETRECORD),  # alice profile
        BSKY_GET_CONVO_RESP,
    ])
    def test_atproto_follow_ap_bot_enables_protocol(self, mock_get, mock_post):
        """ATProto follow of @ap.brid.gy enables the ActivityPub protocol.

        ATProto user alice.com, did:plc:alice
        ActivityPub bot user @ap.brid.gy, did:plc:ap
        """
        self.make_web_user('ap.brid.gy', did='did:plc:ap')
        # only needed for atproto_firehose.load_dids
        self.make_atproto_user('did:plc:eve')

        # existing stale stored DID doc for alice, should be reloaded and overwritten
        self.store_object(id='did:plc:alice', raw={'not': 'used'})

        follow = {
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:ap',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.graph.follow/123', record=follow)

        user = ATProto.get_by_id('did:plc:alice')
        self.assertTrue(user.is_enabled(ActivityPub))
        self.assertEqual([DM(protocol='activitypub', type='welcome')], user.sent_dms)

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
                    'text': 'Welcome to Bridgy Fed! Your account will soon be bridged to the fediverse at @alice.com@bsky.brid.gy. See the docs and your user page for more information. To disable this and delete your bridged profile, block this account.',
                    'facets': [{
                        '$type': 'app.bsky.richtext.facet',
                        'index': {'byteStart': 77, 'byteEnd': 100},
                        'features': [{
                            '$type': 'app.bsky.richtext.facet#link',
                            'uri': 'https://bsky.brid.gy/ap/did:plc:alice',
                        }],
                    }, {
                        '$type': 'app.bsky.richtext.facet',
                        'index': {'byteStart': 102, 'byteEnd': 114},
                        'features': [{
                            '$type': 'app.bsky.richtext.facet#link',
                            'uri': 'https://fed.brid.gy/docs',
                        }],
                    }, {
                        '$type': 'app.bsky.richtext.facet',
                        'index': {'byteStart': 119, 'byteEnd': 133},
                        'features': [{
                            '$type': 'app.bsky.richtext.facet#link',
                            'uri': 'https://fed.brid.gy/bsky/alice.com',
                        }],
                    }],
                    'createdAt': '2022-01-02T03:04:05.000Z',
                    'bridgyOriginalText': 'Welcome to Bridgy Fed! Your account will soon be bridged to the fediverse at <a class="h-card u-author mention" rel="me" href="https://bsky.brid.gy/ap/did:plc:alice" title="@alice.com@bsky.brid.gy">@alice.com@bsky.brid.gy</a>. <a href="https://fed.brid.gy/docs">See the docs</a> and <a href="https://fed.brid.gy/bsky/alice.com">your user page</a> for more information. To disable this and delete your bridged profile, block this account.',
                    'bridgyOriginalUrl': 'https://ap.brid.gy/#bridgy-fed-dm-welcome-did:plc:alice-2022-01-02T03:04:05+00:00',
                },
            }, data=None, headers=headers)

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_atproto_block_ap_bot_disables_protocol_deletes_actor(
            self, mock_get, mock_post):
        """Bluesky user blocks ap.brid.gy: disables protocol, deletes their AP actor.

        ATProto user alice.com, did:plc:alice
        """
        self.make_web_user('ap.brid.gy', did='did:plc:ap')
        alice = self.make_atproto_user('did:plc:alice')
        Follower.get_or_create(to=alice, from_=self.make_ap_user('http://x/bob'))
        Follower.get_or_create(to=alice, from_=self.make_ap_user('http://y/eve'))

        block = {
            '$type': 'app.bsky.graph.block',
            'subject': 'did:plc:ap',
            'createdAt': '2022-01-02T03:04:05.000Z'
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.graph.block/123', record=block)

        self.assertEqual(2, mock_post.call_count)
        args, kwargs = mock_post.call_args_list
        self.assertEqual([('http://x/bob/inbox',), ('http://y/eve/inbox',)],
                         [args for args, _ in mock_post.call_args_list])

        for _, kwargs in mock_post.call_args_list:
            self.assert_equals({
                '@context': 'https://www.w3.org/ns/activitystreams',
                'type': 'Delete',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.actor.profile/self#bridgy-fed-delete-user-activitypub-2022-01-02T03:04:05+00:00',
                'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
                'object': 'https://bsky.brid.gy/ap/did:plc:alice',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
            }, json_loads(kwargs['data']))

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_atproto_account_deleted_deletes_bridged_actors(self, mock_get, mock_post):
        """Bluesky account is deleted: delete its bridged actors, disable protocols.

        ATProto user alice.com, did:plc:alice (Farcaster fid 123)
        ActivityPub follower http://x/bob
        Farcaster follower eve (fid 456)
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_atproto_user(
            'did:plc:alice', enabled_protocols=['activitypub', 'nostr'])
        self.make_farcaster_copy(alice, 123)

        Follower.get_or_create(to=alice, from_=self.make_ap_user('http://x/bob'))
        Follower.get_or_create(to=alice, from_=self.make_farcaster_user(456, 'eve'))
        Follower.get_or_create(to=alice, from_=self.make_nostr_user())

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        setup_firehose()
        FakeWebsocketClient.to_receive = [({
            'op': 1,
            't': '#account',
        }, {
            'seq': 123,
            'did': 'did:plc:alice',
            'time': NOW.isoformat(),
            'active': False,
            'status': 'deleted',
        })]
        atproto_firehose.load_dids()
        atproto_firehose.subscribe()
        atproto_firehose.handle(limit=1)

        # ActivityPub
        self.assertEqual([('http://x/bob/inbox',)],
                         [args for args, _ in mock_post.call_args_list])
        self.assert_equals({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Delete',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice#delete-123',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'object': 'https://bsky.brid.gy/ap/did:plc:alice',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, json_loads(mock_post.call_args[1]['data']))

        # TODO: check Farcaster and Nostr once they support deleting actors

        alice = alice.key.get()
        self.assertEqual([], alice.enabled_protocols)
        self.assertEqual(['inactive'] * 3,
                         [f.status for f in Follower.query().fetch()])

    @patch.object(util.session, 'get', side_effect=[
        # alice profile picture
        requests_response('blob', headers={'Content-Type': 'image/jpeg'}),
    ])
    def test_activitypub_block_bsky_bot_deactivates_atproto_repo(self, mock_get):
        """AP Block of @bsky.brid.gy@bsky.brid.gy deactivates the Bluesky repo.

        ActivityPub user @alice@inst , https://inst/alice , did:plc:alice
        Block is https://inst/block
        """
        self.make_ap_user('https://inst/alice', 'did:plc:alice')
        self.make_user(id='bsky.brid.gy', cls=Web, ap_subdomain='bsky')

        # deliver block
        body = json_dumps({
            'type': 'Block',
            'id': 'http://inst/block',
            'actor': 'https://inst/alice',
            'object': 'https://bsky.brid.gy/bsky.brid.gy',
        })
        headers = sign('/bsky.brid.gy/inbox', body, key_id='https://inst/alice')
        resp = self.client.post('/bsky.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(200, resp.status_code)

        # check results
        user = ActivityPub.get_by_id('https://inst/alice')
        self.assertFalse(user.is_enabled(ATProto))

        self.assertEqual('deactivated', self.storage.load_repo('did:plc:alice').status)

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_activitypub_block_list_dm_to_atproto(self, mock_get, mock_post):
        """AP DM to @bsky.brid.gy with 'block LIST_URL' creates a listblock record.

        ActivityPub user @alice@inst , https://inst/alice , did:plc:alice
        DM is https://inst/dm
        """
        alice = self.make_ap_user('https://inst/alice', 'did:plc:alice')
        bsky_bot = self.make_user(id='bsky.brid.gy', cls=Web, ap_subdomain='bsky',
                                  enabled_protocols=['activitypub'])

        # list owner
        bob = self.make_atproto_user('did:plc:bob', raw={
            **DID_DOC,
            'id': 'did:plc:bob',
            'alsoKnownAs': ['at://bob.com'],
        })

        list_getRecord = requests_response({
            'uri': 'at://did:plc:bob/app.bsky.actor.profile/self',
            'cid': 'list+sidd',
            'value': {
                '$type': 'app.bsky.graph.list',
                'name': 'My stuff',
                'purpose': 'app.bsky.graph.defs#curatelist',
                'createdAt': '2001-02-03T04:05:06.000Z',
            },
        })
        mock_get.side_effect=[
            list_getRecord,
            list_getRecord,
            list_getRecord,
        ]

        # check DM was delivered
        body = json_dumps({
            'type': 'Create',
            'id': 'https://inst/dm-create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/dm',
                'attributedTo': 'https://inst/alice',
                'content': 'block https://bsky.app/profile/bob.com/lists/abc',
                'to': ['https://bsky.brid.gy/bsky.brid.gy'],
            },
        })
        headers = sign('/bsky.brid.gy/inbox', body, key_id='https://inst/alice')
        resp = self.client.post('/bsky.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(200, resp.status_code)

        # check listblock record was created
        repo = self.storage.load_repo('did:plc:alice')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assertEqual({'app.bsky.graph.listblock': {
            tid: {
                '$type': 'app.bsky.graph.listblock',
                'subject': 'at://did:plc:bob/app.bsky.graph.list/abc',
                'createdAt': '2022-01-02T03:04:05.000Z',
            },
        }}, repo.get_contents())

        # check reply DM was sent
        message = """<p>OK, you're now blocking <a href="https://bsky.app/profile/did:plc:bob/lists/abc">My stuff</a> on the Atmosphere (Bluesky).</p>"""
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bsky_bot, data={
            'type': 'Create',
            'id': 'https://bsky.brid.gy/#bridgy-fed-dm-?-https://inst/alice-2022-01-02T03:04:05+00:00-create',
            'actor': 'https://bsky.brid.gy/bsky.brid.gy',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/#bridgy-fed-dm-?-https://inst/alice-2022-01-02T03:04:05+00:00',
                'attributedTo': 'https://bsky.brid.gy/bsky.brid.gy',
                'content': message,
                'contentMap': {'en': message},
                'inReplyTo': 'https://inst/dm',
                'published': '2022-01-02T03:04:05+00:00',
                'tag': [{'href': 'https://inst/alice', 'type': 'Mention'}],
                'to': ['https://inst/alice'],
            },
            'published': '2022-01-02T03:04:05+00:00',
            'to': ['https://inst/alice'],
        })

    @patch.object(util.session, 'post', side_effect=[
        requests_response({  # createAccount
            'accessJwt': 'access-tok',
            'refreshJwt': 'refresh-tok',
            'handle': 'myhandle.new.pds.com',
            'did': 'did:plc:alice',
        }),
        requests_response(),  # importRepo
        requests_response(),  # PLC update
        requests_response(),  # activateAccount
        # uploadBlob (active blobs only; inactive blob is skipped)
        requests_response({
            'blob': {'$type': 'blob', 'ref': {'$link': 'baf000'}, 'size': 99},
        }),
        requests_response({
            'blob': {'$type': 'blob', 'ref': {'$link': 'baf000'}, 'size': 99},
        }),
        requests_response(),  # reply DM delivery to alice's inbox
    ])
    @patch.object(util.session, 'get', side_effect=[
        # largely duplicated in test_atproto.py
        requests_response({  # describeServer
            'did': 'did:web:new.pds.com',
            'availableUserDomains': ['.new.pds.com'],
        }),
        requests_response({  # checkAccountStatus
            'activated': False,
            'validDid': True,
            'repoCommit': test_atproto.BLOB_CID.encode('base32'),
            'repoRev': '123',
            'repoBlocks': 0,
            'indexedRecords': 0,
            'privateStateValues': 0,
            'expectedBlobs': 0,
            'importedBlobs': 0,
        }),
        requests_response({  # getRecommendedDidCredentials
            'rotationKeys': [encode_did_key(test_atproto.KEY_2.public_key())],
            'verificationMethods': {
                'atproto': encode_did_key(test_atproto.KEY_3.public_key()),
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
                'alsoKnownAs': ['at://alice.com'],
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
        # blob downloads (only the two active blobs)
        requests_response(b'blob one', headers={'Content-Type': 'image/jpeg'}),
        requests_response(b'blob two', headers={'Content-Type': 'video/mp4'}),
    ])
    def test_activitypub_migrate_to_atproto(self, mock_get, mock_post):
        """AP DM to @bsky.brid.gy with 'migrate-to ...' migrates the Bluesky repo out.

        ActivityPub user @alice@inst , https://inst/alice , bridged to did:plc:alice
        DM is https://inst/dm , migrating out to https://new.pds.com
        """
        alice = self.make_ap_user('https://inst/alice', 'did:plc:alice')
        bsky_bot = self.make_user(id='bsky.brid.gy', cls=Web, ap_subdomain='bsky',
                                  enabled_protocols=['activitypub'])

        repo_key = ndb.Key(AtpRepo, 'did:plc:alice')
        AtpRemoteBlob(id='https://in.st/blob1', url='https://in.st/blob1',
                      mime_type='image/jpeg', repos=[repo_key]).put()
        AtpRemoteBlob(id='https://in.st/blob2', mime_type='video/mp4',
                      repos=[repo_key]).put()
        AtpRemoteBlob(id='https://in.st/blob3', mime_type='image/png',
                      repos=[repo_key], status='inactive').put()

        body = json_dumps({
            'type': 'Create',
            'id': 'https://inst/dm-create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/dm',
                'attributedTo': 'https://inst/alice',
                'content': 'migrate-to new.pds.com alice@example.com myhandle.new.pds.com Hunter2',
                'to': ['https://bsky.brid.gy/bsky.brid.gy'],
            },
        })
        headers = sign('/bsky.brid.gy/inbox', body, key_id='https://inst/alice')
        resp = self.client.post('/bsky.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(200, resp.status_code)

        # createAccount on the new PDS
        create = mock_post.call_args_list[0]
        self.assertEqual(
            ('https://new.pds.com/xrpc/com.atproto.server.createAccount',),
            create.args)
        self.assertEqual({
            'handle': 'myhandle.new.pds.com',
            'did': 'did:plc:alice',
            'email': 'alice@example.com',
            'password': 'Hunter2',
        }, create.kwargs['json'])

        # repo imported to the new PDS
        self.assertEqual(
            ('https://new.pds.com/xrpc/com.atproto.repo.importRepo',),
            mock_post.call_args_list[1].args)

        # our repo deactivated, bridging disabled
        self.assertEqual('deactivated',
                         self.storage.load_repo('did:plc:alice').status)
        alice = alice.key.get()
        self.assertFalse(alice.is_enabled(ATProto))
        self.assertEqual([], alice.copies)

        # active blobs uploaded to the new PDS; inactive blob3 skipped
        uploads = [c for c in mock_post.call_args_list
                   if c.args == ('https://new.pds.com/xrpc/com.atproto.repo.uploadBlob',)]
        self.assertEqual(2, len(uploads))
        self.assertEqual(b'blob one', uploads[0].kwargs['data'])
        self.assertEqual('image/jpeg', uploads[0].kwargs['headers']['Content-Type'])
        self.assertEqual(b'blob two', uploads[1].kwargs['data'])
        self.assertEqual('video/mp4', uploads[1].kwargs['headers']['Content-Type'])

        blob_fetches = [c for c in mock_get.call_args_list
                        if c.args and c.args[0].startswith('https://in.st/blob')]
        self.assertEqual(['https://in.st/blob1', 'https://in.st/blob2'],
                         [c.args[0] for c in blob_fetches])

        # confirmation reply DM delivered to alice
        reply = mock_post.call_args_list[-1]
        self.assertEqual(('https://inst/alice/inbox',), reply.args)
        self.assertEqual(
            "<p>OK, we've migrated your bridged Atmosphere (Bluesky) account to <code>myhandle.new.pds.com</code> on new.pds.com. To get notified if anything ever changes your account's identity (DID), try <a href='https://plckeeper.app/'>PLC Keeper</a> (currently iOS only).</p>",
            json_loads(reply.kwargs['data'])['object']['content'])

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_atproto_migrate_to_activitypub(self, mock_get, mock_post):
        """ATProto chat DM to @ap.brid.gy with 'migrate-to ...' to ActivityPub.

        ATProto user alice.com, did:plc:alice , bridged to the fediverse
        ActivityPub bot @ap.brid.gy, did:plc:ap
        Migrating out to native fediverse account https://inst/alice-new
        """
        self.make_web_user('ap.brid.gy', did='did:plc:ap')
        bot = Web.get_by_id('ap.brid.gy')
        bot.atproto_last_chat_log_cursor = 'cursor-0'
        bot.put()

        alice = self.make_atproto_user('did:plc:alice')
        bob = self.make_ap_user('http://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # the native fediverse account alice is migrating to, with an
        # alsoKnownAs alias back to her bridged AP actor
        alice_ap_id = alice.id_as(ActivityPub)
        new_actor = {
            'type': 'Person',
            'id': 'https://inst/alice-new',
            'preferredUsername': 'alice-new',
            'inbox': 'https://inst/alice-new/inbox',
            'alsoKnownAs': [alice_ap_id],
        }
        self.make_user(id='https://inst/alice-new', cls=ActivityPub,
                       obj_as2=new_actor)

        mock_get.side_effect = [
            requests_response({  # getLog: alice's migrate-to chat message
                'cursor': 'cursor-1',
                'logs': [{
                    '$type': 'chat.bsky.convo.defs#logCreateMessage',
                    'convoId': 'convo-abc',
                    'rev': '111',
                    'message': {
                        '$type': 'chat.bsky.convo.defs#messageView',
                        'id': 'msg-1',
                        'text': 'migrate-to https://inst/alice-new',
                        'sender': {'did': 'did:plc:alice'},
                        'rev': '111',
                        'sentAt': NOW.isoformat(),
                    },
                }],
            }),
            # resolve dest actor id. the later load and check_can_migrate_out
            # reload hit the request-local HTTP cache instead of refetching.
            self.as2_resp(new_actor),
            BSKY_GET_CONVO_RESP,       # reply DM: getConvoForMembers
            requests_response({'cursor': 'cursor-1', 'logs': []}),  # getLog: caught up
        ]
        mock_post.side_effect = [
            requests_response(),     # Move delivered to bob's fediverse inbox
            BSKY_SEND_MESSAGE_RESP,  # reply DM: sendMessage
        ]

        resp = self.get('/cron/atproto-poll-chat?proto=activitypub')
        self.assertEqual(200, resp.status_code)

        # Move activity delivered to alice's fediverse follower
        moves = [c for c in mock_post.call_args_list
                 if c.args == ('http://inst/bob/inbox',)]
        self.assertEqual(1, len(moves), mock_post.call_args_list)
        self.assert_equals({
            'type': 'Move',
            'id': f'{alice_ap_id}#move-https://inst/alice-new',
            'actor': alice_ap_id,
            'object': alice_ap_id,
            'target': 'https://inst/alice-new',
        }, json_loads(moves[0].kwargs['data']), ignore=['to', '@context'])

        # migrate_out set movedTo on alice's bridged AP actor
        self.assertEqual('https://inst/alice-new',
                         alice.obj.key.get().as1['movedTo'])

        # confirmation reply DM sent to alice over Bluesky chat
        sends = [c for c in mock_post.call_args_list
                 if c.args == ('https://chat.invalid/xrpc/chat.bsky.convo.sendMessage',)]
        self.assertEqual(1, len(sends), mock_post.call_args_list)
        self.assertEqual(
            "OK, we'll migrate your bridged account on the fediverse to alice-new · @alice-new@inst.",
            sends[0].kwargs['json']['message']['text'])

    @patch.object(util.session, 'get', side_effect=[
        # alice profile picture
        requests_response('blob', headers={'Content-Type': 'image/jpeg'}),
    ])
    def test_activitypub_delete_deactivates_atproto_repo(self, mock_get):
        """AP Delete of user deactivates the Bluesky repo.

        ActivityPub user @alice@inst , https://inst/alice , did:plc:alice
        Delete is https://inst/delete
        """
        user = self.make_ap_user('https://inst/alice', 'did:plc:alice')
        self.assertTrue(user.is_enabled(ATProto))

        # deliver delete
        body = json_dumps({
            'type': 'Delete',
            'id': 'http://inst/delete',
            'actor': 'https://inst/alice',
            'object': 'https://inst/alice',
        })
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        # check results
        user = ActivityPub.get_by_id('https://inst/alice')
        self.assertFalse(user.is_enabled(ATProto))

        self.assertEqual('deactivated', self.storage.load_repo('did:plc:alice').status)

    @patch.object(util.session, 'get', side_effect=[
        # alice profile picture
        requests_response('blob', headers={'Content-Type': 'image/jpeg'}),
    ])
    def test_activitypub_delete_of_post_bridged_to_atproto(self, mock_get):
        """AP Delete of a post removes it from the ATProto repo.

        ActivityPub user @alice@inst , https://inst/alice , did:plc:alice
        Post is https://inst/post
        Delete is https://inst/delete
        """
        alice = self.make_ap_user('https://inst/alice', 'did:plc:alice')

        # original AP post
        obj = self.store_object(
            id='https://inst/post',
            source_protocol='activitypub',
            our_as1={
                'objectType': 'note',
                'id': 'https://inst/post',
                'author': 'https://inst/alice',
                'content': 'Hello from ActivityPub!',
            },
        )

        # bridged to ATProto
        repo = Repo.create(self.storage, 'did:plc:alice',
                          handle='alice.inst.ap.brid.gy', signing_key=ATPROTO_KEY)
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        record = {
            '$type': 'app.bsky.feed.post',
            'text': 'Hello from ActivityPub!',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.storage.commit(repo, arroba.repo.Write(
            action=arroba.storage.Action.CREATE,
            collection='app.bsky.feed.post',
            rkey=tid,
            record=record,
        ))
        self.assertIsNotNone(repo.get_record('app.bsky.feed.post', tid))

        at_uri = f'at://did:plc:alice/app.bsky.feed.post/{tid}'
        obj.copies = [Target(uri=at_uri, protocol='atproto')]
        obj.put()

        self.assertIsNotNone(repo.get_record('app.bsky.feed.post', tid))

        # AP Delete activity
        delete = {
            'type': 'Delete',
            'id': 'https://inst/delete',
            'actor': 'https://inst/alice',
            # some fediverse servers use Tombstones as their Delete objects,
            # eg Threads and some Mastodon versions
            # https://github.com/snarfed/bridgy-fed/issues/2065
            'object': {
                'type': 'Tombstone',
                'id': 'https://inst/post',
            },
        }
        body = json_dumps(delete)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        # check that the record was deleted from the repo
        repo = self.storage.load_repo('did:plc:alice')
        self.assertIsNone(repo.get_record('app.bsky.feed.post', tid))

    @patch.object(util.session, 'post', return_value=requests_response('OK'))  # PLC create DID
    @patch.object(util.session, 'get',
                  side_effect=[NEW_ALICE_MOVE_TARGET_RESP] + [IMAGE_RESP] * 10)
    def test_activitypub_move_rewires_bridge_followers(self, mock_get, mock_post):
        """AP => AP Move rewires ATProto and Web bridge followers.

        ActivityPub user @alice@inst , https://inst/alice
        ActivityPub user @alice@inst2 , https://inst2/new-alice (the move target)
        ATProto follower bob.com , did:plc:bob
        Web follower bob.com
        """
        self.make_web_user('bsky.brid.gy')
        self.make_web_user('web.brid.gy')
        self.make_web_user('fa.brid.gy')
        self.make_web_user('other.brid.gy')
        alice = self.make_ap_user('https://inst/alice', 'did:plc:alice')
        new_alice = self.make_ap_user('https://inst2/new-alice')

        bob_atp = self.make_atproto_user('did:plc:bob')
        bob_atp_follower = Follower.get_or_create(to=alice, from_=bob_atp)

        bob_web = self.make_web_user('bob.com')
        bob_web_follower = Follower.get_or_create(to=alice, from_=bob_web)

        body = json_dumps({
            'type': 'Move',
            'id': 'https://inst/move',
            'actor': 'https://inst/alice',
            'object': 'https://inst/alice',
            'target': 'https://inst2/new-alice',
        })
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code)

        self.assertEqual(new_alice.key, bob_atp_follower.key.get().to)
        self.assertEqual(new_alice.key, bob_web_follower.key.get().to)

    # PLC create DID
    @patch.object(util.session, 'post', return_value=requests_response('OK'))
    @patch.object(util.session, 'get',
                  side_effect=[NEW_ALICE_MOVE_TARGET_RESP] + [IMAGE_RESP] * 10)
    def test_activitypub_move_bridges_target_to_atproto(self, mock_get, mock_post):
        """AP => AP Move for a bridged user. Should move the copy account.

        AP @alice@inst, https://inst/alice (bridged to ATProto did:plc:alice)
        AP @new-alice@inst2, https://inst2/new-alice (not bridged)
        """
        self.make_web_user('bsky.brid.gy')
        self.make_web_user('web.brid.gy')
        self.make_web_user('fa.brid.gy')
        self.make_web_user('other.brid.gy')
        alice = self.make_ap_user('https://inst/alice', 'did:plc:alice')
        self.assertEqual([Target(uri='did:plc:alice', protocol='atproto')],
                         alice.copies)

        new_alice = self.make_ap_user('https://inst2/new-alice')
        self.assertEqual([], new_alice.copies)

        body = json_dumps({
            'type': 'Move',
            'id': 'https://inst/move',
            'actor': 'https://inst/alice',
            'object': 'https://inst/alice',
            'target': 'https://inst2/new-alice',
        })
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code)

        alice = alice.key.get()
        self.assertEqual([], alice.copies)
        self.assertEqual([], alice.enabled_protocols)
        new_alice = new_alice.key.get()
        self.assertEqual([Target(uri='did:plc:alice', protocol='atproto')],
                         new_alice.copies)
        self.assertEqual(['atproto'], new_alice.enabled_protocols)
        self.assertIs(False, new_alice.manual_opt_out)

    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get', side_effect=[
        requests_response(test_web.ACTOR_HTML_HFEED, url='https://alice.com/'),
        requests_response(status=404),  # webfinger
        requests_response(test_web.ACTOR_HTML_HFEED, url='https://alice.com/'),
        test_web.WEBMENTION_NO_REL_LINK,  # fetch post to look for image
    ])
    def test_web_enable_site_with_hfeed(self, mock_get, _, mock_create_task):
        """Web site with an h-feed on its home page enables the bridge.

        Web user alice.com
        """
        common.RUN_TASKS_INLINE = False

        resp = self.post('/web-site', data={
            'url': 'https://alice.com/',
            'confirm': 'true',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com', resp.headers['Location'])

        alice = Web.get_by_id('alice.com')
        self.assertIsNone(alice.status)
        self.assertIs(True, alice.obj.mf2['has-h-feed'])
        self.assertEqual(('https://alice.com/', 'html'), alice.feed_url())
        self.assert_task(mock_create_task, 'poll-feed', domain='alice.com')

        resp = self.post('/queue/poll-feed', data={'domain': 'alice.com'})
        self.assertEqual(200, resp.status_code)
        self.assertIsNone(alice.key.get().feed_last_item)

        self.assert_task(mock_create_task, 'receive', id='https://alice.com/post',
                         source_protocol='web', authed_as='alice.com',
                         received_at='2022-01-02T03:04:05+00:00', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://alice.com/post',
            'actor': {'id': 'https://alice.com/'},
            'object':{
                'objectType': 'note',
                'id': 'https://alice.com/post',
                'url': 'https://alice.com/post',
                'author': {'id': 'https://alice.com/'},
                'content': 'I hereby ☕ post',
                'content_is_html': True,
            },
        })

    @patch.object(util.session, 'get')
    def test_web_delete_of_post_bridged_to_atproto(self, mock_get):
        """Web Delete (410) of a post removes it from the ATProto repo.

        Web user alice.com , did:plc:alice
        Post is https://alice.com/post
        """
        alice = self.make_web_user('alice.com', enabled_protocols=['atproto'],
                                   did='did:plc:alice')

        # web post bridged to ATProto
        repo = self.storage.load_repo('did:plc:alice')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.storage.commit(repo, arroba.repo.Write(
            action=arroba.storage.Action.CREATE,
            collection='app.bsky.feed.post',
            rkey=tid,
            record={
                '$type': 'app.bsky.feed.post',
                'text': 'Hello from Web!',
                'createdAt': '2022-01-02T03:04:05.000Z',
            },
        ))
        self.assertIsNotNone(repo.get_record('app.bsky.feed.post', tid))

        at_uri = f'at://did:plc:alice/app.bsky.feed.post/{tid}'
        obj = self.store_object(id='https://alice.com/post', source_protocol='web',
                                copies=[Target(uri=at_uri, protocol='atproto')])

        # delete with 410 response
        mock_get.return_value = requests_response('', status=410)
        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, resp.status_code)

        # check that the record was deleted from the repo
        repo = self.storage.load_repo('did:plc:alice')
        self.assertIsNone(repo.get_record('app.bsky.feed.post', tid))

    @patch.object(util.session, 'post', return_value=requests_response(''))
    @patch.object(util.session, 'get', return_value=requests_response("""\
<html>
  <body class="h-card"><a rel="me" href="/">me</a> #nobridge</body>
</html>""", url='https://alice.com/'))
    def test_web_nobridge_update_profile_deletes_user_deactivates_atproto_repo(
            self, mock_get, mock_post):
        """Web user adds #nobridge and updates their profile.

        Should delete their bridged accounts.

        Web user alice.com, did:plc:alice
        ActivityPub user bob@inst, https://inst/bob,
        """
        # users
        alice = self.make_web_user('alice.com', 'did:plc:alice')
        self.assertTrue(alice.is_enabled(ATProto))
        self.assertTrue(alice.is_enabled(ActivityPub))

        bob = self.make_ap_user('https://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # update profile
        resp = self.client.post('/web/alice.com/update-profile')
        self.assertEqual(302, resp.status_code)

        # should be deleted everywhere
        self.assertEqual('nobridge', alice.key.get().status)

        self.assertEqual('deactivated', self.storage.load_repo('did:plc:alice').status)

        self.assertEqual(1, mock_post.call_count)
        args, kwargs = mock_post.call_args
        self.assertEqual((bob.obj.as2['inbox'],), args)
        self.assert_equals({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Delete',
            'id': 'http://localhost/r/https://alice.com/#bridgy-fed-delete-user-all-2022-01-02T03:04:05+00:00',
            'actor': 'http://localhost/alice.com',
            'object': 'http://localhost/alice.com',
        }, json_loads(kwargs['data']), ignore=['@context', 'contentMap', 'to', 'cc'])

    @patch.object(util.session, 'post', return_value=requests_response(''))
    @patch.object(util.session, 'get', return_value=requests_response("""\
<html><body class="h-card">
  <a class="u-url" href="/"></a>
  <a class="u-url" href="acct:fooey@alice.com"></a>
</body></html>""", url='https://alice.com/'))
    def test_web_acct_url_update_profile_gets_custom_username(
            self, mock_get, mock_post):
        """Web user has an acct: u-url and updates their profile.

        We should see it and use it as a custom username.

        Web user alice.com
        """
        alice = self.make_web_user('alice.com', None)
        alice.has_redirects = True
        alice.put()
        self.assertTrue(alice.is_enabled(ActivityPub))

        bob = self.make_ap_user('https://inst/bob')
        Follower.get_or_create(to=alice, from_=bob)

        # update profile
        resp = self.client.post('/web/alice.com/update-profile')
        self.assertEqual(302, resp.status_code)

        alice = alice.key.get()
        self.assertEqual('fooey', alice.username())
        self.assertEqual('@fooey@alice.com', alice.handle_as(ActivityPub))

    # TODO: native ATProto user with both Bluesky and Spark profiles => ActivityPub.
    # the actor should come from the Bluesky profile, and a Spark profile commit
    # shouldn't clobber it.
    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_activitypub_profile_update_to_atproto_bluesky_and_spark(self, _):
        """ActivityPub user with only a Bluesky profile updates their profile twice.

        The first update creates their Spark profile, the second updates both.

        ActivityPub user https://inst/alice , did:plc:alice
        """
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice')
        repo = self.storage.load_repo('did:plc:alice')
        self.storage.commit(repo, arroba.repo.Write(
            action=arroba.storage.Action.CREATE,
            collection='app.bsky.actor.profile',
            rkey='self',
            record={'$type': 'app.bsky.actor.profile', 'displayName': 'My Name'}))

        profile = {
            'description': 'New bio\n\n🌉 bridged from ⁂ https://inst/@alice by https://fed.brid.gy/',
            'bridgyOriginalDescription': 'New bio',
            'bridgyOriginalUrl': 'https://inst/@alice',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst/alice',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed-activitypub'}],
            },
        }

        link_rkeys = None
        for name in 'One', 'Two':
            blog = f'https://{name.lower()}.blog/'
            body = json_dumps({
                '@context': 'https://www.w3.org/ns/activitystreams',
                'type': 'Update',
                'id': f'https://inst/alice#{name}',
                'actor': 'https://inst/alice',
                'object': add_key({
                    'type': 'Person',
                    'id': 'https://inst/alice',
                    'name': name,
                    'summary': 'New bio',
                    'icon': {'type': 'Image', 'url': 'http://new-pic'},
                    'url': 'https://inst/@alice',
                    'attachment': [{
                        'type': 'PropertyValue',
                        'name': f'Blog {name}',
                        'value': f'<a href="{blog}" target="_blank" rel="nofollow noopener me" translate="no"><span class="invisible">https://</span><span class="">{name.lower()}.blog/</span><span class="invisible"></span></a>',
                    }],
                }),
            })
            headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
            resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
            self.assertEqual(202, resp.status_code)

            # the second update updates the same link records in place
            contents = self.storage.load_repo('did:plc:alice').get_contents()
            links = contents['app.bsky.actor.link']
            if link_rkeys:
                self.assertEqual(link_rkeys, list(links.keys()))
            link_rkeys = list(links.keys())
            self.assertEqual(2, len(link_rkeys))

            link_records = [{
                '$type': 'app.bsky.actor.link',
                'url': 'https://inst/@alice',
                'createdAt': '1970-01-01T00:00:00.000Z',
            }, {
                '$type': 'app.bsky.actor.link',
                'url': blog,
                'title': f'Blog {name}',
                'createdAt': '1970-01-01T00:00:00.000Z',
            }]
            self.assert_equals({
                'app.bsky.actor.profile': {'self': {
                    **profile,
                    '$type': 'app.bsky.actor.profile',
                    'displayName': name,
                    'website': 'https://inst/@alice',
                    'links': [{
                        'uri': f'at://did:plc:alice/app.bsky.actor.link/{rkey}',
                        'cid': arroba.util.dag_cbor_cid(record).encode('base32'),
                    } for rkey, record in zip(link_rkeys, link_records)],
                }},
                'so.sprk.actor.profile': {'self': {
                    **profile,
                    '$type': 'so.sprk.actor.profile',
                    'displayName': name,
                    'website': 'https://inst/@alice',
                }},
                'app.bsky.actor.link': dict(zip(link_rkeys, link_records)),
            }, contents)

            self.assertEqual([
                'at://did:plc:alice/app.bsky.actor.profile/self',
                'at://did:plc:alice/so.sprk.actor.profile/self',
            ] + [f'at://did:plc:alice/app.bsky.actor.link/{rkey}'
                 for rkey in link_rkeys],
                alice.obj_key.get().get_copies(ATProto))

    @patch.object(util.session, 'get', return_value=requests_response("""\
<html><body class="h-card">
  <a class="u-url p-name" href="/">Alice Updated</a>
  <p class="p-summary">New bio</p>
</body></html>""", url='https://alice.com/'))
    def test_web_profile_update_to_atproto_bluesky_and_spark(self, _):
        """Web user with only a Bluesky profile updates their profile via /web-site.

        Web user alice.com , did:plc:alice
        """
        alice = self.make_web_user('alice.com', did='did:plc:alice')
        repo = self.storage.load_repo('did:plc:alice')
        self.storage.commit(repo, arroba.repo.Write(
            action=arroba.storage.Action.CREATE,
            collection='app.bsky.actor.profile',
            rkey='self',
            record={'$type': 'app.bsky.actor.profile'}))

        resp = self.client.post('/web/alice.com/update-profile')
        self.assertEqual(302, resp.status_code)

        profile = {
            'displayName': 'Alice Updated',
            'description': 'New bio',
            'website': 'https://alice.com/',
            'bridgyOriginalUrl': 'https://alice.com/',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://alice.com/',
                    'rel': 'canonical',
                    'mediaType': 'text/html',
                }],
            },
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': 'bridged-from-bridgy-fed-web'}],
            },
        }
        contents = self.storage.load_repo('did:plc:alice').get_contents()
        [(link_rkey, link)] = contents['app.bsky.actor.link'].items()
        link_uri = f'at://did:plc:alice/app.bsky.actor.link/{link_rkey}'
        self.assert_equals({
            'app.bsky.actor.profile': {'self': {
                **profile,
                '$type': 'app.bsky.actor.profile',
                'links': [{
                    'uri': link_uri,
                    'cid': arroba.util.dag_cbor_cid(link).encode('base32'),
                }],
            }},
            'so.sprk.actor.profile': {'self': {
                **profile,
                '$type': 'so.sprk.actor.profile',
            }},
            'app.bsky.actor.link': {link_rkey: {
                '$type': 'app.bsky.actor.link',
                'url': 'https://alice.com/',
                'createdAt': '1970-01-01T00:00:00.000Z',
            }},
        }, contents)

        self.assertEqual([
            'at://did:plc:alice/app.bsky.actor.profile/self',
            'at://did:plc:alice/so.sprk.actor.profile/self',
            link_uri,
        ], alice.obj_key.get().get_copies(ATProto))

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_atproto_mention_activitypub(self, mock_get, mock_post):
        """Bluesky @-mention of *.ap.brid.gy user.

        ATProto user alice.com, did:plc:alice
        ActivityPub user bob@inst, https://inst/bob, bob.inst.ap.brid.gy, did:plc:bob
        """
        alice = self.make_atproto_user('did:plc:alice')
        bob = self.make_ap_user('https://inst/bob', 'did:plc:bob')

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'maybe if @bob.inst.ap.brid.gy and Alf meet up',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:bob',
                }],
                'index': {
                    'byteEnd': 29,
                    'byteStart': 9,
                },
            }],
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.feed.post/123', record=post)

        self.assert_ap_deliveries(mock_post, ['https://inst/bob/inbox'],
                                  from_user=alice, data={
            'type': 'Create',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
                'url': ['http://localhost/r/https://bsky.app/profile/did:plc:alice/post/123', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'at://did:plc:alice/app.bsky.feed.post/123',
                }],
                'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
                'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2FwcC5ic2t5LmZlZWQucG9zdC8xMjM=',
                'content': '<p>maybe if <a class="mention h-card" href="https://inst/bob">@bob@inst</a> and Alf meet up</p>',
                'published': '2022-01-02T03:04:05.000Z',
                'tag': [{
                    'type': 'Mention',
                    'name': '@bob@inst',
                    'href': 'https://inst/bob',
                }],
            },
        }, ignore=['@context', 'contentMap', 'to', 'cc', 'interactionPolicy'])

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_atproto_undo_block_of_activitypub(self, mock_get, mock_post):
        """Bluesky undo of a block of an AP user.

        ATProto user alice.com, did:plc:alice
        ActivityPub user bob@inst, https://inst/bob, bob.inst.ap.brid.gy, did:plc:bob
        """
        alice = self.make_atproto_user('did:plc:alice')
        bob = self.make_ap_user('https://inst/bob', 'did:plc:bob')

        o = self.store_object(
            id='at://did:plc:alice/app.bsky.graph.block/123',
            source_protocol='atproto',
            our_as1={
                'objectType': 'activity',
                'verb': 'block',
                'id': 'at://did:plc:alice/app.bsky.graph.block/123',
                'object': 'https://inst/bob',
                'actor': 'did:plc:alice',
            })

        self.firehose(repo='did:plc:alice', action='delete', seq=123,
                      path='app.bsky.graph.block/123')

        self.assert_ap_deliveries(mock_post, [bob.obj.as2['inbox']], from_user=alice,
                                  data={
            'type': 'Undo',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.graph.block/123#undo',
            'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
            'object': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.graph.block/123',
        }, ignore=['@context', 'contentMap', 'to', 'cc'])

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_activitypub_undo_block_of_atproto(self, mock_get, mock_post):
        """ActivityPub undo of a block of an ATProto user.

        ActivityPub user alice@inst, https://inst/alice, did:plc:alice
        ATProto user bob.com, did:plc:bob
        """
        alice = self.make_ap_user('https://inst/alice', 'did:plc:alice')
        bob = self.make_atproto_user('did:plc:bob')

        # create a block record in alice's ATProto repo
        repo = self.storage.load_repo('did:plc:alice')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.storage.commit(repo, arroba.repo.Write(
            action=arroba.storage.Action.CREATE,
            collection='app.bsky.graph.block',
            rkey=tid,
            record={
                '$type': 'app.bsky.graph.block',
                'subject': 'did:plc:bob',
                'createdAt': '2022-01-02T03:04:05.000Z',
            },
        ))

        block_obj = self.store_object(
            id='https://inst/block',
            source_protocol='activitypub',
            our_as1={
                'objectType': 'activity',
                'verb': 'block',
                'id': 'https://inst/block',
                'actor': 'https://inst/alice',
                'object': 'did:plc:bob',
            },
            copies=[Target(uri=f'at://did:plc:alice/app.bsky.graph.block/{tid}',
                          protocol='atproto')])

        body = json_dumps({
            'type': 'Undo',
            'id': 'https://inst/undo-block',
            'actor': 'https://inst/alice',
            'object': 'https://inst/block',
        })
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        repo = self.storage.load_repo('did:plc:alice')
        self.assertIsNone(repo.get_record('app.bsky.graph.block', tid))

    def test_activitypub_like_by_disabled_user_of_atproto_post(self):
        """AP like of Bluesky post by an AP user who's not enabled for ATProto.

        ActivityPub user @alice@inst , https://inst/alice , did:plc:alice
        Block is https://inst/block
        Like is https://inst/like
        """
        alice = self.make_ap_user('https://inst/alice', 'did:plc:alice')
        alice = ActivityPub.get_by_id('https://inst/alice')  # cache
        alice.disable_protocol(ATProto)

        repo = self.storage.load_repo('did:plc:alice')
        self.storage.deactivate_repo(repo)
        last_seq = self.storage.sequences.last(firehose.SUBSCRIBE_REPOS_NSID)

        bob = self.make_atproto_user('did:plc:bob')
        Follower.get_or_create(to=alice, from_=bob)

        Object(id='at://did:plc:bob/app.bsky.feed.post/123',
               bsky={**POST_BSKY, 'cid': 'sydd'}).put()

        # inbox delivery
        body = json_dumps({
            'type': 'Like',
            'id': 'http://inst/like',
            'actor': 'https://inst/alice',
            'object': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/123',
        })

        headers = sign('/ap/did:plc:bob/inbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/did:plc:bob/inbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code)

        self.assertFalse(alice.key.get().is_enabled(ATProto))
        self.assertEqual('deactivated', self.storage.load_repo('did:plc:alice').status)

        last = self.storage.sequences.last(firehose.SUBSCRIBE_REPOS_NSID)
        self.assertEqual(last_seq, last)

    @patch.object(util.session, 'post', side_effect=[
        requests_response('OK'),  # create DID
        requests_response({       # createReport
            'id': 3,
            'reportedBy': 'did:plc:alice',
            'reasonType': 'com.atproto.moderation.defs#reasonOther',
            'reason': '',
            'subject': {
                '$type': 'com.atproto.repo.strongRef',
                'uri': 'at://did:plc:alice/app.bsky.actor.profile/self',
                'cid': 'alice+sidd',
            },
            'createdAt': NOW.isoformat(),
        }),
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response(PROFILE_GETRECORD),
        requests_response(DID_DOC),
    ])
    def test_activitypub_server_actor_flag_to_atproto_report(
            self, mock_get, mock_post):
        """AP Flag activity from server actor translates to Bluesky report.

        ActivityPub user @actor@inst , https://inst/actor , did:plc:actor
          creates new ATProto repo for them
        """
        self.make_user(id='https://inst/actor', cls=ActivityPub,
                       obj_as2=add_key({
                           'type': 'Person',
                           'id': 'https://inst/actor',
                           'preferredUsername': 'inst',
                       }))

        # deliver flag
        body = json_dumps({
            'type': 'Flag',
            'id': 'http://inst/flag',
            'actor': 'https://inst/actor',
            'object': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.actor.profile/self',
        })
        headers = sign('/bsky.brid.gy/inbox', body, key_id='https://inst/actor')
        resp = self.client.post('/bsky.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        # check results
        user = ActivityPub.get_by_id('https://inst/actor')
        self.assertTrue(user.is_enabled(ATProto))

        mock_post.assert_called_with(
            'https://mod.service.invalid/xrpc/com.atproto.moderation.createReport',
            json={
                '$type': 'com.atproto.moderation.createReport#input',
                'reasonType': 'com.atproto.moderation.defs#reasonOther',
                'reason': '',
                'subject': {
                    '$type': 'com.atproto.repo.strongRef',
                    'uri': 'at://did:plc:alice/app.bsky.actor.profile/self',
                    'cid': 'alice+sidd',
                },
            }, data=None, headers=ANY)

    def test_atproto_convert_hashtag_to_activitypub_preserves_bsky_app_link(self):
        alice = self.make_atproto_user('did:plc:alice')
        bob = self.make_ap_user('https://inst/bob', 'did:plc:bob')

        obj = Object(id='at://did:plc:alice/post/123', bsky={
            '$type': 'app.bsky.feed.post',
            'text': 'My #original post',
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#tag',
                    'tag': 'original',
                }],
                'index': {
                    'byteStart': 3,
                    'byteEnd': 12,
                },
            }],
        })
        self.assert_equals({
            'type': 'Note',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/post/123',
            'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL3Bvc3QvMTIz',
            'content': '<p>My <a class="hashtag" rel="tag" href="https://bsky.app/search?q=%23original">#original</a> post</p>',
            'contentMap': {
                'en': '<p>My <a class="hashtag" rel="tag" href="https://bsky.app/search?q=%23original">#original</a> post</p>',
            },
            'tag': [{
                'type': 'Hashtag',
                'name': '#original',
                'href': 'https://bsky.app/search?q=%23original',
            }],
        }, ActivityPub.convert(obj),
           ignore=['@context', 'attributedTo', 'to', 'interactionPolicy'])

    @patch.object(util.session, 'get', side_effect=[
        requests_response({**DID_DOC, 'alsoKnownAs': ['at://b.az']}),
        requests_response(PROFILE_GETRECORD),
    ])
    def test_convert_with_html_content_from_atproto_to_activitypub(self, mock_get):
        alice = self.make_atproto_user('did:plc:alice')
        alice = self.make_atproto_user('did:plc:bob', handle='b.ob')

        obj = Object(id='at://did:plc:alice/post/123', source_protocol='atproto',
                     bsky={
            '$type': 'app.bsky.feed.post',
            'text': '#foo bar @bob',
            'langs': ['en'],
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#tag',
                    'tag': 'foo',
                }],
                'index': {
                    'byteStart': 0,
                    'byteEnd': 4,
                },
            }, {
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#link',
                    'uri': 'http://bar',
                }],
                'index': {
                    'byteStart': 5,
                    'byteEnd': 8,
                },
            }, {
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:bob',
                }],
                'index': {
                    'byteStart': 9,
                    'byteEnd': 13,
                },
            }],
        })

        expected_content = '<p><a class="hashtag" rel="tag" href="https://bsky.app/search?q=%23foo">#foo</a> <a href="http://bar">bar</a> <a class="mention h-card" href="https://bsky.brid.gy/ap/https://bsky.app/profile/did:plc:bob">@b.ob@bsky.brid.gy</a></p>'
        expected = {
            'type': 'Note',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/post/123',
            'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
            'content': expected_content,
            'contentMap': {'en': expected_content},
            'tag': [{
                'type': 'Hashtag',
                'name': '#foo',
                'href': 'https://bsky.app/search?q=%23foo',
            }, {
                'type': 'Article',
                'name': 'bar',
                'url': 'http://bar',
            }, {
                'type': 'Mention',
                'name': '@b.ob@bsky.brid.gy',
                'href': 'https://bsky.brid.gy/ap/https://bsky.app/profile/did:plc:bob',
            }],
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'at://did:plc:alice/post/123',
            },
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL3Bvc3QvMTIz',
        }
        self.assert_equals(expected, ActivityPub.convert(obj),
                           ignore=['@context', 'to'])

    def test_convert_quote_with_html_content_from_atproto_to_activitypub(self):
        self.make_atproto_user('did:plc:alice', handle='alice.com')
        self.make_atproto_user('did:plc:bob', handle='b.ob')
        self.make_atproto_user('did:plc:eve', handle='e.ve')
        self.store_object(id='at://did:plc:bob/app.bsky.feed.post/123',
                          source_protocol='atproto', bsky={
            '$type': 'app.bsky.feed.post',
            'text': 'quoted',
        })

        obj = Object(id='at://did:plc:alice/post/123', source_protocol='atproto',
                     bsky={
            '$type': 'app.bsky.feed.post',
            'text': "a @b c",
            'langs': ['en'],
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {
                    'cid': 'bafyfoo',
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                },
            },
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:eve',
                }],
                'index': {
                    'byteStart': 2,
                    'byteEnd': 4,
                },
            }],
        })

        expected_content = '<p>a <a class="mention h-card" href="https://bsky.brid.gy/ap/https://bsky.app/profile/did:plc:eve">@e.ve@bsky.brid.gy</a> c<span class="quote-inline"><br><br>RE: <a href="https://bsky.app/profile/did:plc:bob/post/123">https://bsky.app/profile/did:plc:bob/post/123</a></span></p>'
        expected = {
            'type': 'Note',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/post/123',
            'url': 'http://localhost/r/https://bsky.app/profile/xyz',
            'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
            'content': expected_content,
            'contentMap': {'en': expected_content},
            'quoteUrl': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/123',
            'quote': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/123',
            '_misskey_quote': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/123',
            'quoteAuthorization': 'https://bsky.brid.gy/ap/did:plc:bob/stamp/quote/aHR0cHM6Ly9ic2t5LmJyaWQuZ3kvY29udmVydC9hcC9hdDovL2RpZDpwbGM6Ym9iL2FwcC5ic2t5LmZlZWQucG9zdC8xMjM=/aHR0cHM6Ly9ic2t5LmJyaWQuZ3kvY29udmVydC9hcC9hdDovL2RpZDpwbGM6YWxpY2UvcG9zdC8xMjM=',
            'tag': [{
                'type': 'Mention',
                'name': '@e.ve@bsky.brid.gy',
                'href': 'https://bsky.brid.gy/ap/https://bsky.app/profile/did:plc:eve',
            }, {
                'type': 'Link',
                'href': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/123',
                'name': 'RE: https://bsky.app/profile/did:plc:bob/post/123',
                'mediaType': 'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
            }],
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'at://did:plc:alice/post/123',
            },
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL3Bvc3QvMTIz',
        }
        self.assert_equals(expected, ActivityPub.convert(obj),
                           ignore=['@context', 'to'])

    @patch.object(util.session, 'post')
    def test_nostr_post_to_activitypub_follower(self, mock_post):
        """Nostr post delivered to ActivityPub follower.

        Nostr user bob@nos.tr (NPUB_URI) (bob)
        ActivityPub follower https://inst/alice
        """
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])
        alice = self.make_ap_user('https://inst/alice')

        nostr_hub.init(subscribe=False)

        Follower.get_or_create(to=bob, from_=alice)

        post_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': PUBKEY,
            'content': 'Hello from Nostr!',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', post_event],
            ['EOSE', 'sub123'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=2)

        post_id = 'nostr:' + post_event['id']
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Create',
            'id': f'https://nostr.brid.gy/convert/ap/{post_id}#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': f'https://nostr.brid.gy/ap/{bob.key.id()}',
            'object': {
                'type': 'Note',
                'id': f'https://nostr.brid.gy/convert/ap/{post_id}',
                'attributedTo': f'https://nostr.brid.gy/ap/{bob.key.id()}',
                'content': '<p>Hello from Nostr!</p>',
                'contentMap': {'en': '<p>Hello from Nostr!</p>'},
                'published': '2022-01-02T03:04:05+00:00',
                'url': [f'http://localhost/r/https://njump.me/{bech32_encode("note", post_event["id"])}', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': f'nostr:{post_event["id"]}',
                }],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://nostr.brid.gy/ap/replies/bm9zdHI6ZjhmMTk3YjVkZTg0NWVhMDQ4YTFlMDEwODAxYmQxNGQ5YTk0ZmY1ZDkyZWFlMjUwNDhiZDhmMTI1YjRhOTE4Yw==',
            },
            'published': '2022-01-02T03:04:05+00:00',
        }, ignore=['@context', 'to'])

    def test_nostr_post_to_atproto_follower(self):
        """Nostr post delivered to ATProto follower.

        Nostr user bob@nos.tr (NPUB_URI)
        ATProto follower did:plc:alice
        """
        bob = self.make_nostr_user(enabled_protocols=['atproto'], did='did:plc:bob')
        alice = self.make_atproto_user('did:plc:alice')

        nostr_hub.init(subscribe=False)

        Follower.get_or_create(to=bob, from_=alice)

        post_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': bob.hex_pubkey(),
            'content': 'Hello from Nostr!',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', post_event],
            ['EOSE', 'sub123'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=2)

        repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({'app.bsky.feed.post': {tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'Hello from Nostr!',
            'bridgyOriginalText': 'Hello from Nostr!',
            'bridgyOriginalUrl': f'https://njump.me/{bech32_encode("note", post_event["id"])}',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': f'nostr:{post_event["id"]}',
                    'rel': 'canonical',
                }],
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }}}, repo.get_contents())

    @patch.object(util.session, 'post')
    def test_nostr_post_mentions_activitypub_and_atproto_users(self, mock_post):
        """Nostr post with NIP-27 mentions delivered to AP and ATProto users.

        Nostr user bob@nos.tr (PUBKEY_URI)
        ActivityPub user https://inst/alice (bridged to Nostr)
        ATProto user did:plc:charlie (bridged to Nostr)
        """
        bob = self.make_nostr_user(enabled_protocols=['activitypub', 'atproto'],
                                   did='did:plc:bob')
        self.assertEqual(PUBKEY, bob.hex_pubkey())
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['nostr', 'atproto'],
                                  nostr_key_bytes=bytes.fromhex(PRIVKEY_2))
        charlie = self.make_atproto_user('did:plc:charlie', handle='charl.ie',
                                         enabled_protocols=['nostr', 'activitypub'],
                                         nostr_key_bytes=bytes.fromhex(PRIVKEY_3))

        alice_uri = 'nostr:' + alice.npub()
        bob_uri = 'nostr:' + bob.npub()
        charlie_uri = 'nostr:' + charlie.npub()

        nostr_hub.init(subscribe=False)

        post_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': bob.hex_pubkey(),
            'content': f'Hi {bob_uri} and {alice_uri} and {charlie_uri}!',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', post_event],
            ['EOSE', 'sub123'],
        ]

        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=2)

        post_id = 'nostr:' + post_event["id"]

        # check AP delivery has Mention tags and handles in content
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Create',
            'id': f'https://nostr.brid.gy/convert/ap/{post_id}#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': f'https://nostr.brid.gy/ap/{bob.key.id()}',
            'object': {
                'type': 'Note',
                'id': f'https://nostr.brid.gy/convert/ap/{post_id}',
                'attributedTo': f'https://nostr.brid.gy/ap/{bob.key.id()}',
                'content': f'<p>Hi <a class="mention h-card" href="https://nostr.brid.gy/ap/{bob.key.id()}">@bob.nos.tr@nostr.brid.gy</a> and <a class="mention h-card" href="https://inst/alice">@alice@inst</a> and <a class="mention h-card" href="https://bsky.brid.gy/ap/did:plc:charlie">@charl.ie@bsky.brid.gy</a>!</p>',
                'tag': [{
                    'type': 'Mention',
                    'href': f'https://nostr.brid.gy/ap/{bob.key.id()}',
                    'name': '@bob.nos.tr@nostr.brid.gy',
                }, {
                    'type': 'Mention',
                    'href': 'https://inst/alice',
                    'name': '@alice@inst',
                }, {
                    'type': 'Mention',
                    'href': 'https://bsky.brid.gy/ap/did:plc:charlie',
                    'name': '@charl.ie@bsky.brid.gy',
                }],
                'published': '2022-01-02T03:04:05+00:00',
                'url': [f'http://localhost/r/https://njump.me/{bech32_encode("note", post_event["id"])}', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': f'nostr:{post_event["id"]}',
                }],
                'cc': ['https://inst/alice'],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://nostr.brid.gy/ap/replies/bm9zdHI6MGQxMjAxNGZjNWY4ZWYwODJjOTUzNGIzNzI1MTE3MDI5N2FiNWMyNjY4NTE3OGNjMjZhNGM0ZDQ0YTliMzIwZA==',
            },
            'published': '2022-01-02T03:04:05+00:00',
            'cc': ['https://inst/alice'],
        }, ignore=['@context', 'to', 'contentMap'])

        # check ATProto delivery has mention facets and handles in content
        bob_repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        text = 'Hi bob.nos.tr.nostr.brid.gy and alice.inst.ap.brid.gy and charl.ie!'
        self.assert_equals({'app.bsky.feed.post': {tid: {
            '$type': 'app.bsky.feed.post',
            'text': text,
            'bridgyOriginalText': text,
            'bridgyOriginalUrl': f'https://njump.me/{bech32_encode("note", post_event["id"])}',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': f'nostr:{post_event["id"]}',
                    'rel': 'canonical',
                }],
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:bob',
                }],
                'index': {
                    'byteStart': 3,
                    'byteEnd': 27,
                },
            }, {
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:alice',
                }],
                'index': {
                    'byteStart': 32,
                    'byteEnd': 53,
                },
            }, {
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:charlie',
                }],
                'index': {
                    'byteStart': 58,
                    'byteEnd': 66,
                },
            }],
        }}}, bob_repo.get_contents())

    @patch.object(util.session, 'post')
    def test_nostr_delete_post_to_activitypub_and_atproto(self, mock_post):
        """Nostr delete of a post, sent to AP and ATProto.

        Nostr user alice@nos.tr (PUBKEY_URI)
        AP follower https://inst/bob
        """
        alice = self.make_nostr_user(nip05='alice@nos.tr', did='did:plc:alice',
                                     enabled_protocols=['activitypub', 'atproto'])
        self.assertEqual(PUBKEY, alice.hex_pubkey())
        bob = self.make_ap_user('https://inst/bob')

        Follower.get_or_create(to=alice, from_=bob)

        repo = self.storage.load_repo('did:plc:alice')
        record = {
            '$type': 'app.bsky.feed.post',
            'text': 'hello world',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.storage.commit(repo, arroba.repo.Write(
            action=arroba.storage.Action.CREATE,
            collection='app.bsky.feed.post',
            rkey='abc',
            record=record,
        ))
        at_uri = 'at://did:plc:alice/app.bsky.feed.post/abc'
        self.assertEqual({'app.bsky.feed.post': {'abc': record}}, repo.get_contents())

        note = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': PUBKEY,
            'content': 'hello world',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        obj_id = 'nostr:' + note['id']
        self.store_object(id=obj_id, nostr=note, source_protocol='nostr',
                          copies=[Target(uri=at_uri, protocol='atproto')])

        # delete!
        delete = id_and_sign({
            'kind': KIND_DELETE,
            'pubkey': PUBKEY,
            'tags': [['e', note['id']]],
            'content': '',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', delete],
            ['EOSE', 'sub123'],
        ]

        nostr_hub.init(subscribe=False)
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=2)

        # ATProto delete
        repo = self.storage.load_repo('did:plc:alice')
        self.assertEqual({}, repo.get_contents())

        # AP delivery
        self.assert_ap_deliveries(mock_post, ['https://inst/bob/inbox'],
                                  from_user=alice, data={
            'type': 'Delete',
            'id': f'https://nostr.brid.gy/convert/ap/nostr:{delete["id"]}',
            'actor': f'https://nostr.brid.gy/ap/{PUBKEY_URI}',
            'object': f'https://nostr.brid.gy/convert/ap/{obj_id}',
            'published': NOW.isoformat(),
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, ignore=['@context', 'to'])

    def test_activitypub_post_to_nostr_and_atproto_follower(self):
        """ActivityPub post delivered to Nostr and ATProto followers.

        ActivityPub user https://inst/alice
        Nostr follower bob@nos.tr (NPUB_URI)
        ATProto follower did:plc:eve
        """

        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['nostr', 'atproto'])
        bob = self.make_nostr_user()
        eve = self.make_atproto_user('did:plc:eve')

        Follower.get_or_create(to=alice, from_=eve)
        Follower.get_or_create(to=alice, from_=bob)

        expected_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': alice.hex_pubkey(),
            'content': 'Hello from ActivityPub!',
            'tags': [['proxy', 'https://inst/post', 'activitypub']],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        # post from AP
        create = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/post#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/alice',
                'content': 'Hello from ActivityPub!',
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)

        self.assertEqual(202, resp.status_code)

        # check that we sent to Nostr
        self.assert_equals([['EVENT', expected_event]], FakeConnection.sent)

        # check that we sent to ATProto
        repo = self.storage.load_repo('did:plc:alice')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({'app.bsky.feed.post': {tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'Hello from ActivityPub!',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'bridgyOriginalText': 'Hello from ActivityPub!',
            'bridgyOriginalUrl': 'https://inst/post',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst/post',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
        }}}, repo.get_contents())

        # check that we set Object.copies
        expected_at_uri = f'at://did:plc:alice/app.bsky.feed.post/{tid}'
        self.assert_equals([
            Target(protocol='atproto', uri=expected_at_uri),
            Target(protocol='nostr', uri='nostr:' + expected_event['id']),
        ], Object.get_by_id('https://inst/post').copies)

    def test_activitypub_post_mentions_self_atproto_and_nostr_users(self):
        """ActivityPub post with mentions of self, ATProto and Nostr users.

        ActivityPub user https://inst/alice (bridged to ATProto and Nostr)
        ATProto user did:plc:bob (bridged to Nostr)
        Nostr user PUBKEY_URI (bridged to ATProto)
        """
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['nostr', 'atproto'],
                                  nostr_key_bytes=bytes.fromhex(PRIVKEY_2))
        bob = self.make_atproto_user('did:plc:bob', handle='bob.com',
                                     enabled_protocols=['nostr'],
                                     nostr_key_bytes=bytes.fromhex(PRIVKEY_3))
        charlie = self.make_nostr_user(nip05='charlie@nos.tr', did='did:plc:charlie',
                                       enabled_protocols=['atproto'])

        expected_nostr_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': PUBKEY_2,
            'content': f'hi nostr:{NPUB_2} nostr:{NPUB_3} nostr:{NPUB}!',
            'tags': [
                ['proxy', 'https://inst/post', 'activitypub'],
                ['p', PUBKEY_2],
                ['p', PUBKEY_3],
                ['p', PUBKEY],
            ],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI_2)
        FakeConnection.to_receive = [
            ['OK', expected_nostr_event['id'], True, ''],
            ['OK', expected_nostr_event['id'], True, ''],
        ]

        # post from AP with mentions
        html_content = f"""<p>hi \
<span class="h-card" translate="no"><a href="https://inst/alice" class="u-url mention">@<span>alice</span></a></span> \
<span class="h-card" translate="no"><a href="https://bsky.brid.gy/r/https://bsky.app/profile/bob.com" class="u-url mention">@<span>bob.com</span></a></span> \
<span class="h-card" translate="no"><a href="https://nostr.brid.gy/ap/{charlie.key.id()}" class="u-url mention">@<span>charlie.nos.tr</span></a></span>\
!</p>"""
        create = {
            'type': 'Create',
            'id': 'https://inst/post#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/alice',
                'content': html_content,
                'tag': [{
                    'type': 'Mention',
                    'href': 'https://inst/alice',
                    'name': '@alice',
                }, {
                    'type': 'Mention',
                    'href': 'https://bsky.brid.gy/ap/did:plc:bob',
                    'name': '@bob.com@bsky.brid.gy',
                }, {
                    'type': 'Mention',
                    'href': f'https://nostr.brid.gy/ap/{charlie.key.id()}',
                    'name': '@charlie.nos.tr@nostr.brid.gy',
                }],
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        # check that we sent to ATProto with mention facets for all three
        repo = self.storage.load_repo('did:plc:alice')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({'app.bsky.feed.post': {tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'hi @alice @bob.com @charlie.nos.tr!',
            'bridgyOriginalText': html_content,
            'bridgyOriginalUrl': 'https://inst/post',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst/post',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:alice',
                }],
                'index': {
                    'byteStart': 3,
                    'byteEnd': 9,
                },
            }, {
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:bob',
                }],
                'index': {
                    'byteStart': 10,
                    'byteEnd': 18,
                },
            }, {
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:charlie',
                }],
                'index': {
                    'byteStart': 19,
                    'byteEnd': 34,
                },
            }],
        }}}, repo.get_contents())

        # check that we sent to Nostr with NIP-27 URIs for all three mentions
        self.assert_equals([
            ['EVENT', expected_nostr_event],
            ['EVENT', expected_nostr_event],
        ], FakeConnection.sent)

    def test_activitypub_update_article_to_nostr(self):
        """ActivityPub user updates article, delivered to Nostr follower.

        ActivityPub user https://inst/alice
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_ap_user('https://inst/alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])

        Follower.get_or_create(to=alice, from_=bob)

        self.store_object(
            id='https://inst/post',
            source_protocol='activitypub',
            copies=[Target(uri='nostr:' + ID, protocol='nostr')],
        )

        expected_event = id_and_sign({
                'kind': KIND_ARTICLE,
                'pubkey': alice.hex_pubkey(),
                'content': 'Updated content!',
                'tags': [
                    ['d', 'https://inst/post'],
                    ['proxy', 'https://inst/post', 'activitypub'],
                ],
                'created_at': NOW_SECONDS,
            }, privkey=alice.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        update = {
            'type': 'Update',
            'id': 'https://inst/post#update',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Article',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/alice',
                'displayName': 'My article',
                'content': 'Updated content!',
            },
        }
        body = json_dumps(update)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_equals([['EVENT', expected_event]], FakeConnection.sent)

        self.assert_equals([
            Target(protocol='nostr', uri='nostr:' + expected_event['id']),
        ], Object.get_by_id('https://inst/post').copies)

    @patch.object(util.session, 'get', return_value=requests_response(
        'thumb contents', content_type='image/jpeg'))
    def test_activitypub_post_link_preview_to_atproto(self, mock_get):
        """ActivityPub post with FEP-8967 Link attachment, delivered to ATProto.

        https://github.com/snarfed/bridgy-fed/issues/2286

        ActivityPub user https://inst/alice
        """
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['atproto'])

        create = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/post#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/alice',
                'content': 'check this out',
                'published': '2022-01-02T03:04:05.000Z',
                'to': [as2.PUBLIC_AUDIENCE],
                'attachment': {
                    'type': 'Link',
                    'href': 'https://example.com/article',
                    'preview': {
                        'type': 'Article',
                        'name': 'An Article',
                        'summary': 'All about it',
                        'image': {
                            'url': {
                                'href': 'https://example.com/thumb.jpg',
                                'mediaType': 'image/jpeg',
                            },
                        },
                    },
                },
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        repo = self.storage.load_repo('did:plc:alice')
        records = repo.get_contents()['app.bsky.feed.post']
        tid = list(records.keys())[0]
        self.assert_equals({tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'check this out',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'https://example.com/article',
                    'title': 'An Article',
                    'description': 'All about it',
                    'thumb': {
                        '$type': 'blob',
                        'ref': CID.decode('bafkreihq3u4bvn2aek2i7f5wnhomwemfa5ia4vyflhmmqptpnks4xipv3e'),
                        'mimeType': 'image/jpeg',
                        'size': 14,
                    },
                },
            },
            'bridgyOriginalText': 'check this out',
            'bridgyOriginalUrl': 'https://inst/post',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst/post',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
        }}, records)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(test_atproto.METAFORMATS_HTML, url='http://orig.co/post'),
        requests_response('blob contents', content_type='image/png'),
    ])
    def test_activitypub_post_bare_link_attachment_to_atproto(self, mock_get):
        """ActivityPub post with bare FEP-8967 Link attachment, eg from Mastodon.

        We should fetch the link preview for the attached link, not the first
        link in content.

        https://github.com/snarfed/bridgy-fed/issues/2286

        ActivityPub user https://inst/alice
        """
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['atproto'])

        content = 'see <a href="http://other/link">this</a> and <a href="http://orig.co/post">that</a>'
        create = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/post#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/alice',
                'content': content,
                'published': '2022-01-02T03:04:05.000Z',
                'to': [as2.PUBLIC_AUDIENCE],
                'attachment': {
                    'type': 'Link',
                    'href': 'http://orig.co/post',
                },
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_req(mock_get, 'http://orig.co/post')

        repo = self.storage.load_repo('did:plc:alice')
        records = repo.get_contents()['app.bsky.feed.post']
        tid = list(records.keys())[0]
        self.assert_equals({tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'see this and that',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'http://orig.co/post',
                    'title': 'Titull',
                    'description': 'Descrypshun',
                    'thumb': {
                        '$type': 'blob',
                        'ref': test_atproto.BLOB_CID,
                        'mimeType': 'image/png',
                        'size': 13,
                    },
                },
            },
            'bridgyOriginalText': content,
            'bridgyOriginalUrl': 'https://inst/post',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst/post',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
        }}, records, ignore=['facets'])

    @patch.object(util.session, 'get', return_value=requests_response(
        'cover image contents', content_type='image/jpeg'))
    def test_activitypub_create_article_to_atproto(self, mock_get):
        """ActivityPub user creates article, delivered to ATProto.

        ActivityPub user https://inst/alice
        """
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['atproto'])

        create = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/article#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Article',
                'id': 'https://inst/article',
                'attributedTo': 'https://inst/alice',
                'name': 'My Great Article',
                'summary': 'This is a summary of the article',
                'content': 'This is the full content of the article with much more detail.',
                'published': '2022-01-02T03:04:05.000Z',
                'updated': '2022-01-03T04:05:06.000Z',
                'image': 'https://inst/cover.jpg',
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        # check that we created both app.bsky.feed.post and site.standard.document
        repo = self.storage.load_repo('did:plc:alice')
        contents = repo.get_contents()
        post_tid = list(contents['app.bsky.feed.post'].keys())[0]
        doc_tid = list(contents['site.standard.document'].keys())[0]
        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'This is a summary of the article',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'https://inst/article',
                    'title': 'My Great Article',
                    'description': 'This is the full content of the article with much more detail.',
                    'thumb': {
                        '$type': 'blob',
                        'ref': CID.decode('bafkreienspp4shecijw6syyhcabwei4bquias7zx6hlldbr5ckz55r2evq'),
                        'mimeType': 'image/jpeg',
                        'size': 20,
                    },
                },
            },
            'bridgyOriginalText': 'This is the full content of the article with much more detail.',
            'bridgyOriginalUrl': 'https://inst/article',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://inst/article',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
        }
        self.assert_equals({
            'app.bsky.feed.post': {post_tid: post},
            'site.standard.document': {doc_tid: {
                '$type': 'site.standard.document',
                'site': 'https://inst',
                'path': '/article',
                'title': 'My Great Article',
                'description': 'This is a summary of the article',
                'textContent': 'This is the full content of the article with much more detail.',
                'coverImage': {
                    '$type': 'blob',
                    'ref': CID.decode('bafkreienspp4shecijw6syyhcabwei4bquias7zx6hlldbr5ckz55r2evq'),
                    'mimeType': 'image/jpeg',
                    'size': 20,
                },
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{
                        'href': 'https://inst/article',
                        'rel': 'canonical',
                        'mediaType': 'application/activity+json',
                    }],
                },
                'bskyPostRef': {
                    'uri': f'at://did:plc:alice/app.bsky.feed.post/{post_tid}',
                    'cid': arroba.util.dag_cbor_cid(post).encode('base32'),
                },
                'publishedAt': '2022-01-02T03:04:05.000Z',
                'updatedAt': '2022-01-03T04:05:06.000Z',
            }},
        }, repo.get_contents())

        # check that we set Object.copies with both records
        expected_post_uri = f'at://did:plc:alice/app.bsky.feed.post/{post_tid}'
        expected_doc_uri = f'at://did:plc:alice/site.standard.document/{doc_tid}'
        self.assert_equals([
            Target(protocol='atproto', uri=expected_post_uri),
            Target(protocol='atproto', uri=expected_doc_uri),
        ], Object.get_by_id('https://inst/article').copies)

    @patch.object(util.session, 'get', return_value=requests_response(
        'image contents', content_type='image/jpeg'))
    def test_activitypub_create_post_with_image_to_atproto_bluesky_and_spark(self, _):
        """ActivityPub user creates post with image, delivered to ATProto.

        ActivityPub user https://inst/alice , did:plc:alice
        """
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['atproto'])

        body = json_dumps({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/post#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/alice',
                'content': 'My post',
                'published': '2022-01-02T03:04:05.000Z',
                'attachment': [{
                    'type': 'Image',
                    'url': 'https://inst/pic.jpg',
                    'name': 'my alt text',
                }],
            },
        })
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        contents = self.storage.load_repo('did:plc:alice').get_contents()
        bsky_tid = list(contents['app.bsky.feed.post'].keys())[0]
        spark_tid = list(contents['so.sprk.feed.post'].keys())[0]
        blob = {
            '$type': 'blob',
            'ref': CID.decode('bafkreiewmu2zbbhkvp3qjevgxvjyqcvymmiy7jsmitxz4frd57g2n2a47u'),
            'mimeType': 'image/jpeg',
            'size': 14,
        }
        self.assertEqual({
            'app.bsky.feed.post': {bsky_tid: {
                '$type': 'app.bsky.feed.post',
                'text': 'My post',
                'createdAt': '2022-01-02T03:04:05.000Z',
                'embed': {
                    '$type': 'app.bsky.embed.images',
                    'images': [{
                        '$type': 'app.bsky.embed.images#image',
                        'image': blob,
                        'alt': 'my alt text',
                    }],
                },
                'bridgyOriginalText': 'My post',
                'bridgyOriginalUrl': 'https://inst/post',
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{
                        'href': 'https://inst/post',
                        'rel': 'canonical',
                        'mediaType': 'application/activity+json',
                    }],
                },
            }},
            'so.sprk.feed.post': {spark_tid: {
                '$type': 'so.sprk.feed.post',
                'caption': {'text': 'My post'},
                'createdAt': '2022-01-02T03:04:05.000Z',
                'media': {
                    '$type': 'so.sprk.media.images',
                    'images': [{
                        'image': blob,
                        'alt': 'my alt text',
                    }],
                },
                'bridgyOriginalText': 'My post',
                'bridgyOriginalUrl': 'https://inst/post',
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{
                        'href': 'https://inst/post',
                        'rel': 'canonical',
                        'mediaType': 'application/activity+json',
                    }],
                },
            }},
        }, contents)

        self.assert_equals([
            Target(protocol='atproto',
                   uri=f'at://did:plc:alice/app.bsky.feed.post/{bsky_tid}'),
            Target(protocol='atproto',
                   uri=f'at://did:plc:alice/so.sprk.feed.post/{spark_tid}'),
        ], Object.get_by_id('https://inst/post').copies)

    @patch.object(util.session, 'get', side_effect=[
        requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/post"></a>
<time class="dt-published" datetime="2022-01-02T03:04:05+00:00"></time>
<div class="e-content">My post</div>
<video class="u-video" src="https://alice.com/vid.mp4"></video>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
        requests_response('video contents', content_type='video/mp4'),
    ])
    def test_web_post_with_video_to_atproto_bluesky_and_spark(self, _):
        """Web user creates post with video, delivered to ATProto.

        Web user alice.com , did:plc:alice
        """
        alice = self.make_web_user('alice.com', did='did:plc:alice')

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/post',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        contents = self.storage.load_repo('did:plc:alice').get_contents()
        bsky_tid = list(contents['app.bsky.feed.post'].keys())[0]
        spark_tid = list(contents['so.sprk.feed.post'].keys())[0]
        video = {
            'video': {
                '$type': 'blob',
                'ref': CID.decode('bafkreihlbhhpabcpjwmr7v2xcvet27fqd7pg3s2ys35d436attrfutuedi'),
                'mimeType': 'video/mp4',
                'size': 14,
            },
            'alt': '',
        }
        self.assertEqual({
            'app.bsky.feed.post': {bsky_tid: {
                '$type': 'app.bsky.feed.post',
                'text': 'My post',
                'createdAt': '2022-01-02T03:04:05.000Z',
                'embed': {**video, '$type': 'app.bsky.embed.video'},
                'bridgyOriginalText': 'My post',
                'bridgyOriginalUrl': 'https://alice.com/post',
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{
                        'href': 'https://alice.com/post',
                        'rel': 'canonical',
                        'mediaType': 'text/html',
                    }],
                },
            }},
            'so.sprk.feed.post': {spark_tid: {
                '$type': 'so.sprk.feed.post',
                'caption': {'text': 'My post'},
                'createdAt': '2022-01-02T03:04:05.000Z',
                'media': {**video, '$type': 'so.sprk.media.video'},
                'bridgyOriginalText': 'My post',
                'bridgyOriginalUrl': 'https://alice.com/post',
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{
                        'href': 'https://alice.com/post',
                        'rel': 'canonical',
                        'mediaType': 'text/html',
                    }],
                },
            }},
        }, contents)

        self.assert_equals([
            Target(protocol='atproto',
                   uri=f'at://did:plc:alice/app.bsky.feed.post/{bsky_tid}'),
            Target(protocol='atproto',
                   uri=f'at://did:plc:alice/so.sprk.feed.post/{spark_tid}'),
        ], Object.get_by_id('https://alice.com/post').copies)

    @patch.object(util.session, 'get', return_value=requests_response(
        'image contents', content_type='image/jpeg'))
    def test_activitypub_update_post_with_image_to_atproto_bluesky_and_spark(self, _):
        """ActivityPub user creates and then updates post with image.

        ActivityPub user https://inst/alice , did:plc:alice
        """
        alice = self.make_ap_user('https://inst/alice', did='did:plc:alice',
                                  enabled_protocols=['atproto'])

        note = {
            'type': 'Note',
            'id': 'https://inst/post',
            'attributedTo': 'https://inst/alice',
            'content': 'My post',
            'published': '2022-01-02T03:04:05.000Z',
            'attachment': [{
                'type': 'Image',
                'url': 'https://inst/pic.jpg',
                'name': 'my alt text',
            }],
        }
        for type, obj in (
                ('Create', note),
                ('Update', {
                    **note,
                    'content': 'My updated post',
                    'updated': '2022-01-03T04:05:06.000Z',
                }),
        ):
            body = json_dumps({
                '@context': 'https://www.w3.org/ns/activitystreams',
                'type': type,
                'id': f'https://inst/post#{type}',
                'actor': 'https://inst/alice',
                'object': obj,
            })
            headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
            resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
            self.assertEqual(202, resp.status_code)

        copies = Object.get_by_id('https://inst/post').get_copies(ATProto)
        self.assertEqual(['app.bsky.feed.post', 'so.sprk.feed.post'],
                         [arroba.util.parse_at_uri(copy)[1] for copy in copies])
        bsky_tid, spark_tid = [
            arroba.util.parse_at_uri(copy)[2] for copy in copies]

        blob = {
            '$type': 'blob',
            'ref': CID.decode('bafkreiewmu2zbbhkvp3qjevgxvjyqcvymmiy7jsmitxz4frd57g2n2a47u'),
            'mimeType': 'image/jpeg',
            'size': 14,
        }
        self.assertEqual({
            'app.bsky.feed.post': {bsky_tid: {
                '$type': 'app.bsky.feed.post',
                'text': 'My updated post',
                'createdAt': '2022-01-02T03:04:05.000Z',
                'embed': {
                    '$type': 'app.bsky.embed.images',
                    'images': [{
                        '$type': 'app.bsky.embed.images#image',
                        'image': blob,
                        'alt': 'my alt text',
                    }],
                },
                'bridgyOriginalText': 'My updated post',
                'bridgyOriginalUrl': 'https://inst/post',
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{
                        'href': 'https://inst/post',
                        'rel': 'canonical',
                        'mediaType': 'application/activity+json',
                    }],
                },
            }},
            'so.sprk.feed.post': {spark_tid: {
                '$type': 'so.sprk.feed.post',
                'caption': {'text': 'My updated post'},
                'createdAt': '2022-01-02T03:04:05.000Z',
                'media': {
                    '$type': 'so.sprk.media.images',
                    'images': [{
                        'image': blob,
                        'alt': 'my alt text',
                    }],
                },
                'bridgyOriginalText': 'My updated post',
                'bridgyOriginalUrl': 'https://inst/post',
                'community.lexicon.meta.links': {
                    '$type': 'community.lexicon.meta.links',
                    'links': [{
                        'href': 'https://inst/post',
                        'rel': 'canonical',
                        'mediaType': 'application/activity+json',
                    }],
                },
            }},
        }, self.storage.load_repo('did:plc:alice').get_contents())

    @patch.object(util.session, 'get', side_effect=[
        requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/post"></a>
<div class="e-content">My post</div>
<video class="u-video" src="https://alice.com/vid.mp4"></video>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
        requests_response('video contents', content_type='video/mp4'),
        requests_response('', status=410),
    ])
    def test_web_delete_post_with_video_from_atproto_bluesky_and_spark(self, _):
        """Web user creates and then deletes (410) post with video.

        Web user alice.com , did:plc:alice
        """
        alice = self.make_web_user('alice.com', did='did:plc:alice')

        for expected in ['app.bsky.feed.post', 'so.sprk.feed.post'], []:
            resp = self.post('/queue/webmention', data={
                'source': 'https://alice.com/post',
                'target': 'http://localhost/',
            })
            self.assertEqual(202, resp.status_code)

            contents = self.storage.load_repo('did:plc:alice').get_contents()
            self.assertEqual(expected, [type for type, records in contents.items()
                                        if records])

    def test_activitypub_delete_post_to_nostr(self):
        """ActivityPub user deletes already-bridged post, delivered to Nostr follower.

        ActivityPub user https://inst/alice
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_ap_user('https://inst/alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])

        Follower.get_or_create(to=alice, from_=bob)

        self.store_object(
            id='https://inst/post',
            source_protocol='activitypub',
            copies=[Target(uri='nostr:' + ID, protocol='nostr')],
        )

        delete = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Delete',
            'id': 'https://inst/post#delete',
            'actor': 'https://inst/alice',
            'object': 'https://inst/post',
        }
        body = json_dumps(delete)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_equals([[
            'EVENT', id_and_sign({
                'kind': 5,
                'pubkey': alice.hex_pubkey(),
                'content': '',
                'tags': [
                    ['proxy', 'https://inst/post', 'activitypub'],
                    ['e', ID],
                ],
                'created_at': NOW_SECONDS,
            }, privkey=alice.nsec())]], FakeConnection.sent)

    @patch.object(util.session, 'get', side_effect=[
        requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/post"></a>
<div class="e-content">Hello from Web!</div>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
    ])
    def test_web_post_to_nostr_follower(self, mock_get):
        """Web post delivered to Nostr follower.

        Web user alice.com
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_web_user('alice.com', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['web'])

        Follower.get_or_create(to=alice, from_=bob)

        expected_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': alice.hex_pubkey(),
            'content': 'Hello from Web!',
            'tags': [['proxy', 'https://alice.com/post', 'web']],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/post',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_equals([['EVENT', expected_event]], FakeConnection.sent)
        self.assert_equals([
            Target(protocol='nostr', uri='nostr:' + expected_event['id']),
        ], Object.get_by_id('https://alice.com/post').copies)

    @patch.object(util.session, 'get', side_effect=[
        # webmention source page, follow HTML
        requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://bob.com/follow"></a>
<a class="u-follow-of" href="https://njump.me/alice@nos.tr"></a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
        # https://bob.com/ , for authorship
        requests_response("""\
<html>
<body class="h-card">
<a class="p-name u-url" rel="me" href="https://bob.com/">Bob</a>
</body>
</html>
"""),
        # alice@nos.tr NIP-05
        requests_response({'names': {'alice': PUBKEY}}),
    ])
    def test_web_follow_of_nostr_nip05_url(self, mock_get):
        """Incoming webmention for a web follow of a Nostr NIP-05 web client URL.

        Web user bob.com
        Nostr user alice@nos.tr (NPUB_URI)
        Follow is HTML with mf2 u-follow-of of https://njump.me/alice@nos.tr
        """
        bob = self.make_web_user('bob.com', enabled_protocols=['nostr'])
        alice = self.make_nostr_user(nip05='alice@nos.tr')

        expected_event = id_and_sign({
            'kind': KIND_CONTACTS,
            'pubkey': bob.hex_pubkey(),
            'content': '',
            'tags': [
                ['proxy', 'https://bob.com/follow', 'web'],
                ['p', PUBKEY, '', ''],
            ],
            'created_at': NOW_SECONDS,
        }, privkey=bob.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        resp = self.post('/webmention', data={
            'source': 'https://bob.com/follow',
            'target': 'http://localhost',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_equals([['EVENT', expected_event]],
                           [msg for msg in FakeConnection.sent if msg[0] == 'EVENT'])

        follower = Follower.query().get()
        self.assertEqual(bob.key, follower.from_)
        self.assertEqual(alice.key, follower.to)
        self.assertEqual('active', follower.status)

    @patch('secrets.token_urlsafe', return_value='towkin')
    @patch.object(util.session, 'get', side_effect=[
        # webmention source page, follow HTML
        requests_response(f"""\
<html>
<body class="h-entry">
<a class="u-url" href="https://bob.com/follow"></a>
<a class="u-follow-of" href="https://primal.net/p/{NPUB}"></a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
        # https://bob.com/ , for authorship
        requests_response("""\
<html>
<body class="h-card">
<a class="p-name u-url" rel="me" href="https://bob.com/">Bob</a>
</body>
</html>
"""),
    ])
    def test_web_follow_of_nostr_user_stale_profile(self, mock_get, _):
        """Web follow of a Nostr user whose stored profile event is stale.

        Kind 0 profiles are replaceable, so relays drop old profile event ids, and
        we can't refresh a stale profile by fetching its event id. Instead, we use
        the stored profile as is.

        Web user bob.com
        Nostr user alice@nos.tr (NPUB_URI)
        Follow is HTML with mf2 u-follow-of of https://primal.net/p/[npub]
        """
        bob = self.make_web_user('bob.com', enabled_protocols=['nostr'])

        too_old = (NOW.replace(tzinfo=None)
                   - protocol.OBJECT_REFRESH_AGE
                   - timedelta(days=1))
        with patch('models.Object.updated._now', return_value=too_old):
            alice = self.make_nostr_user(nip05='alice@nos.tr')

        expected_event = id_and_sign({
            'kind': KIND_CONTACTS,
            'pubkey': bob.hex_pubkey(),
            'content': '',
            'tags': [
                ['proxy', 'https://bob.com/follow', 'web'],
                ['p', PUBKEY, '', ''],
            ],
            'created_at': NOW_SECONDS,
        }, privkey=bob.nsec())

        FakeConnection.to_receive = [
            # targets loading original_ids, ie the followee's pubkey
            ['EOSE', 'towkin'],
            # Nostr.send looking for the followee's relay
            ['EOSE', 'towkin'],
            ['OK', expected_event['id'], True, ''],
        ]

        resp = self.post('/webmention', data={
            'source': 'https://bob.com/follow',
            'target': 'http://localhost',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_equals([
            ['REQ', 'towkin', {'ids': [PUBKEY], 'limit': 20}],
            ['CLOSE', 'towkin'],
            ['REQ', 'towkin', {'ids': [PUBKEY], 'limit': 20}],
            ['CLOSE', 'towkin'],
            ['EVENT', expected_event],
        ], FakeConnection.sent)

        follower = Follower.query().get()
        self.assertEqual(bob.key, follower.from_)
        self.assertEqual(alice.key, follower.to)
        self.assertEqual('active', follower.status)

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_web_blog_redirect_post_to_activitypub_follower(self, mock_get, mock_post):
        """Blog redirect: webmention from bsky.brid.gy/internal/snarfed.org/post.

        Protocol bot user bsky.brid.gy
        ActivityPub follower https://inst/alice
        """
        bsky_bot = self.make_user(id='bsky.brid.gy', cls=Web, ap_subdomain='bsky',
                                  enabled_protocols=['activitypub'])
        alice = self.make_ap_user('https://inst/alice')
        Follower.get_or_create(to=bsky_bot, from_=alice)

        mock_get.return_value = requests_response("""\
<html>
<head>
<link rel="alternate" type="application/activity+json" href="https://fed.brid.gy/r/https://snarfed.org/post">
</head>
<body>
<div class="h-entry">
  <div class="e-content p-name">Hello from my blog!</div>
  <a class="u-url" href="https://snarfed.org/post"></a>
</div>
<a href="http://localhost/"></a>
</body>
</html>
""", redirected_url=['https://bsky.brid.gy/internal/snarfed.org/post',
                     'https://snarfed.org/post'])

        mock_post.return_value = requests_response('')

        resp = self.post('/queue/webmention', data={
            'source': 'https://bsky.brid.gy/internal/snarfed.org/post',
            'internal': 'true',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bsky_bot, data={
            'type': 'Create',
            'id': 'https://bsky.brid.gy/internal/snarfed.org/post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://bsky.brid.gy/bsky.brid.gy',
            'published': '2022-01-02T03:04:05+00:00',
            'object': {
                'type': 'Note',
                'id': 'https://bsky.brid.gy/internal/snarfed.org/post',
                'replies': 'https://bsky.brid.gy/ap/replies/aHR0cHM6Ly9ic2t5LmJyaWQuZ3kvaW50ZXJuYWwvc25hcmZlZC5vcmcvcG9zdA==',
                'url': 'https://bsky.brid.gy/internal/snarfed.org/post',
                'attributedTo': 'https://bsky.brid.gy/bsky.brid.gy',
                'name': 'Hello from my blog!',
                'content': '<p>Hello from my blog!</p>',
                'contentMap': {'en': '<p>Hello from my blog!</p>'},
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
                'interactionPolicy': INTERACTION_POLICY,
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, ignore=['@context'])

    def test_atproto_post_to_nostr_follower(self):
        """ATProto post delivered to Nostr follower.

        ATProto user did:plc:alice
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_atproto_user('did:plc:alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user()

        Follower.get_or_create(to=alice, from_=bob)

        # need at least one repo for firehose subscriber to load DIDs and run
        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        at_uri = 'at://did:plc:alice/app.bsky.feed.post/123'
        expected_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': alice.hex_pubkey(),
            'content': 'Hello from ATProto!',
            'tags': [['proxy', at_uri, 'atproto']],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'Hello from ATProto!',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.feed.post/123', record=post)

        self.assert_equals([['EVENT', expected_event]], FakeConnection.sent)
        self.assert_equals([
            Target(protocol='nostr', uri='nostr:' + expected_event['id']),
        ], Object.get_by_id(at_uri).copies)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'names': {'bob': 'deadbeef'}}),  # NIP-05 validation
    ])
    def test_nostr_follow_activitypub_bot_invalid_nip05(self, mock_get):
        """Nostr follow of ap.brid.gy bot user, invalid NIP-05.

        Nostr user bob@nos.tr (NPUB_URI) without valid NIP-05
        ActivityPub bot user ap.brid.gy (NPUB_URI_2)
        """
        ap_bot = self.make_web_user('ap.brid.gy', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(valid_nip05=None)

        follow = id_and_sign({
            'kind': KIND_CONTACTS,
            'pubkey': bob.hex_pubkey(),
            'content': '',
            'tags': [['p', ap_bot.hex_pubkey()]],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        nostr_hub.init(subscribe=False)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', follow],
            ['EOSE', 'sub123'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=1)

        bob = bob.key.get()
        self.assertFalse(bob.is_enabled(ActivityPub))

    # TODO: https://github.com/snarfed/bridgy-fed/issues/2203
    @skip
    @patch.object(util.session, 'post', return_value=requests_response('OK'))
    @patch('secrets.token_urlsafe',
           side_effect=['sub123', 'sub456', 'sub789', 'subabc'])
    def test_nostr_follow_activitypub_bot_enables_protocol(self, _, mock_post):
        """Nostr follow of ap.brid.gy bot user enables the ActivityPub protocol.

        Nostr user bob@nos.tr (NPUB_URI) with valid NIP-05
        ActivityPub bot user ap.brid.gy (NPUB_URI_2)
        """
        ap_bot = self.make_web_user('ap.brid.gy', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=[])

        follow = id_and_sign({
            'kind': KIND_CONTACTS,
            'pubkey': bob.hex_pubkey(),
            'content': '',
            'tags': [['p', ap_bot.hex_pubkey()]],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        nostr_hub.init(subscribe=False)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', follow],
            ['EOSE', 'sub123'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=1)

        bob = bob.key.get()
        self.assertTrue(bob.is_enabled(ActivityPub))

    # TODO: https://github.com/snarfed/bridgy-fed/issues/2203
    @skip
    @patch.object(util.session, 'post', return_value=requests_response('OK'))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(''),  # bob profile picture
    ])
    @patch('secrets.token_urlsafe',
           side_effect=['sub123', 'sub456', 'sub789', 'subabc'])
    def test_nostr_follow_atproto_bot_enables_protocol(self, _, mock_get,
                                                            mock_post):
        """Nostr follow of bsky.brid.gy bot user enables the ATProto protocol.

        Nostr user bob@nos.tr (NPUB_URI) with valid NIP-05
        ATProto bot user bsky.brid.gy (NPUB_URI_2)
        """
        bsky_bot = self.make_web_user('bsky.brid.gy', enabled_protocols=['nostr'])
        common.bot_user_ids.cache_clear()
        bob = self.make_nostr_user(enabled_protocols=[])

        bsky_bot_profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': bsky_bot.hex_pubkey(),
            'content': json_dumps({
                'name': 'Bluesky    ',
                'nip05': '_@bsky.brid.gy',
            }),
            'created_at': NOW_SECONDS,
        }, privkey=bsky_bot.nsec())

        follow = id_and_sign({
            'kind': KIND_CONTACTS,
            'pubkey': bob.hex_pubkey(),
            'content': '',
            'tags': [['p', bsky_bot.hex_pubkey()]],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        nostr_hub.init(subscribe=False)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', follow],
            ['EOSE', 'sub123'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=1)

        bob = bob.key.get()
        self.assertTrue(bob.is_enabled(ATProto))

    @patch.object(util.session, 'get')
    @patch.object(util.session, 'post')
    def test_activitypub_follow_nostr_bot_enables_protocol(self, mock_post,
                                                                mock_get):
        """ActivityPub follow of @nostr.brid.gy enables the Nostr protocol.

        ActivityPub user https://inst/alice
        Nostr bot user nostr.brid.gy
        """
        actor = mock_get.return_value = self.as2_resp(add_key({
            'type': 'Person',
            'id': 'https://inst/alice',
            'name': 'Alice',
            'preferredUsername': 'alice',
            'inbox': 'http://inst/inbox',
            'image': 'http://pic',
        }))

        self.make_web_user('nostr.brid.gy', enabled_protocols=['nostr'])

        body = json_dumps({
            'type': 'Follow',
            'id': 'http://inst/follow',
            'actor': 'https://inst/alice',
            'object': 'https://nostr.brid.gy/nostr.brid.gy',
        })
        headers = sign('/nostr.brid.gy/inbox', body, key_id='https://inst/alice')
        resp = self.client.post('/nostr.brid.gy/inbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        user = ActivityPub.get_by_id('https://inst/alice')
        self.assertTrue(user.is_enabled(Nostr))

    @patch('webutil.appengine_config.tasks_client.create_task')
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),  # alice DID
        requests_response(PROFILE_GETRECORD),  # alice profile
        BSKY_GET_CONVO_RESP,
    ])
    @patch.object(util.session, 'post', return_value=BSKY_SEND_MESSAGE_RESP)
    def test_atproto_follow_nostr_bot_enables_protocol(self, mock_post, mock_get,
                                                            mock_create_task):
        """ATProto follow of nostr.brid.gy enables the Nostr protocol.

        ATProto user did:plc:alice
        Nostr bot user nostr.brid.gy
        """
        nostr_bot = self.make_web_user('nostr.brid.gy', did='did:plc:nostr')
        alice = self.make_atproto_user('did:plc:alice')

        follow = {
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:nostr',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.graph.follow/123', record=follow)

        self.assertTrue(alice.key.get().is_enabled(Nostr))

    # TODO: https://github.com/snarfed/bridgy-fed/issues/2203
    @skip
    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_nostr_follow_activitypub(self, mock_get, mock_post):
        """Nostr follow of a normal ActivityPub user.

        Nostr user bob@nos.tr (NPUB_URI)
        ActivityPub user https://inst/alice
        """
        alice = self.make_ap_user('https://inst/alice', enabled_protocols=['nostr'])
        mock_get.return_value = self.as2_resp(add_key({
            'type': 'Person',
            'id': 'https://inst/alice',
            'inbox': 'https://inst/alice/inbox',
        }))
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])

        alice_profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': alice.hex_pubkey(),
            'content': json_dumps({
                'name': 'Alice',
                'nip05': 'alice.inst@ap.brid.gy',
            }),
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())

        nostr_hub.init(subscribe=False)

        follow = id_and_sign({
            'kind': KIND_CONTACTS,
            'pubkey': bob.hex_pubkey(),
            'content': '',
            'tags': [['p', alice.hex_pubkey()]],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', follow],
            ['EOSE', 'sub123'],
            ['EVENT', 'sub456', alice_profile],
            ['EOSE', 'sub456'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=4)

        follow_id = 'nostr:' + follow["id"]
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Follow',
            'id': f'https://nostr.brid.gy/convert/ap/{follow_id}',
            'actor': f'https://nostr.brid.gy/ap/{bob.key.id()}',
            'object': 'https://inst/alice',
            'published': NOW.isoformat(),
            'url': {'type': 'Link', 'rel': 'canonical', 'href': follow_id},
        }, ignore=['@context', 'to'])

    # TODO: https://github.com/snarfed/bridgy-fed/issues/2203
    @skip
    def test_nostr_follow_atproto(self):
        """Nostr follow of a normal ATProto user.

        Nostr user bob@nos.tr (NPUB_URI)
        ATProto user did:plc:alice
        """
        alice = self.make_atproto_user('did:plc:alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['atproto'], did='did:plc:bob')

        alice_profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': alice.hex_pubkey(),
            'content': json_dumps({
                'name': 'Alice',
                'nip05': 'alice.bsky.social@bsky.brid.gy',
            }),
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())

        nostr_hub.init(subscribe=False)

        follow = id_and_sign({
            'kind': KIND_CONTACTS,
            'pubkey': bob.hex_pubkey(),
            'content': '',
            'tags': [['p', alice.hex_pubkey()]],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', follow],
            ['EOSE', 'sub123'],
            ['EVENT', 'sub456', alice_profile],
            ['EOSE', 'sub456'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=4)

        repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({'app.bsky.graph.follow': {tid: {
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:alice',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }}}, repo.get_contents())

    @patch.object(util.session, 'post')
    def test_nostr_reply_to_activitypub(self, mock_post):
        """Nostr reply to ActivityPub user's post.

        Nostr user bob@nos.tr (NPUB_URI)
        ActivityPub user https://inst/alice
        """
        alice = self.make_ap_user('https://inst/alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])

        nostr_hub.init(subscribe=False)

        self.store_object(
            id='https://inst/post',
            source_protocol='activitypub',
            copies=[Target(uri='nostr:' + ID, protocol='nostr')],
            our_as1={
                'objectType': 'note',
                'id': 'https://inst/post',
                'author': 'https://inst/alice',
                'content': 'Hello from Alice!',
            })

        reply = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': bob.hex_pubkey(),
            'content': 'Replying to Alice!',
            'tags': [
                ['e', ID, '', 'reply'],
                ['p', alice.hex_pubkey()],
            ],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        alice_profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': alice.hex_pubkey(),
            'content': json_dumps({
                'name': 'Alice',
                'nip05': 'alice.inst@ap.brid.gy',
            }),
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', reply],
            ['EOSE', 'sub123'],
            ['EVENT', 'sub456', alice_profile],
            ['EOSE', 'sub456'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=4)

        reply_id = 'nostr:' + reply['id']
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Create',
            'id': f'https://nostr.brid.gy/convert/ap/{reply_id}#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': f'https://nostr.brid.gy/ap/{PUBKEY_URI}',
            'published': '2022-01-02T03:04:05+00:00',
            'cc': ['https://inst/alice'],
            'object': {
                'type': 'Note',
                'id': f'https://nostr.brid.gy/convert/ap/{reply_id}',
                'attributedTo': f'https://nostr.brid.gy/ap/{PUBKEY_URI}',
                'content': '<p>Replying to Alice!</p>',
                'contentMap': {'en': '<p>Replying to Alice!</p>'},
                'inReplyTo': 'https://inst/post',
                'url': [f'http://localhost/r/https://njump.me/{bech32_encode("note", reply["id"])}', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': f'nostr:{reply["id"]}',
                }],
                'tag': [{'type': 'Mention', 'href': 'https://inst/alice'}],
                'published': '2022-01-02T03:04:05+00:00',
                'cc': ['https://inst/alice'],
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://nostr.brid.gy/ap/replies/bm9zdHI6ZWE4MjhmZjE4ODI1ZTRiM2U3ZGI4YjVmYWRjZWJjZGVjOTliYWQ5OTA3ZDNlYjE2OTAxN2FiYzY3NDhhNjRjYQ==',
            },
        }, ignore=['@context', 'to'])

    def test_activitypub_reply_to_nostr(self):
        """ActivityPub reply to Nostr user's post.

        ActivityPub user https://inst/alice
        Nostr user bob@nos.tr (NPUB_URI)
        """
        alice = self.make_ap_user('https://inst/alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])

        Follower.get_or_create(to=alice, from_=bob)

        post = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': bob.hex_pubkey(),
            'content': 'Hello from Bob!',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)
        post_id = 'nostr:' + post['id']
        self.store_object(id=post_id, source_protocol='nostr', nostr=post)

        expected_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': alice.hex_pubkey(),
            'content': 'Replying to Bob!',
            'tags': [
                ['proxy', 'https://inst/reply', 'activitypub'],
                ['e', post['id'], 'reelaay'],
            ],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        create = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/reply#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/reply',
                'attributedTo': 'https://inst/alice',
                'content': 'Replying to Bob!',
                'inReplyTo': post_id,
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_equals([['EVENT', expected_event]] * 2, FakeConnection.sent)
        self.assert_equals([
            Target(protocol='nostr', uri='nostr:' + expected_event['id']),
        ], Object.get_by_id('https://inst/reply').copies)

    @patch('secrets.token_urlsafe', side_effect=['sub123'])
    @patch.object(util.session, 'get')
    def test_web_reply_to_nostr(self, mock_get, _):
        """Web reply to Nostr user's post.

        Web user alice.com
        Nostr user bob@nos.tr (NPUB_URI)
        """
        alice = self.make_web_user('alice.com', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['web'])

        Follower.get_or_create(to=alice, from_=bob)

        post = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': bob.hex_pubkey(),
            'content': 'Hello from Bob!',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)
        post_id = 'nostr:' + post['id']
        self.store_object(id=post_id, source_protocol='nostr', nostr=post)

        expected_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': alice.hex_pubkey(),
            'content': 'Replying to Bob!',
            'tags': [
                ['proxy', 'https://alice.com/reply', 'web'],
                ['e', post['id'], 'reelaay'],
            ],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        mock_get.return_value = requests_response(f"""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/reply"></a>
<div class="e-content">Replying to Bob!</div>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a class="u-in-reply-to" href="https://nostr.brid.gy/convert/web/{post_id}"></a>
<a href="http://localhost/"></a>
</body>
</html>
""")

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_equals(['wss://nos.lol/', 'reelaay'], FakeConnection.relays)
        self.assert_equals([['EVENT', expected_event],] * 2, FakeConnection.sent)
        self.assert_equals([
            Target(protocol='nostr', uri='nostr:' + expected_event['id']),
        ], Object.get_by_id('https://alice.com/reply').copies)

    @patch('secrets.token_urlsafe', side_effect=['sub123', 'sub456', 'sub789'])
    def test_nostr_reply_to_atproto(self, _):
        """Nostr reply to ATProto user's post.

        Nostr user bob@nos.tr (NPUB_URI)
        ATProto user did:plc:alice
        """
        alice = self.make_atproto_user('did:plc:alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['atproto'], did='did:plc:bob')

        alice_profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': alice.hex_pubkey(),
            'content': json_dumps({
                'name': 'Alice',
                'nip05': 'alice.bsky.social@bsky.brid.gy',
            }),
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())

        nostr_hub.init(subscribe=False)

        post = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': alice.hex_pubkey(),
            'content': 'Hello from Alice!',
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())

        self.store_object(
            id='at://did:plc:alice/app.bsky.feed.post/123',
            source_protocol='atproto',
            copies=[Target(uri='nostr:' + post['id'], protocol='nostr')],
            bsky={
                '$type': 'app.bsky.feed.post',
                'text': 'Hello from Alice!',
                'createdAt': '2022-01-02T03:04:05.000Z',
            })

        self.store_object(
            id='nostr:' + post['id'],
            source_protocol='nostr',
            copies=[Target(uri='at://did:plc:alice/app.bsky.feed.post/123',
                           protocol='atproto')],
            nostr=post)

        reply = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': bob.hex_pubkey(),
            'content': 'Replying to Alice!',
            'tags': [
                ['e', post['id'], '', 'reply'],
                ['p', alice.hex_pubkey()],
            ],
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', reply],
            ['EVENT', 'sub456', alice_profile],
            ['EOSE', 'sub456'],
            ['EOSE', 'sub123'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=2)

        repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({'app.bsky.feed.post': {tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'Replying to Alice!',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'root': {
                    'uri': 'at://did:plc:alice/app.bsky.feed.post/123',
                    'cid': 'bafyreih25jnzwc5izsjs4h5djjbw6k66vy3xerjksl34nmmrdg4ziq4v4m',
                },
                'parent': {
                    'uri': 'at://did:plc:alice/app.bsky.feed.post/123',
                    'cid': 'bafyreih25jnzwc5izsjs4h5djjbw6k66vy3xerjksl34nmmrdg4ziq4v4m',
                },
            },
        }}}, repo.get_contents(), ignore=['bridgyOriginalText', 'bridgyOriginalUrl',
                                          'community.lexicon.meta.links'])

    def test_atproto_reply_to_nostr(self):
        """ATProto reply to Nostr user's post.

        ATProto user did:plc:alice
        Nostr user bob@nos.tr (NPUB_URI)
        """
        alice = self.make_atproto_user('did:plc:alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['atproto'], did='did:plc:bob')

        Follower.get_or_create(to=alice, from_=bob)

        post = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': bob.hex_pubkey(),
            'content': 'Hello from Bob!',
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)
        post_id = 'nostr:' + post['id']
        self.store_object(id=post_id, source_protocol='nostr', nostr=post)

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        at_uri = 'at://did:plc:alice/app.bsky.feed.post/456'
        expected_event = id_and_sign({
            'kind': KIND_NOTE,
            'pubkey': alice.hex_pubkey(),
            'content': 'Replying to Bob!',
            'tags': [['proxy', at_uri, 'atproto']],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [['OK', expected_event['id'], True, '']]

        reply = {
            '$type': 'app.bsky.feed.post',
            'text': 'Replying to Bob!',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=456,
                      path='app.bsky.feed.post/456', record=reply)

        self.assert_equals([['EVENT', expected_event]], FakeConnection.sent)
        self.assert_equals([
            Target(protocol='nostr', uri='nostr:' + expected_event['id']),
        ], Object.get_by_id(at_uri).copies)

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get', return_value=requests_response({
        'names': {'bob': PUBKEY},
    }))
    def test_nostr_profile_update_to_activitypub(self, mock_get, mock_post):
        """Nostr user updates their profile, delivered to AP follower.

        Nostr user bob@nos.tr (NPUB_URI)
        ActivityPub follower https://inst/alice
        """
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])
        bob_orig_obj_key = bob.obj_key
        alice = self.make_ap_user('https://inst/alice')
        Follower.get_or_create(to=bob, from_=alice)

        nostr_hub.init(subscribe=False)

        profile = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': PUBKEY,
            'content': json_dumps({
                'name': 'Bob Updated',
                'about': 'New bio',
                'picture': 'http://new-pic',
                'nip05': 'bob@new.example.com',
            }),
            'created_at': NOW_SECONDS,
        }, privkey=NSEC_URI)
        self.assertNotEqual(uri_to_id(bob_orig_obj_key.id()), profile['id'])

        FakeConnection.to_receive = [
            ['EVENT', 'sub123', profile],
            ['EOSE', 'sub123'],
        ]
        nostr_hub.subscribe(NostrRelay.get_or_insert('wss://nos.lol'), limit=2)

        bob = bob.key.get()
        # TODO: stop overriding Nostr profile event Object with user's pubkey
        self.assertEqual(PUBKEY_URI, bob.obj_key.id())
        self.assertEqual('bob@new.example.com', bob.valid_nip05)
        self.assertIsNone(bob.status)

        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Update',
            'id': f'https://nostr.brid.gy/convert/ap/nostr:{profile["id"]}#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': f'https://nostr.brid.gy/ap/{PUBKEY_URI}',
            'object': {
                'type': 'Person',
                'id': f'https://nostr.brid.gy/ap/{PUBKEY_URI}',
                'alsoKnownAs': [NPUB_URI],
                'inbox': f'https://nostr.brid.gy/ap/{PUBKEY_URI}/inbox',
                'outbox': f'https://nostr.brid.gy/ap/{PUBKEY_URI}/outbox',
                'name': 'Bob Updated',
                'preferredUsername': 'bob.new.example.com',
                'summary': f'New bio<br><br>🌉 <a href="https://fed.brid.gy/nostr/bob@new.example.com">bridged</a> from 𓅦 <a href="https://njump.me/{NPUB}">bob@new.example.com</a> by <a href="https://fed.brid.gy/">Bridgy Fed</a>',
                'url': ['http://localhost/r/https://njump.me/bob@new.example.com', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': NPUB_URI,
                }],
                'attachment': [{
                    'name': 'Link',
                    'type': 'PropertyValue',
                    'value': '<a rel="me" href="https://njump.me/bob@new.example.com"><span class="invisible">https://</span>njump.me/bob@new.example.com</a>'
                }, {
                    'type': 'Image',
                    'url': 'http://new-pic',
                },
                ],
                'image': {'type': 'Image', 'url': 'http://new-pic'},
                'icon': {'type': 'Image', 'url': 'http://new-pic'},
                'published': '2022-01-02T03:04:05+00:00',
                'updated': '2022-01-02T03:04:05+00:00',
                'manuallyApprovesFollowers': False,
                'discoverable': True,
                'indexable': True,
            },
        }, ignore=['@context', 'to'])

    @patch.object(util.session, 'get', return_value=requests_response(status=404))  # webfinger
    def test_activitypub_profile_update_to_nostr(self, _):
        """ActivityPub user bridged to Nostr updates their profile.

        ActivityPub user https://inst/alice
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_ap_user('https://inst/alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['activitypub'])

        Follower.get_or_create(to=alice, from_=bob)

        expected_event = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': alice.hex_pubkey(),
            'content': json_dumps({
                'about': 'New bio\n\n🌉 bridged from ⁂ https://inst/alice by https://fed.brid.gy/',
                'name': 'Alice Updated',
                'picture': 'http://new-pic/',
                'nip05': 'alice.inst@ap.brid.gy',
            }, ensure_ascii=False, sort_keys=True),
            'tags': [['proxy', 'https://inst/alice', 'activitypub']],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        expected_relays = id_and_sign({
            'kind': KIND_RELAYS,
            'pubkey': alice.hex_pubkey(),
            'tags': [['r', 'wss://nos.lol/']],
            'content': '',
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [
            ['OK', expected_event['id'], True, ''],
            ['OK', expected_relays['id'], True, ''],
        ]

        update = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Update',
            'id': 'https://inst/alice#update',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Person',
                'id': 'https://inst/alice',
                'name': 'Alice Updated',
                'summary': 'New bio',
                'icon': {'type': 'Image', 'url': 'http://new-pic'},
            },
        }
        body = json_dumps(update)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_equals([
            ['EVENT', expected_event],
            ['EVENT', expected_relays],
        ], FakeConnection.sent)

    @patch.object(util.session, 'get', return_value=requests_response("""\
<html><body class="h-card">
  <a class="u-url p-name" href="/">Alice Updated</a>
  <p class="p-summary">New bio</p>
  <img class="u-photo" src="http://new-pic" />
</body></html>""", url='https://alice.com/'))
    def test_web_profile_update_to_nostr(self, mock_get):
        """Web user bridged to Nostr updates their profile via /web-site.

        Web user alice.com
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_web_user('alice.com', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['web'])

        Follower.get_or_create(to=alice, from_=bob)

        expected_event = id_and_sign({
            'kind': KIND_PROFILE,
            'pubkey': alice.hex_pubkey(),
            'content': json_dumps({
                'about': 'New bio',
                'name': 'Alice Updated',
                'nip05': 'alice.com@web.brid.gy',
                'picture': 'http://new-pic',
                'website': 'https://alice.com/',
            }, ensure_ascii=False),
            'tags': [['proxy', 'https://alice.com/', 'web']],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        expected_relays = id_and_sign({
            'kind': KIND_RELAYS,
            'pubkey': alice.hex_pubkey(),
            'tags': [['r', 'wss://nos.lol/']],
            'content': '',
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [
            ['OK', expected_event['id'], True, ''],
            ['OK', expected_relays['id'], True, ''],
        ]

        resp = self.client.post('/web/alice.com/update-profile')
        self.assertEqual(302, resp.status_code)

        self.assert_equals([
            ['EVENT', expected_event],
            ['EVENT', expected_relays],
        ], FakeConnection.sent)

    def test_atproto_profile_update_to_nostr(self):
        """ATProto user bridged to Nostr updates their profile.

        ATProto user did:plc:alice
        Nostr follower bob@nos.tr (NPUB_URI)
        """
        alice = self.make_atproto_user('did:plc:alice', enabled_protocols=['nostr'])
        bob = self.make_nostr_user(enabled_protocols=['atproto'], did='did:plc:bob')

        Follower.get_or_create(to=alice, from_=bob)

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        new_profile = {
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice Updated',
            'description': 'New bio',
            'avatar': {'$type': 'blob', 'ref': {'$link': 'bafy'}},
        }

        expected_event = id_and_sign({
            'kind': 0,
            'pubkey': alice.hex_pubkey(),
            'content': json_dumps({
                'about': 'New bio\n\n🌉 bridged from 🦋 https://bsky.app/profile/alice.com by https://fed.brid.gy/',
                'name': 'Alice Updated',
                'nip05': 'alice.com@bsky.brid.gy',
                'picture': 'https://some.pds/xrpc/com.atproto.sync.getBlob?did=did:plc:alice&cid=bafy',
                'website': 'https://bsky.app/profile/alice.com',
            }, ensure_ascii=False),
            'tags': [['proxy', 'did:plc:alice', 'atproto']],
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        expected_relays = id_and_sign({
            'kind': KIND_RELAYS,
            'pubkey': alice.hex_pubkey(),
            'tags': [['r', 'wss://nos.lol/']],
            'content': '',
            'created_at': NOW_SECONDS,
        }, privkey=alice.nsec())
        FakeConnection.to_receive = [
            ['OK', expected_event['id'], True, ''],
            ['OK', expected_relays['id'], True, ''],
        ]

        self.firehose(repo='did:plc:alice', action='update', seq=123,
                      path='app.bsky.actor.profile/self', record=new_profile)

        self.assert_equals([
            ['EVENT', expected_event],
            ['EVENT', expected_relays],
        ], FakeConnection.sent)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_activitypub_respond_reply_to_unbridged_atproto(self, _):
        """AP user bridged to ATProto uses web UI to reply to unbridged ATProto post.

        ActivityPub user alice@inst.com (did:plc:alice)
        ATProto user did:plc:bob, not bridged
        Bob's post is at://did:plc:bob/app.bsky.feed.post/123
        """
        alice = self.make_ap_user('https://inst.com/alice', did='did:plc:alice',
                                  enabled_protocols=['atproto'])
        self.make_atproto_user('did:plc:bob', handle='bob.com',
                               enabled_protocols=[])

        self.store_object(
            id='at://did:plc:bob/app.bsky.feed.post/123',
            source_protocol='atproto',
            bsky={
                **POST_BSKY,
                'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                'cid': 'bafyreie5cvv4h5typfvqef2wf7nwytgdaaimzbk2cl7pza7lkxmjbmhmk4',
            })

        # alice replies via respond/reply endpoint
        resp = self.client.post('/ap/@alice@inst.com/respond/reply', data={
            'obj_id': 'at://did:plc:bob/app.bsky.feed.post/123',
            'content': 'ok then',
            'token': common.make_jwt(user=alice, scope='respond',
                                     obj_id='at://did:plc:bob/app.bsky.feed.post/123'),
        })
        self.assertEqual(200, resp.status_code)

        # check for the reply in alice's repo
        repo = self.storage.load_repo('did:plc:alice')
        record = list(repo.get_contents()['app.bsky.feed.post'].values())[0]
        self.assert_equals({
            '$type': 'app.bsky.feed.post',
            'text': 'ok then',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                    'cid': 'bafyreie5cvv4h5typfvqef2wf7nwytgdaaimzbk2cl7pza7lkxmjbmhmk4',
                },
                'root': {
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                    'cid': 'bafyreie5cvv4h5typfvqef2wf7nwytgdaaimzbk2cl7pza7lkxmjbmhmk4',
                },
            },
        }, record, ignore=['bridgyOriginalText', 'bridgyOriginalUrl',
                           'community.lexicon.meta.links', 'createdAt'])

    @patch('webutil.util.now', return_value=datetime.now(timezone.utc))
    @patch.object(util.session, 'post')
    def test_atproto_reply_to_respond_reply_notifies(self, mock_post, mock_now):
        """Unbridged ATProto user replies to a reply an AP user made in our web UI.

        ActivityPub user alice@inst.com (did:plc:alice), bridged to ATProto
        ATProto user did:plc:bob, not bridged
        Bob's post is at://did:plc:bob/app.bsky.feed.post/123

        https://github.com/snarfed/bridgy-fed/issues/2481
        """
        self.make_web_user('bsky.brid.gy')
        alice = self.make_ap_user('https://inst.com/alice', did='did:plc:alice',
                                  enabled_protocols=['atproto'])
        self.make_atproto_user('did:plc:bob', handle='bob.com',
                               enabled_protocols=[])

        self.store_object(
            id='at://did:plc:bob/app.bsky.feed.post/123',
            source_protocol='atproto',
            bsky={
                **POST_BSKY,
                'uri': 'at://did:plc:bob/app.bsky.feed.post/123',
                'cid': 'bafyreie5cvv4h5typfvqef2wf7nwytgdaaimzbk2cl7pza7lkxmjbmhmk4',
            })

        # alice replies via respond/reply endpoint
        resp = self.client.post('/ap/@alice@inst.com/respond/reply', data={
            'obj_id': 'at://did:plc:bob/app.bsky.feed.post/123',
            'content': 'ok then',
            'token': common.make_jwt(user=alice, scope='respond',
                                     obj_id='at://did:plc:bob/app.bsky.feed.post/123'),
        })
        self.assertEqual(200, resp.status_code)

        repo = self.storage.load_repo('did:plc:alice')
        rkey = list(repo.get_contents()['app.bsky.feed.post'].keys())[0]

        # bob replies to alice's reply
        self.firehose(repo='did:plc:bob', action='create', seq=456,
                      path='app.bsky.feed.post/456', record={
                          '$type': 'app.bsky.feed.post',
                          'text': 'and you',
                          'createdAt': mock_now.return_value.isoformat(),
                          'reply': {
                              '$type': 'app.bsky.feed.post#replyRef',
                              'parent': {
                                  'uri': f'at://did:plc:alice/app.bsky.feed.post/{rkey}',
                                  'cid': A_CID.encode(),
                              },
                              'root': {
                                  'uri': f'at://did:plc:alice/app.bsky.feed.post/{rkey}',
                                  'cid': A_CID.encode(),
                              },
                          },
                      })

        # alice gets a DM notification about bob's reply
        self.assertEqual(1, len(mock_post.call_args_list), mock_post.call_args_list)
        args, kwargs = mock_post.call_args_list[0]
        self.assertEqual('https://inst.com/alice/inbox', args[0])
        self.assertIn(
            '<a href="https://bsky.app/profile/did:plc:bob/post/456">and you</a>',
            json_loads(kwargs['data'])['object']['content'])

    @patch('webutil.util.now', return_value=datetime.now())
    @patch.object(util.session, 'post')
    def test_atproto_respond_repost_to_unbridged_activitypub(self, mock_post,
                                                             mock_now):
        """ATProto user bridged to AP uses web UI to reply to unbridged AP post.

        ATProto user did:plc:bob
        ActivityPub user alice@inst.com, not bridged
        Alice's post is http://inst.com/post
        """
        bob = self.make_atproto_user('did:plc:bob', handle='bob.com',
                                     enabled_protocols=['activitypub'])
        alice = self.make_ap_user('https://inst.com/alice', did='did:plc:alice')

        self.store_object(id='http://inst.com/post', source_protocol='activitypub',
                          our_as1={
                              'objectType': 'note',
                              'author': 'https://inst.com/alice',
                          })

        # bob replies via respond/reply endpoint
        resp = self.client.post('/bsky/bob.com/respond/repost', data={
            'obj_id': 'http://inst.com/post',
            'token': common.make_jwt(user=bob, scope='respond',
                                     obj_id='http://inst.com/post'),
        })
        self.assertEqual(200, resp.status_code)

        # check that the reply was sent
        self.assert_ap_deliveries(mock_post, ['https://inst.com/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Announce',
            'id': f'https://bsky.brid.gy/convert/ap/ui:repost-did:plc:bob-http://inst.com/post-{mock_now.return_value.isoformat()}',
            'actor': 'https://bsky.brid.gy/ap/did:plc:bob',
            'object': 'http://inst.com/post',
            'cc': ['https://inst.com/alice'],
        }, ignore=['@context', 'to', 'url'])

    @patch.object(util.session, 'post')
    def test_farcaster_post_to_activitypub_follower(self, mock_post):
        """Farcaster post delivered to an ActivityPub follower.

        Farcaster user bob (fid 123)
        ActivityPub follower https://inst/alice
        """
        bob = self.make_farcaster_user(123, enabled_protocols=['activitypub'])
        alice = self.make_ap_user('https://inst/alice')

        farcaster_hub._load_fids()
        Follower.get_or_create(to=bob, from_=alice)

        post_msg = fc_message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hello from Farcaster!" }
""", fid=123)
        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(post_msg),
        ]
        farcaster_hub.subscribe()

        post_id = granary.farcaster.uri(123, hash=post_msg.hash)
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Create',
            'id': f'https://fc.brid.gy/convert/ap/{post_id}#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://fc.brid.gy/ap/farcaster:123',
            'object': {
                'type': 'Note',
                'id': f'https://fc.brid.gy/convert/ap/{post_id}',
                'replies': 'https://fc.brid.gy/ap/replies/ZmFyY2FzdGVyOi8vMTIzLzB4N2RjZGVjOGJjOTEwNmRkMjdkNmM4M2M3ZGZkYzkzNDQxNWYyMmQ2Nw==',
                'attributedTo': 'https://fc.brid.gy/ap/farcaster:123',
                'content': '<p>Hello from Farcaster!</p>',
                'published': '2022-01-02T03:04:05+00:00',
                'url': [f'http://localhost/r/https://farcaster.xyz/~/conversations/0x{post_msg.hash.hex()}', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': f'farcaster://123/0x{post_msg.hash.hex()}',
                }],
                'interactionPolicy': INTERACTION_POLICY,
            },
            'published': '2022-01-02T03:04:05+00:00',
        }, ignore=['@context', 'to', 'contentMap'])

    def test_farcaster_post_to_atproto_follower(self):
        """Farcaster post delivered to an ATProto follower.

        Farcaster user bob (fid 123)
        ATProto follower did:plc:alice
        """
        bob = self.make_farcaster_user(123, enabled_protocols=['atproto'])
        self.make_atproto_copy(bob, 'did:plc:bob')
        alice = self.make_atproto_user('did:plc:alice')

        farcaster_hub._load_fids()

        Follower.get_or_create(to=bob, from_=alice)

        post_msg = fc_message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hello from Farcaster!" }
""", fid=123)

        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(post_msg),
        ]
        farcaster_hub.subscribe()

        repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({'app.bsky.feed.post': {tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'Hello from Farcaster!',
            'bridgyOriginalText': 'Hello from Farcaster!',
            'bridgyOriginalUrl': f'https://farcaster.xyz/~/conversations/0x{post_msg.hash.hex()}',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': f'farcaster://123/0x{post_msg.hash.hex()}',
                    'rel': 'canonical',
                }],
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
        }}}, repo.get_contents())

    @patch.object(util.session, 'post')
    def test_farcaster_post_mentions_activitypub_and_atproto_users(self, mock_post):
        """Farcaster post mentioning bridged AP and ATProto users.

        Farcaster user bob (fid 123)
        ActivityPub user https://inst/alice (bridged to Farcaster, fid 456)
        ATProto user did:plc:charlie (bridged to Farcaster, fid 789)
        """
        bob = self.make_farcaster_user(123, enabled_protocols=['activitypub'])
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 456)
        charlie = self.make_atproto_user('did:plc:charlie', handle='charl.ie')
        self.make_farcaster_copy(charlie, 789)

        farcaster_hub._load_fids()
        Follower.get_or_create(to=bob, from_=alice)

        post_msg = fc_message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {
  text: "Hi  and !"
  mentions: 456
  mentions: 789
  mentions_positions: 3
  mentions_positions: 9
}
""", fid=123)
        self.mock_fc_stub.return_value.GetUserDataByFid.side_effect = \
            lambda req: MessagesResponse(messages=[
                user_data_message(req.fid, 'USER_DATA_TYPE_USERNAME',
                                  {456: 'alice', 789: 'charlie'}[req.fid])])
        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(post_msg),
        ]
        farcaster_hub.subscribe()

        post_id = granary.farcaster.uri(123, hash=post_msg.hash)
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Create',
            'id': f'https://fc.brid.gy/convert/ap/{post_id}#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://fc.brid.gy/ap/farcaster:123',
            'object': {
                'type': 'Note',
                'id': f'https://fc.brid.gy/convert/ap/{post_id}',
                'replies': 'https://fc.brid.gy/ap/replies/ZmFyY2FzdGVyOi8vMTIzLzB4N2ZmZDkxZWQyMDU4NmQwYWYzZDk0NTY5ZjI3M2Q2MTdiOWUyODA2Zg==',
                'attributedTo': 'https://fc.brid.gy/ap/farcaster:123',
                'content': '<p>Hi <a class="mention h-card" href="https://inst/alice">@alice@inst</a> and !<a class="mention h-card" href="https://bsky.brid.gy/ap/did:plc:charlie">@charl.ie@bsky.brid.gy</a></p>',
                'tag': [{
                    'type': 'Mention',
                    'href': 'https://inst/alice',
                    'name': '@alice@inst',
                }, {
                    'type': 'Mention',
                    'href': 'https://bsky.brid.gy/ap/did:plc:charlie',
                    'name': '@charl.ie@bsky.brid.gy',
                }],
                'published': '2022-01-02T03:04:05+00:00',
                'url': [f'http://localhost/r/https://farcaster.xyz/~/conversations/0x{post_msg.hash.hex()}', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': f'farcaster://123/0x{post_msg.hash.hex()}',
                }],
                'interactionPolicy': INTERACTION_POLICY,
            },
            'published': '2022-01-02T03:04:05+00:00',
        }, ignore=['@context', 'to', 'cc', 'contentMap'])

    @patch.object(util.session, 'post')
    def test_farcaster_delete_post_to_activitypub_and_atproto(self, mock_post):
        """Farcaster delete of a post, sent to AP and ATProto.

        Farcaster user alice (fid 123)
        AP follower https://inst/bob
        """
        alice = self.make_farcaster_user(123, enabled_protocols=['activitypub', 'atproto'])
        self.make_atproto_copy(alice, 'did:plc:alice')
        bob = self.make_ap_user('https://inst/bob')

        Follower.get_or_create(to=alice, from_=bob)

        repo = self.storage.load_repo('did:plc:alice')
        record = {
            '$type': 'app.bsky.feed.post',
            'text': 'hello world',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.storage.commit(repo, arroba.repo.Write(
            action=arroba.storage.Action.CREATE,
            collection='app.bsky.feed.post',
            rkey='abc',
            record=record,
        ))
        at_uri = 'at://did:plc:alice/app.bsky.feed.post/abc'
        self.assertEqual({'app.bsky.feed.post': {'abc': record}}, repo.get_contents())

        post_msg = fc_message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "hello world" }
""", fid=123)
        post_id = granary.farcaster.uri(123, hash=post_msg.hash)
        self.store_object(id=post_id, source_protocol='farcaster',
                          farcaster=[post_msg.SerializeToString()],
                          copies=[Target(uri=at_uri, protocol='atproto')])

        remove_msg = fc_message(f"""
type: MESSAGE_TYPE_CAST_REMOVE
cast_remove_body {{ target_hash: "{CEscape(post_msg.hash, as_utf8=False)}" }}
""", fid=123)
        farcaster_hub._load_fids()

        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(remove_msg),
        ]
        farcaster_hub.subscribe()

        # ATProto delete
        repo = self.storage.load_repo('did:plc:alice')
        self.assertEqual({}, repo.get_contents())

        # AP delivery
        self.assert_ap_deliveries(mock_post, ['https://inst/bob/inbox'],
                                  from_user=alice, data={
            'type': 'Delete',
            'id': f'https://fc.brid.gy/convert/ap/{granary.farcaster.uri(123, hash=remove_msg.hash)}',
            'actor': 'https://fc.brid.gy/ap/farcaster:123',
            'object': f'https://fc.brid.gy/convert/ap/{post_id}',
            'published': NOW.isoformat(),
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, ignore=['@context', 'to'])

    @patch.object(util.session, 'post')
    def test_farcaster_follow_activitypub(self, mock_post):
        """Farcaster follow of a normal ActivityPub user.

        Farcaster user bob (fid 123)
        ActivityPub user https://inst/alice (bridged to Farcaster, fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 456)
        bob = self.make_farcaster_user(123, enabled_protocols=['activitypub'])

        farcaster_hub._load_fids()

        follow_msg = fc_message("""
type: MESSAGE_TYPE_LINK_ADD
link_body { type: "follow" target_fid: 456 }
""", fid=123)
        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(follow_msg),
        ]
        farcaster_hub.subscribe()

        follow_id = granary.farcaster.uri(123, hash=follow_msg.hash)
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Follow',
            'id': f'https://fc.brid.gy/convert/ap/{follow_id}',
            'actor': 'https://fc.brid.gy/ap/farcaster:123',
            'object': 'https://inst/alice',
            'url': {'type': 'Link', 'rel': 'canonical', 'href': follow_id},
        }, ignore=['@context', 'to', 'published'])

    @patch.object(util.session, 'post')
    def test_farcaster_reply_to_activitypub(self, mock_post):
        """Farcaster reply to an ActivityPub user's post.

        Farcaster user bob (fid 123)
        ActivityPub user https://inst/alice (bridged to Farcaster, fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 456)
        bob = self.make_farcaster_user(123, enabled_protocols=['activitypub'])

        farcaster_hub._load_fids()

        parent_hash = bytes.fromhex('01' * 20)
        parent_id = granary.farcaster.uri(456, hash=parent_hash)
        self.store_object(id='https://inst/post', source_protocol='activitypub',
                          copies=[Target(uri=parent_id, protocol='farcaster')],
                          our_as1={
                              'objectType': 'note',
                              'id': 'https://inst/post',
                              'author': 'https://inst/alice',
                              'content': 'Hello from Alice!',
                          })

        reply_msg = fc_message(f"""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {{
  text: "Replying to Alice!"
  parent_cast_id {{
    fid: 456
    hash: "{CEscape(parent_hash, as_utf8=False)}"
  }}
}}
""", fid=123)
        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(reply_msg),
        ]
        farcaster_hub.subscribe()

        reply_id = granary.farcaster.uri(123, hash=reply_msg.hash)
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Create',
            'id': f'https://fc.brid.gy/convert/ap/{reply_id}#bridgy-fed-create-2022-01-02T03:04:05+00:00',
            'actor': 'https://fc.brid.gy/ap/farcaster:123',
            'object': {
                'type': 'Note',
                'id': f'https://fc.brid.gy/convert/ap/{reply_id}',
                'replies': 'https://fc.brid.gy/ap/replies/ZmFyY2FzdGVyOi8vMTIzLzB4OWY5N2VkODAxNTU2MWQ4MTNiM2I1MDJjYWEwZjY5N2JjMWFlNzE5Mw==',
                'attributedTo': 'https://fc.brid.gy/ap/farcaster:123',
                'content': '<p>Replying to Alice!</p>',
                'inReplyTo': 'https://inst/post',
                'tag': [{'type': 'Mention', 'href': 'https://inst/alice'}],
                'published': '2022-01-02T03:04:05+00:00',
                'interactionPolicy': INTERACTION_POLICY,
            },
            'published': '2022-01-02T03:04:05+00:00',
        }, ignore=['@context', 'to', 'cc', 'contentMap', 'url'])

    def test_farcaster_reply_to_atproto(self):
        """Farcaster reply to an ATProto user's post.

        Farcaster user bob (fid 123)
        ATProto user did:plc:alice (bridged to Farcaster, fid 456)
        """
        alice = self.make_atproto_user('did:plc:alice')
        self.make_farcaster_copy(alice, 456)
        bob = self.make_farcaster_user(123, enabled_protocols=['atproto'])
        self.make_atproto_copy(bob, 'did:plc:bob')

        farcaster_hub._load_fids()

        parent_hash = bytes.fromhex('01' * 20)
        parent_id = granary.farcaster.uri(456, hash=parent_hash)
        at_uri = 'at://did:plc:alice/app.bsky.feed.post/123'
        self.store_object(id=at_uri, source_protocol='atproto',
                          copies=[Target(uri=parent_id, protocol='farcaster')],
                          bsky={
                              '$type': 'app.bsky.feed.post',
                              'text': 'Hello from Alice!',
                              'createdAt': '2022-01-02T03:04:05.000Z',
                          })

        reply_msg = fc_message(f"""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {{
  text: "Replying to Alice!"
  parent_cast_id {{
    fid: 456
    hash: "{CEscape(parent_hash, as_utf8=False)}"
  }}
}}
""", fid=123)
        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(reply_msg),
        ]
        farcaster_hub.subscribe()

        repo = self.storage.load_repo('did:plc:bob')
        tid = arroba.util.int_to_tid(arroba.util._tid_ts_last)
        self.assert_equals({'app.bsky.feed.post': {tid: {
            '$type': 'app.bsky.feed.post',
            'text': 'Replying to Alice!',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {
                    'cid': 'bafyreih25jnzwc5izsjs4h5djjbw6k66vy3xerjksl34nmmrdg4ziq4v4m',
                    'uri': 'at://did:plc:alice/app.bsky.feed.post/123'},
                'root': {
                    'cid': 'bafyreih25jnzwc5izsjs4h5djjbw6k66vy3xerjksl34nmmrdg4ziq4v4m',
                    'uri': 'at://did:plc:alice/app.bsky.feed.post/123',
                },
            },
        }}}, repo.get_contents(),
            ignore=['bridgyOriginalText', 'bridgyOriginalUrl',
                    'community.lexicon.meta.links'])

    @patch.object(util.session, 'get')
    @patch.object(util.session, 'post')
    def test_farcaster_profile_update_to_activitypub(self, mock_post, mock_get):
        """Farcaster user updates their profile, delivered to AP follower.

        Farcaster user bob (fid 123)
        ActivityPub follower https://inst/alice
        """
        bob = self.make_farcaster_user(123, enabled_protocols=['activitypub'])
        alice = self.make_ap_user('https://inst/alice')
        Follower.get_or_create(to=bob, from_=alice)

        farcaster_hub._load_fids()

        display_msg = user_data_message(123, 'USER_DATA_TYPE_DISPLAY', 'Bob Updated')
        username_msg = user_data_message(123, 'USER_DATA_TYPE_USERNAME', 'bob')
        pfp_msg = user_data_message(123, 'USER_DATA_TYPE_PFP', 'http://new-pic')
        self.mock_fc_stub.return_value.GetUserDataByFid.return_value = \
            MessagesResponse(messages=[display_msg, username_msg, pfp_msg])

        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(display_msg),
        ]
        farcaster_hub.subscribe()

        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Update',
            'actor': 'https://fc.brid.gy/ap/farcaster:123',
            'object': {
                'type': 'Person',
                'id': 'https://fc.brid.gy/ap/farcaster:123',
                'name': 'Bob Updated',
                'preferredUsername': 'bob',
                'image': {'type': 'Image', 'url': 'http://new-pic'},
                'icon': {'type': 'Image', 'url': 'http://new-pic'},
            },
        }, ignore=['@context', 'to', 'id', 'inbox', 'outbox', 'url', 'attachment',
                  'published', 'updated', 'summary', 'alsoKnownAs',
                  'manuallyApprovesFollowers', 'discoverable', 'indexable'])

    @patch.object(util.session, 'post')
    def test_farcaster_like_to_activitypub(self, mock_post):
        """Farcaster like of an ActivityPub user's post.

        Farcaster user bob (fid 123)
        ActivityPub user https://inst/alice (bridged to Farcaster, fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 456)
        bob = self.make_farcaster_user(123, enabled_protocols=['activitypub'])

        farcaster_hub._load_fids()

        target_hash = bytes.fromhex('01' * 20)
        target_id = granary.farcaster.uri(456, hash=target_hash)
        self.store_object(id='https://inst/post', source_protocol='activitypub',
                          copies=[Target(uri=target_id, protocol='farcaster')],
                          our_as1={
                              'objectType': 'note',
                              'id': 'https://inst/post',
                              'author': 'https://inst/alice',
                              'content': 'Hello from Alice!',
                          })

        like_msg = fc_message(f"""
type: MESSAGE_TYPE_REACTION_ADD
reaction_body {{
  type: REACTION_TYPE_LIKE
  target_cast_id {{
    fid: 456
    hash: "{CEscape(target_hash, as_utf8=False)}"
  }}
}}
""", fid=123)

        self.mock_fc_stub.return_value.Subscribe.return_value = [
            self.fc_merge_event(like_msg),
        ]
        farcaster_hub.subscribe()

        like_id = granary.farcaster.uri(123, hash=like_msg.hash)
        self.assert_ap_deliveries(mock_post, ['https://inst/alice/inbox'],
                                  from_user=bob, data={
            'type': 'Like',
            'id': f'https://fc.brid.gy/convert/ap/{like_id}',
            'actor': 'https://fc.brid.gy/ap/farcaster:123',
            'object': 'https://inst/post',
            'cc': ['https://inst/alice'],
            'url': {'type': 'Link', 'rel': 'canonical', 'href': like_id},
        }, ignore=['@context', 'to', 'published'])

    def test_activitypub_post_to_farcaster_follower(self):
        """ActivityPub post delivered to a Farcaster follower.

        ActivityPub user https://inst/alice (Farcaster fid 123)
        Farcaster follower bob (fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        Follower.get_or_create(to=alice, from_=bob)

        create = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/post#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/post',
                'attributedTo': 'https://inst/alice',
                'content': 'Hello from ActivityPub!',
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hello from ActivityPub!" }
""", fid=123)])

    @patch.object(util.session, 'get', side_effect=[
        requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/post"></a>
<div class="e-content">Hello from Web!</div>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
    ])
    def test_web_post_to_farcaster_follower(self, mock_get):
        """Web post delivered to a Farcaster follower.

        Web user alice.com (Farcaster fid 123)
        Farcaster follower bob (fid 456)
        """
        alice = self.make_web_user('alice.com')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        Follower.get_or_create(to=alice, from_=bob)

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/post',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hello from Web!" }
""", fid=123)])

    @patch.object(util.session, 'get', side_effect=[
        # webmention source page, follow HTML
        requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://bob.com/follow"></a>
<a class="u-follow-of" href="https://farcaster.xyz/alice"></a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
        # https://bob.com/ , for authorship
        requests_response("""\
<html>
<body class="h-card">
<a class="p-name u-url" rel="me" href="https://bob.com/">Bob</a>
</body>
</html>
"""),
    ])
    def test_web_follow_of_farcaster_username_url(self, mock_get):
        """Incoming webmention for a web follow of a farcaster.xyz profile URL.

        Web user bob.com (Farcaster fid 456)
        Farcaster user alice (fid 123)
        Follow is HTML with mf2 u-follow-of of https://farcaster.xyz/alice
        """
        bob = self.make_web_user('bob.com')
        self.make_farcaster_copy(bob, 456)
        alice = self.make_farcaster_user(123, username='alice')
        self.mock_fc_stub.return_value.GetUsernameProof.return_value = \
            UserNameProof(fid=123, name=b'alice')

        resp = self.post('/webmention', data={
            'source': 'https://bob.com/follow',
            'target': 'http://localhost',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message("""
type: MESSAGE_TYPE_LINK_ADD
link_body {
  type: "follow"
  target_fid: 123
  displayTimestamp: 31633445
}
""", fid=456)])

        follower = Follower.query().get()
        self.assertEqual(bob.key, follower.from_)
        self.assertEqual(alice.key, follower.to)
        self.assertEqual('active', follower.status)

    def test_atproto_post_to_farcaster_follower(self):
        """ATProto post delivered to a Farcaster follower.

        ATProto user did:plc:alice (Farcaster fid 123)
        Farcaster follower bob (fid 456)
        """
        alice = self.make_atproto_user('did:plc:alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        Follower.get_or_create(to=alice, from_=bob)

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        post = {
            '$type': 'app.bsky.feed.post',
            'text': 'Hello from ATProto!',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.feed.post/123', record=post)

        self.assert_farcaster_sent([fc_message("""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hello from ATProto!" }
""", fid=123)])

    @patch.object(util.session, 'get', return_value=requests_response(status=404))  # webfinger
    def test_activitypub_profile_update_to_farcaster(self, _):
        """ActivityPub user bridged to Farcaster updates their profile.

        ActivityPub user https://inst/alice (Farcaster fid 123)
        Farcaster follower bob (fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        Follower.get_or_create(to=alice, from_=bob)

        update = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Update',
            'id': 'https://inst/alice#update',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Person',
                'id': 'https://inst/alice',
                'name': 'Alice Updated',
                'summary': 'New bio',
                'icon': {'type': 'Image', 'url': 'http://new-pic'},
            },
        }
        body = json_dumps(update)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([
            user_data_message(123, 'USER_DATA_TYPE_DISPLAY', 'Alice Updated'),
            user_data_message(123, 'USER_DATA_TYPE_USERNAME', 'alice-inst'),
            user_data_message(123, 'USER_DATA_TYPE_BIO', 'New bio\n\n🌉 bridged from ⁂ https://inst/alice by https://fed.brid.gy/'),
            user_data_message(123, 'USER_DATA_TYPE_PFP', 'http://new-pic/'),
        ])

    @patch.object(util.session, 'get', return_value=requests_response("""\
<html><body class="h-card">
  <a class="u-url p-name" href="/">Alice Updated</a>
  <p class="p-summary">New bio</p>
  <img class="u-photo" src="http://new-pic" />
</body></html>""", url='https://alice.com/'))
    def test_web_profile_update_to_farcaster(self, mock_get):
        """Web user bridged to Farcaster updates their profile.

        Web user alice.com (Farcaster fid 123)
        Farcaster follower bob (fid 456)
        """
        alice = self.make_web_user('alice.com')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        Follower.get_or_create(to=alice, from_=bob)

        resp = self.client.post('/web/alice.com/update-profile')
        self.assertEqual(302, resp.status_code)

        self.assert_farcaster_sent([
            user_data_message(123, 'USER_DATA_TYPE_DISPLAY', 'Alice Updated'),
            user_data_message(123, 'USER_DATA_TYPE_USERNAME', 'alice-com'),
            user_data_message(123, 'USER_DATA_TYPE_BIO', 'New bio'),
            user_data_message(123, 'USER_DATA_TYPE_PFP', 'http://new-pic'),
            user_data_message(123, 'USER_DATA_TYPE_URL', 'https://alice.com/'),
        ])

    def test_atproto_profile_update_to_farcaster(self):
        """ATProto user bridged to Farcaster updates their profile.

        ATProto user did:plc:alice (Farcaster fid 123)
        Farcaster follower bob (fid 456)
        """
        alice = self.make_atproto_user('did:plc:alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        Follower.get_or_create(to=alice, from_=bob)

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        new_profile = {
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice Updated',
            'description': 'New bio',
            'avatar': {'$type': 'blob', 'ref': {'$link': 'bafy'}},
        }
        self.firehose(repo='did:plc:alice', action='update', seq=123,
                      path='app.bsky.actor.profile/self', record=new_profile)

        self.assert_farcaster_sent([
            user_data_message(123, 'USER_DATA_TYPE_DISPLAY', 'Alice Updated'),
            user_data_message(123, 'USER_DATA_TYPE_USERNAME', 'alice-com'),
            user_data_message(123, 'USER_DATA_TYPE_BIO', 'New bio\n\n🌉 bridged from 🦋 https://bsky.app/profile/alice.com by https://fed.brid.gy/'),
            user_data_message(123, 'USER_DATA_TYPE_PFP', 'https://some.pds/xrpc/com.atproto.sync.getBlob?did=did:plc:alice&cid=bafy'),
            user_data_message(123, 'USER_DATA_TYPE_URL', 'https://bsky.app/profile/alice.com'),
        ])

    def test_activitypub_serves_farcaster_user(self):
        self.make_farcaster_user(123)

        got = self.client.get('/ap/farcaster:123', base_url='https://fc.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))
        self.assertEqual('https://fc.brid.gy/ap/farcaster:123', got.json['id'])

    def test_activitypub_reply_to_farcaster(self):
        """ActivityPub reply to a Farcaster user's post.

        ActivityPub user https://inst/alice (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()])

        create = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Create',
            'id': 'https://inst/reply#create',
            'actor': 'https://inst/alice',
            'object': {
                'type': 'Note',
                'id': 'https://inst/reply',
                'attributedTo': 'https://inst/alice',
                'content': 'Replying to Bob!',
                'inReplyTo': f'https://fc.brid.gy/convert/ap/farcaster://456/0x{bob_post.hash.hex()}',
            },
        }
        body = json_dumps(create)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {{
  text: "Replying to Bob!"
  parent_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    @patch.object(util.session, 'get')
    def test_web_reply_to_farcaster(self, mock_get):
        """Web reply to a Farcaster user's post.

        Web user alice.com (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_web_user('alice.com')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()])

        mock_get.return_value = requests_response(f"""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/reply"></a>
<div class="e-content">Replying to Bob!</div>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a class="u-in-reply-to" href="https://fc.brid.gy/convert/web/farcaster://456/0x{bob_post.hash.hex()}"></a>
<a href="http://localhost/"></a>
</body>
</html>
""")

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/reply',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {{
  text: "Replying to Bob!"
  parent_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    @patch.object(util.session, 'get')
    def test_web_reply_to_farcaster_web_url_and_then_delete(self, mock_get):
        """Web reply to a Farcaster post via its farcaster.xyz URL, then delete (410).

        Web user alice.com (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_web_user('alice.com')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()])

        mock_get.side_effect = [
            requests_response(f"""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/reply"></a>
<div class="e-content">Replying to Bob!</div>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a class="u-in-reply-to" href="https://farcaster.xyz/bob/0x{bob_post.hash[:4].hex()}"></a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
            requests_response({'result': {'casts': [{
                'hash': f'0x{bob_post.hash.hex()}',
                'author': {'fid': 456},
            }]}}),
            requests_response('', status=410),
        ]

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/reply',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {{
  text: "Replying to Bob!"
  parent_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])
        reply_hash = self.mock_fc_stub.return_value.SubmitBulkMessages.call_args[0][0].messages[0].hash

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/reply',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_CAST_REMOVE
cast_remove_body {{ target_hash: "{CEscape(reply_hash, as_utf8=False)}" }}
""", fid=123)])

    def test_atproto_reply_to_farcaster(self):
        """ATProto reply to a Farcaster user's post.

        ATProto user did:plc:alice (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_atproto_user('did:plc:alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)
        self.make_atproto_copy(bob, 'did:plc:bob')

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        bob_at_uri = 'at://did:plc:bob/app.bsky.feed.post/123'
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()],
                          copies=[Target(uri=bob_at_uri, protocol='atproto')])

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        reply = {
            '$type': 'app.bsky.feed.post',
            'text': 'Replying to Bob!',
            'createdAt': '2022-01-02T03:04:05.000Z',
            'reply': {
                'root': {'cid': A_CID.encode(), 'uri': bob_at_uri},
                'parent': {'cid': A_CID.encode(), 'uri': bob_at_uri},
            },
        }
        self.firehose(repo='did:plc:alice', action='create', seq=456,
                      path='app.bsky.feed.post/456', record=reply)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_CAST_ADD
cast_add_body {{
  text: "Replying to Bob!"
  parent_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    def test_activitypub_like_to_farcaster(self):
        """ActivityPub like of a Farcaster user's post.

        ActivityPub user https://inst/alice (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()])

        like = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Like',
            'id': 'https://inst/like',
            'actor': 'https://inst/alice',
            'object': f'https://fc.brid.gy/convert/ap/farcaster://456/0x{bob_post.hash.hex()}',
        }
        body = json_dumps(like)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_REACTION_ADD
reaction_body {{
  type: REACTION_TYPE_LIKE
  target_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    def test_activitypub_repost_to_farcaster(self):
        """ActivityPub repost (Announce) of a Farcaster user's post.

        ActivityPub user https://inst/alice (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()])

        announce = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Announce',
            'id': 'https://inst/repost',
            'actor': 'https://inst/alice',
            'object': f'https://fc.brid.gy/convert/ap/farcaster://456/0x{bob_post.hash.hex()}',
        }
        body = json_dumps(announce)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_REACTION_ADD
reaction_body {{
  type: REACTION_TYPE_RECAST
  target_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    @patch.object(util.session, 'post')
    def test_activitypub_follow_to_farcaster(self, mock_post):
        """ActivityPub follow of a Farcaster user.

        The Follow's object is the followee's bridged AP actor id, which uses
        Farcaster's external farcaster:FID form.

        ActivityPub user https://inst/alice (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_ap_user('https://inst/alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456, enabled_protocols=['activitypub'])

        follow = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Follow',
            'id': 'https://inst/follow',
            'actor': 'https://inst/alice',
            'object': 'https://fc.brid.gy/ap/farcaster:456',
        }
        body = json_dumps(follow)
        headers = sign('/ap/sharedInbox', body, key_id='https://inst/alice')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message("""
type: MESSAGE_TYPE_LINK_ADD
link_body {
  type: "follow"
  target_fid: 456
  displayTimestamp: 31633445
}
""", fid=123)])

    @patch.object(util.session, 'get')
    def test_web_repost_to_farcaster(self, mock_get):
        """Web repost of a Farcaster user's post.

        Web user alice.com (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_web_user('alice.com')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()])

        mock_get.return_value = requests_response(f"""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/repost"></a>
<a class="u-repost-of" href="https://fc.brid.gy/convert/web/farcaster://456/0x{bob_post.hash.hex()}"></a>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a href="http://localhost/"></a>
</body>
</html>
""")

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/repost',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_REACTION_ADD
reaction_body {{
  type: REACTION_TYPE_RECAST
  target_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    @patch.object(util.session, 'get')
    def test_web_like_of_farcaster_web_url(self, mock_get):
        """Web like of a Farcaster user's post via its farcaster.xyz URL.

        farcaster.xyz URLs only have a short hash prefix, so we resolve it.

        Web user alice.com (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_web_user('alice.com')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""", fid=123)
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()])

        mock_get.side_effect = [
            requests_response(f"""\
<html>
<body class="h-entry">
<a class="u-url" href="https://alice.com/like"></a>
<a class="u-like-of" href="https://farcaster.xyz/bob/0x{bob_post.hash[:4].hex()}"></a>
<a class="u-author h-card" href="https://alice.com/">Alice</a>
<a href="http://localhost/"></a>
</body>
</html>
"""),
            requests_response({'result': {'casts': [{
                'hash': f'0x{bob_post.hash.hex()}',
                'author': {'fid': 456},
            }]}}),
        ]

        resp = self.post('/queue/webmention', data={
            'source': 'https://alice.com/like',
            'target': 'http://localhost/',
        })
        self.assertEqual(202, resp.status_code)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_REACTION_ADD
reaction_body {{
  type: REACTION_TYPE_LIKE
  target_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    def test_atproto_repost_to_farcaster(self):
        """ATProto repost of a Farcaster user's post.

        ATProto user did:plc:alice (Farcaster fid 123)
        Farcaster user bob (fid 456)
        """
        alice = self.make_atproto_user('did:plc:alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)
        self.make_atproto_copy(bob, 'did:plc:bob')

        bob_post = fc_message("""
fid: 456
type: MESSAGE_TYPE_CAST_ADD
cast_add_body { text: "Hi from Bob" }
""")
        bob_uri = granary.farcaster.uri(456, hash=bob_post.hash)
        bob_at_uri = 'at://did:plc:bob/app.bsky.feed.post/123'
        self.store_object(id=bob_uri, source_protocol='farcaster',
                          farcaster=[bob_post.SerializeToString()],
                          copies=[Target(uri=bob_at_uri, protocol='atproto')])

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        repost = {
            '$type': 'app.bsky.feed.repost',
            'subject': {'cid': A_CID.encode(), 'uri': bob_at_uri},
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=456,
                      path='app.bsky.feed.repost/456', record=repost)

        self.assert_farcaster_sent([fc_message(f"""
type: MESSAGE_TYPE_REACTION_ADD
reaction_body {{
  type: REACTION_TYPE_RECAST
  target_cast_id {{
    fid: 456
    hash: "{CEscape(bob_post.hash, as_utf8=False)}"
  }}
}}
""", fid=123)])

    def test_atproto_follow_to_farcaster(self):
        """ATProto follow of a Farcaster user.

        ATProto user did:plc:alice (Farcaster fid 123)
        Farcaster user bob (fid 456, did:plc:bob)
        """
        alice = self.make_atproto_user('did:plc:alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)
        self.make_atproto_copy(bob, 'did:plc:bob')

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        follow = {
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:bob',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.graph.follow/123', record=follow)

        self.assert_farcaster_sent([fc_message("""
type: MESSAGE_TYPE_LINK_ADD
link_body {
  type: "follow"
  target_fid: 456
  displayTimestamp: 31633445
}
""", fid=123)])

    def test_atproto_block_to_farcaster(self):
        """ATProto block of a Farcaster user.

        ATProto user did:plc:alice (Farcaster fid 123)
        Farcaster user bob (fid 456, did:plc:bob)
        """
        alice = self.make_atproto_user('did:plc:alice')
        self.make_farcaster_copy(alice, 123)
        bob = self.make_farcaster_user(456)
        self.make_atproto_copy(bob, 'did:plc:bob')

        Repo.create(self.storage, 'did:unused', signing_key=ATPROTO_KEY)

        block = {
            '$type': 'app.bsky.graph.block',
            'subject': 'did:plc:bob',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }
        self.firehose(repo='did:plc:alice', action='create', seq=123,
                      path='app.bsky.graph.block/123', record=block)

        self.assert_farcaster_sent([fc_message("""
type: MESSAGE_TYPE_LINK_ADD
link_body {
  type: "block"
  target_fid: 456
  displayTimestamp: 31633445
}
""", fid=123)])
