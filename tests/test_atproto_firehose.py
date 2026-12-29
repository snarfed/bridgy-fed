"""Unit tests for atproto_firehose.py."""
import copy
from datetime import datetime, timedelta, timezone
import socket
from threading import Thread
from unittest import skip
from unittest.mock import patch

from arroba.datastore_storage import AtpRepo
import arroba.util
from carbox import write_car
from carbox.car import Block
import dag_cbor
from google.cloud import ndb
from google.cloud.tasks_v2.types import Task
from granary.tests.test_bluesky import (
    ACTOR_PROFILE_BSKY,
    LIKE_BSKY,
    POST_AS,
    POST_BSKY,
    POST_BSKY_IMAGES,
    REPLY_BSKY,
    REPOST_BSKY,
)
from multiformats import CID
from webutil import util
from webutil.appengine_config import tasks_client
from webutil.testutil import NOW, requests_response
import simple_websocket

from atproto import ATProto
import atproto_firehose
from atproto_firehose import Event, events, handle, STORE_CURSOR_FREQ
import common
from memcache import memcache
from models import Cursor, Follower, Object, Target
import protocol
from protocol import DELETE_TASK_DELAY
from .testutil import TestCase
from .test_atproto import DID_DOC, NOTE_BSKY_RECORD
from web import Web

A_CID = CID.decode('bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq')


def setup_firehose():
    simple_websocket.Client = FakeWebsocketClient
    FakeWebsocketClient.sent = []
    FakeWebsocketClient.to_receive = []

    assert events.empty()

    atproto_firehose.cursor = None
    atproto_firehose.last_event_at = None
    atproto_firehose.last_enqueued_at = None
    atproto_firehose.atproto_dids = set()
    atproto_firehose.atproto_loaded_at = datetime(1900, 1, 1)
    atproto_firehose.bridged_dids = set()
    atproto_firehose.bridged_loaded_at = datetime(1900, 1, 1)
    atproto_firehose.protocol_bot_dids = set()
    atproto_firehose.dids_initialized.clear()

    cursor = Cursor(id='bgs.invalid com.atproto.sync.subscribeRepos')
    cursor.put()
    return cursor


class FakeWebsocketClient:
    """Fake of :class:`simple_websocket.Client`."""

    def __init__(self, url, headers=None, **kwargs):
        FakeWebsocketClient.url = url
        FakeWebsocketClient.headers = headers
        FakeWebsocketClient.connected = True

    @classmethod
    def connect(cls, *args, **kwargs):
        return cls(*args, **kwargs)

    def send(self, msg):
        self.sent.append(json.loads(msg))

    def receive(self):
        if not self.to_receive:
            raise simple_websocket.ConnectionClosed(message='foo')

        header, payload = self.to_receive.pop(0)
        return dag_cbor.encode(header) + dag_cbor.encode(payload)

    def close(self):
        FakeWebsocketClient.connected = False

    @classmethod
    def setup_receive(cls, event):
        if event.action == 'delete':
            block_bytes = b''
        else:
            block = Block(decoded=event.record)
            block_bytes = write_car([A_CID], [block])

        cls.to_receive = [({
            'op': 1,
            't': '#commit',
        }, {
            'blocks': block_bytes,
            'commit': A_CID,
            'ops': [{
                'action': event.action,
                'cid': None if event.action == 'delete' else block.cid,
                'path': event.path,
            }],
            'prev': None,
            'rebase': False,
            'repo': event.repo,
            'rev': 'abc',
            'seq': event.seq,
            'since': 'def',
            'time': util.now().isoformat(),
            'tooBig': False,
        })]


class ATProtoTestCase(TestCase):
    """Utilities used by both test classes."""
    def make_bridged_atproto_user(self, did='did:plc:user'):
        self.store_object(id=did, raw=DID_DOC)
        return self.make_user(did, cls=ATProto, enabled_protocols=['efake'],
                              obj_bsky=ACTOR_PROFILE_BSKY)


class ATProtoFirehoseSubscribeTest(ATProtoTestCase):
    def setUp(self):
        super().setUp()

        self.cursor = setup_firehose()

        # user is Bluesky, bridged
        # alice is non-Bluesky, bridged
        # bob is Bluesky, not bridged
        self.user = self.make_bridged_atproto_user()
        AtpRepo(id='did:plc:alice', head='', encrypted_signing_key=b'').put()
        self.store_object(id='did:plc:bob', raw=DID_DOC)
        ATProto(id='did:plc:bob').put()

    @classmethod
    def subscribe(self):
        atproto_firehose.load_dids()
        atproto_firehose.subscribe()

    def assert_enqueues(self, record=None, repo='did:plc:user', action='create',
                        path='app.bsky.feed.post/abc123'):
        FakeWebsocketClient.setup_receive(
            Event(repo=repo, action=action, path=path, seq=789, record=record))
        self.subscribe()

        event = events.get()
        self.assertEqual(repo, event.repo)
        self.assertEqual(action, event.action)
        self.assertEqual(path, event.path)
        self.assertEqual(789, event.seq)
        self.assertEqual(record, event.record)
        self.assertTrue(events.empty())

    def assert_doesnt_enqueue(self, record=None, repo='did:plc:user', action='create',
                              path='app.bsky.feed.post/abc123'):
        FakeWebsocketClient.setup_receive(
            Event(repo=repo, action=action, path=path, seq=789, record=record))
        self.subscribe()
        self.assertTrue(events.empty())

    @patch('atproto_firehose.RECONNECT_DELAY', new=timedelta(0))
    # SystemExit ends the thread
    @patch('atproto_firehose.report_exception', side_effect=[None, SystemExit])
    def test_subscriber(self, _):
        FakeWebsocketClient.setup_receive(
            Event(repo='did:plc:user', action='create', seq=789,
                  path='app.bsky.feed.post/abc123', record=POST_BSKY))
        # missing time
        bad = ({'op': 1, 't': '#commit'}, {'repo': 'did:plc:user', 'seq': 123})
        FakeWebsocketClient.to_receive = [bad, *FakeWebsocketClient.to_receive, bad]

        thread = Thread(target=atproto_firehose.subscriber, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())

        self.assertEqual(789, events.get_nowait().seq)
        self.assertTrue(events.empty())

    def test_error_message(self):
        FakeWebsocketClient.to_receive = [(
            {'op': -1},
            {'error': 'ConsumerTooSlow', 'message': 'ketchup!'},
        )]

        self.subscribe()
        self.assertTrue(events.empty())

    def test_info_message(self):
        FakeWebsocketClient.to_receive = [(
            {'op': 1, 't': '#info'},
            {'name': 'OutdatedCursor'},
        )]

        self.subscribe()
        self.assertTrue(events.empty())

    def test_cursor(self):
        self.cursor.cursor = 444
        self.cursor.put()

        self.subscribe()
        self.assertTrue(events.empty())
        self.assertEqual(
            'https://bgs.invalid/xrpc/com.atproto.sync.subscribeRepos?cursor=445',
            FakeWebsocketClient.url)

    def test_non_commit(self):
        FakeWebsocketClient.to_receive = [(
            {'op': 1, 't': '#handle'},
            {'seq': '123', 'did': 'did:abc', 'handle': 'hi.com'},
        )]

        self.subscribe()
        self.assertTrue(events.empty())
        self.assertEqual('https://bgs.invalid/xrpc/com.atproto.sync.subscribeRepos',
                         FakeWebsocketClient.url)

    def test_post_by_our_atproto_user(self):
        self.assert_enqueues(POST_BSKY)

    def test_post_with_image_blob_bytes_cid_from_libipld_v2(self):
        # https://github.com/snarfed/bridgy-fed/issues/1316
        post = copy.deepcopy(POST_BSKY_IMAGES)
        post['embed']['images'][0]['image']['ref'] = b'\x01Uasdf'
        self.assert_enqueues(post)

    def test_post_by_other(self):
        self.assert_doesnt_enqueue(POST_BSKY, repo='did:plc:bob')

    def test_skip_post_by_bridged_user(self):
        # reply to bridged user, but also from bridged user, so we should skip
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
                'root': {'uri': '-'},
            },
        }, repo='did:plc:alice')

    def test_invalid_reply_by_bridged_user(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'text': 'foo bar',
            'reply': {
                'parent': {},
                'root': {},
            },
            'createdAt': '2026-10-06T11:57:15.908Z',
        })

    def test_invalid_reply_by_unbridged_user(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'text': 'foo bar',
            'reply': {
                'parent': {},
                'root': {},
            },
            'createdAt': '2026-10-06T11:57:15.908Z',
        }, repo='did:plc:other')

    def test_missing_required_fields(self):
        for repo, record in (
                # bridged
                ('did:plc:user', {'$type': 'app.bsky.feed.repost'}),
                ('did:plc:user', {'$type': 'app.bsky.feed.like'}),
                ('did:plc:user', {'$type': 'app.bsky.graph.block'}),
                ('did:plc:user', {'$type': 'app.bsky.graph.follow'}),
                ('did:plc:user', {
                    '$type': 'app.bsky.feed.post',
                    'reply': {'root': {'uri': '-'}},
                }),
                # not bridged
                ('did:plc:bob', {'$type': 'app.bsky.graph.follow'}),
                ('did:plc:bob', {
                    '$type': 'app.bsky.feed.post',
                    'reply': {'root': {'uri': '-'}},
                }),
                ('did:plc:bob', {
                    '$type': 'app.bsky.feed.post',
                    'embed': {'$type': 'app.bsky.embed.record'},
                }),
        ):
            with self.subTest(repo=repo, record=record):
                self.assert_doesnt_enqueue(record, repo=repo)

    def test_create_store_record_type(self):
        self.assertIn('community.lexicon.payments.webMonetization',
                      ATProto.STORE_RECORD_TYPES)
        self.assert_enqueues({
            '$type': 'community.lexicon.payments.webMonetization',
            'address': 'https://www.patreon.com/c/ANewSocial',
        }, path='community.lexicon.payments.webMonetization/self')

    def test_like_by_our_atproto_user(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.like',
            'subject': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
        })

    def test_like_by_our_atproto_user_of_non_bridged_user(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.like',
            'subject': {'uri': 'at://did:eve/app.bsky.feed.post/tid'},
        })

    def test_skip_unsupported_type(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.nopey.nope',
        }, repo='did:plc:user')

    @patch('atproto_firehose.BETA_USER_IDS', ['did:plc:user'])
    def test_beta_user_supported_record_type(self):
        self.assert_enqueues({
            '$type': 'site.standard.document',
        }, repo='did:plc:user')

    @patch('atproto_firehose.BETA_USER_IDS', ['did:plc:user'])
    def test_non_beta_user_beta_record_type_skipped(self):
        self.assert_doesnt_enqueue({
            '$type': 'site.standard.document',
        }, repo='did:plc:bob')

    def test_reply_direct_to_atproto_user(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {
                    'uri': 'at://did:plc:alice/app.bsky.feed.post/tid',
                    # test that we handle CIDs
                    'cid': A_CID.encode(),
                },
            },
        })

    def test_reply_direct_to_bridged_user(self):
        self.make_bridged_atproto_user('did:web:carol.com')
        self.assert_enqueues({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {
                    'uri': 'at://did:web:carol.com/app.bsky.feed.post/tid',
                    'cid': A_CID.encode(),
                },
            },
        })

    def test_reply_indirect_to_our_user(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'root': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
                'parent': {'uri': '-'},
            },
        })

    def test_reply_indirect_to_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {'uri': 'at://did:eve/app.bsky.feed.post/tid'},
                'root': {'uri': '-'},
            },
        })

    def test_reply_from_non_bridged_bluesky_to_bridged_other(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
            },
        }, repo='did:plc:bob')

    def test_reply_from_non_bridged_bluesky_to_bridged_bluesky(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {'uri': 'at://did:plc:user/app.bsky.feed.post/tid'},
            },
        }, repo='did:plc:bob')

    def test_reply_from_non_bridged_bluesky_to_non_bridged_bluesky(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {'uri': 'at://did:eve/app.bsky.feed.post/tid'},
            },
        }, repo='did:plc:bob')

    def test_quote_post_from_non_bridged_bluesky_of_bridged_other(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.post',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
            },
        }, repo='did:plc:bob')

    def test_quote_post_from_non_bridged_bluesky_of_bridged_bluesky(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {'uri': 'at://did:plc:user/app.bsky.feed.post/tid'},
            },
        }, repo='did:plc:bob')

    def test_quote_post_from_non_bridged_bluesky_of_non_bridged_bluesky(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.post',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {'uri': 'at://did:eve/app.bsky.feed.post/tid'},
            },
        }, repo='did:plc:bob')

    def test_reply_and_quote_from_non_bridged_bluesky_to_bridged_other(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.post',
            'reply': {
                '$type': 'app.bsky.feed.post#replyRef',
                'parent': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid1'},
            },
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid2'},
            },
        }, repo='did:plc:bob')

    def test_mention_from_non_bridged_bluesky_of_bridged_other(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.post',
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#mention',
                    'did': 'did:plc:alice',
                }],
            }],
        }, repo='did:plc:bob')

    def test_like_of_our_user(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.like',
            'subject': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
        })

    def test_like_of_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.like',
            'subject': {'uri': 'at://did:eve/app.bsky.feed.post/tid'},
        })

    def test_repost_of_our_user(self):
        self.assert_enqueues({
            '$type': 'app.bsky.feed.repost',
            'subject': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
        })

    def test_repost_of_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.feed.repost',
            'subject': {'uri': 'at://did:eve/app.bsky.feed.post/tid'},
        })

    def test_spark_like_of_our_user(self):
        self.assert_enqueues({
            '$type': 'so.sprk.feed.like',
            'subject': {'uri': 'at://did:plc:alice/so.sprk.feed.post/tid'},
        }, path='so.sprk.feed.like/abc123')

    def test_spark_like_of_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'so.sprk.feed.like',
            'subject': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
        }, path='so.sprk.feed.like/abc123')

    def test_spark_repost_of_our_user(self):
        self.assert_enqueues({
            '$type': 'so.sprk.feed.repost',
            'subject': {'uri': 'at://did:plc:alice/so.sprk.feed.post/tid'},
        }, path='so.sprk.feed.repost/abc123')

    def test_spark_repost_of_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'so.sprk.feed.repost',
            'subject': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
        }, path='so.sprk.feed.repost/abc123')

    def test_spark_reply_direct_to_our_user(self):
        self.assert_enqueues({
            '$type': 'so.sprk.feed.reply',
            'reply': {
                'parent': {'uri': 'at://did:plc:alice/so.sprk.feed.post/tid'},
                'root': {'uri': 'at://did:plc:alice/so.sprk.feed.post/tid'},
            },
        }, path='so.sprk.feed.reply/abc123')

    def test_spark_reply_to_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'so.sprk.feed.reply',
            'reply': {
                'parent': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
                'root': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
            },
        }, path='so.sprk.feed.reply/abc123')

    def test_spark_reply_from_non_bridged_bluesky_to_bridged_other(self):
        self.assert_enqueues({
            '$type': 'so.sprk.feed.reply',
            'reply': {
                'parent': {'uri': 'at://did:plc:alice/so.sprk.feed.post/tid'},
                'root': {'uri': 'at://did:plc:alice/so.sprk.feed.post/tid'},
            },
        }, repo='did:plc:bob', path='so.sprk.feed.reply/abc123')

    def test_spark_reply_from_non_bridged_bluesky_mentions_bridged_other(self):
        self.assert_enqueues({
            '$type': 'so.sprk.feed.reply',
            'text': 'hi @alice',
            'facets': [{
                '$type': 'so.sprk.richtext.facet',
                'features': [{
                    '$type': 'so.sprk.richtext.facet#mention',
                    'did': 'did:plc:alice',
                }],
                'index': {'byteStart': 3, 'byteEnd': 9},
            }],
            'reply': {
                'parent': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
                'root': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
            },
        }, repo='did:plc:bob', path='so.sprk.feed.reply/abc123')

    def test_spark_reply_from_non_bridged_bluesky_to_non_bridged_bluesky(self):
        self.assert_doesnt_enqueue({
            '$type': 'so.sprk.feed.reply',
            'reply': {
                'parent': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
                'root': {'uri': 'at://did:eve/so.sprk.feed.post/tid'},
            },
        }, repo='did:plc:bob', path='so.sprk.feed.reply/abc123')

    def test_follow_of_our_user(self):
        self.assert_enqueues({
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:alice',
        })

    def test_follow_of_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:eve',
        })

    def test_follow_of_protocol_bot_account_by_unbridged_user(self):
        self.user.enabled_protocols = []
        self.user.put()

        self.make_user('fa.brid.gy', cls=Web, enabled_protocols=['atproto'],
                       copies=[Target(protocol='atproto', uri='did:fa')])
        AtpRepo(id='did:fa', head='', encrypted_signing_key=b'').put()

        self.assert_enqueues({
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:fa',
        })

    def test_block_of_our_user(self):
        self.assert_enqueues({
            '$type': 'app.bsky.graph.block',
            'subject': 'did:plc:alice',
        })

    def test_block_of_other(self):
        self.assert_doesnt_enqueue({
            '$type': 'app.bsky.graph.block',
            'subject': 'did:eve',
        })

    def test_delete_by_our_atproto_user(self):
        path = 'app.bsky.feed.post/abc123'
        self.assert_enqueues(path=path, action='delete')

    def test_delete_by_other(self):
        self.assert_doesnt_enqueue(action='delete', repo='did:plc:carol')

    def test_update_by_our_atproto_user(self):
        self.assert_enqueues(action='update', record=POST_BSKY)

    def test_update_by_other(self):
        self.assert_doesnt_enqueue(action='update', repo='did:plc:carol',
                                   record=POST_BSKY)

    def test_update_like_of_our_user(self):
        self.assert_enqueues(action='update', record={
            '$type': 'app.bsky.feed.like',
            'subject': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
        })

    def test_profile_update_by_our_atproto_user(self):
        self.assert_enqueues(action='update', record=ACTOR_PROFILE_BSKY)

    def test_account_identity_events(self):
        time = NOW.isoformat()

        for type in '#account', '#identity':
            with self.subTest(type=type):
                FakeWebsocketClient.to_receive = [({
                    'op': 1,
                    't': type,
                }, {
                    'seq': 789,
                    'did': 'did:plc:user',
                    'time': time,
                })]

                self.subscribe()

                self.assertEqual(
                    (type.removeprefix('#'), 'did:plc:user', None, 789, None, time,
                     None),
                    events.get())
                self.assertTrue(events.empty())

    def test_account_event_status(self):
        time = NOW.isoformat()

        for payload, status in (
                ({'active': False, 'status': 'deleted'}, 'deleted'),
                ({'active': False, 'status': 'takendown'}, 'takendown'),
                ({'active': False}, None),
                ({'active': True}, None),
        ):
            with self.subTest(payload=payload):
                FakeWebsocketClient.to_receive = [({
                    'op': 1,
                    't': '#account',
                }, {
                    'seq': 789,
                    'did': 'did:plc:user',
                    'time': time,
                    **payload,
                })]

                self.subscribe()

                self.assertEqual(
                    Event(action='account', repo='did:plc:user', seq=789, time=time,
                          status=status),
                    events.get())
                self.assertTrue(events.empty())

    def test_account_event_user_not_bridged(self):
        time = NOW.isoformat()

        FakeWebsocketClient.to_receive = [({
            'op': 1,
            't': '#account',
        }, {
            'seq': 789,
            'did': 'did:plc:nope',
            'time': time,
        })]

        self.subscribe()

        self.assertTrue(events.empty())

    def test_uncaught_exception_skips_commit(self):
        self.cursor.cursor = 1
        self.cursor.put()

        FakeWebsocketClient.setup_receive(Event(repo='did:plc:user', action='create',
                                                path='y', seq=4, record={'foo': 'bar'}))
        with patch('libipld.decode_car', side_effect=RuntimeError('oops')), \
              self.assertRaises(RuntimeError):
            self.subscribe()

        self.assertTrue(events.empty())
        self.assertEqual(
            'https://bgs.invalid/xrpc/com.atproto.sync.subscribeRepos?cursor=2',
            FakeWebsocketClient.url)

        self.assert_enqueues(action='update', record={
            '$type': 'app.bsky.feed.like',
            'subject': {'uri': 'at://did:plc:alice/app.bsky.feed.post/tid'},
        })
        self.assertEqual(
            'https://bgs.invalid/xrpc/com.atproto.sync.subscribeRepos?cursor=5',
            FakeWebsocketClient.url)

    @patch.object(common.error_reporting_client, 'report_exception')
    @patch('common.DEBUG', new=False)  # for report_error
    def test_decode_blocks_fails(self, _):
        FakeWebsocketClient.setup_receive(Event(repo='did:plc:user', action='create',
                                                path='y', seq=4, record={'foo': 'bar'}))
        FakeWebsocketClient.to_receive[0][1]['blocks'] = b'bad!!!'
        self.subscribe()
        self.assertTrue(events.empty())

    def test_load_dids_updated_atproto_user(self):
        self.cursor.cursor = 1
        self.cursor.put()

        self.store_object(id='did:plc:eve', raw=DID_DOC)
        eve = self.make_user('did:plc:eve', cls=ATProto)
        util.now = lambda: datetime.now(timezone.utc).replace(tzinfo=None)
        self.assertLess(eve.created, util.now())

        self.subscribe()
        self.assertTrue(events.empty())
        self.assertNotIn('did:plc:eve', atproto_firehose.atproto_dids)

        # updating a previously created ATProto should be enough to load it into
        # atproto_dids
        eve.enabled_protocols = ['efake']
        eve.put()
        self.assertGreater(eve.updated, atproto_firehose.atproto_loaded_at)

        self.assert_enqueues({'$type': 'app.bsky.feed.post'}, repo='did:plc:eve')
        self.assertIn('did:plc:eve', atproto_firehose.atproto_dids)

    def test_load_dids_atproto_user_with_object_feed_followers(self):
        self.store_object(id='did:plc:eve', raw=DID_DOC)
        self.make_user('did:plc:eve', cls=ATProto,
                       has_object_feed_followers_on=['web'])

        FakeWebsocketClient.to_receive = [({'op': 1, 't': '#info'}, {})]
        self.subscribe()
        self.assertIn('did:plc:eve', atproto_firehose.atproto_dids)

    def test_load_dids_disabled_atproto_user(self):
        self.cursor.cursor = 1
        self.cursor.put()

        self.store_object(id='did:plc:eve', raw=DID_DOC)
        eve = self.make_user('did:plc:eve', cls=ATProto, enabled_protocols=['efake'],
                             manual_opt_out=True)

        self.subscribe()
        self.assertNotIn('did:plc:eve', atproto_firehose.atproto_dids)

    def test_load_dids_atprepo(self):
        FakeWebsocketClient.to_receive = [({'op': 1, 't': '#info'}, {})]
        self.subscribe()

        # new AtpRepo should be loaded into bridged_dids
        AtpRepo(id='did:plc:eve', head='', encrypted_signing_key=b'').put()
        self.assert_enqueues({
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:plc:eve',
        })
        self.assertIn('did:plc:eve', atproto_firehose.bridged_dids)

    def test_load_dids_tombstoned_deactivated_atprepos(self):
        FakeWebsocketClient.to_receive = [({'op': 1, 't': '#info'}, {})]

        AtpRepo(id='did:plc:eve', head='', encrypted_signing_key=b'',
                status=arroba.util.TOMBSTONED).put()
        AtpRepo(id='did:plc:frank', head='', encrypted_signing_key=b'',
                status=arroba.util.DEACTIVATED).put()

        self.subscribe()

        # tombstoned AtpRepo shouldn't be loaded into bridged_dids
        self.assertNotIn('did:plc:eve', atproto_firehose.bridged_dids)

    def test_store_cursor(self):
        now = None
        def _now(tz=None):
            assert tz is None
            nonlocal now
            return now

        util.now = _now

        self.cursor.cursor = 444
        self.cursor.put()

        event = Event(repo='did:x', action='create', path='y', seq=789, record={'a': 'b'})
        # hasn't quite been long enough to store new cursor
        now = (self.cursor.updated.replace(tzinfo=timezone.utc)
               + STORE_CURSOR_FREQ - timedelta(seconds=1))
        FakeWebsocketClient.setup_receive(event)
        self.subscribe()
        ndb.context.get_context().cache.clear()
        self.assertEqual(444, self.cursor.key.get().cursor)

        # now it's been long enough
        now = (self.cursor.updated.replace(tzinfo=timezone.utc)
               + STORE_CURSOR_FREQ + timedelta(seconds=1))
        FakeWebsocketClient.setup_receive(event)
        self.subscribe()
        self.assertEqual(790, self.cursor.key.get().cursor)

    def test_store_cursor_behind(self):
        # test that we ignore commits with outlier time values
        # https://github.com/snarfed/bridgy-fed/issues/2348

        # mock now to always be STORE_CURSOR_FREQ + 2s ahead of cursor.updated so
        # all four commits trigger storing the updated cursor
        def _now(tz=None):
            cursor = atproto_firehose.cursor
            return (cursor.updated.replace(tzinfo=timezone.utc)
                    + STORE_CURSOR_FREQ + timedelta(seconds=2))

        util.now = _now

        # commits arrive: now, 30s ago (jitter), 2 days ago (outlier), 1 day ago
        # (outlier), now + 5min. only 2nd and 5th should log "behind".
        assert STORE_CURSOR_FREQ * 5 < timedelta(minutes=5)
        FakeWebsocketClient.to_receive = [({
            'op': 1,
            't': '#commit',
        }, {
            'repo': 'did:plc:unknown',
            'rev': 'abc',
            'seq': i + 1,
            'time': time.isoformat(),
        }) for i, time in enumerate([
            NOW,
            NOW - timedelta(seconds=30),
            NOW - timedelta(days=2),
            NOW - timedelta(days=1),
            NOW + timedelta(minutes=5),
        ])]

        with self.assertLogs() as logs:
            self.subscribe()

        msgs = [m for m in logs.output if 'updating stored cursor' in m]
        self.assertEqual(5, len(msgs))
        self.assertNotIn('behind', msgs[0])
        self.assertIn('behind', msgs[1])
        self.assertNotIn('behind', msgs[2])
        self.assertNotIn('behind', msgs[3])
        self.assertIn('behind', msgs[4])

    def test_outlier_time_values_omitted_from_events(self):
        # https://github.com/snarfed/bridgy-fed/issues/2348
        to_receive = []
        for i, time in enumerate([
            NOW,
            NOW - timedelta(seconds=30),
            NOW - timedelta(days=2),
            NOW + timedelta(minutes=1),
            NOW + timedelta(hours=2),
            NOW + timedelta(seconds=10),
        ]):
            FakeWebsocketClient.setup_receive(Event(
                repo='did:plc:user', action='create', seq=i + 1,
                path=f'app.bsky.feed.post/{i}', record=POST_BSKY))
            FakeWebsocketClient.to_receive[0][1]['time'] = time.isoformat()
            to_receive.extend(FakeWebsocketClient.to_receive)

        to_receive.append(({
            'op': 1,
            't': '#identity',
        }, {
            'seq': 7,
            'did': 'did:plc:user',
            'time': (NOW - timedelta(days=1)).isoformat(),
        }))
        FakeWebsocketClient.to_receive = to_receive

        self.subscribe()

        self.assertEqual([
            NOW.isoformat(),
            (NOW - timedelta(seconds=30)).isoformat(),
            None,
            None,
            None,
            (NOW + timedelta(seconds=10)).isoformat(),
            None,
        ], [events.get().time for _ in range(7)])
        self.assertTrue(events.empty())
        self.assertEqual(NOW + timedelta(seconds=10), atproto_firehose.last_event_at)


@patch('webutil.appengine_config.tasks_client.create_task')
class ATProtoFirehoseHandleTest(ATProtoTestCase):
    def setUp(self):
        super().setUp()
        common.RUN_TASKS_INLINE = False

        self.make_bridged_atproto_user()
        atproto_firehose.atproto_dids = None
        atproto_firehose.bridged_dids = None
        atproto_firehose.dids_initialized.clear()

    def test_create(self, mock_create_task):
        reply = copy.deepcopy(REPLY_BSKY)
        # test that we handle actual CIDs
        reply['reply']['root']['cid'] = \
            reply['reply']['parent']['cid'] = A_CID.encode()

        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='app.bsky.feed.post/123', record=reply,
                         time='1900-02-04'))

        handle(limit=1)

        user_key = ATProto(id='did:plc:user').key
        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:user/app.bsky.feed.post/123',
                         bsky=reply, source_protocol='atproto',
                         authed_as='did:plc:user', received_at='1900-02-04')
        self.assertEqual(datetime(1900, 2, 4), atproto_firehose.last_enqueued_at)

    # SystemExit ends the thread
    @patch('atproto_firehose.report_exception', side_effect=[None, SystemExit])
    def test_handler(self, _, mock_create_task):
        good = Event(repo='did:plc:user', action='create', seq=789,
                     path='app.bsky.feed.post/123', record=POST_BSKY,
                     time='1900-02-04')
        bad = good._replace(path='bad')
        for event in bad, good, bad:
            events.put(event)

        thread = Thread(target=atproto_firehose.handler, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())

        self.assertTrue(events.empty())
        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:user/app.bsky.feed.post/123',
                         bsky=POST_BSKY, source_protocol='atproto',
                         authed_as='did:plc:user', received_at='1900-02-04')

    def test_update_profile(self, mock_create_task):
        # https://github.com/snarfed/bridgy-fed/issues/2686
        events.put(Event(repo='did:plc:user', action='update', seq=789,
                         path='app.bsky.actor.profile/self',
                         record=ACTOR_PROFILE_BSKY, time='1900-02-04'))

        handle(limit=1)

        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:user/app.bsky.actor.profile/self',
                         bsky=ACTOR_PROFILE_BSKY, source_protocol='atproto',
                         authed_as='did:plc:user', received_at='1900-02-04',
                         changed=True)

    def test_create_post_with_image_blob_bytes_cid_from_libipld_v2(
            self, mock_create_task):
        # https://github.com/snarfed/bridgy-fed/issues/1316
        post_encoded = copy.deepcopy(POST_BSKY_IMAGES)
        post_encoded['embed']['images'][0]['image']['ref'] = A_CID.encode('base32')

        post_bytes = copy.deepcopy(POST_BSKY_IMAGES)
        post_bytes['embed']['images'][0]['image']['ref'] = bytes(A_CID)

        reply_encoded = copy.deepcopy(REPLY_BSKY)
        reply_encoded['reply']['root']['cid'] = \
            reply_encoded['reply']['parent']['cid'] = A_CID.encode('base32')

        reply_bytes = copy.deepcopy(REPLY_BSKY)
        reply_bytes['reply']['root']['cid'] = \
            reply_bytes['reply']['parent']['cid'] = bytes(A_CID)

        user_key = ATProto(id='did:plc:user').key

        for record, expected in (
                (post_bytes, post_encoded),
                (reply_bytes, reply_encoded),
        ):
            with self.subTest(record=record):
                mock_create_task.reset_mock()
                memcache.clear()

                events.put(Event(repo='did:plc:user', action='create', seq=789,
                                 path='app.bsky.feed.post/123', record=record,
                                 time='1900-02-04'))
                handle(limit=1)
                self.assert_task(mock_create_task, 'receive',
                                 id='at://did:plc:user/app.bsky.feed.post/123',
                                 bsky=expected, source_protocol='atproto',
                                 authed_as='did:plc:user', received_at='1900-02-04')

    def test_delete_post(self, mock_create_task):
        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='app.bsky.feed.post/123', time='1900-02-04'))
        handle(limit=1)

        obj_id = 'at://did:plc:user/app.bsky.feed.post/123'
        delete_id = f'{obj_id}#delete'
        user_key = ATProto(id='did:plc:user').key
        expected_as1 = {
            'objectType': 'activity',
            'verb': 'delete',
            'id': delete_id,
            'actor': 'did:plc:user',
            'object': obj_id,
        }
        delayed_eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
        self.assert_task(mock_create_task, 'receive', id=delete_id,
                         our_as1=expected_as1, source_protocol='atproto',
                         authed_as='did:plc:user', eta_seconds=delayed_eta)

    def test_delete_event(self, mock_create_task):
        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='community.lexicon.calendar.event/123',
                         time='1900-02-04'))
        handle(limit=1)

        obj_id = 'at://did:plc:user/community.lexicon.calendar.event/123'
        delete_id = f'{obj_id}#delete'
        expected_as1 = {
            'objectType': 'activity',
            'verb': 'delete',
            'id': delete_id,
            'actor': 'did:plc:user',
            'object': obj_id,
        }
        delayed_eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
        self.assert_task(mock_create_task, 'receive', id=delete_id,
                         our_as1=expected_as1, source_protocol='atproto',
                         authed_as='did:plc:user', eta_seconds=delayed_eta)

    def test_delete_standard_site_document(self, mock_create_task):
        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='site.standard.document/123', time='1900-02-04'))
        handle(limit=1)

        obj_id = 'at://did:plc:user/site.standard.document/123'
        delete_id = f'{obj_id}#delete'
        expected_as1 = {
            'objectType': 'activity',
            'verb': 'delete',
            'id': delete_id,
            'actor': 'did:plc:user',
            'object': obj_id,
        }
        delayed_eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
        self.assert_task(mock_create_task, 'receive', id=delete_id,
                         our_as1=expected_as1, source_protocol='atproto',
                         authed_as='did:plc:user', eta_seconds=delayed_eta)

    def test_delete_block(self, mock_create_task):
        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path=f'app.bsky.graph.block/123', time='1900-02-04'))
        handle(limit=1)

        obj_id = f'at://did:plc:user/app.bsky.graph.block/123'
        activity_id = f'{obj_id}#undo'
        user_key = ATProto(id='did:plc:user').key

        expected_as1 = {
            'objectType': 'activity',
            'verb': 'undo',
            'id': activity_id,
            'actor': 'did:plc:user',
            'object': obj_id,
        }
        delayed_eta = (util.to_utc_timestamp(NOW)
                       + DELETE_TASK_DELAY.total_seconds())
        self.assert_task(mock_create_task, 'receive', id=activity_id,
                         our_as1=expected_as1, source_protocol='atproto',
                         authed_as='did:plc:user', eta_seconds=delayed_eta)

    def test_delete_follow_to_stop_following(self, mock_create_task):
        Object(id='at://did:plc:user/app.bsky.graph.follow/123', bsky={
            '$type': 'app.bsky.graph.follow',
            'subject': 'did:bo:b',
            'createdAt': '2022-01-02T03:04:05.000Z',
        }).put()

        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='app.bsky.graph.follow/123', time='1900-02-04'))
        handle(limit=1)

        activity_id = 'at://did:plc:user/app.bsky.graph.follow/123#stop-following'
        user_key = ATProto(id='did:plc:user').key
        expected_as1 = {
            'objectType': 'activity',
            'verb': 'stop-following',
            'id': activity_id,
            'actor': 'did:plc:user',
            'object': 'did:bo:b',
        }

        delayed_eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
        self.assert_task(mock_create_task, 'receive', id=activity_id,
                         our_as1=expected_as1, source_protocol='atproto',
                         authed_as='did:plc:user', eta_seconds=delayed_eta)

    def test_delete_follow_to_stop_following_expired_follow(self, mock_create_task):
        follow_id = 'at://did:plc:user/app.bsky.graph.follow/123'
        Follower(from_=ATProto(id='did:plc:user').key, to=Web(id='bob.com').key,
                 follow=Object(id=follow_id).key).put()

        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='app.bsky.graph.follow/123', time='1900-02-04'))
        handle(limit=1)

        activity_id = f'{follow_id}#stop-following'
        expected_as1 = {
            'objectType': 'activity',
            'verb': 'stop-following',
            'id': activity_id,
            'actor': 'did:plc:user',
            'object': 'bob.com',
        }

        delayed_eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
        self.assert_task(mock_create_task, 'receive', id=activity_id,
                         our_as1=expected_as1, source_protocol='atproto',
                         authed_as='did:plc:user', eta_seconds=delayed_eta)

    def test_delete_follow_to_stop_following_no_stored_follow(self, mock_create_task):
        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='app.bsky.graph.follow/123', time='1900-02-04'))
        handle(limit=1)
        mock_create_task.assert_not_called()

    @patch.object(util.session, 'get', return_value=requests_response({**DID_DOC, 'new': 'stuff'}))
    def test_account(self, mock_get, mock_create_task):
        events.put(Event(repo='did:plc:user', action='account', seq=789))
        handle(limit=1)
        self.assertEqual('stuff', Object.get_by_id('did:plc:user').raw['new'])
        mock_create_task.assert_not_called()

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_account_inactive_deletes_user(self, mock_get, mock_create_task):
        for status in 'deactivated', 'deleted', 'takendown':
            with self.subTest(status=status):
                mock_create_task.reset_mock()
                memcache.clear()
                events.put(Event(repo='did:plc:user', action='account', seq=789,
                                 time='1900-02-04', status=status))
                handle(limit=1)

                delete = {
                    'objectType': 'activity',
                    'verb': 'delete',
                    'id': 'at://did:plc:user#delete-789',
                    'actor': 'did:plc:user',
                    'object': 'did:plc:user',
                }
                eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
                self.assert_task(mock_create_task, 'receive',
                                 id='at://did:plc:user#delete-789',
                                 our_as1=delete, source_protocol='atproto',
                                 authed_as='did:plc:user', eta_seconds=eta)

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_account_inactive_other_status_doesnt_delete_user(
            self, mock_get, mock_create_task):
        for status in None, 'suspended', 'desynchronized', 'throttled':
            with self.subTest(status=status):
                events.put(Event(repo='did:plc:user', action='account', seq=789,
                                 time='1900-02-04', status=status))
                handle(limit=1)
                mock_create_task.assert_not_called()

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_account_deleted_not_atproto_user(self, mock_get, mock_create_task):
        # eg a user bridged into ATProto; the account event is from our own PDS
        events.put(Event(repo='did:plc:alice', action='account', seq=789,
                         time='1900-02-04', status='deleted'))
        handle(limit=1)
        mock_create_task.assert_not_called()

    @patch.object(util.session, 'get', side_effect=[
        requests_response({**DID_DOC, 'new': 'stuff'}),
        requests_response(ACTOR_PROFILE_BSKY),
    ])
    def test_identity(self, mock_get, mock_create_task):
        events.put(Event(repo='did:plc:user', action='identity', seq=789))
        handle(limit=1)
        self.assertEqual('stuff', Object.get_by_id('did:plc:user').raw['new'])

        self.assert_task(mock_create_task, 'receive', bsky=ACTOR_PROFILE_BSKY,
                         id='at://did:plc:user/app.bsky.actor.profile/self',
                         source_protocol='atproto', authed_as='did:plc:user',
                         changed=True)

    def test_unsupported_type(self, mock_create_task):
        orig_objs = Object.query().count()

        events.put(Event(repo='did:plc:user', action='update', seq=789,
                         path='app.bsky.graph.listitem/123', record={
                             '$type': 'app.bsky.graph.listitem',
                             'subject': 'did:bob',
                             'list': 'at://did:plc:alice/app.bsky.graph.list/456',
                             'a_cid': A_CID,  # check that we encode this ok
                         }))
        handle(limit=1)

        self.assertEqual(orig_objs, Object.query().count())
        mock_create_task.assert_not_called()

    def test_delete_unsupported_type_no_record(self, mock_create_task):
        orig_objs = Object.query().count()

        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='app.bsky.graph.listitem/123', record=None))
        handle(limit=1)

        self.assertEqual(orig_objs, Object.query().count())
        mock_create_task.assert_not_called()

    def test_missing_type(self, mock_create_task):
        orig_objs = Object.query().count()

        events.put(Event(repo='did:plc:user', action='delete', seq=789,
                         path='app.bsky.graph.listitem/123', record={'foo': 'bar'}))
        handle(limit=1)

        self.assertEqual(orig_objs, Object.query().count())
        mock_create_task.assert_not_called()

    @patch('common.DEBUG', new=False)  # for common.report_error
    @patch.object(common.error_reporting_client, 'report')
    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_invalid_record(self, mock_create_task, mock_report_error, _):
        orig_objs = Object.query().count()

        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='app.bsky.feed.post/123', record={
                             '$type': 'app.bsky.feed.post',
                             'createdAt': '2024-01-01T00:00:00.000Z',
                             # missing required text field
                         }))
        handle(limit=1)

        self.assertEqual(orig_objs, Object.query().count())
        mock_create_task.assert_not_called()
        mock_report_error.assert_called()

    @patch.object(common.error_reporting_client, 'report_exception')
    @patch.object(Object, 'get_or_create', side_effect=RuntimeError('oops'))
    @patch('common.DEBUG', new=False)  # with DEBUG True, report_error just raises
    def test_exception_continues(self, mock_create_task, _, __):
        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='app.bsky.feed.post/123', record=REPLY_BSKY))
        handle(limit=1)
        # just check that we return instead of raising

    def test_just_store_create_record(self, mock_create_task):
        profile = Object(id='at://did:plc:user/app.bsky.actor.profile/self',
                         bsky=ACTOR_PROFILE_BSKY)
        profile.put()

        wallet = {
            '$type': 'community.lexicon.payments.webMonetization',
            'address': 'http://wal/let',
        }
        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='community.lexicon.payments.webMonetization/self',
                         record=wallet, time='1900-02-04'))

        handle(limit=1)
        self.assert_object(
            'at://did:plc:user/community.lexicon.payments.webMonetization/self',
            bsky=wallet, source_protocol='atproto')
        mock_create_task.assert_not_called()

        profile = profile.key.get()
        self.assertEqual({'monetization': 'http://wal/let',}, profile.extra_as1)
        self.assertEqual('http://wal/let', profile.as1['monetization'])

    def test_profile_links_into_extra_as1(self, mock_create_task):
        self.store_object(id='at://did:plc:user/app.bsky.actor.link/a', bsky={
            '$type': 'app.bsky.actor.link',
            'url': 'https://a.com/',
            'title': 'A',
            'createdAt': '2022-01-02T03:04:05.000Z',
        })

        # link b isn't stored, and the firehose doesn't fetch, so it's skipped
        profile = {
            **ACTOR_PROFILE_BSKY,
            'links': [{
                'uri': 'at://did:plc:user/app.bsky.actor.link/a',
                'cid': 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
            }, {
                'uri': 'at://did:plc:user/app.bsky.actor.link/b',
                'cid': 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
            }],
        }
        events.put(Event(repo='did:plc:user', action='update', seq=789,
                         path='app.bsky.actor.profile/self', record=profile,
                         time='1900-02-04'))
        handle(limit=1)

        self.assertEqual({
            'urls': [{
                'objectType': 'link',
                'id': 'at://did:plc:user/app.bsky.actor.link/a',
                'author': 'did:plc:user',
                'value': 'https://a.com/',
                'displayName': 'A',
                'published': '2022-01-02T03:04:05.000Z',
            }],
        }, Object.get_by_id('at://did:plc:user/app.bsky.actor.profile/self').extra_as1)
        mock_create_task.assert_called()  # receive

    def test_just_store_update_record(self, mock_create_task):
        profile = Object(id='at://did:plc:user/app.bsky.actor.profile/self',
                         bsky=ACTOR_PROFILE_BSKY,
                         extra_as1={'monetization': 'http://or/ig'})
        profile.put()

        id = 'at://did:plc:user/community.lexicon.payments.webMonetization/self'
        Object(id=id, source_protocol='atproto', bsky={
            '$type': 'community.lexicon.payments.webMonetization',
            'address': 'http://or/ig',
        }).put()

        wallet = {
            '$type': 'community.lexicon.payments.webMonetization',
            'address': 'http://wal/let',
        }
        events.put(Event(repo='did:plc:user', action='update', seq=789,
                         path='community.lexicon.payments.webMonetization/self',
                         record=wallet, time='1900-02-04'))

        handle(limit=1)
        self.assert_object(id, bsky=wallet, source_protocol='atproto')
        mock_create_task.assert_not_called()

        profile = profile.key.get()
        self.assertEqual({'monetization': 'http://wal/let',}, profile.extra_as1)
        self.assertEqual('http://wal/let', profile.as1['monetization'])

    def test_just_store_standard_site_publications(self, mock_create_task):
        profile = Object(id='at://did:plc:user/app.bsky.actor.profile/self',
                         bsky=ACTOR_PROFILE_BSKY)
        profile.put()

        # repos can have multiple publications
        blog = {
            '$type': 'site.standard.publication',
            'url': 'https://blog.example.com',
            'name': 'Blog',
        }
        news = {
            '$type': 'site.standard.publication',
            'url': 'https://news.example.com',
            'name': 'News',
        }
        updated = {**blog, 'name': 'New Blog'}
        for action, rkey, record in (
                ('create', 'blog', blog),
                ('create', 'news', news),
                ('update', 'blog', updated),
        ):
            events.put(Event(repo='did:plc:user', action=action, seq=789,
                             path=f'site.standard.publication/{rkey}',
                             record=record, time='1900-02-04'))

        handle(limit=3)

        self.assert_object('at://did:plc:user/site.standard.publication/blog',
                           bsky=updated, source_protocol='atproto')
        self.assert_object('at://did:plc:user/site.standard.publication/news',
                           bsky=news, source_protocol='atproto')
        mock_create_task.assert_not_called()

        profile = profile.key.get()
        self.assertEqual(ACTOR_PROFILE_BSKY, profile.bsky)
        self.assertIsNone(profile.extra_as1)

    def test_standard_site_document_with_bskyPostRef_deletes_bridged_post(self, mock_create_task):
        post_uri = 'at://did:plc:user/app.bsky.feed.post/abc123'
        post_key = Object(id=post_uri, bsky=POST_BSKY).put()

        doc = {
            '$type': 'site.standard.document',
            'site': 'https://example.com',
            'path': '/post',
            'title': 'My Article',
            'publishedAt': '2022-01-02T03:04:05.000Z',
            'bskyPostRef': {
                'uri': post_uri,
                'cid': 'sydddddd',
            },
        }
        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='site.standard.document/tid', record=doc,
                         time='1900-02-04'))

        handle(limit=1)

        delete_id = f'{post_uri}#delete-{NOW.isoformat()}'
        delayed_eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
        expected_delete = {
            'objectType': 'activity',
            'verb': 'delete',
            'id': delete_id,
            'actor': 'did:plc:user',
            'object': post_uri,
        }
        self.assert_task(mock_create_task, 'receive', id=delete_id,
                         our_as1=expected_delete, source_protocol='atproto',
                         authed_as='did:plc:user', eta_seconds=delayed_eta)
        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:user/site.standard.document/tid',
                         bsky=doc, source_protocol='atproto', authed_as='did:plc:user',
                         # 5s for per-user rate limiting
                         eta_seconds=util.to_utc_timestamp(NOW) + 5)
        # check that we added the doc copy to the bsky post Object
        self.assertEqual([Target(protocol='atproto',
                                 uri='at://did:plc:user/site.standard.document/tid')],
                         post_key.get().copies)

    def test_standard_site_document_with_bskyPostRef_with_doc_copy_skips_delete(self, mock_create_task):
        post_uri = 'at://did:plc:user/app.bsky.feed.post/abc123'
        Object(id=post_uri, bsky=POST_BSKY,
               copies=[Target(protocol='atproto',
                              uri='at://did:plc:user/site.standard.document/tid')],
               ).put()
        doc = {
            '$type': 'site.standard.document',
            'site': 'https://example.com',
            'path': '/post',
            'title': 'My Article',
            'publishedAt': '2022-01-02T03:04:05.000Z',
            'bskyPostRef': {
                'uri': post_uri,
                'cid': 'sydddddd',
            },
        }
        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='site.standard.document/tid', record=doc,
                         time='1900-02-04'))

        handle(limit=1)

        # only the normal document receive task, no delete task
        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:user/site.standard.document/tid',
                         bsky=doc, source_protocol='atproto',
                         authed_as='did:plc:user', received_at='1900-02-04')
        self.assertEqual(1, mock_create_task.call_count)

    def test_standard_site_document_with_bskyPostRef_in_other_repo(self, mock_create_task):
        post_uri = 'at://did:plc:user/app.bsky.feed.post/abc123'
        self.store_object(id='did:plc:eve', raw={**DID_DOC, 'id': 'did:plc:eve'})
        post_key = Object(id=post_uri, bsky=POST_BSKY).put()

        doc = {
            '$type': 'site.standard.document',
            'site': 'https://example.com',
            'path': '/post',
            'title': 'My Article',
            'publishedAt': '2022-01-02T03:04:05.000Z',
            'bskyPostRef': {
                'uri': post_uri,
                'cid': 'sydddddd',
            },
        }
        events.put(Event(repo='did:plc:eve', action='create', seq=789,
                         path='site.standard.document/tid', record=doc,
                         time='1900-02-04'))

        handle(limit=1)

        # only the normal document receive task, no delete task
        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:eve/site.standard.document/tid',
                         bsky=doc, source_protocol='atproto',
                         authed_as='did:plc:eve', received_at='1900-02-04')
        self.assertEqual(1, mock_create_task.call_count)
        self.assertEqual([], post_key.get().copies)

    def test_standard_site_document_no_bskyPostRef(self, mock_create_task):
        doc = {
            '$type': 'site.standard.document',
            'site': 'https://example.com',
            'path': '/post',
            'title': 'My Article',
            'publishedAt': '2022-01-02T03:04:05.000Z',
        }
        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='site.standard.document/tid', record=doc,
                         time='1900-02-04'))

        handle(limit=1)
        # only the normal document receive task, no delete task
        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:user/site.standard.document/tid',
                         bsky=doc, source_protocol='atproto',
                         authed_as='did:plc:user', received_at='1900-02-04')
        self.assertEqual(1, mock_create_task.call_count)

    # getRecord of bskyPostRef
    @patch.object(util.session, 'get', return_value=requests_response(NOTE_BSKY_RECORD))
    def test_standard_site_document_post_not_in_datastore(self, mock_get,
                                                          mock_create_task):
        post_uri = 'at://did:plc:user/app.bsky.feed.post/abc123'
        # post is NOT stored in datastore

        doc = {
            '$type': 'site.standard.document',
            'site': 'https://example.com',
            'path': '/post',
            'title': 'My Article',
            'publishedAt': '2022-01-02T03:04:05.000Z',
            'bskyPostRef': {
                'uri': post_uri,
                'cid': 'sydddddd',
            },
        }
        events.put(Event(repo='did:plc:user', action='create', seq=789,
                         path='site.standard.document/tid', record=doc,
                         time='1900-02-04'))

        handle(limit=1)
        # only the normal document receive task, no delete task
        self.assert_task(mock_create_task, 'receive',
                         id='at://did:plc:user/site.standard.document/tid',
                         bsky=doc, source_protocol='atproto',
                         authed_as='did:plc:user', received_at='1900-02-04')
        self.assertEqual(1, mock_create_task.call_count)

        self.assertEqual([Target(protocol='atproto',
                                 uri='at://did:plc:user/site.standard.document/tid')],
                         Object.get_by_id(post_uri).copies)

        # we fetched and stored the post, so we can hydrate the doc's preview
        self.assertEqual({
            'preview': {
                'objectType': 'note',
                'id': post_uri,
                'url': 'https://bsky.app/profile/did:plc:user/post/abc123',
                'urls': [
                    'https://bsky.app/profile/did:plc:user/post/abc123',
                    {'value': 'fake:post', 'rel': 'canonical'},
                ],
                'author': 'did:plc:user',
                'content': 'My original post',
                'published': '2007-07-07T03:04:05.000Z',
            },
        }, Object.get_by_id('at://did:plc:user/site.standard.document/tid').extra_as1)
