"""Unit tests for dms.py."""
import logging
from unittest import mock
from unittest.mock import patch

from oauth_dropins.bluesky import BlueskyAuth
from webutil.appengine_config import tasks_client
from webutil.flask_util import NotModified
from webutil import util
from webutil.testutil import requests_response
from webutil.util import json_dumps, json_loads
from requests import HTTPError

from activitypub import ActivityPub
import arroba.server
from atproto import ATProto
import common
from common import memcache
import dms
from dms import maybe_send, receive
import ids
from models import DM, Follower, Object, PROTOCOLS, Target
import protocol
from ui import UIProtocol
from web import Web

from .testutil import ExplicitFake, Fake, OtherFake, TestCase
from .test_atproto import DID_DOC
from . import test_integrations

DM_BASE = {
    'objectType': 'note',
    'id': 'efake:dm',
    'actor': 'efake:alice',
    'to': ['other.brid.gy'],
}

DM_ALICE_REQUESTS_BOB = {
    **DM_BASE,
    'content': ' other:handle:bob ',
}
ALICE_REQUEST_CONFIRMATION = """Got it! We'll send <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a> a message and say that you hope they'll enable the bridge. Fingers crossed!"""
ALICE_REQUEST_CONTENT = """\
<p>Hi! <a class="h-card u-author mention" rel="me" href="web:other:efake:alice" title="efake:handle:alice &middot; other:handle:efake:handle:alice"><span style="unicode-bidi: isolate">efake:handle:alice</span> &middot; other:handle:efake:handle:alice</a> is using Bridgy Fed to bridge their account from efake-phrase into other-phrase, and they'd like to follow you. You can bridge your account into efake-phrase by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.
<p>If you do nothing, your account won't be bridged, and users on efake-phrase won't be able to see or interact with you.
<p>Bridgy Fed will only send you this message once."""

DM_ALICE_SET_USERNAME_OTHER = {
    **DM_BASE,
    'content': 'username new-handle',
}
ALICE_USERNAME_CONFIRMATION = 'Your username in other-phrase has been set to <a class="h-card u-author mention" rel="me" href="web:other:efake:alice" title="other:handle:efake:handle:alice">other:handle:efake:handle:alice</a>. It should appear soon!'

DM_ALICE_BLOCK_BOB = {
    **DM_BASE,
    'content': 'block other:handle:bob',
}
ALICE_BLOCK_CONFIRMATION = """OK, you're now blocking <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a> on other-phrase."""

DM_ALICE_UNBLOCK_BOB = {
    **DM_BASE,
    'content': 'unblock other:handle:bob',
}
ALICE_UNBLOCK_CONFIRMATION = """OK, you're not blocking <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a> on other-phrase."""


@patch.object(Fake, 'SUPPORTS_DMS', True)
class DmsTest(TestCase):

    def make_alice_bob(self, alice_enabled=OtherFake):
        self.make_user(id='efake.brid.gy', cls=Web)
        self.make_user(id=f'{alice_enabled.ABBREV}.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=[alice_enabled.LABEL],
                               obj_as1={'x': 'y'})
        bob = self.make_user(id='other:bob', cls=OtherFake, obj_as1={'x': 'y'})
        return alice, bob

    def assert_replied(self, *args, **kwargs):
        kwargs.setdefault('in_reply_to', 'efake:dm')
        self.assert_sent(*args, **kwargs)

    def test_maybe_send_from_protocol_without_bot_user(self):
        user = self.make_user(id='other:user', cls=OtherFake, obj_as1={'x': 'y'})

        maybe_send(from_=UIProtocol, to_user=user, text='hi hi hi')
        self.assertEqual([], OtherFake.sent)

    def test_maybe_send_from_protocol(self):
        self.make_user(id='fa.brid.gy', cls=Web)
        user = self.make_user(id='other:user', cls=OtherFake, obj_as1={'x': 'y'})

        maybe_send(from_=Fake, to_user=user, text='hi hi hi',
                   type='replied_to_bridged_user')
        self.assert_sent(Fake, user, 'replied_to_bridged_user', 'hi hi hi')
        expected_sent_dms = [DM(protocol='fake', type='replied_to_bridged_user')]
        self.assertEqual(expected_sent_dms, user.key.get().sent_dms)

        # now that this type is in sent_dms, another attempt should be a noop
        OtherFake.sent = []
        maybe_send(from_=Fake, to_user=user, text='hi again',
                   type='replied_to_bridged_user')
        self.assertEqual([], OtherFake.sent)
        self.assertEqual(expected_sent_dms, user.key.get().sent_dms)

    def test_maybe_send_already_sent_elsewhere(self):
        self.make_user(id='fa.brid.gy', cls=Web)
        user = self.make_user(id='other:user', cls=OtherFake, obj_as1={'x': 'y'})

        sent_dms = [DM(protocol='fake', type='replied_to_bridged_user')]
        self.modify_elsewhere(user, sent_dms=sent_dms)

        maybe_send(from_=Fake, to_user=user, text='hi hi hi',
                   type='replied_to_bridged_user')
        self.assertEqual([], OtherFake.sent)
        self.assertEqual(sent_dms, user.sent_dms)
        self.assertEqual(sent_dms, user.key.get().sent_dms)

    def test_maybe_send_from_user(self):
        alice = self.make_user(id='fake:alice', cls=Fake)
        bob = self.make_user(id='other:bob', cls=OtherFake, obj_as1={'x': 'y'})

        maybe_send(from_=alice, to_user=bob, text='hi hi hi',
                   type='dms_not_supported')
        self.assert_sent(alice, bob, 'dms_not_supported', 'hi hi hi')
        expected_sent_dms = [DM(protocol='fake', type='dms_not_supported')]
        self.assertEqual(expected_sent_dms, bob.key.get().sent_dms)

    def test_maybe_send_no_type(self):
        self.make_user(id='fa.brid.gy', cls=Web)
        user = self.make_user(id='other:user', cls=OtherFake, obj_as1={'x': 'y'})

        maybe_send(from_=Fake, to_user=user, text='hi hi hi')
        self.assert_sent(Fake, user, '?', 'hi hi hi')
        self.assertEqual([], user.key.get().sent_dms)

        # another DM without type should also work
        OtherFake.sent = []
        maybe_send(from_=Fake, to_user=user, text='hi again')
        self.assert_sent(Fake, user, '?', 'hi again')
        self.assertEqual([], user.key.get().sent_dms)

    def test_maybe_send_user_missing_obj(self):
        self.make_user(id='other.brid.gy', cls=Web)
        user = OtherFake(id='other:user')
        assert not user.obj

        maybe_send(from_=OtherFake, to_user=user, text='nope', type='welcome')
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], user.sent_dms)

    def test_maybe_send_from_protocol_has_no_bot_user(self):
        user = Fake(id='fake:user')

        maybe_send(from_=Web, to_user=user, text='nope', type='welcome')
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], user.sent_dms)

    def test_maybe_send_to_SUPPORTS_DMS_False(self):
        self.make_user(id='other.brid.gy', cls=Web)
        user = self.make_user(id='fake:user', cls=Fake, obj_as1={'x': 'y'})

        with patch.object(Fake, 'SUPPORTS_DMS', False):
            maybe_send(from_=OtherFake, to_user=user, text='hi hi hi', type='welcome')

        self.assertEqual([], Fake.sent)
        self.assertEqual([], OtherFake.sent)

    def test_receive_empty(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user('efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_id='efake:alice')

        obj = Object(our_as1={
            **DM_BASE,
            'content': ' ',
        })
        self.assertEqual((r'¯\_(ツ)_/¯', 204), receive(from_user=alice, obj=obj))
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], Fake.sent)

    def test_receive_empty_strip_mention_of_bot(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_BASE,
            'content': '<a href="https://other.brid.gy/other.brid.gy">@other.brid.gy</a> ',
        })
        self.assertEqual(('¯\\_(ツ)_/¯', 204), receive(from_user=alice, obj=obj))
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], ExplicitFake.sent)

    def test_receive_doesnt_store_dm(self):
        self.make_user(id='other.brid.gy', cls=Web)
        self.make_user('efake:alice', cls=ExplicitFake, enabled_protocols=['other'],
                       obj_id='efake:alice')

        ExplicitFake.receive_as1({
            **DM_BASE,
            'content': 'foo bar baz',
        })
        self.assertIsNone(Object.get_by_id('efake:dm'))

    def test_receive_task_doesnt_log_dm(self):
        self.make_user(id='other.brid.gy', cls=Web)
        self.make_user('efake:alice', cls=ExplicitFake, enabled_protocols=['other'],
                       obj_id='efake:alice')

        with self.assertLogs() as logs:
            resp = self.post('/queue/receive', data={
                'our_as1': json_dumps({
                    **DM_BASE,
                    'content': 'migrate-to pds.example alice@example.com alice.example sekret',
                }),
                'source_protocol': 'efake',
                'authed_as': 'efake:alice',
            })

        # prod logs at INFO
        output = '\n'.join(r.getMessage() for r in logs.records
                           if r.levelno >= logging.INFO)
        self.assertNotIn('sekret', output)

    def test_receive_sets_done_in_memcache(self):
        self.make_user(id='other.brid.gy', cls=Web)
        self.make_user('efake:alice', cls=ExplicitFake, enabled_protocols=['other'],
                       obj_id='efake:alice')

        dm = {
            **DM_BASE,
            'content': 'foo bar baz',
        }
        ExplicitFake.receive_as1(dm)
        self.assertEqual(b'done', memcache.memcache.get(
            protocol.activity_id_memcache_key('efake:dm')))

        self.assertEqual(('{\n  "error": "Already seen"\n}\n', 204),
                         ExplicitFake.receive_as1(dm))

    def test_receive_unknown_text(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user('efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_id='efake:alice')

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'foo bar baz',
        })
        self.assertEqual(('¯\\_(ツ)_/¯', 204), receive(from_user=alice, obj=obj))
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], Fake.sent)

    def test_receive_yes_reloads_profile(self):
        self.make_user('fa.brid.gy', cls=Web)
        user = self.make_user('efake:user', cls=ExplicitFake, obj_as1={
            'objectType': 'person',
            'summary': '#nobridge',
        })
        self.assertEqual('nobridge', user.status)

        ExplicitFake.fetchable = {
            'efake:user': {
                'objectType': 'person',
                'id': 'efake:user',
                'summary': 'hi there',
            },
        }
        dm = Object(our_as1={
            'objectType': 'note',
            'id': 'efake:dm',
            'actor': 'efake:user',
            'to': ['fa.brid.gy'],
            'content': 'yes',
        })
        self.assertEqual(('OK', 200), receive(from_user=user, obj=dm))

        user = user.key.get()
        self.assertEqual('hi there', user.obj.as1['summary'])
        self.assertEqual(['fake'], user.enabled_protocols)

    def test_receive_no_yes_sets_enabled_protocols(self):
        alice = self.make_user('fake:alice', cls=Fake, obj_id='fake:alice')
        # bot user
        self.make_user('fa.brid.gy', cls=Web)

        dm = Object(our_as1={
            'objectType': 'note',
            'id': 'efake:dm',
            'actor': 'efake:user',
            'to': ['fa.brid.gy'],
            'content': 'no',
        })

        user = self.make_user('efake:user', cls=ExplicitFake, obj_as1={'x': 'y'})
        self.assertFalse(user.is_enabled(Fake))

        # fake protocol isn't enabled yet, no DM should be a noop
        self.assertEqual(('OK', 200), receive(from_user=user, obj=dm))
        user = user.key.get()
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], Fake.created_for)

        # "yes" DM should add to enabled_protocols
        dm.our_as1['id'] += '2'
        dm.our_as1['content'] = '<p><a href="...">@bsky.brid.gy</a> yes</p>'
        self.assertEqual(('OK', 200), receive(from_user=user, obj=dm))
        user = user.key.get()
        self.assertEqual(['fake'], user.enabled_protocols)
        self.assertEqual(['efake:user'], Fake.created_for)
        self.assertTrue(user.is_enabled(Fake))

        # another "yes" DM should be a noop
        dm.our_as1['id'] += '3'
        ExplicitFake.sent = []
        Fake.created_for = []
        self.assertEqual(('OK', 200), receive(from_user=user, obj=dm))
        user = user.key.get()
        self.assertEqual(['fake'], user.enabled_protocols)
        self.assertEqual([], Fake.created_for)
        self.assertTrue(user.is_enabled(Fake))
        self.assert_replied(Fake, user, '?',
                            "Looks like you're already bridged to fake-phrase!",
                            in_reply_to='efake:dm23')

        # "no" DM should remove from enabled_protocols
        Follower.get_or_create(to=user, from_=alice)
        dm.our_as1['id'] += '4'
        dm.our_as1['content'] = '<p><a href="...">@bsky.brid.gy</a>\n  NO \n</p>'
        Fake.sent = []
        self.assertEqual(('OK', 200), receive(from_user=user, obj=dm))
        user = user.key.get()
        self.assertEqual([], user.enabled_protocols)
        self.assertFalse(user.is_enabled(Fake))

        # ...and delete copy actor
        self.assertEqual([('fake:shared:target', {
            'objectType': 'activity',
            'verb': 'delete',
            'id': 'efake:user#bridgy-fed-delete-user-fake-2022-01-02T03:04:05+00:00',
            'actor': 'efake:user',
            'object': 'efake:user',
        })], Fake.sent)

    def test_receive_prompt_sends_request_dm(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', ALICE_REQUEST_CONFIRMATION)
        self.assert_sent(ExplicitFake, bob, 'request_bridging',
                         ALICE_REQUEST_CONTENT)

        follower = Follower.query(Follower.from_ == alice.key,
                                  Follower.to == bob.key).get()
        self.assertEqual('dormant', follower.status)
        self.assertEqual('requested', follower.reason)

    def test_receive_prompt_strips_leading_at_sign(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_BASE,
            'content': '@other:handle:bob',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_REQUEST_CONFIRMATION)
        self.assert_sent(ExplicitFake, bob, 'request_bridging',
                         ALICE_REQUEST_CONTENT)

    def test_receive_prompt_html_link(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_BASE,
            'content': '<a href="http://bob">@other:handle:bob</a>',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_REQUEST_CONFIRMATION)
        self.assert_sent(ExplicitFake, bob, 'request_bridging',
                         ALICE_REQUEST_CONTENT)

    def test_receive_prompt_strip_mention_of_bot(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_BASE,
            'content': '<a href="https://other.brid.gy/other.brid.gy">@other.brid.gy</a> other:handle:bob',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_REQUEST_CONFIRMATION)
        self.assert_sent(ExplicitFake, bob, 'request_bridging', ALICE_REQUEST_CONTENT)

    def test_receive_prompt_strip_mention_of_bot_newline(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_BASE,
            'content': '<p><a href="https://other.brid.gy/other.brid.gy">@other.brid.gy</a></p><p>other:handle:bob</p>',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_REQUEST_CONFIRMATION)
        self.assert_sent(ExplicitFake, bob, 'request_bridging', ALICE_REQUEST_CONTENT)

    def test_receive_prompt_fetch_user(self):
        self.make_user(id='efake.brid.gy', cls=Web)
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})
        OtherFake.fetchable['other:bob'] = {'x': 'y'}

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_REQUEST_CONFIRMATION)
        self.assert_sent(ExplicitFake, OtherFake(id='other:bob'),
                         'request_bridging', ALICE_REQUEST_CONTENT)
        self.assertEqual(['other:bob'], OtherFake.fetched)

    def test_receive_prompt_user_doesnt_exist(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})
        OtherFake.fetchable = {}

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?',
                            "Couldn't load other:bob on other-phrase")
        self.assertEqual([], OtherFake.sent)

    @patch.object(OtherFake, 'REQUIRES_NAME', True)
    def test_receive_prompt_user_not_eligible(self):
        self.make_user(id='efake.brid.gy', cls=Web)
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})
        OtherFake.fetchable = {'other:bob': {'a': 'b'}}

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', """<a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a> on other-phrase isn't eligible for bridging into efake-phrase because their account's name and username are the same""")
        self.assertEqual([], OtherFake.sent)

    def test_receive_prompt_user_not_eligible_reloads_profile(self):
        self.make_user(id='efake.brid.gy', cls=Web)
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'a': 'b'})

        # currently stored profile object isn't public, but reloaded profile is
        bob_as1 = {
            'to': [{
                'objectType': 'group',
                'alias': '@unlisted',
            }],
        }
        bob = self.make_user(id='other:bob', cls=OtherFake, obj_as1=bob_as1)
        OtherFake.fetchable = {'other:bob': {'displayName': 'Bob'}}

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', "Got it! We'll send")
        self.assert_sent(ExplicitFake, bob, 'request_bridging', ALICE_REQUEST_CONTENT)
        self.assertEqual(['other:bob'], OtherFake.fetched)

    def test_receive_prompt_from_user_not_bridged(self):
        alice, _ = self.make_alice_bob()
        # not bridged into OtherFake
        alice.enabled_protocols = ['fake']
        alice.put()

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', "Looks like you're not bridged to other-phrase yet!")
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], Fake.sent)

    def test_receive_prompt_already_bridged(self):
        alice, bob = self.make_alice_bob()
        bob.enabled_protocols = ['efake']
        bob.put()

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', """<a class="h-card u-author mention" rel="me" href="web:efake:other:bob" title="other:handle:bob &middot; efake:handle:other:handle:bob"><span style="unicode-bidi: isolate">other:handle:bob</span> &middot; efake:handle:other:handle:bob</a> is already bridged into efake-phrase.""")
        self.assertEqual([], OtherFake.sent)

    def test_receive_prompt_already_requested(self):
        alice, bob = self.make_alice_bob()
        bob.sent_dms = [DM(protocol='efake', type='request_bridging')]
        bob.put()

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', """We've already sent <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a> a DM. Fingers crossed!""")
        self.assertEqual([], OtherFake.sent)
        self.assertEqual([], Fake.sent)

        follower = Follower.query(Follower.from_ == alice.key,
                                  Follower.to == bob.key).get()
        self.assertEqual('dormant', follower.status)
        self.assertEqual('requested', follower.reason)

    def test_receive_prompt_active_follower_exists(self):
        alice, bob = self.make_alice_bob()
        Follower.get_or_create(from_=alice, to=bob, status='active')

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_REQUEST_CONFIRMATION)

        follower = Follower.query(Follower.from_ == alice.key,
                                  Follower.to == bob.key).get()
        self.assertEqual('active', follower.status)

    @patch.object(dms, 'REQUESTS_LIMIT_USER', 2)
    def test_receive_prompt_request_rate_limit(self):
        alice, bob = self.make_alice_bob()
        eve = self.make_user(id='other:eve', cls=OtherFake, obj_as1={'x': 'y'})
        frank = self.make_user(id='other:frank', cls=OtherFake, obj_as1={'x': 'y'})

        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'other:handle:eve',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_sent(ExplicitFake, [bob, eve], 'request_bridging',
                         ALICE_REQUEST_CONTENT)
        self.assertEqual(2, memcache.memcache.get(
            'dm-user-requests-efake-efake:alice'))

        # over the limit
        OtherFake.sent = []
        ExplicitFake.sent = []
        obj = Object(our_as1={
            **DM_BASE,
            'content': 'other:handle:frank',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assertEqual([], OtherFake.sent)
        self.assert_replied(OtherFake, alice, '?', "Sorry, you've hit your limit of 2 requests per day. Try again tomorrow!")
        self.assertEqual(3, memcache.memcache.get(
            'dm-user-requests-efake-efake:alice'))

    def test_receive_prompt_wrong_protocol(self):
        self.make_user(id='other.brid.gy', cls=Web)
        user = self.make_user('fake:user', cls=Fake, obj_as1={'x': 'y'})

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'fake:eve',
        })
        self.assertEqual(('OK', 200), receive(from_user=user, obj=obj))
        self.assertEqual([], ExplicitFake.sent)
        self.assertEqual([], OtherFake.sent)
        self.assert_replied(OtherFake, user, '?', "fake:eve doesn't look like a user id or handle on other-phrase")

    @patch('ids.translate_handle', side_effect=ValueError('nope'))
    def test_receive_prompt_not_supported_in_target_protocol(self, _):
        alice, bob = self.make_alice_bob()
        obj = Object(our_as1=DM_ALICE_REQUESTS_BOB)

        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', "Sorry, Bridgy Fed doesn't yet support bridging handle other:handle:bob from other-phrase to efake-phrase.")
        self.assertEqual([], OtherFake.sent)

    @patch.object(util.session, 'post')
    def test_receive_prompt_for_activitypub(self, mock_post):
        self.make_user(id='ap.brid.gy', cls=Web)
        self.make_user(id='efake.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['activitypub'], obj_as1={'x': 'y'})
        bob = self.make_user(id='http://in.st/bob', cls=ActivityPub,
                             webfinger_addr='@bob@in.st', obj_as1={
                                 'inbox': 'http://in.st/bob/inbox',
                                 'image': 'http://pic',
                             })

        obj = Object(our_as1={
            'objectType': 'note',
            'id': 'efake:dm',
            'actor': 'efake:alice',
            'to': ['ap.brid.gy'],
            'content': '@bob@in.st',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_ap_deliveries(mock_post, ['http://in.st/bob/inbox'],
                                  from_user=alice, data={
            'type': 'Create',
            'actor': 'https://web.brid.gy/efake.brid.gy',
            'object': {
                'type': 'Note',
                'attributedTo': 'https://web.brid.gy/efake.brid.gy',
                'content': """\
<p>Hi! <a class="h-card u-author mention" rel="me" href="https://efake.brid.gy/ap/efake:alice" title="efake:handle:alice &middot; @efake-handle-alice@efake.brid.gy"><span style="unicode-bidi: isolate">efake:handle:alice</span> &middot; @efake-handle-alice@efake.brid.gy</a> is using Bridgy Fed to bridge their account from efake-phrase into the fediverse, and they'd like to follow you. You can bridge your account into efake-phrase by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.
<p>If you do nothing, your account won't be bridged, and users on efake-phrase won't be able to see or interact with you.
<p>Bridgy Fed will only send you this message once.""",
                'tag': [{
                    'type': 'Mention',
                    'href': 'http://in.st/bob',
                }],
                'to': ['http://in.st/bob'],
            },
            'to': ['http://in.st/bob'],
        }, ignore=['@context', 'id', 'url', 'contentMap', 'published'])

        self.assert_replied(ActivityPub, alice, '?', """Got it! We'll send <a class="h-card u-author mention" rel="me" href="http://in.st/bob" title="@bob@in.st">@bob@in.st</a> a message and say that you hope they'll enable the bridge. Fingers crossed!""")

    def test_receive_username(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})

        obj = Object(our_as1=DM_ALICE_SET_USERNAME_OTHER)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_USERNAME_CONFIRMATION)
        self.assertEqual({'efake:alice': 'new-handle'}, OtherFake.usernames)

    def test_receive_username_strip_invisible_chars(self):
        # https://github.com/snarfed/bridgy-fed/issues/1936
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})

        obj = Object(our_as1={
            **DM_BASE,
            'content': json_loads(r'"username \u202anew\u202d-handle\u202c"'),
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', ALICE_USERNAME_CONFIRMATION)
        self.assertEqual({'efake:alice': 'new-handle'}, OtherFake.usernames)

    def test_receive_username_no_arg(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})

        self.assertEqual(('OK', 200), receive(from_user=alice, obj=Object(our_as1={
            **DM_BASE,
            'content': 'username',
        })))
        self.assert_replied(OtherFake, alice, '?',
                            "username: missing a required argument: 'handle'")

    def test_receive_username_not_implemented(self):
        self.make_user(id='fa.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['fake'], obj_as1={'x': 'y'})

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'username fake:handle:alice',
            'to': ['fa.brid.gy'],
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(Fake, alice, '?', "Sorry, Bridgy Fed doesn't support custom usernames for fake-phrase yet.")

    @patch.object(OtherFake, 'set_username', side_effect=RuntimeError('nopey'))
    def test_receive_username_fails(self, _):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})

        obj = Object(our_as1=DM_ALICE_SET_USERNAME_OTHER)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', 'nopey')
        self.assertEqual({}, OtherFake.usernames)

    def test_receive_help(self):
        for command in 'help', 'hello', '?':
            ExplicitFake.sent = []
            self.make_user(id='other.brid.gy', cls=Web)
            alice = self.make_user(
                id='efake:alice',
                cls=ExplicitFake,
                enabled_protocols=['other'],
                obj_as1={'objectType': 'person', 'x': 'y'},
            )
            obj = Object(our_as1={
                **DM_BASE,
                'content': command,
            })
            self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
            self.assert_replied(OtherFake, alice, '?', "<p>Hi! I'm a friendly bot")
            self.assertEqual({}, OtherFake.usernames)

    def test_receive_help_strip_mention_of_bot(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake,
                               enabled_protocols=['other'], obj_as1={'x': 'y'})

        for content in (
                '@other.brid.gy help',
                'other.brid.gy@other.brid.gy help',
                '@other.brid.gy@other.brid.gy help',
                'https://other.brid.gy/other.brid.gy help',
        ):
            ExplicitFake.sent = []
            with self.subTest(content=content):
                obj = Object(our_as1={
                    **DM_BASE,
                    'content': content,
                })
                self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
                self.assert_replied(OtherFake, alice, '?', "<p>Hi! I'm a friendly bot")

    def test_help_text_activitypub(self):
        alice = self.make_user(id='http://in.st/alice', cls=ActivityPub)
                             # obj_as1={'inbox': 'http://in.st/alice/inbox'})
        self.assertEqual("""\
<p>Hi! I'm a friendly bot that can help you bridge your account into the Atmosphere (Bluesky). Here are some commands I respond to:</p>
<ul>
<li><em>start</em>: enable bridging for your account
<li><em>start</em>: enable bridging for your account
<li><em>start</em>: enable bridging for your account
<li><em>stop</em>: disable bridging for your account
<li><em>stop</em>: disable bridging for your account
<li><em>notify</em>: enable notifications when someone who's not bridged replies to you, quotes you, or @-mentions you
<li><em>mute</em>: disable notifications
<li><em>did</em>: get your bridged Atmosphere account's <a href="https://atproto.com/guides/identity#identifiers">DID</a>
<li><em>username [domain]</em>: set a custom domain username (handle)
<li><em>username [domain]</em>: set a custom domain username (handle)
<li><em>block [handle or ID or list URL]...</em>: block one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}
<li><em>unblock [handle or ID or list URL]...</em>: unblock one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}
<li><em>migrate-to [PDS domain] [email address] [new handle] [password] [invite code (optional)]</em>: migrate your bridged Atmosphere account out of Bridgy Fed to a native PDS
<li><em>[handle or ID]</em>: ask me to DM a user on {to_proto.PHRASE} to request that they bridge their account into {from_user.PHRASE}
<li><em>help</em>: print this message
</ul>""", dms.help_text(alice, ATProto))

    def test_help_text_atproto(self):
        self.store_object(id='did:plc:123', raw=DID_DOC)
        alice = self.make_user(id='did:plc:123', cls=ATProto, obj_bsky={
            '$type': 'app.bsky.actor.profile',
            'displayName': 'alice',
        })
        self.assertEqual("""\
<p>Hi! I'm a friendly bot that can help you bridge your account into the fediverse. Here are some commands I respond to:</p>
<ul>
<li><em>start</em>: enable bridging for your account
<li><em>start</em>: enable bridging for your account
<li><em>start</em>: enable bridging for your account
<li><em>stop</em>: disable bridging for your account
<li><em>stop</em>: disable bridging for your account
<li><em>notify</em>: enable notifications when someone who's not bridged replies to you, quotes you, or @-mentions you
<li><em>mute</em>: disable notifications
<li><em>username [domain]</em>: set a custom domain username (handle)
<li><em>username [domain]</em>: set a custom domain username (handle)
<li><em>block [handle or ID or list URL]...</em>: block one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}
<li><em>unblock [handle or ID or list URL]...</em>: unblock one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}
<li><em>migrate-to [handle]</em>: migrate your bridged fediverse account out of Bridgy Fed to a native fediverse instance
<li><em>[handle or ID]</em>: ask me to DM a user on {to_proto.PHRASE} to request that they bridge their account into {from_user.PHRASE}
<li><em>help</em>: print this message
</ul>""", dms.help_text(alice, ActivityPub))

    @patch('atproto.send_chat')
    def test_error_reply_atproto_uses_newlines(self, mock_send):
        it = test_integrations.IntegrationTests()
        it.storage = arroba.server.storage
        it.make_web_user('ap.brid.gy', did='did:plc:999',
                         enabled_protocols=['atproto'])

        self.store_object(id='did:plc:123', raw=DID_DOC)
        alice = self.make_user(id='did:plc:123', cls=ATProto, obj_bsky={
            '$type': 'app.bsky.actor.profile',
            'displayName': 'alice',
        }, enabled_protocols=['activitypub'])

        obj = Object(our_as1={
            'objectType': 'note',
            'id': 'at://did:plc:123/chat.bsky.convo.defs.messageView/1',
            'actor': 'did:plc:123',
            'to': ['ap.brid.gy'],
            'content': 'migrate-to',
        })
        receive(from_user=alice, obj=obj)

        mock_send.assert_called_once()
        self.assertEqual("""\
migrate-to: missing a required argument: 'handle'

Hi! I'm a friendly bot that can help you bridge your account into the fediverse. Here are some commands I respond to:

  * _start_ : enable bridging for your account
  * _start_ : enable bridging for your account
  * _start_ : enable bridging for your account
  * _stop_ : disable bridging for your account
  * _stop_ : disable bridging for your account
  * _notify_ : enable notifications when someone who's not bridged replies to you, quotes you, or @-mentions you
  * _mute_ : disable notifications
  * _username [domain]_ : set a custom domain username (handle)
  * _username [domain]_ : set a custom domain username (handle)
  * _block [handle or ID or list URL]..._ : block one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}
  * _unblock [handle or ID or list URL]..._ : unblock one or more users who aren't bridged here, and/or lists, on {to_proto.PHRASE}
  * _migrate-to [handle]_ : migrate your bridged […]""", mock_send.call_args.kwargs['msg']['text'])
        self.assertEqual('did:plc:123', mock_send.call_args.kwargs['to_did'])

    def test_receive_did_atproto(self):
        for content in 'did', 'did foo':
            ExplicitFake.sent = []
            with self.subTest(content=content):
                self.make_user(id='bsky.brid.gy', cls=Web)
                alice = self.make_user(
                    id='efake:alice',
                    cls=ExplicitFake,
                    enabled_protocols=['atproto'],
                    obj_as1={'objectType': 'person', 'x': 'y'},
                    copies=[Target(protocol='atproto', uri='did:abc:123')],
                )
                obj = Object(our_as1={
                    **DM_BASE,
                    'to': ['bsky.brid.gy'],
                    'content': 'did',
                })
                self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
                self.assert_replied(ATProto, alice, '?',
                                    'Your DID is <code>did:abc:123</code>')

    def test_receive_notify(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake, obj_as1={'x': 'y'},
                               enabled_protocols=['other'], send_notifs='none')

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'notify',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', 'Notifications enabled!')
        self.assertEqual('all', ExplicitFake.get_by_id('efake:alice').send_notifs)

    def test_receive_mute(self):
        self.make_user(id='other.brid.gy', cls=Web)
        alice = self.make_user(id='efake:alice', cls=ExplicitFake, obj_as1={'x': 'y'},
                               enabled_protocols=['other'], send_notifs='all')

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'mute',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', 'Notifications disabled.')
        self.assertEqual('none', ExplicitFake.get_by_id('efake:alice').send_notifs)

    def test_receive_block(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1=DM_ALICE_BLOCK_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', ALICE_BLOCK_CONFIRMATION)

        block_as1 = {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
            'actor': 'efake:alice',
            'object': 'other:bob',
        }
        self.assert_object(id='efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
                           our_as1=block_as1, source_protocol='efake',
                           ignore=['copies'])
        self.assertEqual([('other:bob:target', block_as1)], OtherFake.sent)

    def test_receive_block_handle_at_symbol(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_ALICE_BLOCK_BOB,
            'content': ' block @other:handle:bob ',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', ALICE_BLOCK_CONFIRMATION)
        self.assertEqual([('other:bob:target', {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
            'actor': 'efake:alice',
            'object': 'other:bob',
        })], OtherFake.sent)

    def test_receive_block_id(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_ALICE_BLOCK_BOB,
            'content': 'block other:bob',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', ALICE_BLOCK_CONFIRMATION)
        self.assertEqual([('other:bob:target', {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
            'actor': 'efake:alice',
            'object': 'other:bob',
        })], OtherFake.sent)

    def test_receive_block_of_list(self):
        alice, bob = self.make_alice_bob()

        OtherFake.fetchable = {
            'other:list': {
                'objectType': 'collection',
                'id': 'other:list',
                'author': 'other:bob',
                'displayName': 'Myy Listt',
                'url': 'other:web:list',
            },
        }

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'block other:list',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're now blocking Myy Listt on other-phrase.""")
        self.assertEqual([('other:list:target', {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
            'actor': 'efake:alice',
            'object': 'other:list',
        })], OtherFake.sent)
        self.assertEqual(['other:list'], OtherFake.fetched)

    def test_receive_block_bad_arg(self):
        alice, _ = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_ALICE_BLOCK_BOB,
            'content': 'block not@handle-format',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', "not@handle-format doesn't look like a user or list on other-phrase")
        self.assertEqual([], OtherFake.sent)

    def test_receive_block_wrong_type(self):
        alice, _ = self.make_alice_bob()

        OtherFake.fetchable = {
            'other:note': {
                'objectType': 'note',
                'id': 'other:note',
            },
        }

        obj = Object(our_as1={
            **DM_ALICE_BLOCK_BOB,
            'content': 'block other:note',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', "other:note doesn't look like a user or list on other-phrase")
        self.assertEqual([], OtherFake.sent)

    def test_receive_block_self(self):
        alice, _ = self.make_alice_bob()
        alice.copies = [Target(uri='other:alice', protocol='other')]
        alice.put()
        OtherFake.fetchable = {'other:alice': {'displayName': 'Alice'}}

        for arg in 'other:alice', 'other:handle:alice':
            with self.subTest(arg=arg):
                ExplicitFake.sent = []
                id = f'efake:dm-{arg}'
                obj = Object(our_as1={
                    **DM_BASE,
                    'id': id,
                    'content': f'block {arg}',
                })
                self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

                self.assert_replied(OtherFake, alice, '?',
                                    "You can't block yourself!", in_reply_to=id)
                self.assertEqual([], OtherFake.sent)

    def test_receive_block_multiple_users(self):
        alice, bob = self.make_alice_bob()
        eve = self.make_user(id='other:eve', cls=OtherFake, obj_as1={'x': 'y'})

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'block other:handle:bob other:handle:eve',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're now blocking <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a>, <a class="h-card u-author mention" rel="me" href="web:other:eve" title="other:handle:eve">other:handle:eve</a> on other-phrase.""")
        self.assertEqual([
            ('other:bob:target', {
                'objectType': 'activity',
                'verb': 'block',
                'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': 'other:bob',
            }),
            ('other:eve:target', {
                'objectType': 'activity',
                'verb': 'block',
                'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': 'other:eve',
            }),
        ], OtherFake.sent)

    def test_receive_block_multiple_mixed(self):
        alice, bob = self.make_alice_bob()

        OtherFake.fetchable = {
            'other:list': {
                'objectType': 'collection',
                'id': 'other:list',
                'displayName': 'Myy Listt',
                'url': 'other:web:list',
            },
        }

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'block other:handle:bob other:list',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're now blocking <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a>, Myy Listt on other-phrase.""")
        self.assertEqual([
            ('other:bob:target', {
                'objectType': 'activity',
                'verb': 'block',
                'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': 'other:bob',
            }),
            ('other:list:target', {
                'objectType': 'activity',
                'verb': 'block',
                'id': 'efake:alice#bridgy-fed-block-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': 'other:list',
            }),
        ], OtherFake.sent)

    @patch.object(util.session, 'get', return_value=requests_response(
            'domain\nfoo.com\nbar.org', headers={'Content-Type': 'text/csv'}))
    def test_receive_block_csv_blocklist(self, mock_get):
        alice, _ = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'block http://li.st/a',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're now blocking <a href="http://li.st/a">li.st/a</a> on other-phrase.""")

        list = Object.get_by_id('http://li.st/a')
        self.assertEqual('domain\nfoo.com\nbar.org', list.csv)
        self.assertTrue(list.is_csv)

        alice = ExplicitFake.get_by_id('efake:alice')
        self.assertEqual([list.key], alice.blocks)

    def test_receive_unblock_user(self):
        alice, bob = self.make_alice_bob()

        obj = Object(our_as1=DM_ALICE_UNBLOCK_BOB)
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', ALICE_UNBLOCK_CONFIRMATION)

        unblock_as1 = {
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'efake:alice#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
            'actor': 'efake:alice',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': 'efake:alice',
                'object': 'other:bob',
            },
        }
        self.assert_object(id='efake:alice#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
                           our_as1=unblock_as1, source_protocol='efake',
                           ignore=['copies'])
        self.assertEqual([('other:bob:target', unblock_as1)], OtherFake.sent)

    def test_receive_unblock_of_list(self):
        alice, bob = self.make_alice_bob()

        OtherFake.fetchable = {
            'other:list': {
                'objectType': 'collection',
                'id': 'other:list',
                'author': 'other:bob',
                'displayName': 'Myy Listt',
                'url': 'other:web:list',
            },
        }

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'unblock other:list',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're not blocking Myy Listt on other-phrase.""")
        self.assertEqual([('other:list:target', {
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'efake:alice#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
            'actor': 'efake:alice',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': 'efake:alice',
                'object': 'other:list',
            },
        })], OtherFake.sent)
        self.assertEqual(['other:list'], OtherFake.fetched)

    def test_receive_unblock_wrong_type(self):
        alice, _ = self.make_alice_bob()

        OtherFake.fetchable = {
            'other:note': {
                'objectType': 'note',
                'id': 'other:note',
            },
        }

        obj = Object(our_as1={
            **DM_ALICE_BLOCK_BOB,
            'content': 'unblock other:note',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', "other:note doesn't look like a user or list on other-phrase")
        self.assertEqual([], OtherFake.sent)

    def test_receive_unblock_bad_arg(self):
        alice, _ = self.make_alice_bob()

        obj = Object(our_as1={
            **DM_ALICE_BLOCK_BOB,
            'content': 'unblock not@handle-format',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', "not@handle-format doesn't look like a user or list on other-phrase")
        self.assertEqual([], OtherFake.sent)

    def test_receive_unblock_csv_blocklist(self):
        alice, _ = self.make_alice_bob()

        blocklist = Object(id='http://li.st/a', csv='domain\nfoo.com\nbar.org').put()
        alice.blocks = [blocklist]
        alice.put()

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'unblock http://li.st/a',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're not blocking <a href="http://li.st/a">li.st/a</a> on other-phrase.""")
        alice = ExplicitFake.get_by_id('efake:alice')
        self.assertEqual([], alice.blocks)

    def test_receive_unblock_multiple_users(self):
        alice, bob = self.make_alice_bob()
        eve = self.make_user(id='other:eve', cls=OtherFake, obj_as1={'x': 'y'})

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'unblock other:handle:bob other:handle:eve',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're not blocking <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a>, <a class="h-card u-author mention" rel="me" href="web:other:eve" title="other:handle:eve">other:handle:eve</a> on other-phrase.""")
        self.assertEqual([
            ('other:bob:target', {
                'objectType': 'activity',
                'verb': 'undo',
                'id': 'efake:alice#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': {
                    'objectType': 'activity',
                    'verb': 'block',
                    'actor': 'efake:alice',
                    'object': 'other:bob',
                },
            }),
            ('other:eve:target', {
                'objectType': 'activity',
                'verb': 'undo',
                'id': 'efake:alice#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': {
                    'objectType': 'activity',
                    'verb': 'block',
                    'actor': 'efake:alice',
                    'object': 'other:eve',
                },
            })], OtherFake.sent)

    def test_receive_unblock_multiple_mixed(self):
        alice, bob = self.make_alice_bob()

        OtherFake.fetchable = {
            'other:list': {
                'objectType': 'collection',
                'id': 'other:list',
                'displayName': 'Myy Listt',
                'url': 'other:web:list',
            },
        }

        obj = Object(our_as1={
            **DM_BASE,
            'content': 'unblock other:handle:bob other:list',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        self.assert_replied(OtherFake, alice, '?', """OK, you're not blocking <a class="h-card u-author mention" rel="me" href="web:other:bob" title="other:handle:bob">other:handle:bob</a>, Myy Listt on other-phrase.""")
        self.assertEqual([
            ('other:bob:target', {
                'objectType': 'activity',
                'verb': 'undo',
                'id': 'efake:alice#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': {
                    'objectType': 'activity',
                    'verb': 'block',
                    'actor': 'efake:alice',
                    'object': 'other:bob',
                },
            }),
            ('other:list:target', {
                'objectType': 'activity',
                'verb': 'undo',
                'id': 'efake:alice#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
                'actor': 'efake:alice',
                'object': {
                    'objectType': 'activity',
                    'verb': 'block',
                    'actor': 'efake:alice',
                    'object': 'other:list',
                },
            }),
        ], OtherFake.sent)

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get')
    def test_receive_migrate_to_activitypub(self, mock_get, mock_post):
        alice, bob = self.make_alice_bob(alice_enabled=ActivityPub)
        mock_get.return_value = self.as2_resp({
            'type': 'Person',
            'id': 'http://in.st/carol',
            'alsoKnownAs': [alice.id_as(ActivityPub)],
        })
        mock_post.return_value = requests_response()

        # alice has a fediverse follower who should receive the Move
        dan = self.make_user(id='http://in.st/dan', cls=ActivityPub,
                             obj_as1={'inbox': 'http://in.st/dan/inbox'})
        Follower.get_or_create(to=alice, from_=dan)

        obj = Object(our_as1={
            **DM_BASE,
            'to': ['ap.brid.gy'],
            'content': 'migrate-to http://in.st/carol',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(
            ActivityPub, alice, '?',
            "OK, we'll migrate your bridged account on the fediverse to ")

        # real migrate_out set movedTo on alice's bridged AP actor
        self.assertEqual('http://in.st/carol', alice.obj.key.get().as1['movedTo'])

        # ...and delivered a Move activity to alice's follower
        alice_ap_id = alice.id_as(ActivityPub)
        self.assert_ap_deliveries(mock_post, ['http://in.st/dan/inbox'],
                                  from_user=alice, ignore=['to'], data={
            'type': 'Move',
            'id': f'{alice_ap_id}#move-http://in.st/carol',
            'actor': alice_ap_id,
            'object': alice_ap_id,
            'target': 'http://in.st/carol',
        })

    @patch.object(util.session, 'get')
    def test_receive_migrate_to_activitypub_check_can_migrate_out_fails(self, mock_get):
        alice, bob = self.make_alice_bob(alice_enabled=ActivityPub)
        # destination actor has no alsoKnownAs alias back to alice's bridged actor
        mock_get.return_value = self.as2_resp({
            'type': 'Person',
            'id': 'http://in.st/carol',
        })

        obj = Object(our_as1={
            **DM_BASE,
            'to': ['ap.brid.gy'],
            'content': 'migrate-to http://in.st/carol',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(
            ActivityPub, alice, '?',
            "First, you'll need to <a href='https://docs.joinmastodon.org/user/moving/#summary'>add an alias</a> to that account.")

    @patch.object(util.session, 'get', return_value=requests_response(status=403))
    def test_receive_migrate_to_activitypub_blocked(self, _):
        alice, bob = self.make_alice_bob(alice_enabled=ActivityPub)

        obj = Object(our_as1={
            **DM_BASE,
            'to': ['ap.brid.gy'],
            'content': 'migrate-to http://in.st/carol',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(
            ActivityPub, alice, '?',
            "Couldn't load http://in.st/carol; they or their server may be blocking Bridgy Fed.")

    @patch.object(tasks_client, 'create_task')
    @patch.object(ATProto, 'migrate_out')
    @patch.object(ATProto, 'create_account_for_migrate_out')
    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:new.pds.com',
        'availableUserDomains': ['.pds.com'],
    }))
    def test_receive_migrate_to_atproto(self, mock_get, mock_create, mock_migrate,
                                        mock_create_task):
        common.RUN_TASKS_INLINE = False

        alice, bob = self.make_alice_bob(alice_enabled=ATProto)
        mock_create.return_value = {
            'did': 'did:plc:alice',
            'handle': 'aly.ce',
            'accessJwt': 'access',
            'refreshJwt': 'refresh',
        }

        obj = Object(our_as1={
            **DM_BASE,
            'to': ['bsky.brid.gy'],
            'content': 'migrate-to new.pds.com Alice@PDS.com aly.ce Hunter2 inv-1234',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))

        mock_get.assert_called_once_with(
            'https://new.pds.com/xrpc/com.atproto.server.describeServer',
            json=None, data=None, headers={
                'Content-Type': 'application/json',
                'User-Agent': common.USER_AGENT,
            })
        mock_create.assert_called_once_with(
            alice, pds='https://new.pds.com', email='Alice@PDS.com',
            password='Hunter2', handle='aly.ce', invite_code='inv-1234')
        mock_migrate.assert_called_once_with(
            alice, 'did:plc:alice', to_pds='https://new.pds.com',
            access_token='access', refresh_token='refresh', handle='aly.ce')

        auth = BlueskyAuth.get_by_id('did:plc:alice')
        self.assertEqual('https://new.pds.com', auth.pds_url)
        self.assertEqual(mock_create.return_value, auth.session)
        self.assert_task(mock_create_task, 'migrate-out', protocol='atproto',
                         user=alice.key.urlsafe().decode(),
                         auth=auth.key.urlsafe().decode())

    def test_receive_migrate_to_atproto_too_few_args(self):
        alice, bob = self.make_alice_bob(alice_enabled=ATProto)
        obj = Object(our_as1={
            **DM_BASE,
            'to': ['bsky.brid.gy'],
            'content': 'migrate-to new.pds.com a@b.com',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(ATProto, alice, '?',
                            "migrate-to: missing a required argument: 'handle'")

    def test_receive_migrate_to_atproto_main_pds(self):
        alice, bob = self.make_alice_bob(alice_enabled=ATProto)
        obj = Object(our_as1={
            **DM_BASE,
            'to': ['bsky.brid.gy'],
            'content': 'migrate-to bsky.social a@b.com aly.ce hunter2',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(ATProto, alice, '?', "Sorry, we can't migrate to")

    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:new.pds.com',
        'availableUserDomains': ['.pds.com'],
        'phoneVerificationRequired': True,
    }))
    def test_receive_migrate_to_atproto_phone_verification(self, _):
        alice, bob = self.make_alice_bob(alice_enabled=ATProto)
        obj = Object(our_as1={
            **DM_BASE,
            'to': ['bsky.brid.gy'],
            'content': 'migrate-to new.pds.com a@b.com aly.ce hunter2',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(ATProto, alice, '?', 'Sorry, new.pds.com requires phone')

    @patch.object(util.session, 'get', return_value=requests_response(
        status=502, body='gateway down'))
    def test_receive_migrate_to_atproto_pds_unreachable(self, _):
        alice, bob = self.make_alice_bob(alice_enabled=ATProto)
        obj = Object(our_as1={
            **DM_BASE,
            'to': ['bsky.brid.gy'],
            'content': 'migrate-to new.pds.com a@b.com aly.ce hunter2',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(ATProto, alice, '?', "Couldn't connect")

    @patch.object(ATProto, 'create_account_for_migrate_out', side_effect=HTTPError(
        response=requests_response({'error': 'InvalidInviteCode',
                                    'message': 'bad invite'}, status=400)))
    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:new.pds.com',
        'availableUserDomains': ['.pds.com'],
    }))
    def test_receive_migrate_to_atproto_create_account_error(self, _, __):
        alice, bob = self.make_alice_bob(alice_enabled=ATProto)
        obj = Object(our_as1={
            **DM_BASE,
            'to': ['bsky.brid.gy'],
            'content': 'migrate-to new.pds.com a@b.com aly.ce hunter2 bad-invite',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(ATProto, alice, '?', 'Error from new.pds.com: bad invite')

    def test_receive_migrate_to_no_handle_arg(self):
        alice, bob = self.make_alice_bob(alice_enabled=ActivityPub)
        obj = Object(our_as1={
            **DM_BASE,
            'to': ['ap.brid.gy'],
            'content': 'migrate-to ',
        })
        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(ActivityPub, alice, '?', 'migrate-to: missing a required')

    def test_receive_DM_recipient_in_cc_instead_of_to(self):
        # eg this is evidently how https://neodb.net/ sends DMs, with the recipient
        # in cc instead of to
        obj = Object(our_as1={
            'objectType': 'note',
            'id': 'efake:dm',
            'actor': 'efake:alice',
            'cc': ['other.brid.gy'],
            'content': 'help',
        })
        alice, bob = self.make_alice_bob()

        self.assertEqual(('OK', 200), receive(from_user=alice, obj=obj))
        self.assert_replied(OtherFake, alice, '?', "<p>Hi! I'm a friendly bot")
