"""Unit tests for follow.py.
"""
import copy
from unittest.mock import patch

from flask import get_flashed_messages, session
from granary import as2
from oauth_dropins import indieauth
from oauth_dropins.models import PkceCode
from oauth_dropins.views import STATES_SESSION_KEY
from webutil import util
from webutil.testutil import requests_response
from webutil.util import json_dumps, json_loads
import requests

# import first so that Fake is defined before URL routes are registered
from .testutil import ExplicitFake, Fake, TestCase

from activitypub import ActivityPub
from domains import unwrap
from flask_app import app
import ids
from models import Follower, Object
from web import Web

WEBFINGER = requests_response({
    'subject': 'acct:foo@ba.r',
    'aliases': [
        'https://ba.r/foo',
    ],
    'links': [{
        'rel': 'http://ostatus.org/schema/1.0/subscribe',
        'template': 'https://ba.r/follow?uri={uri}'
    }, {
        'rel': 'self',
        'type': as2.CONTENT_TYPE,
        'href': 'https://ba.r/actor'
    }],
})
FOLLOWEE = {
    'type': 'Person',
    'id': 'https://ba.r/id',
    'name': 'Bar',
    'url': 'https://ba.r/url',
    'inbox': 'http://ba.r/inbox',
    'outbox': 'http://ba.r/outbox',
    'image': 'http://pic',
}
FOLLOW = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    'type': 'Follow',
    'id': 'http://localhost/r/https://alice.com/#follow-2022-01-02T03:04:05-https://ba.r/id',
    'actor': 'http://localhost/alice.com',
    'object': FOLLOWEE['id'],
    'to': [as2.PUBLIC_AUDIENCE],
}
UNDO_FOLLOW = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    'type': 'Undo',
    'id': 'http://localhost/r/https://alice.com/#bridgy-fed-unfollow-2022-01-02T03:04:05-https://ba.r/id',
    'actor': 'http://localhost/alice.com',
    'object': copy.deepcopy(FOLLOW),
}
del UNDO_FOLLOW['object']['id']


def store_indieauth_state(client, state, me='https://alice.com'):
    """Stores an in-progress IndieAuth flow, returns its state param."""
    with client.session_transaction(base_url='https://fed.brid.gy/') as sess:
        sess[STATES_SESSION_KEY] = ['my_state']

    return PkceCode(id='my_state', verifier='my_verifier', challenge='my_challenge',
                    auth_endpoint='http://auth/endpoint', me=me,
                    state=state).put().id()


@patch.object(util.session, 'get')
class RemoteFollowTest(TestCase):

    def setUp(self):
        super().setUp()
        self.make_user('user.com', cls=Web, has_redirects=True,
                       enabled_protocols=['activitypub'])

    def test_no_id(self, _):
        got = self.client.post('/remote-follow?address=@foo@ba.r&protocol=web')
        self.assertEqual(400, got.status_code)

    def test_no_address(self, _):
        got = self.client.post('/remote-follow?id=baz.com&protocol=web')
        self.assertEqual(400, got.status_code)

    def test_no_protocol(self, _):
        got = self.client.post('/remote-follow?address=@foo@ba.r&id=user.com')
        self.assertEqual(400, got.status_code)

    def test_unknown_protocol(self, _):
        got = self.client.post('/remote-follow?address=@foo@ba.r&id=user.com&protocol=foo')
        self.assertEqual(400, got.status_code)

    def test_no_user(self, _):
        got = self.client.post('/remote-follow?address=@foo@ba.r&id=baz.com')
        self.assertEqual(400, got.status_code)

    def test_addr(self, mock_get):
        mock_get.return_value = WEBFINGER
        got = self.client.post('/remote-follow?address=@foo@ba.r&id=user.com&protocol=web')
        self.assertEqual(302, got.status_code)
        self.assertEqual('https://ba.r/follow?uri=@user.com@user.com',
                         got.headers['Location'])

        mock_get.assert_has_calls((
            self.req('https://ba.r/.well-known/webfinger?resource=acct:foo@ba.r'),
        ))

    def test_bad_address(self, mock_get):
        # https://console.cloud.google.com/errors/detail/CPn404XJ2rC6rAE;locations=global;time=P30D?project=bridgy-federated&inv=1&invt=Ab42rw
        mock_get.side_effect = requests.exceptions.InvalidURL('URL is baaad')
        got = self.client.post('/remote-follow?address=@x@.y&id=user.com&protocol=web')
        self.assertEqual(["Couldn&#39;t fetch @x@.y: URL is baaad"], get_flashed_messages())
        self.assertEqual(302, got.status_code)
        self.assertEqual('/web/user.com', got.headers['Location'])

    def test_url(self, mock_get):
        mock_get.return_value = WEBFINGER
        got = self.client.post('/remote-follow?address=https://ba.r/foo&id=user.com&protocol=web')
        self.assertEqual(302, got.status_code)
        self.assertEqual('https://ba.r/follow?uri=@user.com@user.com', got.headers['Location'])

        mock_get.assert_has_calls((
            self.req('https://ba.r/.well-known/webfinger?resource=https://ba.r/foo'),
        ))

    def test_non_web_user(self, mock_get):
        user = self.make_user('fake:user', cls=Fake)

        mock_get.return_value = WEBFINGER
        got = self.client.post('/remote-follow?address=@foo@ba.r&id=fake:user&protocol=fake')
        self.assertEqual(302, got.status_code)
        self.assertEqual('https://ba.r/follow?uri=@fake-handle-user@fa.brid.gy',
                         got.headers['Location'])

        mock_get.assert_has_calls((
            self.req('https://ba.r/.well-known/webfinger?resource=acct:foo@ba.r'),
        ))

    def test_no_webfinger_subscribe_link(self, mock_get):
        mock_get.return_value = requests_response({
            'subject': 'acct:foo@ba.r',
            'links': [{'rel': 'other', 'template': 'meh'}],
        })

        got = self.client.post('/remote-follow?address=https://ba.r/foo&id=user.com&protocol=web')
        self.assertEqual(302, got.status_code)
        self.assertEqual('/web/user.com', got.headers['Location'])

    def test_webfinger_subscribe_template_not_web(self, mock_get):
        mock_get.return_value = requests_response({
            'subject': 'acct:foo@ba.r',
            'links': [{
                'rel': 'http://ostatus.org/schema/1.0/subscribe',
                'template': 'evil:follow?uri={uri}',
            }],
        })

        got = self.client.post('/remote-follow?address=@foo@ba.r&id=user.com&protocol=web')
        self.assertEqual(302, got.status_code)
        self.assertEqual('/web/user.com', got.headers['Location'])
        self.assertEqual(["Couldn&#39;t find remote follow link for @foo@ba.r"],
                         get_flashed_messages())

    def test_webfinger_error(self, mock_get):
        mock_get.return_value = requests_response(status=500)

        got = self.client.post('/remote-follow?address=https://ba.r/foo&id=user.com&protocol=web')
        self.assertEqual(302, got.status_code)
        self.assertEqual('/web/user.com', got.headers['Location'])

    def test_webfinger_returns_not_json(self, mock_get):
        mock_get.return_value = requests_response('<html>not json</html>')

        got = self.client.post('/remote-follow?address=https://ba.r/foo&id=user.com&protocol=web')
        self.assertEqual(302, got.status_code)
        self.assertEqual('/web/user.com', got.headers['Location'])


@patch.object(util.session, 'post')
@patch.object(util.session, 'get')
class FollowTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('alice.com', cls=Web,
                                   enabled_protocols=['activitypub'])
        self.state = {
            'endpoint': 'http://auth/endpoint',
            'me': 'https://alice.com',
            'state': '@foo@ba.r',
        }

    def test_start(self, mock_get, _):
        mock_get.return_value = requests_response('')  # IndieAuth endpoint discovery

        resp = self.client.post('/follow/start', data={
            'me': 'https://alice.com',
            'address': '@foo@ba.r',
        })
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].startswith(indieauth.INDIELOGIN_URL),
                        resp.headers['Location'])

    def test_callback_address(self, mock_get, mock_post):
        mock_get.side_effect = (
            requests_response(''),  # indieauth https://alice.com fetch for user json
            WEBFINGER,
            self.as2_resp(FOLLOWEE),
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.check('@foo@ba.r', resp, FOLLOW, mock_get, mock_post)
        mock_get.assert_has_calls((
            self.req('https://ba.r/.well-known/webfinger?resource=acct:foo@ba.r'),
        ))

    def test_callback_evicts_cached_following_page(self, mock_get, mock_post):
        mock_get.side_effect = (
            requests_response(''),  # indieauth https://alice.com fetch for user json
            self.as2_resp(FOLLOWEE),
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        logged_out = app.test_client()
        resp = logged_out.get('/web/alice.com/following',
                              base_url='https://fed.brid.gy/')
        self.assertIn('No one yet', resp.get_data(as_text=True))

        state = store_indieauth_state(self.client, 'https://ba.r/actor')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)

        follower = Follower.query().get()
        resp = logged_out.get('/web/alice.com/following',
                              base_url='https://fed.brid.gy/')
        self.assertIn(f'value="{follower.key.id()}"', resp.get_data(as_text=True))

    def test_callback_url(self, mock_get, mock_post):
        mock_get.side_effect = (
            requests_response(''),  # indieauth https://alice.com fetch for user json
            self.as2_resp(FOLLOWEE),
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        self.state['state'] = 'https://ba.r/actor'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.check('https://ba.r/actor', resp, FOLLOW, mock_get, mock_post)

    def test_callback_stored_followee_with_our_as1(self, mock_get, mock_post):
        self.store_object(id='https://ba.r/id', our_as1=as2.to_as1(FOLLOWEE),
                          source_protocol='activitypub')

        mock_get.side_effect = (
            requests_response(''),   # alice.com h-card
            self.as2_resp(FOLLOWEE),
            requests_response(''),   # indieauth alice.com fetch for user json
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        self.state['state'] = 'https://ba.r/id'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.check('https://ba.r/id', resp, FOLLOW, mock_get, mock_post,
                   fetched_followee=False)

    def test_callback_user_with_custom_username(self, mock_get, mock_post):
        self.user.obj.our_as1 = None
        self.user.obj.as2 = {
            'type': 'Person',
            'url': ['acct:eve@alice.com'],
        }
        self.user.obj.put()

        mock_get.side_effect = (
            requests_response(''),  # indieauth https://alice.com fetch for user json
            self.as2_resp(FOLLOWEE),
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        self.state['state'] = 'https://ba.r/actor'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.check('https://ba.r/actor', resp, FOLLOW, mock_get, mock_post,
                   expected_follow_as1={
            **as2.to_as1(unwrap(FOLLOW)),
            'actor': {
                'objectType': 'person',
                'id': 'alice.com',
                'url': 'acct:eve@alice.com',
            },
        })

    def test_callback_composite_url_field(self, mock_get, mock_post):
        """https://console.cloud.google.com/errors/detail/CKmLytj-nPv9RQ;time=P30D?project=bridgy-federated"""
        followee = {
            **FOLLOWEE,
            # this turns into a composite value for url in AS1:
            # {'displayName': 'foo bar', 'value': 'https://ba.r/url'}
            'attachment': [{
                'type': 'PropertyValue',
                'name': 'foo bar',
                'value': '<a href="https://ba.r/url">@ba.r</a>'
            }],
        }
        mock_get.side_effect = (
            requests_response(''),  # indieauth https://alice.com fetch for user json
            self.as2_resp(followee),
            self.as2_resp(followee),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        self.state['state'] = 'https://ba.r/actor'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.check('https://ba.r/actor', resp, FOLLOW, mock_get, mock_post)

    def test_callback_bridged_account_error(self, mock_get, mock_post):
        mock_post.return_value = requests_response('me=https://alice.com')
        mock_get.return_value = requests_response('')  # indieauth

        self.state['state'] = '@bob.com@web.brid.gy'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ['@bob.com@web.brid.gy is a bridged account. Try following them with their native handle on the web!'],
            get_flashed_messages())
        self.assertEqual(1, mock_get.call_count)

    def test_callback_upgraded_bridged_account_error(self, mock_get, mock_post):
        mock_post.return_value = requests_response('me=https://alice.com')
        mock_get.side_effect = [
            requests_response(''),  # indieauth https://alice.com fetch for user json
            requests_response({     # webfinger
                'subject': 'acct:bob.com@bob.com',
                'aliases': ['https://bob.com/'],
                'links': [{
                    'rel': 'self',
                    'type': as2.CONTENT_TYPE,
                    'href': 'https://web.brid.gy/bob.com',
                }],
            }),
        ]

        bob = self.make_user('bob.com', cls=Web)

        self.state['state'] = '@bob.com@bob.com'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ["Couldn&#39;t find bridged activitypub account @bob.com@bob.com"],
            get_flashed_messages())

    def test_callback_bad_addr(self, mock_get, mock_post):
        # https://console.cloud.google.com/errors/detail/CPn404XJ2rC6rAE;locations=global;time=P30D?project=bridgy-federated&inv=1&invt=Ab42rw
        mock_post.return_value = requests_response('me=https://alice.com')
        mock_get.side_effect = [
            requests_response(''),  # IndieAuth endpoint discovery
            requests.exceptions.InvalidURL('URL has an invalid label.'),  # webfinger
        ]

        self.state['state'] = '@foo@.x'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.assertEqual([
            "Couldn&#39;t fetch @foo@.x: URL has an invalid label.",
            "Couldn&#39;t find @foo@.x",
        ], get_flashed_messages())
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])

    def test_callback_followee_fetch_403_blocked(self, mock_get, mock_post):
        mock_post.return_value = requests_response('me=https://alice.com')
        mock_get.side_effect = [
            requests_response(''),  # IndieAuth endpoint discovery
            WEBFINGER,
            requests_response('{"error":"Public key not found"}', status=403),
            requests_response('{"error":"Public key not found"}', status=403),
        ]

        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(["Couldn&#39;t load @foo@ba.r; they or their server may be blocking Bridgy Fed."],
                         get_flashed_messages())
        self.assertEqual([], Follower.query().fetch())

    def test_callback_profile_url_resolves_to_actor_id(self, mock_get, mock_post):
        # https://github.com/snarfed/bridgy-fed/issues/1172
        mock_get.side_effect = (
            requests_response(''),  # indieauth https://alice.com fetch for user json
            self.as2_resp(FOLLOWEE),
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        state = store_indieauth_state(self.client, 'https://ba.r/@foo')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.check('https://ba.r/@foo', resp, FOLLOW, mock_get, mock_post,
                   fetched_followee=False)
        mock_get.assert_has_calls((
            self.as2_req('https://ba.r/@foo'),
        ))

    def test_callback_other_protocol(self, mock_get, mock_post):
        bob = self.make_user('fake:bob', cls=Fake, enabled_protocols=['web'],
                             obj_as1={'id': 'fake:bob', 'objectType': 'person',
                                      'url': 'https://fa.ke/bob'})
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://alice.com')

        state = store_indieauth_state(self.client, 'fake:handle:bob')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ['Followed fake:handle:bob.'],
            get_flashed_messages())

        follow_id = 'https://alice.com/#follow-2022-01-02T03:04:05-fake:bob'
        self.assertEqual([('fake:bob:target', {
            'objectType': 'activity',
            'verb': 'follow',
            'id': follow_id,
            'actor': 'alice.com',
            'object': 'fake:bob',
        })], Fake.sent)

        self.assert_entities_equal(
            Follower(from_=self.user.key, to=bob.key,
                     follow=Object(id=follow_id).key, status='active'),
            Follower.query().fetch(),
            ignore=['created', 'updated'])

    def test_callback_follower_not_bridged_into_followee_protocol(
            self, mock_get, mock_post):
        self.make_user('efake:bob', cls=ExplicitFake, enabled_protocols=['web'],
                       obj_as1={'id': 'efake:bob', 'objectType': 'person'})
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://alice.com')

        state = store_indieauth_state(self.client, 'efake:bob')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ['Bridge your site into efake-phrase first, then try following efake:bob again.'],
            get_flashed_messages())
        self.assertEqual([], ExplicitFake.sent)
        self.assertEqual([], Follower.query().fetch())

    def test_callback_followee_not_bridged_into_web(self, mock_get, mock_post):
        self.make_user('fake:bob', cls=Fake, manual_opt_out=True,
                       obj_as1={'id': 'fake:bob', 'objectType': 'person'})
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://alice.com')

        state = store_indieauth_state(self.client, 'fake:bob')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ["fake:bob isn't bridged into the web: account or instance has requested to be opted out"],
            get_flashed_messages())
        self.assertEqual([], Fake.sent)
        self.assertEqual([], Follower.query().fetch())

    def test_callback_web_followee(self, mock_get, mock_post):
        self.make_user('bob.com', cls=Web)
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://alice.com')

        state = store_indieauth_state(self.client, 'bob.com')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ['bob.com is on the web too! Try following them in a feed reader.'],
            get_flashed_messages())
        self.assertEqual([], Follower.query().fetch())

    def test_callback_unknown_network(self, mock_get, mock_post):
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://alice.com')

        state = store_indieauth_state(self.client, 'asdf')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(["Couldn&#39;t find asdf"], get_flashed_messages())
        self.assertEqual([], Follower.query().fetch())

    def test_callback_bridged_bluesky_handle_error(self, mock_get, mock_post):
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://alice.com')

        state = store_indieauth_state(self.client, '@alice.bsky.social@bsky.brid.gy')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ['@alice.bsky.social@bsky.brid.gy is a bridged account. Try following them with their native handle on the Atmosphere (Bluesky)!'],
            get_flashed_messages())

        # just the IndieAuth fetch
        self.assertEqual(1, mock_get.call_count)

    def test_callback_bridged_bluesky_url_error(self, mock_get, mock_post):
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://alice.com')

        state = store_indieauth_state(self.client, 'https://bsky.brid.gy/ap/did:plc:alice')
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(
            ['https://bsky.brid.gy/ap/did:plc:alice is a bridged account. Try following them with their native handle on the Atmosphere (Bluesky)!'],
            get_flashed_messages())
        self.assertEqual(1, mock_get.call_count)

    def check(self, input, resp, expected_follow, mock_get, mock_post,
              fetched_followee=True, expected_follow_as1=None):
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual([f'Followed <a href="https://ba.r/url">{input}</a>.'],
                         get_flashed_messages())

        if fetched_followee:
            mock_get.assert_has_calls((
                self.as2_req('https://ba.r/actor'),
            ))

        inbox_args, inbox_kwargs = mock_post.call_args
        self.assertEqual(('http://ba.r/inbox',), inbox_args)
        self.assert_equals(expected_follow, json_loads(inbox_kwargs['data']),
                           ignore=['url'])

        # check that we signed with the follower's key
        sig = requests.Request('POST', 'http://ba.r/inbox',
                               headers=inbox_kwargs['headers'],
                               auth=inbox_kwargs['auth']).prepare().headers['Signature']
        self.assertTrue(sig.startswith('keyId="http://localhost/alice.com#key"'), sig)

        follow_id = 'https://alice.com/#follow-2022-01-02T03:04:05-https://ba.r/id'

        followers = Follower.query().fetch()
        followee = ActivityPub(id='https://ba.r/id').key
        self.assert_entities_equal(
            Follower(from_=self.user.key, to=followee,
                     follow=Object(id=follow_id).key, status='active'),
            followers,
            ignore=['created', 'updated'])

        if not expected_follow_as1:
            expected_follow_as1 = as2.to_as1(unwrap(expected_follow))
            expected_follow_as1['actor'] = ids.translate_user_id(
                id=expected_follow_as1['actor'], from_=Web, to=Web)
        del expected_follow_as1['to']

        self.assert_object(follow_id,
                           users=[self.user.key],
                           notify=[followee],
                           source_protocol='web',
                           our_as1=expected_follow_as1,
                           )

        self.assertEqual('https://alice.com', session['indieauthed-me'])

    def test_callback_missing_user(self, mock_get, mock_post):
        self.user.key.delete()
        mock_post.return_value = requests_response('me=https://alice.com')
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(400, resp.status_code)

    def test_callback_user_use_instead(self, mock_get, mock_post):
        user = self.make_user('www.alice.com', cls=Web,
                              enabled_protocols=['activitypub'])
        self.user.use_instead = user.key
        self.user.put()

        mock_get.side_effect = (
            requests_response(''),
            self.as2_resp(FOLLOWEE),
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        self.state['state'] = 'https://ba.r/actor'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/www.alice.com/following', resp.headers['Location'])

        id = 'https://www.alice.com/#follow-2022-01-02T03:04:05-https://ba.r/id'
        expected_follow_as1 = as2.to_as1({
            **FOLLOW,
            'id': id,
            'actor': 'alice.com',
        })
        del expected_follow_as1['to']
        followee = ActivityPub(id='https://ba.r/id').key
        follow_obj = self.assert_object(id, users=[user.key],
                                        notify=[followee],
                                        source_protocol='web',
                                        our_as1=expected_follow_as1,
                                        )

        followers = Follower.query().fetch()
        expected = Follower(from_=user.key, to=followee, follow=follow_obj.key,
                            status='active')
        self.assert_entities_equal(expected, followers, ignore=['created', 'updated'])

    def test_callback_url_composite_url(self, mock_get, mock_post):
        followee = {
            **FOLLOWEE,
            'attachments': [{
                'type': 'PropertyValue',
                'name': 'Link',
                'value': '<a href="https://ba.r/actor"></a>',
            }],
        }
        mock_get.side_effect = (
            requests_response(''),
            self.as2_resp(followee),
            self.as2_resp(followee),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Follow to inbox
        )

        self.state['state'] = 'https://ba.r/actor'
        state = store_indieauth_state(self.client, self.state['state'])
        resp = self.client.get(f'/follow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')

        self.check('https://ba.r/actor', resp, FOLLOW, mock_get, mock_post)
        self.assertEqual(
            [f'Followed <a href="https://ba.r/url">https://ba.r/actor</a>.'],
            get_flashed_messages())

    def test_indieauthed_session(self, mock_get, mock_post):
        mock_get.side_effect = (
            self.as2_resp(FOLLOWEE),
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('OK'),  # AP Follow to inbox
        )

        with self.client.session_transaction(base_url='https://fed.brid.gy/') \
             as ctx_session:
            ctx_session['indieauthed-me'] = 'https://alice.com'

        resp = self.client.post('/follow/start', data={
            'me': 'https://alice.com',
            'address': 'https://ba.r/actor',
        }, base_url='https://fed.brid.gy/')
        self.check('https://ba.r/actor', resp, FOLLOW, mock_get, mock_post)

    def test_indieauthed_session_not_root_url(self, mock_get, mock_post):
        for me in 'https://alice.com/~eve', r'https://eve.com\@alice.com':
            with self.subTest(me=me):
                with self.client.session_transaction(
                        base_url='https://fed.brid.gy/') as sess:
                    sess['indieauthed-me'] = me

                resp = self.client.post('/follow/start', data={
                    'me': me,
                    'address': 'https://ba.r/actor',
                }, base_url='https://fed.brid.gy/')
                self.assertEqual(400, resp.status_code)
                mock_get.assert_not_called()
                mock_post.assert_not_called()

    def test_indieauthed_session_wrong_me(self, mock_get, mock_post):
        mock_get.side_effect = (
            requests_response(''),  # IndieAuth endpoint discovery
        )

        with self.client.session_transaction(base_url='https://fed.brid.gy/') \
             as ctx_session:
            ctx_session['indieauthed-me'] = 'https://eve.com'

        resp = self.client.post('/follow/start', data={
            'me': 'https://alice.com',
            'address': 'https://ba.r/actor',
        })
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].startswith(indieauth.INDIELOGIN_URL),
                        resp.headers['Location'])

    def test_start_homepage_fetch_fails(self, mock_get, mock_post):
        mock_get.side_effect = requests.ConnectionError('foo')

        resp = self.client.post('/follow/start', data={
            'me': 'https://alice.com',
            'address': 'https://ba.r/actor',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following?address=https://ba.r/actor',
                         resp.headers['Location'])
        self.assertEqual(["Couldn&#39;t fetch your web site: foo"],
                         get_flashed_messages())


@patch.object(util.session, 'post')
@patch.object(util.session, 'get')
class UnfollowTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('alice.com', cls=Web,
                                   enabled_protocols=['activitypub'])
        self.follower = Follower.get_or_create(
            from_=self.user,
            to=self.make_user('https://ba.r/id', cls=ActivityPub, obj_as2=FOLLOWEE),
            follow=Object(id=FOLLOW['id'], as2=FOLLOW).put(),
            status='active',
        )

        self.state = store_indieauth_state(self.client, str(self.follower.key.id()))

    def test_start(self, mock_get, _):
        mock_get.return_value = requests_response('')  # IndieAuth endpoint discovery

        resp = self.client.post('/unfollow/start', data={
            'me': 'https://alice.com',
            'key': self.follower.key.id(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].startswith(indieauth.INDIELOGIN_URL),
                        resp.headers['Location'])

    def test_callback(self, mock_get, mock_post):
        # oauth-dropins indieauth https://alice.com fetch for user json
        mock_get.return_value = requests_response('')
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Undo Follow to inbox
        )

        resp = self.client.get(f'/unfollow/callback?code=my_code&state={self.state}',
                               base_url='https://fed.brid.gy/')
        self.check(resp, UNDO_FOLLOW, mock_get, mock_post)

    def test_callback_evicts_cached_following_page(self, mock_get, mock_post):
        # oauth-dropins indieauth https://alice.com fetch for user json
        mock_get.return_value = requests_response('')
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Undo Follow to inbox
        )

        logged_out = app.test_client()
        resp = logged_out.get('/web/alice.com/following',
                              base_url='https://fed.brid.gy/')
        self.assertIn(f'value="{self.follower.key.id()}"',
                      resp.get_data(as_text=True))

        resp = self.client.get(f'/unfollow/callback?code=my_code&state={self.state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)

        resp = logged_out.get('/web/alice.com/following',
                              base_url='https://fed.brid.gy/')
        self.assertIn('No one yet', resp.get_data(as_text=True))

    def test_start_existing_session_evicts_cached_following_page(self, _, mock_post):
        mock_post.return_value = requests_response('OK')  # AP Undo Follow to inbox

        logged_out = app.test_client()
        resp = logged_out.get('/web/alice.com/following',
                              base_url='https://fed.brid.gy/')
        self.assertIn(f'value="{self.follower.key.id()}"',
                      resp.get_data(as_text=True))

        with self.client.session_transaction(base_url='https://fed.brid.gy/') as sess:
            sess['indieauthed-me'] = 'https://alice.com'

        resp = self.client.post('/unfollow/start', base_url='https://fed.brid.gy/',
                                data={
                                    'me': 'https://alice.com',
                                    'key': self.follower.key.id(),
                                })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])

        resp = logged_out.get('/web/alice.com/following',
                              base_url='https://fed.brid.gy/')
        self.assertIn('No one yet', resp.get_data(as_text=True))

    def test_callback_last_follow_object_str(self, mock_get, mock_post):
        to = self.follower.to.get()
        to.obj = None
        to.put()

        obj = self.follower.follow.get()
        obj.as2['object'] = FOLLOWEE['id']
        obj.put()

        mock_get.side_effect = (
            # oauth-dropins indieauth https://alice.com fetch for user json
            requests_response(''),
            # actor fetch to discover inbox
            self.as2_resp(FOLLOWEE),
        )
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Undo Follow to inbox
        )

        undo = copy.deepcopy(UNDO_FOLLOW)
        undo['object']['object'] = FOLLOWEE['id']

        resp = self.client.get(f'/unfollow/callback?code=my_code&state={self.state}',
                               base_url='https://fed.brid.gy/')
        self.check(resp, undo, mock_get, mock_post,
                   flash='Unfollowed <a href="https://ba.r/id">ba.r/id</a>.')

    def test_callback_followee_fetch_401_blocked(self, mock_get, mock_post):
        to = self.follower.to.get()
        to.obj.key.delete()
        to.obj = None
        to.put()

        mock_get.side_effect = [
            requests_response(''),  # IndieAuth endpoint discovery
        ] + [requests_response('', status=401)] * 6  # actor fetches, double knocked
        mock_post.return_value = requests_response('me=https://alice.com')

        resp = self.client.get(f'/unfollow/callback?code=my_code&state={self.state}',
                               base_url='https://fed.brid.gy/')

        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(['Unfollowed <a href="https://ba.r/id">ba.r/id</a>.'],
                         get_flashed_messages())
        self.assertEqual('inactive', self.follower.key.get().status)
        # just the IndieAuth token exchange, no Undo delivered
        self.assertEqual(1, mock_post.call_count)

    def test_callback_other_users_follower(self, mock_get, mock_post):
        self.make_user('eve.com', cls=Web, enabled_protocols=['activitypub'])

        # oauth-dropins indieauth https://eve.com fetch for user json
        mock_get.return_value = requests_response('')
        mock_post.return_value = requests_response('me=https://eve.com')

        state = store_indieauth_state(self.client, str(self.follower.key.id()),
                                      me='https://eve.com')
        resp = self.client.get(f'/unfollow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(400, resp.status_code)
        self.assertEqual('active', self.follower.key.get().status)
        # just the IndieAuth token exchange, no Undo delivered
        self.assertEqual(1, mock_post.call_count)

    def check(self, resp, expected_undo, mock_get, mock_post,
              flash='Unfollowed <a href="https://ba.r/url">ba.r/url</a>.'):
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual([flash], get_flashed_messages())

        inbox_args, inbox_kwargs = mock_post.call_args
        self.assertEqual(('http://ba.r/inbox',), inbox_args)
        self.assert_equals({
            **expected_undo,
            'to': [as2.PUBLIC_AUDIENCE],
        }, json_loads(inbox_kwargs['data']), ignore=['url'])

        # check that we signed with the follower's key
        sig = requests.Request('POST', 'http://ba.r/inbox',
                               headers=inbox_kwargs['headers'],
                               auth=inbox_kwargs['auth']).prepare().headers['Signature']
        self.assertTrue(sig.startswith('keyId="http://localhost/alice.com#key"'), sig)

        follower = Follower.query().get()
        self.assertEqual('inactive', follower.status)
        self.assertEqual('https://alice.com', session['indieauthed-me'])

    def test_callback_user_use_instead(self, mock_get, mock_post):
        user = self.make_user('www.alice.com', cls=Web,
                              enabled_protocols=['activitypub'])
        self.user.use_instead = user.key
        self.user.put()

        Follower.get_or_create(
            from_=self.user,
            to=self.make_user('https://ba.r/id', cls=ActivityPub, obj_as2=FOLLOWEE),
            follow=Object(id=FOLLOW['id'], as2=FOLLOW).put(),
            status='active')

        mock_get.return_value = requests_response('')
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Undo Follow to inbox
        )

        state = store_indieauth_state(self.client, str(self.follower.key.id()))
        resp = self.client.get(f'/unfollow/callback?code=my_code&state={state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/www.alice.com/following', resp.headers['Location'])

        expected_undo = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Undo',
            'id': 'http://localhost/r/https://www.alice.com/#bridgy-fed-unfollow-2022-01-02T03:04:05-https://ba.r/id',
            'actor': 'http://localhost/www.alice.com',
            'object': {
                **FOLLOW,
                'actor': 'http://localhost/www.alice.com',
            },
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'https://www.alice.com/#bridgy-fed-unfollow-2022-01-02T03:04:05-https://ba.r/id',
                'mediaType': 'text/html',
            },
       }
        del expected_undo['object']['id']

        inbox_args, inbox_kwargs = mock_post.call_args_list[1]
        self.assertEqual(('http://ba.r/inbox',), inbox_args)
        self.assert_equals({
            **expected_undo,
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, json_loads(inbox_kwargs['data']))

        follower = Follower.query().get()
        self.assertEqual('inactive', follower.status)

        expected_undo_as1 = as2.to_as1(unwrap(expected_undo))
        expected_undo_as1['actor'] = ids.translate_user_id(
            id=expected_undo_as1['actor'], from_=Web, to=Web)

    def test_callback_composite_url(self, mock_get, mock_post):
        follower = self.follower.to.get().obj
        follower.our_as1 = {
            **as2.to_as1(FOLLOWEE),
            'url': {
                'value': 'https://ba.r/url',
                'displayName': 'something',
            },
        }
        follower.put()

        # oauth-dropins indieauth https://alice.com fetch for user json
        mock_get.return_value = requests_response('')
        mock_post.side_effect = (
            requests_response('me=https://alice.com'),
            requests_response('OK'),  # AP Undo Follow to inbox
        )

        resp = self.client.get(f'/unfollow/callback?code=my_code&state={self.state}',
                               base_url='https://fed.brid.gy/')
        self.assertEqual([f'Unfollowed <a href="https://ba.r/url">ba.r/url</a>.'],
                         get_flashed_messages())
        self.check(resp, UNDO_FOLLOW, mock_get, mock_post)

    def test_indieauthed_session(self, mock_get, mock_post):
        # oauth-dropins indieauth https://alice.com fetch for user json
        mock_get.return_value = requests_response('')
        mock_post.side_effect = (
            requests_response('OK'),  # AP Undo Follow to inbox
        )

        with self.client.session_transaction(base_url='https://fed.brid.gy/') \
             as ctx_session:
            ctx_session['indieauthed-me'] = 'https://alice.com'

        resp = self.client.post('/unfollow/start', data={
            'me': 'https://alice.com',
            'key': self.follower.key.id(),
        }, base_url='https://fed.brid.gy/')
        self.check(resp, UNDO_FOLLOW, mock_get, mock_post)

    def test_indieauthed_session_not_root_url(self, mock_get, mock_post):
        for me in 'https://alice.com/~eve', r'https://eve.com\@alice.com':
            with self.subTest(me=me):
                with self.client.session_transaction(
                        base_url='https://fed.brid.gy/') as sess:
                    sess['indieauthed-me'] = me

                resp = self.client.post('/unfollow/start', data={
                    'me': me,
                    'key': self.follower.key.id(),
                }, base_url='https://fed.brid.gy/')
                self.assertEqual(400, resp.status_code)
                mock_get.assert_not_called()
                mock_post.assert_not_called()

    def test_indieauthed_session_wrong_me(self, mock_get, mock_post):
        mock_get.side_effect = (
            requests_response(''),  # IndieAuth endpoint discovery
        )

        with self.client.session_transaction(base_url='https://fed.brid.gy/') \
             as ctx_session:
            ctx_session['indieauthed-me'] = 'https://eve.com'

        resp = self.client.post('/unfollow/start', data={
            'me': 'https://alice.com',
            'key': self.follower.key.id(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].startswith(indieauth.INDIELOGIN_URL),
                        resp.headers['Location'])

    def test_start_homepage_fetch_fails(self, mock_get, mock_post):
        mock_get.side_effect = requests.ConnectionError('foo')

        resp = self.client.post('/unfollow/start', data={
            'me': 'https://alice.com',
            'key': self.follower.key.id(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/web/alice.com/following', resp.headers['Location'])
        self.assertEqual(["Couldn&#39;t fetch your web site: foo"],
                         get_flashed_messages())
