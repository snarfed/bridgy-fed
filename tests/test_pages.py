"""Unit tests for pages.py."""
from datetime import datetime, timedelta
from unittest import skip
from unittest.mock import patch

import arroba.server
import copy
from flask import get_flashed_messages, session
from google.api_core.exceptions import PermissionDenied
from google.cloud import ndb
from google.cloud.tasks_v2.types import Task
from granary import as2, atom, microformats2, rss
from markupsafe import Markup
from oauth_dropins.bluesky import BlueskyAuth
from oauth_dropins.indieauth import IndieAuth
from oauth_dropins.mastodon import MastodonAuth
from oauth_dropins.patreon import PatreonAuth
from oauth_dropins.threads import ThreadsAuth
from oauth_dropins.views import LOGINS_SESSION_KEY
from webutil import appengine_info
from webutil import util
from webutil.appengine_config import tasks_client
from webutil.testutil import requests_response
from webutil.util import json_dumps
from requests import ConnectionError, HTTPError
from werkzeug.exceptions import ServiceUnavailable

# import first so that Fake is defined before URL routes are registered
from .testutil import (
    Fake,
    ExplicitFake,
    OtherFake,
    TestCase,
    ACTOR,
    COMMENT,
    MENTION,
    NOTE,
)

from activitypub import ActivityPub
from atproto import ATProto
import common
import config
from flask_app import app
import memcache
from models import Object, Follower, Target
from pages import login_to_user_key
from web import Web

from granary.tests.test_bluesky import ACTOR_PROFILE_BSKY
from .test_atproto import DID_DOC
from .test_web import (
    ACTOR_AS1_UNWRAPPED_URLS,
    ACTOR_AS2,
    ACTOR_HTML,
    ACTOR_HTML_RESP,
    ACTOR_MF2_REL_URLS,
    REPOST_AS2,
)

ACTOR_WITH_PREFERRED_USERNAME = {
    'objectType': 'person',
    'displayName': 'Me',
    'username': 'me',
    'url': 'https://plus.google.com/bob',
    'image': 'http://pic',
}


def contents(activities):
    return [
        ' '.join(util.parse_html((a.get('object') or a)['content']).get_text().split())
        for a in activities]


class PagesTest(TestCase):
    EXPECTED = contents([COMMENT, MENTION, NOTE])
    EXPECTED_SNIPPETS = [
        'Dr. Eve replied a comment',
        'tag:fake.com:444 posted a mention',
        '🌐 user.com posted my note',
    ]

    def setUp(self):
        super().setUp()
        self.user = self.make_user('user.com', cls=Web, has_redirects=True,
                                   enabled_protocols=['activitypub'])

    def make_logged_in_mastodon_user(self, **props):
        """
        Returns:
          (user, auth entity) tuple:
        """
        auth = MastodonAuth(id='@a@b.c', access_token_str='',
                            user_json='{"uri":"http://b.c/a"}').put()

        with self.client.session_transaction() as sess:
            sess[LOGINS_SESSION_KEY] = (sess.get(LOGINS_SESSION_KEY, [])
                                        + [('MastodonAuth', '@a@b.c')])

        user = self.make_user('http://b.c/a', cls=ActivityPub, obj_as1={
            'id': 'http://b.c/a',
            'username': 'a',
            'image': 'http://pic',
        }, **props)

        return user, auth

    def make_logged_in_bluesky_user(self, **props):
        """
        Returns:
          (user, auth entity) tuple:
        """
        auth = BlueskyAuth(id='did:plc:abc', user_json='{}').put()

        with self.client.session_transaction() as sess:
            sess[LOGINS_SESSION_KEY] = (sess.get(LOGINS_SESSION_KEY, [])
                                        + [('BlueskyAuth', 'did:plc:abc')])

        self.store_object(id='did:plc:abc', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://ab.c'],
        })
        user = self.make_user('did:plc:abc', cls=ATProto, obj_bsky={
            '$type': 'app.bsky.actor.profile',
            'avatar': {'ref': 'bafyk123'},
        }, **props)

        return user, auth

    def make_logged_in_web_user(self, **props):
        """
        Returns:
          (user, auth entity) tuple:
        """
        auth = IndieAuth(id='https://alice.com',
                         user_json='{"me": "https://alice.com"}').put()

        with self.client.session_transaction() as sess:
            sess[LOGINS_SESSION_KEY] = (sess.get(LOGINS_SESSION_KEY, [])
                                        + [('IndieAuth', 'https://alice.com')])

        user = self.make_user('alice.com', cls=Web, **props)
        return user, auth

    def make_logged_in_patreon_user(self, member=None):
        """
        Args:
          member (dict): optional Patreon member attributes for our campaign

        Returns:
          :class:`PatreonAuth`
        """
        user_json = {
            'data': {
                'id': '123',
                'attributes': {
                    'full_name': 'Alice Patron',
                    'image_url': 'http://patreon/pic',
                    'url': 'https://www.patreon.com/alice',
                },
            },
        }
        if member:
            user_json['included'] = [{
                'id': 'abc-def',
                'type': 'member',
                'attributes': member,
            }]

        auth = PatreonAuth(id='123', token_json='{}',
                           user_json=json_dumps(user_json)).put()

        with self.client.session_transaction() as sess:
            sess[LOGINS_SESSION_KEY] = (sess.get(LOGINS_SESSION_KEY, [])
                                        + [('PatreonAuth', '123')])

        return auth

    def test_flashed_messages(self):
        with self.client.session_transaction() as sess:
            sess['_flashes'] = [
                ('message', Markup('<a href="http://x/">y</a>')),
                ('message', 'a <b> c'),
            ]

        body = self.client.get('/docs').get_data(as_text=True)
        self.assert_multiline_in("""\
<div class="message shadow"><a href="http://x/">y</a></div>
<div class="message shadow">a &lt;b&gt; c</div>
""", body, ignore_blanks=True)

    def test_settings_web_user(self):
        self.make_logged_in_web_user()

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)

    def test_login_to_user_key_indieauth(self):
        IndieAuth(id='https://alice.com',
                  user_json='{"me": "https://alice.com"}').put()
        login = IndieAuth.get_by_id('https://alice.com')
        self.assertEqual(Web(id='alice.com').key, login_to_user_key(login))

    def test_login_to_user_key_indieauth_root_urls(self):
        for id in ('https://alice.com/', 'https://Alice.com/',
                   'https://www.alice.com/'):
            with self.subTest(id=id):
                self.assertEqual(Web(id='alice.com').key,
                                 login_to_user_key(IndieAuth(id=id)))

    def test_login_to_user_key_indieauth_not_root_url(self):
        for id in (
                'http://alice.com/',
                'https://alice.com/~eve',
                'https://alice.com//',
                'https://alice.com/?eve',
                'https://alice.com?url=https://eve.com/',
                'https://alice.com:8443/',
                'https://eve@alice.com/',
                # urllib.parse thinks this is alice.com, but requests fetches eve.com
                r'https://eve.com\@alice.com',
        ):
            with self.subTest(id=id):
                self.assertIsNone(login_to_user_key(IndieAuth(id=id)))

    @skip
    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_login_to_user_key_threads_not_found(self, mock_get):
        login = ThreadsAuth(token_json='{}', user_json='{"username": "alice"}')
        with app.test_request_context('/'):
            self.assertIsNone(login_to_user_key(login))
            self.assertEqual(
                [('message', 'You need to <a href="https://help.instagram.com/169559812696339">turn on fediverse sharing</a> first.')],
                session['_flashes'])

    def test_login_to_user_key_patreon(self):
        login = self.make_logged_in_patreon_user().get()
        self.assertIsNone(login_to_user_key(login))

    def test_user(self):
        got = self.client.get('/web/user.com', base_url='https://fed.brid.gy/')
        self.assert_equals(200, got.status_code, got.headers)

    def test_user_fake(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.get('/fake/fake:foo')
        self.assert_equals(200, got.status_code)

    def test_user_page_handle_activitypub(self):
        user = self.make_user('http://fo/o', cls=ActivityPub,
                              enabled_protocols=['fake'],
                              obj_as1=ACTOR_WITH_PREFERRED_USERNAME)
        self.assertEqual('@me@fo', user.handle_as(ActivityPub))

        got = self.client.get('/ap/@me@fo')
        self.assert_equals(200, got.status_code)

        # TODO: can't handle slashes in id segment of path. is that ok?
        # got = self.client.get('/ap/http%3A//foo')
        # self.assert_equals(302, got.status_code)
        # self.assert_equals('/ap/@me@plus.google.com', got.headers['Location'])

        body = got.get_data(as_text=True)
        self.assertIn('/ap/@me@fo/update-profile', body)
        self.assertNotIn('/ap/http://fo/o/update-profile', body)

    def test_user_page_atproto_id(self):
        self.store_object(id='did:plc:user', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://han.dull'],
        })
        user = self.make_user('did:plc:user', cls=ATProto, enabled_protocols=['fake'])

        got = self.client.get('/bsky/@han.dull')
        self.assert_equals(200, got.status_code)

        got = self.client.get('/bsky/han.dull')
        self.assert_equals(200, got.status_code)

        body = got.get_data(as_text=True)
        self.assertIn('/bsky/did:plc:user/update-profile', body)
        self.assertNotIn('/bsky/han.dull/update-profile', body)

    def test_user_page_handle_atproto_avoid_old_bad_user(self):
        # first user has computed handle property stored as go.od, but DID doc has
        # it updated to b.ad instead
        did = self.store_object(id='did:plc:1', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://go.od'],
        })
        user_1 = self.make_user('did:plc:1', cls=ATProto, enabled_protocols=['fake'])
        did.raw['alsoKnownAs'] = ['at://b.ad']
        did.put()

        # second DID's handle is go.od, its DID is after did:plc:1 so queries return it
        self.store_object(id='did:plc:2', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://go.od'],
        })
        user_2 = self.make_user('did:plc:2', cls=ATProto, enabled_protocols=['fake'])

        self.assertEqual([user_1, user_2],
                         ATProto.query(ATProto.handle == 'go.od').fetch())

        got = self.client.get('/bsky/go.od')
        self.assert_equals(200, got.status_code)
        html = got.get_data(as_text=True)
        self.assertIn('did:plc:2', html)
        self.assertNotIn('did:plc:1', html)

    def test_find_user_page_skips_dupe_handle_user_thats_not_enabled(self):
        did_doc = {**DID_DOC, 'alsoKnownAs': ['at://han.dull']}

        self.store_object(id='did:plc:1', raw=did_doc)
        user_1 = self.make_user('did:plc:1', cls=ATProto, enabled_protocols=[])

        self.store_object(id='did:plc:2', raw=did_doc)
        user_2 = self.make_user('did:plc:2', cls=ATProto, enabled_protocols=['fake'])

        got = self.client.get('/bsky/han.dull')
        self.assert_equals(200, got.status_code)
        html = got.get_data(as_text=True)
        self.assertIn('did:plc:2', html)
        self.assertNotIn('did:plc:1', html)

    def test_user_page_enabled_activitypub_rel_alternate(self):
        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])

        got = self.client.get('/fake/fake:user')
        self.assert_equals(200, got.status_code)
        self.assertIn(
            '<link href="https://fa.brid.gy/ap/fake:user" rel="alternate" type="application/activity+json">',
            got.get_data(as_text=True))

    def test_user_web_custom_username_doesnt_redirect(self):
        """https://github.com/snarfed/bridgy-fed/issues/534"""
        self.user.obj = Object(id='a', as2={
            **ACTOR_AS2,
            'url': 'acct:baz@user.com',
        })
        self.user.obj.put()
        self.user.put()
        self.assertEqual('baz', self.user.username())

        got = self.client.get('/web/@baz@user.com')
        self.assert_equals(404, got.status_code)

        got = self.client.get('/web/baz')
        self.assert_equals(404, got.status_code)

        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)
        self.assertIn('@baz@user.com', got.get_data(as_text=True))

    def test_user_www_domain_special_case(self):
        """https://github.com/snarfed/bridgy-fed/issues/1244"""
        www = self.make_user('www.jvt.me', cls=Web, enabled_protocols=['activitypub'])
        got = self.client.get('/web/www.jvt.me')
        self.assert_equals(200, got.status_code)

    def test_user_objects(self):
        self.add_objects()
        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)

    def test_user_not_found(self):
        got = self.client.get('/web/bar.com')
        self.assert_equals(404, got.status_code)

    def test_user_not_found_flashed_message(self):
        # flashes a message
        self.client.post('/settings/enable', data={'key': 'bad'})

        for path in '/web/bar.com', '/web/bar.com/following', '/web/fa.brid.gy':
            with self.subTest(path=path):
                got = self.client.get(path)
                self.assert_equals(302, got.status_code)
                self.assert_equals('/', got.headers['Location'])

        got = self.client.get('/')
        self.assertIn('Login failed, please try again', got.get_data(as_text=True))

        got = self.client.get('/web/bar.com')
        self.assert_equals(404, got.status_code)

    def test_user_opted_out(self):
        self.user.obj.our_as1 = {'summary': '#nobridge'}
        self.user.obj.put()
        got = self.client.get('/web/user.com')
        self.assert_equals(404, got.status_code)

    def test_user_handle_opted_out(self):
        user = self.make_user('fake:user', cls=Fake, manual_opt_out=True)
        got = self.client.get('/fa/fake:handle:user')
        self.assert_equals(404, got.status_code)

    def test_user_page_no_enabled_protocols(self):
        self.make_user('other:foo', cls=OtherFake)
        got = self.client.get('/other/other:foo')
        self.assert_equals(404, got.status_code)

    def test_user_page_enabled_protocols(self):
        self.make_user('other:foo', cls=OtherFake, enabled_protocols=['fake'])
        got = self.client.get('/other/other:foo')
        self.assert_equals(200, got.status_code)

    def test_user_page_web_not_bridged(self):
        self.make_user('new.com', cls=Web, enabled_protocols=[])
        got = self.client.get('/web/new.com')
        self.assert_equals(404, got.status_code)

    def test_user_use_instead(self):
        self.make_user('bar.com', cls=Web, use_instead=self.user.key)

        got = self.client.get('/web/bar.com')
        self.assert_equals(200, got.status_code)
        body = got.get_data(as_text=True)
        self.assertIn('user.com', body)

        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)

    def test_user_object_bare_string_id(self):
        Object(id='a', users=[self.user.key], as2=REPOST_AS2).put()

        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)

    def test_user_object_url_object(self):
        with self.request_context:
            Object(id='a', users=[self.user.key], our_as1={
                **REPOST_AS2,
                'object': {
                    'id': 'https://mas.to/toot/id',
                    'url': {'value': 'http://foo', 'displayName': 'bar'},
                },
            }).put()

        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)

    @skip('paging disabled on profile/home/notifications')
    def test_user_before(self):
        self.add_objects()
        got = self.client.get(f'/web/user.com?before={util.now().isoformat()}')
        self.assert_equals(200, got.status_code)

    @skip('paging disabled on profile/home/notifications')
    def test_user_after(self):
        self.add_objects()
        got = self.client.get(f'/web/user.com?after={util.now().isoformat()}')
        self.assert_equals(200, got.status_code)

    @skip('paging disabled on profile/home/notifications')
    def test_user_before_bad(self):
        self.add_objects()
        got = self.client.get('/web/user.com?before=nope')
        self.assert_equals(400, got.status_code)

    @skip('paging disabled on profile/home/notifications')
    def test_user_before_and_after(self):
        self.add_objects()
        got = self.client.get('/web/user.com?before=2024-01-01+01:01:01&after=2023-01-01+01:01:01')
        self.assert_equals(400, got.status_code)

    @skip('paging disabled on profile/home/notifications')
    def test_user_before_older_than_max_age(self):
        before = (util.now() - timedelta(days=100)).isoformat()
        got = self.client.get(f'/web/user.com?before={before}')
        self.assert_equals(400, got.status_code)

    @skip('paging disabled on profile/home/notifications')
    def test_user_after_older_than_max_age(self):
        after = (util.now() - timedelta(days=100)).isoformat()
        got = self.client.get(f'/web/user.com?after={after}')
        self.assert_equals(400, got.status_code)

    @skip('paging disabled on profile/home/notifications')
    def test_older_link_rendered_within_max_age(self):
        after = (util.now() - timedelta(days=10)).isoformat()
        got = self.client.get(f'/web/user.com?after={after}')
        self.assert_equals(200, got.status_code)
        self.assertIn('Older', got.get_data(as_text=True))

    def test_profile_before_400(self):
        got = self.client.get(f'/web/user.com?before={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_profile_after_400(self):
        got = self.client.get(f'/web/user.com?after={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_profile_no_paging_links(self):
        self.add_objects()
        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)
        body = got.get_data(as_text=True)
        self.assertNotIn('Older', body)
        self.assertNotIn('Newer', body)

    def test_home_before_400(self):
        got = self.client.get(f'/web/user.com/home?before={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_home_after_400(self):
        got = self.client.get(f'/web/user.com/home?after={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_home_no_paging_links(self):
        self.add_objects()
        got = self.client.get('/web/user.com/home')
        self.assert_equals(200, got.status_code)
        body = got.get_data(as_text=True)
        self.assertNotIn('Older', body)
        self.assertNotIn('Newer', body)

    def test_notifications_before_400(self):
        got = self.client.get(f'/web/user.com/notifications?before={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_notifications_after_400(self):
        got = self.client.get(f'/web/user.com/notifications?after={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_notifications_no_paging_links(self):
        self.add_objects()
        got = self.client.get('/web/user.com/notifications')
        self.assert_equals(200, got.status_code)
        body = got.get_data(as_text=True)
        self.assertNotIn('Older', body)
        self.assertNotIn('Newer', body)

    def test_profile_and_more(self):
        self.add_objects()
        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)
        self.assertIn('...and more', got.get_data(as_text=True))

    def test_user_redirects_error_escaped(self):
        self.user.has_redirects = False
        self.user.redirects_error = 'Current vs expected:\n- http://this/<script>alert(1)</script>'
        self.user.put()

        got = self.client.get('/web/user.com')
        self.assert_equals(200, got.status_code)
        self.assert_multiline_in("""\
<pre style="white-space: pre-wrap">Current vs expected:
- http://this/&lt;script&gt;alert(1)&lt;/script&gt;</pre>""", got.get_data(as_text=True))

    def test_user_protocol_bot_user(self):
        bot = self.make_user(id='fa.brid.gy', cls=Web)
        got = self.client.get('/web/fa.brid.gy')
        self.assert_equals(404, got.status_code)

    def test_update_profile(self):
        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['other'])
        user.obj.copies = [Target(protocol='other', uri='other:profile:fake:user')]
        user.obj.put()

        bob = self.make_user('other:bob', cls=OtherFake)
        Follower.get_or_create(to=user, from_=bob)

        actor = {
            'objectType': 'person',
            'id': 'fake:profile:user',
            'displayName': 'Ms User',
        }
        Fake.fetchable = {'fake:profile:user': actor}
        got = self.client.post('/fa/fake:user/update-profile')
        self.assert_equals(302, got.status_code)
        self.assert_equals('/fa/fake:handle:user', got.headers['Location'])
        self.assertEqual(['Updating profile...'], get_flashed_messages())

        self.assertEqual(['fake:profile:user'], Fake.fetched)

        actor['updated'] = '2022-01-02T03:04:05+00:00'
        self.assert_object('fake:profile:user', source_protocol='fake', our_as1=actor,
                           users=[user.key], copies=user.obj.copies, deleted=False)

        update = {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'fake:profile:user#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'fake:user',
            'object': actor,
        }
        self.assertEqual([('other:bob:target', update)], OtherFake.sent)

    @patch.object(Fake, 'fetch', side_effect=ConnectionError('foo'))
    def test_update_profile_load_fails(self, _):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['other'])

        got = self.client.post('/fa/fake:user/update-profile')
        self.assert_equals(302, got.status_code)
        self.assert_equals('/fa/fake:handle:user', got.headers['Location'])
        self.assertEqual(['Couldn&#39;t update profile: foo'], get_flashed_messages())

    @patch.object(Fake, 'fetch', side_effect=ConnectionError('<script>alert(1)'))
    def test_update_profile_load_fails_escapes_html(self, _):
        self.make_user('fake:"><b>x', cls=Fake, enabled_protocols=['other'])

        got = self.client.post('/fa/fake:%22%3E%3Cb%3Ex/update-profile')
        self.assert_equals(302, got.status_code)
        self.assertEqual(['Couldn&#39;t update profile: &lt;script&gt;alert(1)'],
                         get_flashed_messages())

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_update_profile_receive_task(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        user = self.make_user('fake:user', cls=Fake, enabled_protocols=['other'])

        profile = {
            'objectType': 'person',
            'id': 'fake:user',
            'displayName': 'Ms User',
        }
        Fake.fetchable = {'fake:profile:user': profile}

        # use handle in URL to check that we use key id as authed_as below
        got = self.client.post('/fa/fake:handle:user/update-profile')
        self.assert_equals(302, got.status_code)
        self.assert_equals('/fa/fake:handle:user', got.headers['Location'])

        self.assert_equals(['fake:profile:user'], Fake.fetched)
        id = 'fake:profile:user#bridgy-fed-update-2022-01-02T03:04:05+00:00'
        self.assert_task(
            mock_create_task, 'receive', source_protocol='fake', id=id,
            authed_as='fake:user', our_as1={
                'objectType': 'activity',
                'verb': 'update',
                'id': id,
                'actor': 'fake:user',
                'object': {**profile, 'updated': '2022-01-02T03:04:05+00:00'},
            })

    @patch.object(util.session, 'get', return_value=ACTOR_HTML_RESP)
    def test_update_profile_web(self, mock_get):
        self.user.obj.copies = [
            Target(protocol='fake', uri='fake:profile:web:user.com'),
            Target(protocol='other', uri='other:profile:web:user.com'),
        ]
        self.user.enabled_protocols = ['other']
        self.user.obj.put()
        Follower.get_or_create(
            from_=self.make_user('fake:user', cls=Fake, enabled_protocols=['other']),
            to=self.user)

        got = self.client.post('/web/user.com/update-profile')
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/user.com', got.headers['Location'])

        user = self.user.key.get()
        self.assertIsNone(user.status)

        actor_as1 = {
            **ACTOR_AS1_UNWRAPPED_URLS,
            'id': 'https://user.com/',
            'updated': '2022-01-02T03:04:05+00:00',
        }
        self.assertEqual(actor_as1, user.obj.as1)
        self.assertEqual([('fake:shared:target', {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'https://user.com/#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'user.com',
            'object': actor_as1,
        })], Fake.sent)

        self.assertEqual({'user.com': 'user.com'}, OtherFake.usernames)

    @patch.object(util.session, 'get', return_value=requests_response(
        ACTOR_HTML, url='https://www.user.com/'))
    def test_update_profile_web_www(self, mock_get):
        self.user.obj.copies = [
            Target(protocol='fake', uri='fake:profile:web:user.com'),
        ]
        self.user.obj.put()
        Follower.get_or_create(
            from_=self.make_user('fake:user', cls=Fake, enabled_protocols=['other']),
            to=self.user)

        got = self.client.post('/web/user.com/update-profile')
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/user.com', got.headers['Location'])

        actor_as1 = {
            **ACTOR_AS1_UNWRAPPED_URLS,
            'id': 'https://user.com/',
            'updated': '2022-01-02T03:04:05+00:00',
            'urls': [
                {'value': 'https://user.com/', 'displayName': 'Ms. ☕ Baz'},
                {'value': 'https://www.user.com/'},
            ],
        }
        self.assertEqual([('fake:shared:target', {
            'objectType': 'activity',
            'verb': 'update',
            'id': 'https://user.com/#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'user.com',
            'object': actor_as1,
        })], Fake.sent)

    @patch.object(util.session, 'get', return_value=requests_response(
        ACTOR_HTML.replace('Ms. ☕ Baz', 'Ms. ☕ Baz #nobridge'),
        url='https://user.com/'))
    def test_update_profile_web_delete(self, mock_get):
        self.user.obj.copies = [Target(protocol='fake',
                                       uri='fake:profile:web:user.com')]
        self.user.obj.put()
        Follower.get_or_create(
            from_=self.make_user('fake:user', cls=Fake, enabled_protocols=['other']),
            to=self.user)

        got = self.client.post('/web/user.com/update-profile')
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/user.com', got.headers['Location'])

        user = self.user.key.get()
        self.assertEqual('nobridge', user.status)
        self.assertEqual([('fake:shared:target', {
            'objectType': 'activity',
            'verb': 'delete',
            'id': 'https://user.com/#bridgy-fed-delete-user-all-2022-01-02T03:04:05+00:00',
            'actor': 'user.com',
            'object': 'user.com',
        })], Fake.sent)

    def test_followers(self):
        Follower.get_or_create(
            to=self.user,
            from_=self.make_user('http://un/used', cls=ActivityPub, obj_as1={
                **ACTOR,
                'id': 'http://un/used',
                'url': 'http://stored/users/follow',
            }))
        Follower.get_or_create(
            to=self.user,
            from_=self.make_user('http://masto/user', cls=ActivityPub,
                                 obj_as1=ACTOR_WITH_PREFERRED_USERNAME))

        from models import PROTOCOLS
        got = self.client.get('/web/user.com/followers')
        self.assert_equals(200, got.status_code)

        body = got.get_data(as_text=True)
        self.assertIn('@follow@stored', body)
        self.assertIn('@me@masto', body)

    def test_home_fake(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.get('/fake/fake:foo/home')
        self.assert_equals(200, got.status_code)

    def test_home_objects(self):
        self.add_objects()
        got = self.client.get('/web/user.com/home')
        self.assert_equals(200, got.status_code)

    def test_notifications_fake(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.get('/fake/fake:foo/notifications')
        self.assert_equals(200, got.status_code)

    def test_notifications_objects(self):
        self.add_objects()
        got = self.client.get('/web/user.com/notifications')
        self.assert_equals(200, got.status_code)

    def test_notifications_rss(self):
        self.add_objects()
        got = self.client.get('/web/user.com/notifications?format=rss')
        self.assert_equals(200, got.status_code)
        self.assert_equals(rss.CONTENT_TYPE, got.headers['Content-Type'])
        self.assert_equals(self.EXPECTED_SNIPPETS,
                           contents(rss.to_activities(got.text)))

    def test_notifications_atom(self):
        self.add_objects()
        got = self.client.get('/web/user.com/notifications?format=atom')
        self.assert_equals(200, got.status_code)
        self.assert_equals(atom.CONTENT_TYPE, got.headers['Content-Type'])
        self.assert_equals(self.EXPECTED_SNIPPETS,
                           contents(atom.atom_to_activities(got.text)))

    def test_notifications_html(self):
        self.add_objects()
        got = self.client.get('/web/user.com/notifications?format=html')
        self.assert_equals(200, got.status_code)
        self.assert_equals(self.EXPECTED_SNIPPETS,
                           contents(microformats2.html_to_activities(got.text)))

    def test_followers_fake(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.get('/fake/fake:foo/followers')
        self.assert_equals(200, got.status_code)

    def test_followers_activitypub(self):
        user = self.make_user('https://inst/user', cls=ActivityPub,
                              enabled_protocols=['fake'],
                              obj_as1=ACTOR_WITH_PREFERRED_USERNAME)

        got = self.client.get('/ap/@me@inst/followers')
        self.assert_equals(200, got.status_code)
        self.assert_equals('text/html', got.headers['Content-Type'].split(';')[0])

    def test_followers_empty(self):
        got = self.client.get('/web/user.com/followers')
        self.assert_equals(200, got.status_code)
        self.assertNotIn('class="follower', got.get_data(as_text=True))

    def test_followers_user_not_found(self):
        got = self.client.get('/web/nope.com/followers')
        self.assert_equals(404, got.status_code)

    def test_followers_user_not_in_datastore(self):
        # https://github.com/snarfed/bridgy-fed/issues/1966#issuecomment-2985666899
        Follower.get_or_create(from_=Fake(id='fake:alice'), to=self.user)
        got = self.client.get('/web/user.com/followers')
        self.assert_equals(200, got.status_code)

    def test_followers_revises_count_for_followers_not_bridged_to_users_protocol(self):
        # https://github.com/snarfed/bridgy-fed/issues/1966#issuecomment-2985666899
        Follower.get_or_create(
            from_=self.make_user('fake:alice', cls=Fake, obj_as1=ACTOR_AS2),
            to=self.user)
        Follower.get_or_create(
            from_=self.make_user('efake:bob', cls=ExplicitFake, obj_as1=ACTOR_AS2),
            to=self.user)

        got = self.client.get('/web/user.com/followers')
        self.assert_equals(200, got.status_code)

        body = got.get_data(as_text=True)
        self.assertIn('>1 follower<', body, body)
        self.assertIn('fake:alice', body, body)
        self.assertNotIn('efake:bob', body, body)

    def test_following(self):
        Follower.get_or_create(
            from_=self.user,
            to=self.make_user('http://un/used', cls=ActivityPub, obj_as1={
                **ACTOR,
                'id': 'http://un/used',
                'url': 'http://stored/users/follow',
            }))
        Follower.get_or_create(
            from_=self.user,
            to=self.make_user('http://masto/user', cls=ActivityPub,
                              obj_as1=ACTOR_WITH_PREFERRED_USERNAME))

        got = self.client.get('/web/user.com/following')
        self.assert_equals(200, got.status_code)

        body = got.get_data(as_text=True)
        self.assertIn('@follow@stored', body)
        self.assertIn('@me@masto', body)

    def test_following_session_bypasses_cache(self):
        self.make_user('https://inst/user', cls=ActivityPub,
                       enabled_protocols=['fake'],
                       obj_as1=ACTOR_WITH_PREFERRED_USERNAME)

        # ActivityPub user pages go through activitypub.follower_collection
        paths = ('/web/user.com/following', '/ap/@me@inst/following')

        self.make_logged_in_mastodon_user()
        for path in paths:
            with self.subTest(path=path):
                got = self.client.get(path)
                self.assertEqual(200, got.status_code)
                self.assertIn('id="logins"', got.get_data(as_text=True))

        with self.client.session_transaction() as sess:
            sess.clear()

        for path in paths:
            with self.subTest(path=path):
                got = self.client.get(path)
                self.assertEqual(200, got.status_code)
                self.assertNotIn('id="logins"', got.get_data(as_text=True))
                self.assertEqual('Cookie', got.headers['Vary'])

    def test_following_empty(self):
        got = self.client.get('/web/user.com/following')
        self.assert_equals(200, got.status_code)
        self.assertNotIn('class="follower', got.get_data(as_text=True))

    def test_following_fake(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.get('/fake/fake:foo/following')
        self.assert_equals(200, got.status_code)

    def test_following_user_not_found(self):
        got = self.client.get('/web/nope.com/following')
        self.assert_equals(404, got.status_code)

    @skip('paging disabled on followers/following')
    def test_following_before_empty(self):
        got = self.client.get(f'/web/user.com/following?before={util.now().isoformat()}')
        self.assert_equals(200, got.status_code)

    @skip('paging disabled on followers/following')
    def test_following_after_empty(self):
        got = self.client.get(f'/web/user.com/following?after={util.now().isoformat()}')
        self.assert_equals(200, got.status_code)

    def test_followers_before_400(self):
        got = self.client.get(f'/web/user.com/followers?before={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_followers_after_400(self):
        got = self.client.get(f'/web/user.com/followers?after={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_following_before_400(self):
        got = self.client.get(f'/web/user.com/following?before={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_following_after_400(self):
        got = self.client.get(f'/web/user.com/following?after={util.now().isoformat()}')
        self.assert_equals(400, got.status_code)

    def test_followers_no_paging_links(self):
        got = self.client.get('/web/user.com/followers')
        self.assert_equals(200, got.status_code)
        body = got.get_data(as_text=True)
        self.assertNotIn('Older', body)
        self.assertNotIn('Newer', body)
        self.assertIn('...and more', body)

    def test_following_no_paging_links(self):
        got = self.client.get('/web/user.com/following')
        self.assert_equals(200, got.status_code)
        body = got.get_data(as_text=True)
        self.assertNotIn('Older', body)
        self.assertNotIn('Newer', body)
        self.assertIn('...and more', body)

    def test_feed_user_not_found(self):
        got = self.client.get('/web/nope.com/feed')
        self.assert_equals(404, got.status_code)

    def test_feed_fake(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.get('/fake/fake:foo/feed')
        self.assert_equals(200, got.status_code)

    def test_feed_html_empty(self):
        got = self.client.get('/web/user.com/feed')
        self.assert_equals(200, got.status_code)
        self.assert_equals([], microformats2.html_to_activities(got.text))

    def test_feed_html(self):
        self.add_objects()

        # repost with object (original post) in separate Object
        repost = {
            'objectType': 'activity',
            'verb': 'share',
            'object': 'fake:orig',
        }
        orig = {
            'objectType': 'note',
            'content': 'biff',
        }
        self.store_object(id='fake:repost', feed=[self.user.key], our_as1=repost)
        self.store_object(id='fake:orig', our_as1=orig)

        got = self.client.get('/web/user.com/feed')
        self.assert_equals(200, got.status_code)
        self.assert_equals(['biff'] + self.EXPECTED,
                           contents(microformats2.html_to_activities(got.text)))

        # NOTE's and MENTION's authors; check for two instances
        bob = '<a class="p-name u-url" href="https://plus.google.com/bob">Bob</a>'
        assert got.text.index(bob) != got.text.rindex(bob)

    def test_feed_atom_empty(self):
        got = self.client.get('/web/user.com/feed?format=atom')
        self.assert_equals(200, got.status_code)
        self.assert_equals(atom.CONTENT_TYPE, got.headers['Content-Type'])
        self.assert_equals([], atom.atom_to_activities(got.text))

    def test_feed_atom_empty_g_user_without_obj(self):
        self.user.obj_key = None
        self.user.put()
        self.test_feed_atom_empty()

    def test_feed_atom(self):
        self.add_objects()
        got = self.client.get('/web/user.com/feed?format=atom')
        self.assert_equals(200, got.status_code)
        self.assert_equals(atom.CONTENT_TYPE, got.headers['Content-Type'])
        self.assert_equals(self.EXPECTED, contents(atom.atom_to_activities(got.text)))

        # NOTE's and MENTION's authors; check for two instances
        bob = '<uri>https://plus.google.com/bob</uri>'
        assert got.text.index(bob) != got.text.rindex(bob)
        # COMMENT's author
        self.assertIn('Dr. Eve', got.text)

    def test_feed_atom_quote_post(self):
        self.store_object(id='fake:post', feed=[self.user.key], our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'content': 'quoting',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:quoted',
                'author': 'fake:bob',
            }],
        })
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
            'url': 'http://bob.example/',
        })

        got = self.client.get('/web/user.com/feed?format=atom')
        self.assert_equals(200, got.status_code)
        self.assert_multiline_in("""\
quoting
<blockquote>
<article class="u-quotation-of h-cite">
<data class="p-uid" value="fake:quoted"></data>
<span class="p-author h-card">
<data class="p-uid" value="fake:profile:bob"></data>
<a class="p-name u-url" href="http://bob.example/">Bob</a>
</span>
<div class="e-content p-name">
original
</div>
</article>
</blockquote>
""", got.text, ignore_blanks=True)

    def test_feed_rss_empty(self):
        got = self.client.get('/web/user.com/feed?format=rss')
        self.assert_equals(200, got.status_code)
        self.assert_equals(rss.CONTENT_TYPE, got.headers['Content-Type'])
        self.assert_equals([], rss.to_activities(got.text))

    def test_feed_rss(self):
        self.add_objects()
        got = self.client.get('/web/user.com/feed?format=rss')
        self.assert_equals(200, got.status_code)
        self.assert_equals(rss.CONTENT_TYPE, got.headers['Content-Type'])
        self.assert_equals(self.EXPECTED, contents(rss.to_activities(got.text)))

        # NOTE's and MENTION's authors; check for two instances
        bob = '<author>_@_._ (Bob)</author>'
        self.assertIn(bob, got.text)
        self.assertNotEqual(got.text.index(bob), got.text.rindex(bob), got.text)
        # COMMENT's author
        self.assertIn('<author>_@_._ (Dr. Eve)</author>', got.text, got.text)

    def test_canonicalize_domain(self):
        for base_url in 'https://ap.brid.gy/', 'https://other.example/':
            with self.subTest(base_url=base_url):
                got = self.client.get('/', base_url=base_url)
                self.assert_equals(301, got.status_code)
                self.assert_equals('https://fed.brid.gy/', got.headers['Location'])

    def test_find_user_page_web_domain(self):
        got = self.client.post('/user-page', data={'id': 'user.com'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/user.com', got.headers['Location'])

    def test_find_user_page_fake_id(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.post('/user-page', data={'id': 'fake:foo'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/fa/fake:handle:foo', got.headers['Location'])

    def test_find_user_page_fake_handle(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.post('/user-page', data={'id': 'fake:handle:foo'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/fa/fake:handle:foo', got.headers['Location'])

    def test_find_user_page_bluesky_handle(self):
        self.store_object(id='did:plc:alice', raw={
            **DID_DOC,
            'alsoKnownAs': ['at://alice.bsky.social'],
        })
        self.make_user('did:plc:alice', cls=ATProto,
                       enabled_protocols=['activitypub'])

        for id in ('alice.bsky.social', '@alice.bsky.social',
                   ' @alice.bsky.social\n'):
            with self.subTest(id=id):
                got = self.client.post('/user-page', data={'id': id})
                self.assert_equals(302, got.status_code)
                self.assert_equals('/bsky/alice.bsky.social', got.headers['Location'])

    def test_find_user_page_activitypub_handle(self):
        self.make_user('https://inst/alice', cls=ActivityPub,
                       enabled_protocols=['fake'], obj_as2={
                           **ACTOR,
                           'id': 'https://inst/alice',
                           'preferredUsername': 'alice',
                       })

        for id in '@alice@inst', ' @alice@inst ':
            with self.subTest(id=id):
                got = self.client.post('/user-page', data={'id': id})
                self.assert_equals(302, got.status_code)
                self.assert_equals('/ap/@alice@inst', got.headers['Location'])

    def test_find_user_page_unknown_protocol(self):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['other'])
        got = self.client.post('/user-page', data={'id': 'un:kn:own'})
        self.assert_equals(404, got.status_code)
        self.assertEqual(["Couldn&#39;t determine network for un:kn:own."],
                         get_flashed_messages())

    def test_find_user_page_fake_not_found(self):
        got = self.client.post('/user-page', data={'id': 'fake:foo'})
        self.assert_equals(404, got.status_code)
        self.assertEqual(["User fake:foo on fake-phrase isn&#39;t signed up."],
                         get_flashed_messages())

    def test_find_user_page_other_not_enabled(self):
        self.make_user('other:foo', cls=OtherFake)
        got = self.client.post('/user-page', data={'id': 'other:foo'})
        self.assert_equals(404, got.status_code)
        self.assertEqual(["User other:foo on other-phrase isn&#39;t signed up."],
                         get_flashed_messages())

    def test_find_user_page_xss_unknown_protocol(self):
        """Test that HTML in id parameter is escaped for unknown protocol."""
        got = self.client.post('/user-page', data={'id': '<script>alert("xss")</script>'})
        self.assert_equals(404, got.status_code)
        self.assertEqual(['Couldn&#39;t determine network for &lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;.'],
                         get_flashed_messages())

    def test_find_user_page_xss_user_not_found(self):
        """Test that HTML in id parameter is escaped for user not found."""
        got = self.client.post('/user-page', data={'id': 'fake:<script>alert("xss")</script>'})
        self.assert_equals(404, got.status_code)
        self.assertEqual(['User fake:&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt; on fake-phrase isn&#39;t signed up.'],
                         get_flashed_messages())

    def test_find_user_page_invalid_nostr_bech32(self):
        """Test that invalid nostr bech32 ids don't crash."""
        got = self.client.post('/user-page', data={'id': 'npubinvalid'})
        self.assert_equals(404, got.status_code)
        self.assertEqual(["User npubinvalid on Nostr isn&#39;t signed up."],
                         get_flashed_messages())

    def test_no_cache_logged_in(self):
        resp = self.client.get('/docs')
        self.assertEqual('public, max-age=3600', resp.headers['Cache-Control'])
        self.assertEqual('Cookie', resp.headers['Vary'])

        self.make_logged_in_bluesky_user()
        resp = self.client.get('/docs')
        self.assertEqual('no-store', resp.headers['Cache-Control'])

    def test_logout(self):
        self.make_logged_in_bluesky_user()

        resp = self.client.post('/logout')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/', resp.headers['Location'])
        self.assertNotIn(LOGINS_SESSION_KEY, session)

        cookie = self.client.get_cookie('__Host-session')
        self.assertTrue(cookie.secure)
        self.assertEqual('/', cookie.path)
        self.assertTrue(cookie.origin_only)

    def test_settings_no_logins(self):
        resp = self.client.get('/settings')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/login', resp.headers['Location'])

    def test_settings(self):
        self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])
        self.make_logged_in_bluesky_user(enabled_protocols=['activitypub'])

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)

        body = resp.get_data(as_text=True)

        self.assert_multiline_in('<a href="/ap/@a@b.c">Bridging: </a>', body)
        self.assert_multiline_in('<a class="h-card u-author mention" rel="me" href="https://bsky.app/profile/ab.c" title="ab.c"><img src="https://some.pds/xrpc/com.atproto.sync.getBlob?did=did:plc:abc&amp;cid=bafyk123" class="profile"> ab.c</a>', body)

        self.assertIn('action="/settings/migrate-to-activitypub"', body)
        self.assertIn('action="/settings/migrate-to-atproto"', body)
        self.assertIn('<label><input type="checkbox" required /> I understand that migrating out is irreversible</label>', body)
        self.assertIn('data-copy="@ab.c@bsky.brid.gy"', body)
        self.assertIn('data-confirm="Are you sure you want to disable bridging?', body)
        self.assertIn('<summary class="panel-heading">Domain blocklists</summary>', body)

    def test_settings_patreon(self):
        self.make_logged_in_mastodon_user()
        self.make_logged_in_patreon_user()

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)

        self.assertIn('title="Patreon: Alice Patron"', body)
        self.assertIn('href="https://www.patreon.com/c/ANewSocial/membership"', body)
        self.assertIn('src="http://patreon/pic"', body)
        self.assertIn('Not a member', body)

    def test_settings_patreon_active_patron(self):
        self.make_logged_in_mastodon_user()
        self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 500,
        })

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('Paid member', body)
        self.assertIn('class="profile-row paid-member"', body)

    def test_settings_patreon_free_member(self):
        self.make_logged_in_mastodon_user()
        self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 0,
        })

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('Free member', body)
        self.assertIn('class="profile-row free-member"', body)

    def test_settings_patreon_declined_patron(self):
        self.make_logged_in_mastodon_user()
        self.make_logged_in_patreon_user(member={
            'patron_status': 'declined_patron',
            'currently_entitled_amount_cents': 500,
        })

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)
        self.assertIn('Former member', resp.get_data(as_text=True))

    def test_settings_only_patreon(self):
        self.make_logged_in_patreon_user()

        resp = self.client.get('/settings')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/login', resp.headers['Location'])

    def test_settings_private_status(self):
        # the enable switch should be enabled even if the user is status=private
        user, _ = self.make_logged_in_mastodon_user()
        user.obj.our_as1['to'] = [{'alias': '@private'}]
        user.obj.put()

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)

        body = resp.get_data(as_text=True)
        self.assert_multiline_in('Not bridging', body)
        self.assert_multiline_in('because your account is set as private', body)
        self.assert_multiline_in(
            f'<input id="{user.key.urlsafe().decode()}-switch" type="checkbox" class="bridging-switch" >', body)

    def test_templates_have_no_inline_js(self):
        # inline event handlers, inline <script>s, and javascript: URLs would all
        # need 'unsafe-inline' in our Content-Security-Policy
        for name in app.jinja_env.list_templates(extensions=['html']):
            source, _, _ = app.jinja_env.loader.get_source(app.jinja_env, name)
            with self.subTest(name):
                self.assertNotRegex(
                    source, r'(?i)\son[a-z]+=|<script(?![^>]*\ssrc=)[^>]*>|javascript:')

    @patch.object(util.session, 'get')
    def test_settings_on_login_create_new_user(self, mock_get):
        actor_as2 = {**ACTOR_AS2, 'id': 'http://b.c/a'}
        mock_get.return_value = self.as2_resp(actor_as2)

        _, auth = self.make_logged_in_mastodon_user()

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)

        user = ActivityPub.get_by_id('http://b.c/a', allow_opt_out=True)
        self.assertEqual(actor_as2, user.obj.as2)

        body = resp.get_data(as_text=True)
        self.assert_multiline_in('Not bridging', body)
        self.assert_multiline_in("because your account doesn't have a profile picture", body)

    def test_settings_on_patreon_login_sets_is_donor(self):
        mastodon_user, _ = self.make_logged_in_mastodon_user(
            donor_key=ndb.Key('PatreonAuth', '999'))
        bluesky_user, _ = self.make_logged_in_bluesky_user()
        patreon = self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 500,
        })

        resp = self.client.get(f'/settings?auth_entity={patreon.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)

        for user in mastodon_user, bluesky_user:
            user = user.key.get()
            self.assertTrue(user.is_donor)
            self.assertEqual(patreon, user.donor_key)

        self.assertEqual([
            'Logged into Patreon as Alice Patron.',
            'Linked ab.c, @a@b.c to Patreon.',
        ], get_flashed_messages())

    def test_settings_on_patreon_login_free_member_not_donor(self):
        mastodon_user, _ = self.make_logged_in_mastodon_user(is_donor=True)
        patreon = self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 0,
        })

        resp = self.client.get(f'/settings?auth_entity={patreon.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)

        self.assertFalse(mastodon_user.key.get().is_donor)

    def test_settings_on_patreon_login_below_min_amount_not_donor(self):
        mastodon_user, _ = self.make_logged_in_mastodon_user(is_donor=True)
        patreon = self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 399,
        })

        resp = self.client.get(f'/settings?auth_entity={patreon.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)

        self.assertFalse(mastodon_user.key.get().is_donor)

    @patch.object(util.session, 'get')
    def test_settings_on_user_login_with_patreon_sets_is_donor(self, mock_get):
        mock_get.return_value = self.as2_resp({**ACTOR_AS2, 'id': 'http://b.c/a'})

        bluesky_user, _ = self.make_logged_in_bluesky_user()
        self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 500,
        })
        mastodon_user, auth = self.make_logged_in_mastodon_user()

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)

        mastodon_user = mastodon_user.key.get()
        self.assertTrue(mastodon_user.is_donor)
        self.assertEqual(ndb.Key('PatreonAuth', '123'), mastodon_user.donor_key)

        bluesky_user = bluesky_user.key.get()
        self.assertIsNone(bluesky_user.is_donor)
        self.assertIsNone(bluesky_user.donor_key)

        self.assertEqual([
            'Logged into Mastodon as @a@b.c.',
            'Linked @user.com@b.c to Patreon.',
        ], get_flashed_messages())

    @patch.object(util.session, 'get')
    def test_settings_on_user_login_linked_to_other_patreon(self, mock_get):
        mock_get.return_value = self.as2_resp({**ACTOR_AS2, 'id': 'http://b.c/a'})

        self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 500,
        })
        other = ndb.Key('PatreonAuth', '999')
        mastodon_user, auth = self.make_logged_in_mastodon_user(
            donor_key=other, is_donor=False)

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)

        mastodon_user = mastodon_user.key.get()
        self.assertFalse(mastodon_user.is_donor)
        self.assertEqual(other, mastodon_user.donor_key)

        self.assertEqual(['Logged into Mastodon as @a@b.c.'], get_flashed_messages())

    def test_settings_no_login_doesnt_set_is_donor(self):
        mastodon_user, _ = self.make_logged_in_mastodon_user()
        self.make_logged_in_patreon_user(member={
            'patron_status': 'active_patron',
            'currently_entitled_amount_cents': 500,
        })

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)
        self.assertIsNone(mastodon_user.key.get().is_donor)
        self.assertEqual([], get_flashed_messages())

    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            **DID_DOC,
            'alsoKnownAs': ['at://ab.c'],
        }),
        requests_response({
            'uri': 'at://did:plc:abc/app.bsky.actor.profile/self',
            'cid': 'bafyreigd',
            'value': ACTOR_PROFILE_BSKY,
        }),
    ])
    def test_settings_on_login_reload_profile(self, mock_get):
        user, auth = self.make_logged_in_bluesky_user()

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)

        user = user.key.get()
        self.assertEqual({
            **ACTOR_PROFILE_BSKY,
            'cid': 'bafyreigd',
        }, user.obj.bsky)

    @patch.object(util.session, 'get', return_value=requests_response(
        '{"error":"Public key not found"}', status=403))
    def test_settings_on_login_blocked(self, _):
        user, auth = self.make_logged_in_mastodon_user()

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(["Couldn&#39;t load @a@b.c from Mastodon; you or your server may be blocking Bridgy Fed."],
                         get_flashed_messages())
        self.assert_multiline_in('@a@b.c', resp.get_data(as_text=True))

    @patch.object(util.session, 'get', return_value=requests_response(status=401))
    def test_settings_on_login_create_new_user_blocked(self, _):
        auth = MastodonAuth(id='@a@b.c', access_token_str='',
                            user_json='{"uri":"http://b.c/a"}').put()
        with self.client.session_transaction() as sess:
            sess[LOGINS_SESSION_KEY] = [('MastodonAuth', '@a@b.c')]

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/login', resp.headers['Location'])
        self.assertEqual(["Couldn&#39;t load @a@b.c from Mastodon; you or your server may be blocking Bridgy Fed."],
                         get_flashed_messages())
        self.assertIsNone(ActivityPub.get_by_id('http://b.c/a', allow_opt_out=True))

    @patch.object(util.session, 'get', return_value=requests_response(status=500))
    def test_settings_on_login_fetch_fails(self, _):
        user, auth = self.make_logged_in_mastodon_user()

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(["Couldn&#39;t load @a@b.c from Mastodon."], get_flashed_messages())

    @patch.object(util.session, 'get', return_value=requests_response(
        '<html></html>', content_type='text/html'))
    def test_settings_on_login_not_actor(self, _):
        user, auth = self.make_logged_in_mastodon_user()

        resp = self.client.get(f'/settings?auth_entity={auth.urlsafe().decode()}')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(["Couldn&#39;t load @a@b.c from Mastodon."], get_flashed_messages())

    def test_settings_bad_auth_entity(self):
        self.make_logged_in_mastodon_user()

        resp = self.client.get(f'/settings?auth_entity=nope')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['Login failed, please try again'], get_flashed_messages())

    def test_settings_read_only(self):
        self.make_logged_in_mastodon_user(enabled_protocols=['fake'])
        appengine_info.READ_ONLY = True

        resp = self.client.get('/settings')
        self.assertEqual(503, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('planned maintenance', body)
        self.assertNotIn('action="/settings/disable"', body)

    def test_login(self):
        resp = self.client.get('/login')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assert_multiline_in("""\
<details name="login" class="row big">
<summary class="login-button shadow login-button-logotype" title="Atmosphere (Bluesky)">
<img src="/oauth_dropins_static/atmosphere_icon.svg" height="60" />
<span>Atmosphere (Bluesky)</span>
</summary>
<label for="login-atmosphere" class="fade-in-element login-label">Handle</label>
<input id="login-atmosphere" name="handle" type="text" class="fade-in-element login-input" placeholder="me.bsky.social" required>
""", body)
        self.assert_multiline_in("""\
<label for="login-indieauth" class="fade-in-element login-label">Web site</label>
<input id="login-indieauth" name="me" type="url" class="fade-in-element login-input" placeholder="example.com" required>
""", body)
        self.assert_multiline_in("""\
<label for="login-mastodon" class="fade-in-element login-label">Instance</label>
<input id="login-mastodon" name="instance" type="url" class="fade-in-element login-input" placeholder="mastodon.social" scheme="https" required>
""", body)
        self.assert_multiline_in("""\
<label for="login-pixelfed" class="fade-in-element login-label">Instance</label>
<input id="login-pixelfed" name="instance" type="url" class="fade-in-element login-input" placeholder="pixelfed.social" scheme="https" required>
""", body)

        self.assertLess(body.index('/oauth/indieauth/start'),
                        body.index('/oauth/mastodon/start'))
        self.assertIn('<form method="post" action="/oauth/patreon/start"', body)

    def test_login_read_only(self):
        appengine_info.READ_ONLY = True
        resp = self.client.get('/login')
        self.assertEqual(503, resp.status_code)
        self.assertNotIn('Cache-Control', resp.headers)
        body = resp.get_data(as_text=True)
        self.assertIn('planned maintenance', body)
        self.assertNotIn('/oauth/bluesky/start', body)

    def test_read_only_permission_denied(self):
        appengine_info.READ_ONLY = True

        with patch('pages.render_template', side_effect=PermissionDenied('no writes')):
            resp = self.client.get('/web/user.com', base_url='https://fed.brid.gy/')

        self.assertEqual(503, resp.status_code)
        self.assertIn('planned maintenance', resp.get_data(as_text=True))

    def test_settings_subscribed_csv_blocklists(self):
        self.make_logged_in_bluesky_user(enabled_protocols=['efake'])
        user, auth = self.make_logged_in_mastodon_user(
            enabled_protocols=['fake'], blocks=[
                Object(id='http://foo', is_csv=True).put(),
                Object(id='http://bar', is_csv=True).put(),
            ])

        resp = self.client.get('/settings')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assert_multiline_in('Currently subscribed to these domain blocklists:', body)
        self.assert_multiline_in('<a href="http://foo">foo</a>', body)
        self.assert_multiline_in('<a href="http://bar">bar</a>', body)
        self.assertIn('action="/settings/unblock"', body)
        self.assertIn('name="target" value="http://foo"', body)
        self.assertIn('name="target" value="http://bar"', body)

    @patch('pages.PROTOCOLS', new={
        'activitypub': ActivityPub,
        'efake': ExplicitFake,
        'web': Web,
    })
    def test_enable(self):
        bot = self.make_user(id='efake.brid.gy', cls=Web)
        user, _ = self.make_logged_in_mastodon_user()

        resp = self.client.post('/settings/enable', data={
            'key': user.key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(['Now bridging @a@b.c to efake-phrase.'],
                         get_flashed_messages())

        self.assertEqual(['efake'], user.key.get().enabled_protocols)
        self.assertEqual(['http://b.c/a'], ExplicitFake.created_for)

    def test_enable_not_logged_in(self):
        user, _ = self.make_logged_in_bluesky_user()

        resp = self.client.post('/settings/enable', data={
            'key': ExplicitFake(id='efake:user').key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/login', resp.headers['Location'])
        self.assertEqual([], user.key.get().enabled_protocols)
        self.assertEqual([], ExplicitFake.created_for)

    def test_enable_bad_key(self):
        self.make_logged_in_mastodon_user()

        resp = self.client.post('/settings/enable', data={'key': 'nope'})
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/login', resp.headers['Location'])
        self.assertEqual(['Login failed, please try again'], get_flashed_messages())

    def test_disable(self):
        user, auth = self.make_logged_in_bluesky_user(enabled_protocols=['efake'])

        resp = self.client.post('/settings/disable', data={
            'key': user.key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(['Disabled bridging ab.c to efake-phrase.'],
                         get_flashed_messages())
        self.assertEqual([], user.key.get().enabled_protocols)

    def test_disable_multiple_protocols(self):
        user, _ = self.make_logged_in_bluesky_user(enabled_protocols=['efake', 'other'])

        resp = self.client.post('/settings/disable', data={
            'key': user.key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(
            ['Disabled bridging ab.c to efake-phrase,other-phrase.'],
            get_flashed_messages())
        self.assertEqual([], user.key.get().enabled_protocols)

    def test_disable_not_logged_in(self):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['efake'])

        resp = self.client.post('/settings/disable', data={
            'key': ExplicitFake(id='efake:user').key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/login', resp.headers['Location'])
        self.assertEqual(['efake'], user.key.get().enabled_protocols)

    def test_set_username(self):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['other'])

        resp = self.client.post('/settings/set-username', data={
            'key': user.key.urlsafe().decode(),
            'protocol': 'other',
            'username': 'yoozer',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(['Setting username on other-phrase to yoozer...'],
                         get_flashed_messages())
        self.assertEqual('yoozer', OtherFake.usernames['http://b.c/a'])

    @patch.object(OtherFake, 'set_username',
                  side_effect=RuntimeError(Markup('<em>foo</em>')))
    def test_set_username_fails(self, _):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['other'])

        resp = self.client.post('/settings/set-username', data={
            'key': user.key.urlsafe().decode(),
            'protocol': 'other',
            'username': 'yoozer',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(
            ["Couldn't set username on other-phrase to yoozer: <em>foo</em>"],
            get_flashed_messages())
        self.assertEqual({}, OtherFake.usernames)

    @patch.object(OtherFake, 'set_username',
                  side_effect=ValueError("<img src=x> isn't valid"))
    def test_set_username_fails_escapes_html(self, _):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['other'])

        resp = self.client.post('/settings/set-username', data={
            'key': user.key.urlsafe().decode(),
            'protocol': 'other',
            'username': '<img src=x>',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual(
            ["Couldn't set username on other-phrase to &lt;img src=x&gt;: &lt;img src=x&gt; isn&#39;t valid"],
            get_flashed_messages())
        self.assertEqual({}, OtherFake.usernames)

    def test_block(self):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['fake'])

        Fake.fetchable = {'fake:profile:eve': {
            'objectType': 'person',
            'id': 'fake:profile:eve',
        }}

        resp = self.client.post('/settings/block', data={
            'key': user.key.urlsafe().decode(),
            'target': 'fake:eve',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(["""OK, you're now blocking <a class="h-card u-author mention" rel="me" href="web:fake:eve" title="fake:handle:eve">fake:handle:eve</a>."""], get_flashed_messages())

        self.assert_equals([('fake:eve:target', {
            'objectType': 'activity',
            'verb': 'block',
            'id': 'http://b.c/a#bridgy-fed-block-2022-01-02T03:04:05+00:00',
            'actor': 'http://b.c/a',
            'object': 'fake:eve',
        })], Fake.sent)

    @patch.object(util.session, 'get', return_value=requests_response(
            'domain\nfoo.com\nbar.org', headers={'Content-Type': 'text/csv'}))
    def test_block_csv_blocklist(self, mock_get):
        user, _ = self.make_logged_in_bluesky_user(enabled_protocols=['activitypub'])

        resp = self.client.post('/settings/block', data={
            'key': user.key.urlsafe().decode(),
            'target': 'http://li.st/a',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(["""OK, you're now blocking <a href="http://li.st/a">li.st/a</a>."""], get_flashed_messages())

        list = Object.get_by_id('http://li.st/a')
        self.assertEqual('domain\nfoo.com\nbar.org', list.csv)
        self.assertTrue(list.is_csv)
        self.assertEqual([list.key], user.key.get().blocks)

    def test_unblock(self):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['fake'])

        Fake.fetchable = {'fake:profile:eve': {
            'objectType': 'person',
            'id': 'fake:profile:eve',
        }}

        resp = self.client.post('/settings/unblock', data={
            'key': user.key.urlsafe().decode(),
            'target': 'fake:eve',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(["""OK, you're not blocking <a class="h-card u-author mention" rel="me" href="web:fake:eve" title="fake:handle:eve">fake:handle:eve</a>."""], get_flashed_messages())

        self.assert_equals([('fake:eve:target', {
            'objectType': 'activity',
            'verb': 'undo',
            'id': 'http://b.c/a#bridgy-fed-unblock-2022-01-02T03:04:05+00:00',
            'actor': 'http://b.c/a',
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': 'http://b.c/a',
                'object': 'fake:eve',
            },
        })], Fake.sent)

    def test_unblock_csv_blocklist(self):
        list = self.store_object(id='http://li.st/a', source_protocol='web',
                                 is_csv=True)
        user, _ = self.make_logged_in_bluesky_user(enabled_protocols=['activitypub'],
                                                   blocks=[list.key])

        resp = self.client.post('/settings/unblock', data={
            'key': user.key.urlsafe().decode(),
            'target': 'http://li.st/a',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(["""OK, you're not blocking <a href="http://li.st/a">li.st/a</a>."""], get_flashed_messages())

        self.assertEqual([], user.key.get().blocks)

    def test_block_unrecognized(self):
        self._test_block_or_unblock_unrecognized('/settings/block')

    def test_unblock_unrecognized(self):
        self._test_block_or_unblock_unrecognized('/settings/unblock')

    def _test_block_or_unblock_unrecognized(self, path):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['fake'])

        resp = self.client.post(path, data={
            'key': user.key.urlsafe().decode(),
            'target': 'foo bar',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual([
            "foo doesn&#39;t look like a user or list, or we couldn&#39;t fetch it",
            "bar doesn&#39;t look like a user or list, or we couldn&#39;t fetch it",
        ], get_flashed_messages())

    def test_block_atproto_unrecognized(self):
        self._test_block_or_unblock_atproto_unrecognized('/settings/block')

    def test_unblock_atproto_unrecognized(self):
        self._test_block_or_unblock_atproto_unrecognized('/settings/unblock')

    # after the target isn't recognized as an ATProto id, we try to fetch it
    # as a CSV blocklist URL
    @patch.object(util.session, 'get', return_value=requests_response(
        '<html></html>', headers={'Content-Type': 'text/html'}))
    def _test_block_or_unblock_atproto_unrecognized(self, path, mock_get):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])

        resp = self.client.post(path, data={
            'key': user.key.urlsafe().decode(),
            'target': 'https://bsky.app/xyz/456',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(
            ["https://bsky.app/xyz/456 doesn&#39;t look like a user or list on the Atmosphere (Bluesky), or we couldn&#39;t fetch it"],
            get_flashed_messages())

    def test_toggle_notifs(self):
        user, _ = self.make_logged_in_mastodon_user(send_notifs='none')

        # toggle on
        resp = self.client.post('/settings/toggle-notifs', data={
            'key': user.key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(['DM notifications enabled for @a@b.c.'],
                         get_flashed_messages())
        self.assertEqual('all', user.key.get().send_notifs)

        # toggle off
        resp = self.client.post('/settings/toggle-notifs', data={
            'key': user.key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(['DM notifications enabled for @a@b.c.',
                          'DM notifications disabled for @a@b.c.'],
                         get_flashed_messages())
        self.assertEqual('none', user.key.get().send_notifs)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(util.session, 'post', return_value=requests_response())
    @patch.object(util.session, 'get')
    def test_migrate_to_activitypub(self, mock_get, mock_post, mock_create_task):
        common.RUN_TASKS_INLINE = False
        user, _ = self.make_logged_in_bluesky_user(enabled_protocols=['activitypub'])
        mock_get.return_value = self.as2_resp({
            'type': 'Person',
            'id': 'http://in.st/carol',
            'alsoKnownAs': [user.id_as(ActivityPub)],
        })

        # an AP follower who should receive the Move
        dan = self.make_user(id='http://in.st/dan', cls=ActivityPub,
                             obj_as1={'inbox': 'http://in.st/dan/inbox'})
        Follower.get_or_create(to=user, from_=dan)

        resp = self.client.post('/settings/migrate-to-activitypub', data={
            'key': user.key.urlsafe().decode(),
            'handle': 'http://in.st/carol',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(
            ["""OK, we'll migrate your bridged account on the fediverse to <a class="h-card u-author mention" rel="me" href="http://in.st/carol" title="http://in.st/carol"><span style="unicode-bidi: isolate">http://in.st/carol</span></a>."""],
            get_flashed_messages())

        # migrate_out set movedTo on the bridged AP actor
        self.assertEqual('http://in.st/carol', user.obj.key.get().as1['movedTo'])

        self.assert_task(mock_create_task, 'migrate-out', protocol='activitypub',
                         user=user.key.urlsafe().decode())

    @patch.object(util.session, 'get')
    def test_migrate_to_activitypub_needs_alias(self, mock_get):
        user, _ = self.make_logged_in_bluesky_user(enabled_protocols=['activitypub'])
        # destination actor has no alsoKnownAs alias back to the bridged actor
        mock_get.return_value = self.as2_resp({
            'type': 'Person',
            'id': 'http://in.st/carol',
        })

        resp = self.client.post('/settings/migrate-to-activitypub', data={
            'key': user.key.urlsafe().decode(),
            'handle': 'http://in.st/carol',
        })
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('add an alias', body)
        self.assertIn('action="/settings/migrate-to-activitypub"', body)
        self.assertIn(user.handle_as(ActivityPub), body)

    @patch.object(util.session, 'get')
    def test_migrate_to_activitypub_needs_alias_escapes_handle(self, mock_get):
        user, _ = self.make_logged_in_bluesky_user(enabled_protocols=['activitypub'])
        mock_get.return_value = self.as2_resp({
            'type': 'Person',
            'id': 'http://in.st/carol',
            'preferredUsername': '<script>alert(1)</script>',
        })

        resp = self.client.post('/settings/migrate-to-activitypub', data={
            'key': user.key.urlsafe().decode(),
            'handle': 'http://in.st/carol',
        })
        self.assertEqual(200, resp.status_code)
        self.assertIn('In the account settings for <code>@&lt;script&gt;alert(1)&lt;/script&gt;@in.st</code>',
                      resp.get_data(as_text=True))

    @patch.object(util.session, 'get', return_value=requests_response(status=403))
    def test_migrate_to_activitypub_blocked(self, _):
        user, _ = self.make_logged_in_bluesky_user(enabled_protocols=['activitypub'])

        resp = self.client.post('/settings/migrate-to-activitypub', data={
            'key': user.key.urlsafe().decode(),
            'handle': 'http://in.st/carol',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(
            ["Couldn&#39;t load http://in.st/carol; you or your server may be blocking Bridgy Fed."],
            get_flashed_messages())
        self.assertNotIn('movedTo', user.obj.key.get().as1)

    @patch.object(util.session, 'get')
    def test_migrate_to_activitypub_not_bridged(self, mock_get):
        user, _ = self.make_logged_in_bluesky_user()
        mock_get.return_value = self.as2_resp({
            'type': 'Person',
            'id': 'http://in.st/carol',
            'alsoKnownAs': [user.id_as(ActivityPub)],
        })

        resp = self.client.post('/settings/migrate-to-activitypub', data={
            'key': user.key.urlsafe().decode(),
            'handle': 'http://in.st/carol',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(
            [f"{user.handle_or_id()} isn&#39;t currently bridged to the fediverse"],
            get_flashed_messages())
        self.assertNotIn('movedTo', user.obj.key.get().as1)

    def test_migrate_to_activitypub_not_logged_in(self):
        resp = self.client.post('/settings/migrate-to-activitypub', data={
            'key': ATProto(id='did:plc:nope').key.urlsafe().decode(),
            'handle': 'http://in.st/carol',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/login', resp.headers['Location'])

    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:new.pds.com',
        'availableUserDomains': ['.pds.com'],
    }))
    def test_migrate_to_atproto(self, _):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])
        resp = self.client.post('/settings/migrate-to-atproto', data={
            'key': user.key.urlsafe().decode(),
            'pds': 'https://new.pds.com',
        })
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('action="/settings/migrate-to-atproto/create-account"', body)
        self.assertIn('value="https://new.pds.com"', body)
        self.assertIn('name="handle_domain" value=".pds.com"', body)
        self.assertIn('<label><input type="checkbox" required /> I understand that migrating out is irreversible</label>', body)

    def test_migrate_to_atproto_main_pds(self):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])
        resp = self.client.post('/settings/migrate-to-atproto', data={
            'key': user.key.urlsafe().decode(),
            'pds': 'https://bsky.social',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertIn("we can't migrate to bsky.social", get_flashed_messages()[0])

    @patch.object(util.session, 'get',
                  return_value=requests_response(status=502, body='gateway down'))
    def test_migrate_to_atproto_pds_unreachable(self, _):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])
        resp = self.client.post('/settings/migrate-to-atproto', data={
            'key': user.key.urlsafe().decode(),
            'pds': 'https://new.pds.com',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertTrue(get_flashed_messages()[0].startswith('Couldn&#39;t connect'))

    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:new.pds.com',
        'availableUserDomains': ['.pds.com'],
        'phoneVerificationRequired': True,
    }))
    def test_migrate_to_atproto_phone_verification(self, _):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])
        resp = self.client.post('/settings/migrate-to-atproto', data={
            'key': user.key.urlsafe().decode(),
            'pds': 'https://new.pds.com',
        })
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('action="/settings/migrate-to-atproto/phone-verification"', body)
        self.assertIn('name="handle_domain" value=".pds.com"', body)

    @patch.object(util.session, 'post', return_value=requests_response({}))
    def test_migrate_to_atproto_phone_verification_post(self, _):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])
        resp = self.client.post(
            '/settings/migrate-to-atproto/phone-verification', data={
                'key': user.key.urlsafe().decode(),
                'pds': 'https://new.pds.com',
                'phone_number': '+1 234-567-8900',
                'handle_domain': '.pds.com',
            })
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('action="/settings/migrate-to-atproto/create-account"', body)
        self.assertIn('phone_verification_code', body)
        self.assertIn('name="handle_domain" value=".pds.com"', body)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    @patch.object(ATProto, 'migrate_out')
    @patch.object(ATProto, 'create_account_for_migrate_out')
    def test_migrate_to_atproto_create_account(self, mock_create, mock_migrate,
                                               mock_create_task):
        common.RUN_TASKS_INLINE = False
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])

        mock_create.return_value = {
            'did': 'did:plc:newalice',
            'handle': 'aly.ce',
            'accessJwt': 'access',
            'refreshJwt': 'refresh',
        }

        resp = self.client.post(
            '/settings/migrate-to-atproto/create-account', data={
                'key': user.key.urlsafe().decode(),
                'pds': 'https://new.pds.com',
                'email': 'alice@pds.com',
                'password': 'Hunter2',
                'handle': 'alyce',
                'handle_domain': '.pds.com',
                'invite_code': 'inv-1234',
            })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/settings', resp.headers['Location'])
        self.assertEqual(
            "OK, we've migrated your bridged Atmosphere (Bluesky) account to aly.ce on new.pds.com. To get notified if anything ever changes your account's identity (DID), try <a href='https://plckeeper.app/'>PLC Keeper</a> (currently iOS only).",
            get_flashed_messages()[0])

        mock_create.assert_called_once_with(
            user, pds='https://new.pds.com', email='alice@pds.com',
            password='Hunter2', handle='alyce.pds.com', invite_code='inv-1234',
            phone_verification_code=None)
        mock_migrate.assert_called_once_with(
            user, 'did:plc:newalice', to_pds='https://new.pds.com',
            access_token='access', refresh_token='refresh', handle='aly.ce')
        auth = BlueskyAuth.get_by_id('did:plc:newalice')
        self.assertEqual('https://new.pds.com', auth.pds_url)
        self.assertEqual(mock_create.return_value, auth.session)
        self.assert_task(mock_create_task, 'migrate-out', protocol='atproto',
                         user=user.key.urlsafe().decode(),
                         auth=auth.key.urlsafe().decode())

    @patch.object(ATProto, 'create_account_for_migrate_out',
                  side_effect=HTTPError(response=requests_response(
                      {'error': 'InvalidInviteCode', 'message': 'nopey'},
                      status=400)))
    def test_migrate_to_atproto_create_account_error(self, _):
        user, _ = self.make_logged_in_mastodon_user(enabled_protocols=['atproto'])
        resp = self.client.post(
            '/settings/migrate-to-atproto/create-account', data={
                'key': user.key.urlsafe().decode(),
                'pds': 'https://new.pds.com',
                'email': 'alice@pds.com',
                'password': 'Hunter2',
                'invite_code': 'bad',
            })
        self.assertEqual(200, resp.status_code)
        self.assertIn('Error from new.pds.com: nopey', resp.get_data(as_text=True))

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond(self, _):
        self.store_object(id='other:post', source_protocol='other', our_as1={'url': 'https://other/post'})
        token = common.make_jwt(user=self.user, scope='respond', obj_id='other:post')

        resp = self.client.get(
            f'/web/user.com/respond?obj_id=other:post&token={token}')
        self.assertEqual(200, resp.status_code)

        html = resp.get_data(as_text=True)
        self.assertIn('https://other/post', html)
        self.assertIn('user.com', html)
        self.assertIn(token, html)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_loads_author(self, _):
        Fake.fetchable = {'fake:profile:alice': {
            'objectType': 'person',
            'displayName': 'Alice',
            'url': 'https://alice.com/',
            'image': 'https://alice.com/pic.jpg',
        }}
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'content': 'hi there',
        })
        token = common.make_jwt(user=self.user, scope='respond', obj_id='fake:post')

        resp = self.client.get(
            f'/web/user.com/respond?obj_id=fake:post&token={token}')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['fake:profile:alice'], Fake.fetched)

        html = resp.get_data(as_text=True)
        self.assert_multiline_in("""\
<span class="logo post-logo" title="fake-phrase">
<img src="fake-logo">
</span>
""", html, ignore_blanks=True)
        self.assert_multiline_in("""\
<span class="p-author h-card">
<data class="p-uid" value="fake:profile:alice"></data>
<a class="p-name u-url" href="https://alice.com/">Alice</a>
<img class="u-photo" src="https://alice.com/pic.jpg" alt="" />
</span>
""", html, ignore_blanks=True)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_author_profile_object_has_no_data(self, _):
        self.store_object(id='fake:profile:alice', source_protocol='fake')
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'content': 'hi there',
        })
        token = common.make_jwt(user=self.user, scope='respond', obj_id='fake:post')

        resp = self.client.get(
            f'/web/user.com/respond?obj_id=fake:post&token={token}')
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_in("""\
<article class="h-entry">
<data class="p-uid" value="fake:post"></data>
<div class="e-content p-name">
hi there
</div>
</article>
""", resp.get_data(as_text=True), ignore_blanks=True)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_loads_author_from_different_protocol(self, _):
        Fake.fetchable = {'fake:profile:alice': {
            'objectType': 'person',
            'displayName': 'Alice',
            'url': 'https://alice.com/',
        }}
        self.store_object(id='other:post', source_protocol='other', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'content': 'hi there',
        })
        token = common.make_jwt(user=self.user, scope='respond', obj_id='other:post')

        resp = self.client.get(
            f'/web/user.com/respond?obj_id=other:post&token={token}')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['fake:profile:alice'], Fake.fetched)
        self.assert_multiline_in("""\
<span class="p-author h-card">
<data class="p-uid" value="fake:profile:alice"></data>
<a class="p-name u-url" href="https://alice.com/">Alice</a>
</span>
""", resp.get_data(as_text=True), ignore_blanks=True)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_loads_quoted_post(self, _):
        Fake.fetchable = {
            'fake:quoted': {
                'objectType': 'note',
                'author': 'fake:bob',
                'content': 'original post',
            },
            'fake:profile:bob': {
                'objectType': 'person',
                'displayName': 'Bob',
                'url': 'https://bob.com/',
            },
        }
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'content': 'hi there',
            'attachments': [{'objectType': 'note', 'id': 'fake:quoted'}],
        })
        token = common.make_jwt(user=self.user, scope='respond', obj_id='fake:post')

        resp = self.client.get(
            f'/web/user.com/respond?obj_id=fake:post&token={token}')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['fake:quoted', 'fake:profile:bob'], Fake.fetched)
        self.assert_multiline_in("""\
<article class="u-quotation-of h-cite">
<data class="p-uid" value="fake:quoted"></data>
<span class="p-author h-card">
<data class="p-uid" value="fake:profile:bob"></data>
<a class="p-name u-url" href="https://bob.com/">Bob</a>
</span>
""", resp.get_data(as_text=True), ignore_blanks=True)
        self.assert_multiline_in("""\
<div class="e-content p-name">
original post
</div>
</article>
""", resp.get_data(as_text=True), ignore_blanks=True)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_author_no_display_name_uses_handle(self, _):
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': {
                'objectType': 'person',
                'id': 'fake:profile:alice',
                'username': 'alice.com',
                'url': 'https://alice.com/',
            },
            'content': 'hi there',
        })
        token = common.make_jwt(user=self.user, scope='respond', obj_id='fake:post')

        resp = self.client.get(
            f'/web/user.com/respond?obj_id=fake:post&token={token}')
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_in("""\
<span class="p-author h-card">
<data class="p-uid" value="fake:profile:alice"></data>
<a class="p-name u-url" href="https://alice.com/">alice.com</a>
</span>
""", resp.get_data(as_text=True), ignore_blanks=True)

    def test_respond_missing_token(self):
        self.store_object(id='other:post')
        resp = self.client.get('/web/user.com/respond?obj_id=other:post')
        self.assertEqual(400, resp.status_code)

    def test_respond_wrong_user(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['other'])
        token = common.make_jwt(user=self.user, scope='respond')
        self.store_object(id='other:post')
        resp = self.client.get(
            f'/fake/fake:alice/respond?obj_id=other:post&token={token}')
        self.assertEqual(401, resp.status_code)

    def test_respond_invalid_token(self):
        self.store_object(id='other:post')

        resp = self.client.get(
            '/web/user.com/respond?obj_id=other:post&token=invalid')
        self.assertEqual(401, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_object_not_found(self, _):
        token = common.make_jwt(user=self.user, scope='respond', obj_id='other:nope')
        resp = self.client.get(
            f'/web/user.com/respond?obj_id=other:nope&token={token}')
        self.assertEqual(404, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_wrong_obj_id(self, _):
        token = common.make_jwt(user=self.user, scope='respond', obj_id='other:nope')
        resp = self.client.get(
            f'/web/user.com/respond?obj_id=other:post&token={token}')
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_user_not_found(self, _):
        self.store_object(id='fake:post')
        token = common.make_jwt(user=Fake(id='fake:user'), scope='respond')
        resp = self.client.get(
            f'/fake/fake:user/respond?obj_id=other:post&token={token}')
        self.assertEqual(404, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_respond_reply(self, mock_create_task, _):
        common.RUN_TASKS_INLINE = False

        self.store_object(id='fake:post', source_protocol='fake')

        resp = self.client.post('/web/user.com/respond/reply', data={
            'obj_id': 'fake:post',
            'content': 'test \r\n reply',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:post'),
        })
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['Sending reply...'], get_flashed_messages())

        id = f'ui:reply-user.com-fake:post-{util.now().isoformat()}'
        self.assert_task(mock_create_task, 'receive', source_protocol='ui',
                         authed_as='user.com', id=id,
                         users=[self.user.key.urlsafe().decode()], our_as1={
            'objectType': 'comment',
            'id': id,
            'inReplyTo': 'fake:post',
            'content': 'test \n reply',
            'author': 'user.com',
        })

    def test_respond_reply_missing_token(self):
        obj = self.store_object(id='fake:post')
        resp = self.client.post('/web/user.com/respond/reply', data={
            'obj_id': 'fake:post',
            'content': 'test reply',
        })
        self.assertEqual(400, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_reply_missing_content_flashes(self, _):
        obj = self.store_object(id='fake:post')
        token = common.make_jwt(user=self.user, scope='respond', obj_id='fake:post')
        resp = self.client.post('/web/user.com/respond/reply', data={
            'obj_id': 'fake:post',
            'content': '',
            'token': token,
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/web/user.com/respond?obj_id=fake:post&token={token}',
                         resp.headers['Location'])
        self.assertEqual(['Please enter a reply'], get_flashed_messages())

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_reply_wrong_user(self, _):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['other'])
        resp = self.client.post('/fake/fake:bob/respond/reply', data={
            'obj_id': 'fake:post',
            'content': 'test reply',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:post'),
        })
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_reply_wrong_obj_id(self, _):
        resp = self.client.post('/web/user.com/respond/reply', data={
            'obj_id': 'fake:post',
            'content': 'test reply',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:nope'),
        })
        self.assertEqual(403, resp.status_code)

    def test_respond_reply_invalid_token(self):
        resp = self.client.post('/web/user.com/respond/reply', data={
            'obj_id': 'fake:post',
            'content': 'test reply',
            'token': 'invalid-token',
        })
        self.assertEqual(401, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_reply_wrong_scope(self, _):
        resp = self.client.post('/web/user.com/respond/reply', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='other'),
        })
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_respond_like(self, mock_create_task, _):
        common.RUN_TASKS_INLINE = False

        self.store_object(id='fake:post', source_protocol='fake')

        resp = self.client.post('/web/user.com/respond/like', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:post'),
        })
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['Sending like...'], get_flashed_messages())

        id = f'ui:like-user.com-fake:post-{util.now().isoformat()}'
        self.assert_task(mock_create_task, 'receive', source_protocol='ui',
                         authed_as='user.com', id=id,
                         users=[self.user.key.urlsafe().decode()], our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'id': id,
            'object': 'fake:post',
            'actor': 'user.com',
        })

    def test_respond_like_missing_token(self):
        self.store_object(id='fake:post')
        resp = self.client.post('/web/user.com/respond/like', data={
            'obj_id': 'fake:post',
        })
        self.assertEqual(400, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_like_wrong_user(self, _):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['other'])
        resp = self.client.post('/fake/fake:bob/respond/like', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:post'),
        })
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_like_wrong_obj_id(self, _):
        resp = self.client.post('/web/user.com/respond/like', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:nope'),
        })
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_respond_repost(self, mock_create_task, _):
        common.RUN_TASKS_INLINE = False

        self.store_object(id='fake:post', source_protocol='fake')

        resp = self.client.post('/web/user.com/respond/repost', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:post'),
        })
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['Sending repost...'], get_flashed_messages())

        id = f'ui:repost-user.com-fake:post-{util.now().isoformat()}'
        self.assert_task(mock_create_task, 'receive', source_protocol='ui',
                         authed_as='user.com', id=id,
                         users=[self.user.key.urlsafe().decode()], our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'id': id,
            'object': 'fake:post',
            'actor': 'user.com',
        })

    def test_respond_repost_missing_token(self):
        self.store_object(id='fake:post')
        resp = self.client.post('/web/user.com/respond/repost', data={
            'obj_id': 'fake:post',
        })
        self.assertEqual(400, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_repost_wrong_user(self, _):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['other'])
        resp = self.client.post('/fake/fake:bob/respond/repost', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond', obj_id='fake:post'),
        })
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_repost_wrong_obj_id(self, _):
        resp = self.client.post('/web/user.com/respond/repost', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:nope'),
        })
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_respond_block(self, mock_create_task, _):
        common.RUN_TASKS_INLINE = False

        self.store_object(id='fake:post', source_protocol='fake', our_as1={'author': 'fake:alice'})

        resp = self.client.post('/web/user.com/respond/block', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:post'),
        })
        self.assertEqual(200, resp.status_code)
        self.assertEqual(['Blocking...'], get_flashed_messages())

        id = f'ui:block-user.com-fake:post-{util.now().isoformat()}'
        self.assert_task(mock_create_task, 'receive', source_protocol='ui',
                         authed_as='user.com', id=id,
                         users=[self.user.key.urlsafe().decode()], our_as1={
            'objectType': 'activity',
            'verb': 'block',
            'id': id,
            'object': 'fake:alice',
            'actor': 'user.com',
        })

    def test_respond_block_missing_token(self):
        self.store_object(id='fake:post')
        resp = self.client.post('/web/user.com/respond/block', data={
            'obj_id': 'fake:post',
        })
        self.assertEqual(400, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_block_wrong_user(self, _):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['other'])
        resp = self.client.post('/fake/fake:bob/respond/block', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond', obj_id='fake:post'),
        })
        self.assertEqual(403, resp.status_code)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_respond_block_wrong_obj_id(self, _):
        resp = self.client.post('/web/user.com/respond/block', data={
            'obj_id': 'fake:post',
            'token': common.make_jwt(user=self.user, scope='respond',
                                     obj_id='fake:nope'),
        })
        self.assertEqual(403, resp.status_code)

    def test_blog_redirect(self):
        resp = self.client.get('/internal/snarfed.org/post',
                               base_url='https://bsky.brid.gy/')
        self.assertEqual(301, resp.status_code)
        self.assertEqual('https://snarfed.org/post', resp.headers['Location'])
        self.assertEqual('Accept', resp.headers['Vary'])

    def test_blog_redirect_as2(self):
        self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky',
                       enabled_protocols=['activitypub'])
        id = 'https://bsky.brid.gy/internal/snarfed.org/post'
        self.store_object(id=id, source_protocol='web', our_as1={
            'objectType': 'note',
            'id': id,
            'url': id,
            'author': 'bsky.brid.gy',
            'content': 'Hello from my blog!',
        })

        for accept in as2.CONTENT_TYPE, as2.CONTENT_TYPE_LD_PROFILE:
            with self.subTest(accept=accept):
                resp = self.client.get('/internal/snarfed.org/post',
                                       base_url='https://bsky.brid.gy/',
                                       headers={'Accept': accept})
                self.assertEqual(200, resp.status_code)
                self.assertEqual(accept, resp.content_type)
                self.assertEqual('Accept', resp.headers['Vary'])
                self.assert_equals({
                    'type': 'Note',
                    'id': id,
                    'url': id,
                    'attributedTo': 'https://bsky.brid.gy/bsky.brid.gy',
                    'content': '<p>Hello from my blog!</p>',
                    'contentMap': {'en': '<p>Hello from my blog!</p>'},
                    'to': ['https://www.w3.org/ns/activitystreams#Public'],
                }, resp.json, ignore=['@context', 'interactionPolicy', 'replies'])

    @patch.object(util.session, 'get')
    def test_blog_redirect_as2_not_stored(self, mock_get):
        self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky',
                       enabled_protocols=['activitypub'])
        resp = self.client.get('/internal/snarfed.org/post',
                               base_url='https://bsky.brid.gy/',
                               headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, resp.status_code)
        mock_get.assert_not_called()
