"""Unit tests for redirect.py.
"""
import copy
from unittest.mock import patch

from granary import as2
from webutil.appengine_config import ndb_client
from webutil import util
from webutil.testutil import requests_response

# import first so that Fake is defined before URL routes are registered
from . import testutil

from atproto import ATProto
from flask_app import app
from granary.tests.test_bluesky import ACTOR_PROFILE_BSKY
from models import Object
import protocol
from web import Web

from .test_activitypub import ACTOR_BASE_FULL
from .test_atproto import DID_DOC
from .test_web import (
    ACTOR_AS2,
    ACTOR_HTML,
    ACTOR_HTML_RESP,
    REPOST_AS2,
    REPOST_HTML,
    TOOT_AS2,
    TOOT_AS2_DATA,
)

REPOST_AS2 = {
    **REPOST_AS2,
    'actor': 'http://localhost/user.com',
}
del REPOST_AS2['cc']


class RedirectTest(testutil.TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('user.com', cls=Web)

    def test_redirect(self):
        got = self.client.get('/r/https://user.com/bar?baz=baj&biff')
        self.assertEqual(301, got.status_code)
        self.assertEqual('https://user.com/bar?baz=baj&biff=', got.headers['Location'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_redirect_query_params_not_cached_together(self):
        got1 = self.client.get('/r/https://user.com/bar?x=1')
        self.assertEqual(301, got1.status_code)
        self.assertEqual('https://user.com/bar?x=1', got1.headers['Location'])

        got2 = self.client.get('/r/https://user.com/bar?x=2')
        self.assertEqual(301, got2.status_code)
        self.assertEqual('https://user.com/bar?x=2', got2.headers['Location'])

    def test_redirect_query_param_order_not_cached_together(self):
        for query in 'x=1&y=2', 'y=2&x=1':
            got = self.client.get(f'/r/https://user.com/bar?{query}')
            self.assertEqual(301, got.status_code)
            self.assertEqual(f'https://user.com/bar?{query}', got.headers['Location'])

    def test_redirect_scheme_missing(self):
        got = self.client.get('/r/user.com')
        self.assertEqual(400, got.status_code)

    def test_redirect_not_url(self):
        got = self.client.get('/r/foo:bar:baz')
        self.assertEqual(400, got.status_code)

    def test_as2_not_web(self):
        got = self.client.get('/r/foo:bar:baz',
                              headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(400, got.status_code)

    def test_redirect_bsky_app_url(self):
        got = self.client.get('/r/https://bsky.app/profile/.bsky.social')
        self.assertEqual(301, got.status_code)
        self.assertEqual('https://bsky.app/profile/.bsky.social',
                         got.headers['Location'])

    def test_redirect_brid_gy_url(self):
        for subdomain in 'fed', 'bsky', 'web':
            for headers in None, {'Accept': as2.CONTENT_TYPE_LD_PROFILE}:
                with self.subTest(headers=headers):
                    got = self.client.get(f'/r/https://{subdomain}.brid.gy/foo?x=y',
                                          headers=headers)
                    self.assertEqual(301, got.status_code)
                    self.assertEqual(f'https://{subdomain}.brid.gy/foo?x=y',
                                     got.headers['Location'])

    def test_as2_bsky_app_url(self):
        got = self.client.get('/r/https://bsky.app/profile/.bsky.social',
                              headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(404, got.status_code)

    def test_redirect_url_missing(self):
        got = self.client.get('/r/')
        self.assertEqual(404, got.status_code)

    def test_redirect_incomplete_url(self):
        got = self.client.get('/r/https://')
        self.assertEqual(400, got.status_code)

    def test_redirect_html_no_user(self):
        got = self.client.get('/r/http://bar.com/baz')
        self.assertEqual(404, got.status_code)
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_redirect_html_domain_allowlist(self):
        got = self.client.get('/r/http://bsky.app/baz')
        self.assertEqual(301, got.status_code)
        self.assertEqual('http://bsky.app/baz', got.headers['Location'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_redirect_single_slash(self):
        got = self.client.get('/r/https:/user.com/bar')
        self.assertEqual(301, got.status_code)
        self.assertEqual('https://user.com/bar', got.headers['Location'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_redirect_trailing_garbage_chars(self):
        got = self.client.get(r'/r/https://v2.jacky.wtf\"')
        self.assertEqual(404, got.status_code)

    def test_redirect_trailing_encoded_newline(self):
        got = self.client.get('/r/https://user.com%0D')
        self.assertEqual(301, got.status_code)
        self.assertEqual('https://user.com', got.headers['Location'])

    def test_redirect_url_parse_value_error(self):
        got = self.client.get(r'/r/https:/[DOMAIN]/')
        self.assertEqual(400, got.status_code)

    def test_redirect_sanitizes_web_domain(self):
        got = self.client.get(r"/r/https://%3E%3Cscript foo%3E.org/")
        self.assertEqual(404, got.status_code)
        self.assertIn("&#x27;&gt;&lt;script foo&gt;.org&#x27;",
                      got.get_data(as_text=True))

    def test_as2(self):
        self._test_as2(as2.CONTENT_TYPE)

    def test_as2_ld(self):
        self._test_as2(as2.CONTENT_TYPE_LD_PROFILE)

    def test_as2_missing_user(self):
        Object(id='https://user.com/repost', source_protocol='web',
               as2=REPOST_AS2).put()

        self.user.key.delete()

        resp = self.client.get('/r/https://user.com/repost',
                               headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(404, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual('Accept, Cookie', resp.headers['Vary'])

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_as2_actor_bsky_profile_url_without_user_404s(self, mock_get):
        Object(id='at://did:web:alice.com/app.bsky.actor.profile/self',
               source_protocol='bsky', bsky=ACTOR_PROFILE_BSKY).put()

        resp = self.client.get('/r/https://bsky.app/profile/did:web:alice.com',
                               headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, resp.status_code, resp.get_data(as_text=True))

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))
    def test_as2_actor_bsky_profile_url_not_ap_enabled_404s(self, mock_get):
        self.make_user('did:web:alice.com', cls=ATProto, obj_bsky=ACTOR_PROFILE_BSKY)
        resp = self.client.get('/r/https://bsky.app/profile/did:web:alice.com',
                               headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, resp.status_code, resp.get_data(as_text=True))

    @patch.object(util.session, 'get')
    def test_as2_fetch_post(self, mock_get):
        toot = {**TOOT_AS2_DATA, 'id': 'https://user.com/repost'}
        mock_get.return_value = requests_response(  # from Protocol.for_id
            toot, content_type=as2.CONTENT_TYPE)

        resp = self.client.get('/r/https://user.com/repost',
                               headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assert_equals(toot, resp.json)
        self.assertEqual('Accept, Cookie', resp.headers['Vary'])

    @patch.object(util.session, 'get', side_effect=[
        requests_response(ACTOR_HTML, url='https://user.com/'),  # AS2 fetch
        requests_response(ACTOR_HTML, url='https://user.com/'),  # web fetch
    ])
    def test_as2_no_user(self, _):
        self.user.key.delete()
        self.user.obj_key.delete()

        resp = self.client.get('/r/https://user.com/',
                               headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(404, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual('Accept, Cookie', resp.headers['Vary'])

    # TODO: is this test still useful?
    def test_accept_header_across_requests(self):
        self.client = app.test_client()

        self._test_as2(as2.CONTENT_TYPE_LD_PROFILE)

        resp = self.client.get('/r/https://user.com/bar')
        self.assertEqual(301, resp.status_code)
        self.assertEqual('https://user.com/bar', resp.headers['Location'])

        self.obj.delete()

        self._test_as2(as2.CONTENT_TYPE_LD_PROFILE)

        resp = self.client.get('/r/https://user.com/bar',
                               headers={'Accept': 'text/html'})
        self.assertEqual(301, resp.status_code)
        self.assertEqual('https://user.com/bar', resp.headers['Location'])

    def _test_as2(self, content_type):
        self.obj = Object(id='https://user.com/', source_protocol='web',
                          as2=REPOST_AS2).put()

        resp = self.client.get('/r/https://user.com/', headers={'Accept': content_type})
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual(content_type, resp.content_type)
        self.assert_equals(REPOST_AS2, resp.json)
        self.assertEqual('Accept, Cookie', resp.headers['Vary'])

    def test_as2_deleted(self):
        Object(id='https://user.com/bar', as2={}, source_protocol='web',
               deleted=True).put()

        resp = self.client.get('/r/https://user.com/bar',
                               headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(404, resp.status_code, resp.get_data(as_text=True))

    def test_as2_opted_out(self):
        self.user.manual_opt_out = True
        self.user.put()

        resp = self.client.get('/r/https://user.com/',
                               headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(404, resp.status_code, resp.get_data(as_text=True))

    def test_as2_atproto_normalize_id(self):
        self.obj = Object(id='at://did:plc:foo/app.bsky.feed.post/123',
                          source_protocol='atproto', as2=REPOST_AS2).put()

        resp = self.client.get('/r/https://bsky.app/profile/did:plc:foo/post/123',
                               headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual(as2.CONTENT_TYPE_LD_PROFILE, resp.content_type)
        self.assert_equals(REPOST_AS2, resp.json)

    def test_as2_obj_without_as1(self):
        Object(id='https://user.com/bar', as2={}, source_protocol='web').put()

        resp = self.client.get('/r/https://user.com/bar',
                               headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(404, resp.status_code, resp.get_data(as_text=True))

    def test_as2_atproto_bad_url(self):
        # https://console.cloud.google.com/errors/detail/CI7V5rLOyaWBSg;locations=global;time=P30D?project=bridgy-federated&inv=1&invt=Ab4rRw
        got = self.client.get(
            r'/r/https://bsky.app/profile/foo.bsky.social,[object%20Object]',
            headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(404, got.status_code)
