"""Unit tests for mastodon_oauth.py."""
import re
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlparse

from arroba.permissions import allows, Blob, Repo
from arroba.util import Action
import jwt
from oauth_dropins import indieauth
from oauth_dropins.bluesky import BlueskyAuth
from oauth_dropins.mastodon import MastodonApp, MastodonAuth
import requests
from requests_oauth2client import DPoPKey, DPoPToken, TokenSerializer
from webutil import util
from webutil.testutil import requests_response
from webutil.util import json_dumps

from . import testutil
from .test_atproto import DID_DOC
from activitypub import ActivityPub
import atproto
from atproto import ATProto
import common
import config
import mastodon_oauth
import oauth_server
from web import Web
from .testutil import TestCase

BASE_URL = 'https://fed.brid.gy/'
# browsers go to evil.example, urllib parses the host as good.example
SPOOFED_REDIRECT_URI = r'https://evil.example\@good.example/cb'


@patch.object(common, 'BETA_USER_IDS', ('alice.com',))
class MastodonOAuthTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('alice.com', cls=Web,
                                   enabled_protocols=['activitypub'])

    def register_app(self, **kwargs):
        kwargs.setdefault('client_name', 'My App')
        kwargs.setdefault('redirect_uris', 'https://app.example/callback')
        resp = self.client.post('/api/v1/apps', data=kwargs, base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        return resp.json

    def authorize_query(self, client_id, **kwargs):
        params = {
            'response_type': 'code',
            'client_id': client_id,
            'redirect_uri': 'https://app.example/callback',
            'state': 'xyz',
        }
        params.update(kwargs)
        return urlencode(params)

    @patch.object(util.session, 'get', return_value=requests_response(''))
    @patch.object(util.session, 'post',
                  return_value=requests_response('me=https://alice.com'))
    def login_raw(self, client_id, mock_post, mock_get, authorize_qs=None):
        """Runs a full IndieAuth login through /oauth/authorize.

        Returns the raw finish response: a redirect with the code, or, for the
        oob redirect_uri, the page that displays the code as text.
        """
        if authorize_qs is None:
            authorize_qs = self.authorize_query(client_id)

        resp = self.client.get(f'/oauth/authorize?{authorize_qs}', base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))

        resp = self.client.post('/oauth/authorize/indieauth/start', data={
            'me': 'https://alice.com',
            'state': authorize_qs,
        }, base_url=BASE_URL)
        self.assertEqual(302, resp.status_code)
        location = resp.headers['Location']

        state = parse_qs(urlparse(location).query)['state'][0]
        return self.client.get(
            f'/oauth/authorize/indieauth/finish?code=my_code&state={state}&iss=https://indielogin.com/',
            base_url=BASE_URL)

    def login(self, client_id, authorize_qs=None):
        """Runs a full IndieAuth login through /oauth/authorize, returns the code
        redirect's Location header.
        """
        resp = self.login_raw(client_id, authorize_qs=authorize_qs)
        self.assertEqual(303, resp.status_code, resp.get_data(as_text=True))
        return resp.headers['Location']

    @patch.object(util.session, 'get', return_value=requests_response(''))
    @patch.object(util.session, 'post')
    def test_finish_started_in_other_browser(self, mock_post, _):
        app = self.register_app()
        resp = self.client.application.test_client().post(
            '/oauth/authorize/indieauth/start', base_url=BASE_URL, data={
                'me': 'https://alice.com',
                'state': self.authorize_query(app['client_id']),
            })
        state = parse_qs(urlparse(resp.headers['Location']).query)['state'][0]

        resp = self.client.get(
            f'/oauth/authorize/indieauth/finish?code=my_code&state={state}&iss=https://indielogin.com/',
            base_url=BASE_URL)
        self.assertEqual(400, resp.status_code)
        mock_post.assert_not_called()

    def test_authorize_repeated_param(self):
        app = self.register_app()
        qs = self.authorize_query(app['client_id']) + '&scope=read&scope=write'

        resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
        self.assert_redirected_home(resp, 'This login request expired or isn&#39;t valid. Go back to the app and try again.')

        resp = self.client.post('/oauth/authorize', base_url=BASE_URL,
                                data={'state': qs})
        self.assert_redirected_home(resp, 'This login request expired or isn&#39;t valid. Go back to the app and try again.')

    def test_register_app(self):
        app = self.register_app(website='http://foo')
        self.assert_equals({
            'name': 'My App',
            'redirect_uri': 'https://app.example/callback',
            'redirect_uris': ['https://app.example/callback'],
            'website': 'http://foo',
            'scopes': ['read'],
            'vapid_key': '',
        }, app, ignore=['id', 'client_id', 'client_secret'])
        self.assertTrue(app['id'])
        self.assertTrue(app['client_id'])
        self.assertTrue(app['client_secret'])

    def test_register_app_json(self):
        resp = self.client.post('/api/v1/apps', json={
            'client_name': 'My App',
            'website': 'http://foo',
            'redirect_uris': 'https://app.example/callback',
        }, base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))

        self.assert_equals({
            'name': 'My App',
            'redirect_uri': 'https://app.example/callback',
            'redirect_uris': ['https://app.example/callback'],
            'website': 'http://foo',
            'scopes': ['read'],
            'vapid_key': '',
        }, resp.json, ignore=['id', 'client_id', 'client_secret'])
        self.assertTrue(resp.json['id'])
        self.assertTrue(resp.json['client_id'])
        self.assertTrue(resp.json['client_secret'])

    def test_register_app_json_not_object(self):
        for body in ['x'], 'x', 5, True:
            with self.subTest(body=body):
                resp = self.client.post('/api/v1/apps', json=body, base_url=BASE_URL)
                self.assertEqual(400, resp.status_code, resp.get_data(as_text=True))

    def test_register_app_json_redirect_uris_array(self):
        resp = self.client.post('/api/v1/apps', json={
            'client_name': 'My App',
            'redirect_uris': ['https://app.example/1', 'https://app.example/2'],
        }, base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual('https://app.example/1\nhttps://app.example/2',
                         resp.json['redirect_uri'])
        self.assertEqual(['https://app.example/1', 'https://app.example/2'],
                         resp.json['redirect_uris'])

    def test_register_app_redirect_uris_not_list_of_strings(self):
        for redirect_uris in ({'x': 'https://app.example/'}, 3,
                              ['https://app.example/', 3]):
            with self.subTest(redirect_uris=redirect_uris):
                resp = self.client.post('/api/v1/apps', json={
                    'client_name': 'My App',
                    'redirect_uris': redirect_uris,
                }, base_url=BASE_URL)
                self.assertEqual(400, resp.status_code)

    def test_register_app_redirect_uri_fragment(self):
        resp = self.client.post('/api/v1/apps', data={
            'client_name': 'My App',
            'redirect_uris': 'https://app.example/callback#foo',
        }, base_url=BASE_URL)
        self.assertEqual(400, resp.status_code)

    def test_register_app_redirect_uri_bad_scheme(self):
        for redirect_uri in ('javascript:alert(1)', 'JavaScript://app.example/%0Aalert(1)',
                             'data:text/html,foo', 'vbscript:foo'):
            with self.subTest(redirect_uri=redirect_uri):
                resp = self.client.post('/api/v1/apps', data={
                    'client_name': 'My App',
                    'redirect_uris': f'https://app.example/callback {redirect_uri}',
                }, base_url=BASE_URL)
                self.assertEqual(400, resp.status_code)

    def test_register_app_invalid_redirect_uri(self):
        resp = self.client.post('/api/v1/apps', data={
            'client_name': 'My App',
            'redirect_uris': SPOOFED_REDIRECT_URI,
        }, base_url=BASE_URL)
        self.assertEqual(400, resp.status_code)

    def test_register_app_scopes(self):
        for scopes, expected in (
                ('read write:statuses', ['read', 'write:statuses']),
                ('read push admin:read unknown', ['read']),
                ('push', []),
                ('', ['read']),
        ):
            with self.subTest(scopes=scopes):
                self.assertEqual(expected, self.register_app(scopes=scopes)['scopes'])

    def test_register_app_scopes_not_string(self):
        resp = self.client.post('/api/v1/apps', json={
            'client_name': 'My App',
            'redirect_uris': 'https://app.example/callback',
            'scopes': {'x': 'read'},
        }, base_url=BASE_URL)
        self.assertEqual(400, resp.status_code)

    def test_metadata(self):
        resp = self.client.get('/.well-known/oauth-authorization-server',
                               base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        self.assertEqual(BASE_URL, resp.json['issuer'])
        self.assertEqual('https://fed.brid.gy/oauth/authorize',
                         resp.json['authorization_endpoint'])
        self.assertEqual('https://fed.brid.gy/oauth/token',
                         resp.json['token_endpoint'])
        self.assertEqual(list(mastodon_oauth.SCOPES), resp.json['scopes_supported'])

    def test_authorize_renders_login_form(self):
        app = self.register_app(website='https://app.example/home')
        resp = self.client.get(
            f"/oauth/authorize?{self.authorize_query(app['client_id'])}",
            base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assert_multiline_in("""
<a href="https://app.example/home">
My App
</a>""", body)
        self.assertIn('IndieAuth', body)

    def test_authorize_shows_permissions(self):
        app = self.register_app(scopes='read write follow push')
        qs = self.authorize_query(
            app['client_id'], scope='read read:accounts write:statuses push')
        resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        # read:accounts is redundant with read, and we don't support push
        self.assert_multiline_in("""\
<p class="row big">It will be able to:</p>
Read all of your account&#39;s data<br>
Create, edit, delete, and repost posts<br>
<p class="row big">You'll then be sent to""",
            resp.get_data(as_text=True), ignore_blanks=True)

    def test_authorize_no_allowed_scopes(self):
        app = self.register_app(scopes='read')
        for scope in 'write', 'push', 'unknown':
            with self.subTest(scope=scope):
                qs = self.authorize_query(app['client_id'], scope=scope)
                resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
                # not to the client before login, that would be an open redirect
                self.assert_redirected_home(resp, 'This login request expired or isn&#39;t valid. Go back to the app and try again.')

    def test_token_scope(self):
        for registered, requested, expected in (
                ('read write', 'read write', 'read write'),
                ('read write', 'write:statuses', 'write:statuses'),
                ('read', 'read write', 'read'),
                ('read write push', 'read write push', 'read write'),
                ('follow', 'write:follows write:statuses', 'write:follows'),
                ('read write', None, 'read'),
        ):
            with self.subTest(registered=registered, requested=requested):
                app = self.register_app(scopes=registered)
                kwargs = {'scope': requested} if requested else {}
                qs = self.authorize_query(app['client_id'], **kwargs)
                location = self.login(app['client_id'], authorize_qs=qs)
                code = parse_qs(urlparse(location).query)['code'][0]

                resp = self.client.post('/oauth/token', data={
                    'grant_type': 'authorization_code',
                    'code': code,
                    'redirect_uri': 'https://app.example/callback',
                    'client_id': app['client_id'],
                    'client_secret': app['client_secret'],
                }, base_url=BASE_URL)
                self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
                self.assertEqual(expected, resp.json['scope'])

                token = oauth_server.decode_jwt(resp.json['access_token'],
                                                mastodon_oauth.TOKEN_TYP)
                self.assertEqual(expected, token['scope'])

    def test_client_without_registered_scopes(self):
        """Clients registered before we stored scopes can request any of them."""
        client = mastodon_oauth.Client('my-client', {'redirect_uris': []})
        self.assertEqual('read write', client.get_allowed_scope('read write push'))

    def test_authorize_login_form_no_web_website(self):
        app = self.register_app(website='javascript://app.example/%0Aalert(1)')
        resp = self.client.get(
            f"/oauth/authorize?{self.authorize_query(app['client_id'])}",
            base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assert_multiline_in("""\
<strong>
My App
</strong>""", body, body)
        self.assertNotIn('javascript:', body)

    def test_authorize_shows_redirect_host(self):
        app = self.register_app(website='https://app.example/home',
                                redirect_uris='https://other.example/callback')
        qs = self.authorize_query(app['client_id'],
                                  redirect_uri='https://other.example/callback')
        resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_in("""\
You'll then be sent to <strong><a href="https://other.example/">other.example</a></strong>.""",
            resp.get_data(as_text=True))

    def test_authorize_shows_unusual_redirect_uris(self):
        for uri, expected in (
            ('http://[::1]:1234/',
             "You'll then be sent to <strong><a href=\"http://[::1]:1234/\">::1</a></strong>."),
            ('https://evil%2eexample/',
             "You'll then be sent to <strong><a href=\"https://evil%2eexample/\">evil%2eexample</a></strong>."),
            ('my-app://callback',
             "You'll then be sent to the app that opens <strong>my-app:</strong> links."),
            (oauth_server.OOB_REDIRECT_URI,
             "You'll then get a code to enter into the app."),
        ):
            with self.subTest(uri=uri):
                app = self.register_app(redirect_uris=uri)
                qs = self.authorize_query(app['client_id'], redirect_uri=uri)
                resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
                self.assertEqual(200, resp.status_code)
                self.assert_multiline_in(expected, resp.get_data(as_text=True))

    def test_authorize_shows_existing_logins_and_fresh_login_forms(self):
        """If the browser already has a Bridgy Fed session login, /oauth/authorize
        should list it as a chooser option *and* still show the normal login
        forms, so the user can pick an existing account or log into a new one.
        """
        indieauth.IndieAuth(id='https://alice.com', user_json='{}').put()
        app = self.register_app()
        with self.client.session_transaction(base_url=BASE_URL) as sess:
            sess['oauth-dropins.logins'] = [('IndieAuth', 'https://alice.com')]

        resp = self.client.get(
            f"/oauth/authorize?{self.authorize_query(app['client_id'])}",
            base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('My App', body)
        self.assertIn('alice.com', body)
        self.assertIn('placeholder="example.com"', body)

    def test_authorize_atproto_login_scopes(self):
        """Logins that can't write, eg from /login, need to redo OAuth."""
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto,
                              enabled_protocols=['activitypub'])
        with self.client.session_transaction(base_url=BASE_URL) as sess:
            sess['oauth-dropins.logins'] = [('BlueskyAuth', 'did:plc:user')]

        qs = self.authorize_query(self.register_app()['client_id'])
        reuse = f'<input name="user_key" type="hidden" value="{user.key.urlsafe().decode()}">'
        redo = '<input name="handle" type="hidden" value="han.dull.fa.brid.gy">'

        for scope, expected, unexpected in (
            ('atproto', redo, reuse),
            (None, redo, reuse),
            ('atproto repo:app.bsky.feed.post', redo, reuse),
            (atproto.OAUTH_WRITE_SCOPE, reuse, redo),
            ('atproto transition:generic', reuse, redo),
        ):
            with self.subTest(scope=scope):
                token = DPoPToken(access_token='towkin', scope=scope,
                                  _dpop_key=DPoPKey.generate())
                BlueskyAuth(id='did:plc:user', user_json='{"handle": "han.dull.fa.brid.gy"}',
                            dpop_token=TokenSerializer().dumps(token)).put()

                resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
                self.assertEqual(200, resp.status_code)
                body = resp.get_data(as_text=True)
                self.assertIn(expected, body)
                self.assertNotIn(unexpected, body)

    def test_authorize_hides_same_protocol_logins(self):
        user = self.make_user('https://mas.to/users/alice', cls=ActivityPub)
        MastodonAuth(id='@alice@mas.to', access_token_str='towkin',
                     app=MastodonApp(instance='https://mas.to/', data='{}').put(),
                     user_json=json_dumps({
                         'id': '123',
                         'uri': 'https://mas.to/users/alice',
                     })).put()
        app = self.register_app()
        with self.client.session_transaction(base_url=BASE_URL) as sess:
            sess['oauth-dropins.logins'] = [('MastodonAuth', '@alice@mas.to')]

        resp = self.client.get(
            f"/oauth/authorize?{self.authorize_query(app['client_id'])}",
            base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        self.assertNotIn('name="user_key"', resp.get_data(as_text=True))

    def test_authorize_no_session_login(self):
        """No existing session: just the fresh login forms, no chooser."""
        app = self.register_app()
        resp = self.client.get(
            f"/oauth/authorize?{self.authorize_query(app['client_id'])}",
            base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('placeholder="me.bsky.social"', body)
        self.assertIn('placeholder="example.com"', body)
        self.assertNotIn('placeholder="mastodon.social"', body)
        self.assertNotIn('name="user_key"', body)

    def test_session_consent_issue_token(self):
        indieauth.IndieAuth(id='https://alice.com', user_json='{}').put()
        app = self.register_app()
        with self.client.session_transaction(base_url=BASE_URL) as sess:
            sess['oauth-dropins.logins'] = [('IndieAuth', 'https://alice.com')]

        qs = self.authorize_query(app['client_id'])
        resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
        self.assertEqual(200, resp.status_code)

        resp = self.client.post('/oauth/authorize', data={
            'state': qs,
            'user_key': self.user.key.urlsafe().decode(),
        }, base_url=BASE_URL)
        self.assertEqual(303, resp.status_code, resp.get_data(as_text=True))
        location = resp.headers['Location']
        self.assertTrue(location.startswith('https://app.example/callback'), location)
        code = parse_qs(urlparse(location).query)['code'][0]

        resp = self.client.post('/oauth/token', data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': 'https://app.example/callback',
            'client_id': app['client_id'],
            'client_secret': app['client_secret'],
        }, base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))

        self.assert_equals({
            'token_type': 'Bearer',
            'scope': 'read',
        }, resp.json, ignore=['access_token', 'created_at'])
        self.assertTrue(resp.json['access_token'])

    def test_authorize_skips_login_without_user_key(self):
        indieauth.IndieAuth(id='https://alice.com', user_json='{}').put()
        MastodonAuth(id='@bob@mas.to', access_token_str='towkin', user_json='{}',
                     app=MastodonApp(instance='https://mas.to/', data='{}').put(),
                     ).put()
        with self.client.session_transaction(base_url=BASE_URL) as sess:
            sess['oauth-dropins.logins'] = [
                ('IndieAuth', 'https://alice.com'),
                ('MastodonAuth', '@bob@mas.to'),
            ]

        qs = self.authorize_query(self.register_app()['client_id'])
        resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertIn(f'value="{self.user.key.urlsafe().decode()}"',
                      resp.get_data(as_text=True))

    def test_authorize_bad_client_id(self):
        resp = self.client.get(
            f"/oauth/authorize?{self.authorize_query('bogus')}", base_url=BASE_URL)
        self.assert_redirected_home(resp, 'Bridgy Fed doesn&#39;t recognize this app&#39;s registration. Clear app.example&#39;s data, eg its cookies and site data in your browser, and then try again. This may log you out of other accounts in the app.')

    def test_authorize_bad_redirect_uri(self):
        app = self.register_app()
        qs = self.authorize_query(app['client_id'],
                                  redirect_uri='https://evil.example/cb')
        resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
        self.assert_redirected_home(resp, 'This login request expired or isn&#39;t valid. Go back to the app and try again.')

    def test_authorize_existing_client_invalid_redirect_uri(self):
        client_id = oauth_server.encode_jwt({
            'typ': mastodon_oauth.CLIENT_TYP,
            'client_name': 'My App',
            'redirect_uris': [SPOOFED_REDIRECT_URI],
        })
        qs = self.authorize_query(client_id, redirect_uri=SPOOFED_REDIRECT_URI)
        resp = self.client.get(f'/oauth/authorize?{qs}', base_url=BASE_URL)
        self.assert_redirected_home(resp, 'Bridgy Fed doesn&#39;t recognize My App&#39;s registration. Clear the app&#39;s data, eg its cookies and site data in your browser, and then try again. This may log you out of other accounts in the app.')

    def test_token_json_body(self):
        app = self.register_app()
        location = self.login(app['client_id'])
        code = parse_qs(urlparse(location).query)['code'][0]

        resp = self.client.post('/oauth/token', json={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': 'https://app.example/callback',
            'client_id': app['client_id'],
            'client_secret': app['client_secret'],
        }, base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))

        self.assert_equals({
            'token_type': 'Bearer',
            'scope': 'read',
        }, resp.json, ignore=['access_token', 'created_at'])
        self.assertTrue(resp.json['access_token'])

    def test_token_check_client(self):
        """Only the client a token was issued to may revoke it."""
        payload = {
            'user_key': self.user.key.urlsafe().decode(),
            'client_id_hash': oauth_server.hash_client_id('my-client'),
        }
        self.assertTrue(mastodon_oauth.Token(payload).check_client(
            mastodon_oauth.Client('my-client', {'redirect_uris': []})))
        self.assertFalse(mastodon_oauth.Token(payload).check_client(
            mastodon_oauth.Client('other-client', {'redirect_uris': []})))

    def test_token_check_client_legacy_token_without_client_id_hash(self):
        """Tokens issued before we added client_id_hash fail closed."""
        token = mastodon_oauth.Token({'user_key': self.user.key.urlsafe().decode()})
        self.assertFalse(token.check_client(
            mastodon_oauth.Client('my-client', {'redirect_uris': []})))

    def test_tokens_are_unique(self):
        """Two tokens for the same user + client + scope must differ, so that
        revoking one (future denylist) doesn't kill a re-issued one.
        """
        app = self.register_app()

        tokens = []
        for i in range(2):
            # fresh login each time, since codes are single use
            location = self.login(app['client_id'])
            code = parse_qs(urlparse(location).query)['code'][0]
            resp = self.client.post('/oauth/token', data={
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': 'https://app.example/callback',
                'client_id': app['client_id'],
                'client_secret': app['client_secret'],
            }, base_url=BASE_URL)
            self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
            tokens.append(resp.json['access_token'])

        self.assertNotEqual(tokens[0], tokens[1])

    def test_oob_flow(self):
        app = self.register_app(redirect_uris=oauth_server.OOB_REDIRECT_URI)
        qs = self.authorize_query(app['client_id'],
                                  redirect_uri=oauth_server.OOB_REDIRECT_URI)
        resp = self.login_raw(app['client_id'], authorize_qs=qs)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertNotIn('Location', resp.headers)

        body = resp.get_data(as_text=True)
        match = re.search(r'<code id="code" style="word-break: break-all">([^<]+)</code>', body)
        self.assertTrue(match, body)
        self.assertIn(f'data-copy="{match.group(1)}"', body)

        payload = jwt.decode(match.group(1), algorithms=[oauth_server.JWT_ALG],
                             key=config.OAUTH_SECRET_KEY)
        self.assertIsNotNone(payload)
        self.assertEqual(oauth_server.OOB_REDIRECT_URI, payload['redirect_uri'])

    def test_pkce(self):
        app = self.register_app()
        code_verifier = 'x' * 43
        code_challenge = mastodon_oauth.create_s256_code_challenge(code_verifier)
        qs = self.authorize_query(app['client_id'], code_challenge=code_challenge,
                                  code_challenge_method='S256')
        location = self.login(app['client_id'], authorize_qs=qs)
        code = parse_qs(urlparse(location).query)['code'][0]

        resp = self.client.post('/oauth/token', data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': 'https://app.example/callback',
            'client_id': app['client_id'],
            'client_secret': app['client_secret'],
            'code_verifier': code_verifier,
        }, base_url=BASE_URL)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))

        self.assert_equals({
            'token_type': 'Bearer',
            'scope': 'read',
        }, resp.json, ignore=['access_token', 'created_at'])
        self.assertTrue(resp.json['access_token'])

    def test_pkce_wrong_code_verifier(self):
        app = self.register_app()
        code_verifier = 'x' * 43
        code_challenge = mastodon_oauth.create_s256_code_challenge(code_verifier)
        qs = self.authorize_query(app['client_id'], code_challenge=code_challenge,
                                  code_challenge_method='S256')
        location = self.login(app['client_id'], authorize_qs=qs)
        code = parse_qs(urlparse(location).query)['code'][0]

        resp = self.client.post('/oauth/token', data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': 'https://app.example/callback',
            'client_id': app['client_id'],
            'client_secret': app['client_secret'],
            'code_verifier': 'y' * 43,
        }, base_url=BASE_URL)
        self.assertEqual(400, resp.status_code)

    @patch.object(util.session, 'get', return_value=requests_response(
        '', url='https://alice.com/', headers={
            'Link': '<https://alice.com/auth>; rel="authorization_endpoint"',
        }))
    def test_indieauth_start_requests_micropub_scopes(self, _):
        resp = self.client.post('/oauth/authorize/indieauth/start', data={
            'me': 'https://alice.com',
            'state': 'xyz',
        }, base_url=BASE_URL)
        self.assertEqual(302, resp.status_code, resp.get_data(as_text=True))

        location = resp.headers['Location']
        self.assertTrue(location.startswith('https://alice.com/auth?'), location)
        self.assertEqual(['profile create update delete media'],
                         parse_qs(urlparse(location).query)['scope'])

    @patch.object(requests.Session, 'request', return_value=requests_response({
        'request_uri': 'urn:my-request',
        'expires_in': 60,
    }, status=201))
    @patch.object(requests.Session, 'get', side_effect=[
        requests_response({'authorization_servers': ['https://auth.example']}),
        requests_response({
            'issuer': 'https://auth.example',
            'authorization_endpoint': 'https://auth.example/authorize',
            'token_endpoint': 'https://auth.example/token',
            'pushed_authorization_request_endpoint': 'https://auth.example/par',
        }),
    ])
    @patch('arroba.did.resolve', return_value=DID_DOC)
    @patch('arroba.did.resolve_handle', return_value='did:plc:user')
    def test_atproto_start_requests_write_scopes(self, _, __, ___, mock_request):
        resp = self.client.post('/oauth/authorize/atproto/start', data={
            'handle': 'han.dull',
            'state': 'xyz',
        }, base_url=BASE_URL)
        self.assertEqual(302, resp.status_code, resp.get_data(as_text=True))

        scopes = mock_request.call_args.kwargs['data']['scope'].split()
        self.assertIn('atproto', scopes)

        # auth servers reject scopes that aren't in the client metadata
        with self.request_context:
            declared = atproto.oauth_client_metadata()['scope'].split()
        self.assertLessEqual(set(scopes), set(declared))

        create, update, delete = Action.CREATE, Action.UPDATE, Action.DELETE
        for collection, actions in (
                ('app.bsky.feed.post', (create, update, delete)),
                ('app.bsky.feed.like', (create, delete)),
                ('app.bsky.feed.repost', (create, delete)),
                ('app.bsky.graph.follow', (create, delete)),
                ('app.bsky.graph.block', (create, delete)),
                ('gy.brid.record', (create, update, delete)),
        ):
            for action in actions:
                with self.subTest(collection=collection, action=action):
                    self.assertTrue(allows(scopes, Repo((collection,), (action,))))

        for type in 'audio/mpeg', 'image/jpeg', 'video/mp4':
            with self.subTest(type=type):
                self.assertTrue(allows(scopes, Blob((type,))))

        self.assertFalse(allows(scopes, Repo(('app.bsky.actor.profile',), (update,))))

    def test_proxy_start_routes_registered(self):
        for path in (
                '/oauth/authorize/atproto/start',
                '/oauth/authorize/indieauth/start',
        ):
            resp = self.client.post(path, base_url=BASE_URL)
            self.assertEqual(400, resp.status_code, path)
