"""Unit tests for oauth_server.py, shared by mastodon_oauth and atproto_oauth.

Drives the shared code through the Mastodon OAuth server, since it has the
simplest client registration.
"""
import logging
import time
from unittest import skip
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlparse

from granary.bluesky import Bluesky
from granary.mastodon import Mastodon
from granary.micropub import Micropub
from granary.pixelfed import Pixelfed
from granary.source import Source
import jwt
from oauth_dropins import indieauth
import oauth_dropins.bluesky
from oauth_dropins.bluesky import BlueskyAuth
from oauth_dropins.mastodon import MastodonApp, MastodonAuth
from oauth_dropins.pixelfed import PixelfedApp, PixelfedAuth
from requests_oauth2client import (
    DPoPKey,
    DPoPToken,
    OAuth2AccessTokenAuth,
    OAuth2Client,
    TokenSerializer,
)
from webutil.flask_util import get_flashed_messages
from webutil.util import json_dumps

import activitypub
from activitypub import ActivityPub
import atproto
from atproto import ATProto
import common
import config
from flask_app import app
import mastodon_oauth
import oauth_server
from . import test_atproto
from .testutil import Fake, MICROPUB_MF2, TestCase
from web import Web

BASE_URL = 'https://web.brid.gy/'
REDIRECT_URI = 'https://app.example/callback'

DID_DOC = {
    **test_atproto.DID_DOC,
    'alsoKnownAs': ['at://han.dull'],
}


@patch.object(common, 'BETA_USER_IDS', ('alice.com', 'https://mas.to/users/alice'))
class ProxyTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('alice.com', cls=Web,
                                   enabled_protocols=['activitypub'])

    def log_in(self, me='https://alice.com'):
        indieauth.IndieAuth(id=me, user_json='{}').put()
        with self.client.session_transaction(base_url=BASE_URL) as sess:
            sess['oauth-dropins.logins'] = [('IndieAuth', me)]

    def consent(self, **data):
        """Registers a client, then POSTs the authorization consent prompt."""
        resp = self.client.post('/api/v1/apps', base_url=BASE_URL, data={
            'client_name': 'My App',
            'redirect_uris': REDIRECT_URI,
        })
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.client_id = resp.json['client_id']
        self.client_secret = resp.json['client_secret']

        self.state = urlencode({
            'response_type': 'code',
            'client_id': self.client_id,
            'redirect_uri': REDIRECT_URI,
            'state': 'xyz',
        })
        return self.client.post('/oauth/authorize', base_url=BASE_URL, data={
            'state': self.state,
            **data,
        })

    def assert_redirected_to_chooser(self, resp, message):
        self.assertEqual(302, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual(f'/oauth/authorize?{self.state}', resp.headers['Location'])
        self.assertEqual([message], get_flashed_messages())

    def assert_denied(self, resp):
        self.assertEqual(303, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual({
            'error': ['access_denied'],
            'error_description': [
                'The resource owner or authorization server denied the request',
            ],
            'state': ['xyz'],
        }, parse_qs(urlparse(resp.headers['Location']).query))

    def test_consent_requires_session_login(self):
        """Otherwise anyone could POST someone else's user_key and get a token."""
        resp = self.consent(user_key=self.user.key.urlsafe().decode())
        self.assert_denied(resp)

    def test_consent_with_session_login(self):
        self.log_in()
        resp = self.consent(user_key=self.user.key.urlsafe().decode())
        self.assertEqual(303, resp.status_code)
        self.assertIn('code', parse_qs(urlparse(resp.headers['Location']).query))

    def test_consent_deny(self):
        self.log_in()
        self.assert_denied(self.consent(deny='1'))

    def test_non_donor_denied(self):
        bob = self.make_user('bob.com', cls=Web, enabled_protocols=['activitypub'],
                             is_donor=False)
        self.log_in(me='https://bob.com')
        resp = self.consent(user_key=bob.key.urlsafe().decode())
        self.assert_redirected_to_chooser(resp, 'Logging into apps requires Bridgy Plus.')

    @skip  # TODO: remove for Login with Bridgy launch
    def test_donor_allowed(self):
        bob = self.make_user('bob.com', cls=Web, enabled_protocols=['activitypub'],
                             is_donor=True)
        self.log_in(me='https://bob.com')
        resp = self.consent(user_key=bob.key.urlsafe().decode())
        self.assertEqual(303, resp.status_code)
        self.assertIn('code', parse_qs(urlparse(resp.headers['Location']).query))

    def test_user_not_bridged_denied(self):
        self.user.manual_opt_out = True
        self.user.put()
        self.assertFalse(self.user.is_enabled(activitypub.ActivityPub))

        self.log_in()
        resp = self.consent(user_key=self.user.key.urlsafe().decode())
        self.assert_redirected_to_chooser(resp, "alice.com isn&#39;t bridged to the fediverse yet.")

    def test_same_protocol_user_denied(self):
        """Fediverse users can't use our fediverse API, and so on."""
        user = self.make_user('https://mas.to/users/alice', cls=ActivityPub,
                              webfinger_addr='@alice@mas.to')
        MastodonAuth(id='@alice@mas.to', access_token_str='towkin',
                     app=MastodonApp(instance='https://mas.to/', data='{}').put(),
                     user_json=json_dumps({
                         'id': '123',
                         'uri': 'https://mas.to/users/alice',
                     })).put()
        with self.client.session_transaction(base_url=BASE_URL) as sess:
            sess['oauth-dropins.logins'] = [('MastodonAuth', '@alice@mas.to')]

        resp = self.consent(user_key=user.key.urlsafe().decode())
        self.assert_redirected_to_chooser(resp, '@alice@mas.to is already on the fediverse. Log in with an account from another network instead.')

    #
    # JwtAuthorizationCodeGrant: the code is a self-contained JWT
    #
    def code(self):
        """Returns a valid authorization code."""
        self.log_in()
        resp = self.consent(user_key=self.user.key.urlsafe().decode())
        return parse_qs(urlparse(resp.headers['Location']).query)['code'][0]

    def token(self, code):
        return self.client.post('/oauth/token', base_url=BASE_URL, data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': REDIRECT_URI,
            'client_id': self.client_id,
            'client_secret': self.client_secret,
        })

    def test_expired_code_rejected(self):
        code = self.code()

        # decode, force exp into the past, re-encode with the real key, since we
        # can't easily wait 60s in a test
        key = config.OAUTH_SECRET_KEY
        payload = jwt.decode(code, algorithms=[oauth_server.JWT_ALG], key=key)
        payload['exp'] = int(time.time()) - 1
        expired = jwt.encode(payload, algorithm=oauth_server.JWT_ALG, key=key)

        self.assertEqual(400, self.token(expired).status_code)

    def test_tampered_code_rejected(self):
        code = self.code()
        self.assertEqual(400, self.token(code[:-1] + '!').status_code)

    @patch('webutil.util.PROD', True)
    def test_doesnt_log_secrets(self):
        with self.assertLogs() as logs:
            code = self.code()
            resp = self.token(code)
            self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
            self.client.post('/api/v1/apps', base_url=BASE_URL, data={
                'client_name': 'My App',
                'redirect_uris': REDIRECT_URI,
            }, headers={'Authorization': 'Bearer sekret', 'DPoP': 'deepop'})

        # prod logs at INFO, and authlib logs tokens at DEBUG
        output = '\n'.join(r.getMessage() for r in logs.records
                           if r.levelno >= logging.INFO)
        for secret in (code, resp.json['access_token'], self.client_secret,
                       'sekret', 'deepop'):
            self.assertNotIn(secret, output)

    def test_cross_type_blob_rejected_as_code(self):
        """A signed access token used as an authorization code must be rejected."""
        self.log_in()
        self.consent(user_key=self.user.key.urlsafe().decode())
        token = oauth_server.encode_jwt({
            'typ': mastodon_oauth.TOKEN_TYP,
            'user_key': self.user.key.urlsafe().decode(),
            'client_id_hash': oauth_server.hash_client_id(self.client_id),
            'scope': 'read',
        })
        self.assertEqual(400, self.token(token).status_code)

    def test_decode_jwt_without_typ(self):
        self.assertIsNone(oauth_server.decode_jwt(oauth_server.encode_jwt({'x': 'y'}), 'z'))

    def test_valid_redirect_uri(self):
        for uri in (
            'https://app.example',
            'https://app.example/callback?x=y@z',
            'http://localhost:8080/callback',
            'http://127.0.0.1/',
            'http://[::1]:1234/',
            'my-app://callback',
            'com.example.App:/callback',
            'urn:ietf:wg:oauth:2.0:oob',
        ):
            with self.subTest(uri=uri):
                self.assertTrue(oauth_server.valid_redirect_uri(uri))

        for uri in (
            # browsers go to evil.example, urllib parses these differently
            r'https://evil.example\@good.example/',
            r'https://good.example\.evil.example/',
            'https:evil.example',
            'https:/evil.example/',
            'https:///evil.example/',
            'HTTPS://evil.example/',
            ' https://evil.example/',
            'https://good.example@evil.example/',
            'https://good.example:pw@evil.example/',
            'https://[evil.example/',
            'https://evil.example:99999/',
            'https://evil.example:bad/',
            r'my-app:\\evil.example',
            '//evil.example/',
            '/callback',
            'evil.example',
            '',
        ):
            with self.subTest(uri=uri):
                self.assertFalse(oauth_server.valid_redirect_uri(uri))

    def test_granary_source_for_bluesky(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto)
        BlueskyAuth(id='did:plc:user', pds_url='https://some.pds/',
                    user_json=json_dumps({'did': 'did:plc:user',
                                          'handle': 'han.dull'}),
                    session={'accessJwt': 'towkin', 'refreshJwt': 'reefresh'}).put()

        source = oauth_server.granary_source_for(user.key)
        self.assertIsInstance(source, Bluesky)
        self.assertEqual('did:plc:user', source.did)
        self.assertEqual('han.dull', source.handle)
        self.assertEqual('https://some.pds/', source.client.address)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    def test_granary_source_for_bluesky_dpop(self, mock_oauth_client_for_pds):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto)
        BlueskyAuth(id='did:plc:user', pds_url='https://some.pds/',
                    user_json=json_dumps({'did': 'did:plc:user',
                                          'handle': 'han.dull'}),
                    dpop_token=TokenSerializer().dumps(
                        DPoPToken(access_token='towkin',
                                  _dpop_key=DPoPKey.generate()))).put()

        with app.test_request_context('/', base_url='https://web.brid.gy/'):
            source = oauth_server.granary_source_for(user.key)

        self.assertEqual('did:plc:user', source.did)
        self.assertIsInstance(source.client.requests_kwargs['auth'],
                              OAuth2AccessTokenAuth)
        mock_oauth_client_for_pds.assert_called_once_with({
            **oauth_dropins.bluesky.CLIENT_METADATA_TEMPLATE,
            'client_id': 'https://web.brid.gy/oauth/bluesky/client-metadata.json',
            'client_name': 'Bridgy Fed',
            'client_uri': 'https://web.brid.gy/',
            'scope': atproto.OAUTH_WRITE_SCOPE,
            'redirect_uris': [
                'https://web.brid.gy/oauth/bluesky/finish',
                'https://web.brid.gy/oauth/authorize/atproto/finish',
            ],
        }, 'https://some.pds/')

    def test_granary_source_for_bluesky_no_auth_entity(self):
        self.store_object(id='did:plc:user', raw=DID_DOC)
        user = self.make_user('did:plc:user', cls=ATProto)
        self.assertIsNone(oauth_server.granary_source_for(user.key))

    def test_granary_source_for_unsupported_protocol(self):
        user = self.make_user('fake:alice', cls=Fake)
        self.assertIsNone(oauth_server.granary_source_for(user.key))

    def test_granary_source_for_web(self):
        user = self.make_user('alice.com', cls=Web, obj_mf2=MICROPUB_MF2)
        indieauth.IndieAuth(id='https://alice.com', user_json='{}',
                            access_token_str='towkin').put()

        source = oauth_server.granary_source_for(user.key)
        self.assertIsInstance(source, Micropub)
        self.assertEqual('https://alice.com/mp', source.endpoint)
        self.assertEqual('towkin', source.access_token)

    def test_granary_source_for_web_no_micropub_endpoint(self):
        user = self.make_user('alice.com', cls=Web)
        indieauth.IndieAuth(id='https://alice.com', user_json='{}',
                            access_token_str='towkin').put()
        self.assertIs(Source, type(oauth_server.granary_source_for(user.key)))

    def test_granary_source_for_web_no_access_token(self):
        user = self.make_user('alice.com', cls=Web, obj_mf2=MICROPUB_MF2)
        indieauth.IndieAuth(id='https://alice.com', user_json='{}').put()
        self.assertIs(Source, type(oauth_server.granary_source_for(user.key)))

    def test_granary_source_for_web_no_auth_entity(self):
        user = self.make_user('alice.com', cls=Web, obj_mf2=MICROPUB_MF2)
        self.assertIsNone(oauth_server.granary_source_for(user.key))

    def test_granary_source_for_mastodon(self):
        user = self.make_user('https://mas.to/users/alice', cls=ActivityPub,
                              webfinger_addr='@alice@mas.to')
        MastodonAuth(id='@alice@mas.to', access_token_str='towkin',
                     app=MastodonApp(instance='https://mas.to/', data='{}').put(),
                     user_json=json_dumps({
                         'id': '123',
                         'uri': 'https://mas.to/users/alice',
                     })).put()

        source = oauth_server.granary_source_for(user.key)
        self.assertIsInstance(source, Mastodon)
        self.assertNotIsInstance(source, Pixelfed)
        self.assertEqual('https://mas.to/', source.instance)
        self.assertEqual('towkin', source.access_token)
        self.assertEqual('123', source.user_id)

    def test_granary_source_for_pixelfed(self):
        user = self.make_user('https://pix.fed/users/alice', cls=ActivityPub,
                              webfinger_addr='@alice@pix.fed')
        PixelfedAuth(id='@alice@pix.fed', access_token_str='towkin',
                     app=PixelfedApp(instance='https://pix.fed/', data='{}').put(),
                     user_json=json_dumps({'id': '123', 'acct': 'alice'})).put()

        source = oauth_server.granary_source_for(user.key)
        self.assertIsInstance(source, Pixelfed)
        self.assertEqual('https://pix.fed/', source.instance)
        self.assertEqual('towkin', source.access_token)
        self.assertEqual('123', source.user_id)

    def test_granary_source_for_mastodon_auth_for_different_actor(self):
        user = self.make_user('https://mas.to/users/alice', cls=ActivityPub,
                              webfinger_addr='@alice@mas.to')
        MastodonAuth(id='@alice@mas.to', access_token_str='towkin',
                     app=MastodonApp(instance='https://mas.to/', data='{}').put(),
                     user_json=json_dumps({
                         'id': '123',
                         'uri': 'https://mas.to/users/eve',
                     })).put()

        self.assertIsNone(oauth_server.granary_source_for(user.key))

    def test_granary_source_for_activitypub_no_auth_entity(self):
        user = self.make_user('https://mas.to/users/alice', cls=ActivityPub,
                              webfinger_addr='@alice@mas.to')
        self.assertIsNone(oauth_server.granary_source_for(user.key))
