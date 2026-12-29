"""Serves Mastodon OAuth, passes through to other protocols.

https://github.com/snarfed/bridgy-fed/issues/2492
"""
import hashlib
import hmac
import logging
import secrets
import time
from urllib.parse import urlparse

from authlib.oauth2 import rfc7636
from authlib.oauth2.rfc6749 import (
    AccessDeniedError,
    ClientMixin,
    OAuth2Response,
    TokenMixin,
)
from authlib.oauth2.rfc6750 import BearerTokenValidator
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from authlib.oauth2.rfc8414 import AuthorizationServerMetadata
from flask import request
from google.cloud.ndb.key import Key
from oauth_dropins import indieauth
import oauth_dropins.bluesky
import oauth_dropins.mastodon
import oauth_dropins.pixelfed
from webutil.flask_util import (
    canonicalize_request_domain,
    error,
    FlashErrors,
    get_required_param,
)

from activitypub import ActivityPub
import atproto
from common import render_template
import config
import domains
from flask_app import app
from oauth_server import decode_jwt, encode_jwt, hash_client_id, log_request_response
import oauth_server

logger = logging.getLogger(__name__)

CLIENT_TYP = 'mastodon-oauth-client'
TOKEN_TYP = 'mastodon-oauth-token'
CODE_TYP = 'mastodon-oauth-code'
BAD_REDIRECT_SCHEMES = ('javascript', 'data', 'file', 'vbscript')

# Maps scope to English description. Mastodon's scopes, minus admin:*, push, and
# collections, which we don't support.
# https://github.com/mastodon/mastodon/blob/0b0cdd7a77639b30766b19976a6b9fd3277db6bb/config/initializers/doorkeeper.rb#L72-L119
# https://docs.joinmastodon.org/api/oauth-scopes/
SCOPES = {
    'follow': 'See and change who you follow, block, and mute',
    'profile': 'Know which account is yours',
    'read': "Read all of your account's data",
    'read:accounts': 'Look up accounts',
    'read:blocks': 'See who you block',
    'read:bookmarks': 'See your bookmarks',
    'read:favourites': 'See your likes',
    'read:filters': 'See your filters',
    'read:follows': 'See who you follow',
    'read:lists': 'See your lists',
    'read:mutes': 'See who you mute',
    'read:notifications': 'See your notifications',
    'read:search': 'Search as you',
    'read:statuses': 'Read posts and timelines',
    'write': "Change all of your account's data, including posting as you",
    'write:accounts': 'Edit your profile',
    'write:blocks': 'Block and unblock accounts',
    'write:bookmarks': 'Add and remove bookmarks',
    'write:conversations': 'Mute and delete conversations',
    'write:favourites': 'Like and unlike posts',
    'write:filters': 'Create, edit, and delete filters',
    'write:follows': 'Follow and unfollow accounts',
    'write:lists': 'Create, edit, and delete lists',
    'write:media': 'Upload media',
    'write:mutes': 'Mute and unmute accounts and conversations',
    'write:notifications': 'Clear your notifications',
    'write:reports': 'Report accounts and posts',
    'write:statuses': 'Create, edit, delete, and repost posts',
}
# Mastodon defaults to this when a client doesn't ask for any
DEFAULT_SCOPE = 'read'
# https://docs.joinmastodon.org/api/oauth-scopes/#granular-scopes
FOLLOW_SCOPES = (
    'read:blocks',
    'read:follows',
    'read:mutes',
    'write:blocks',
    'write:follows',
    'write:mutes',
)


def covering_scopes(scope):
    """Returns the scopes that each grant everything a given scope does.

    For example, ``read:follows`` is covered by itself, ``read``, and ``follow``.

    Args:
      scope (str)

    Returns:
      set of str: includes ``scope`` itself
    """
    scopes = {scope, scope.split(':')[0]}
    if scope in FOLLOW_SCOPES:
        scopes.add('follow')
    elif scope == 'profile':
        scopes.update(('read', 'read:accounts'))

    return scopes


def client_secret_for(client_id):
    return hmac.new(config.OAUTH_SECRET_KEY.encode(), client_id.encode(),
                    hashlib.sha256).hexdigest()


class Client(ClientMixin):
    """In-memory :class:`authlib.oauth2.rfc6749.ClientMixin`.

    ``client_id`` is a self-contained JWT and provides all data.
    """
    def __init__(self, client_id, payload):
        self.client_id = client_id
        self.client_metadata = {**payload, 'client_uri': payload.get('website')}
        self.redirect_uris = payload['redirect_uris']

        # clients registered before we started including this don't have explicit
        # scopes. they can request any scope we support
        if (scopes := payload.get('scopes')) is not None:
            self.scopes = scopes.split()
        else:
            self.scopes = list(SCOPES.keys())

    def get_client_id(self):
        return self.client_id

    def get_default_redirect_uri(self):
        return self.redirect_uris[0]

    def get_allowed_scope(self, scope):
        """Drops scopes that we don't support or the client didn't register.

        Returns None, which authlib converts to ``invalid_scope``, if there are none
        left.
        """
        requested = (scope or DEFAULT_SCOPE).split()
        allowed = [s for s in requested
                   if s in SCOPES and covering_scopes(s) & set(self.scopes)]
        if dropped := set(requested) - set(allowed):
            logger.info(f'Not granting scopes: {dropped}')

        if allowed:
            return ' '.join(allowed)

    def check_redirect_uri(self, redirect_uri):
        return redirect_uri in self.redirect_uris

    def check_client_secret(self, client_secret):
        return client_secret_for(self.client_id) == client_secret

    def check_endpoint_auth_method(self, method, endpoint):
        return True

    def check_response_type(self, response_type):
        return response_type == 'code'

    def check_grant_type(self, grant_type):
        return grant_type == 'authorization_code'


class AuthorizationCodeGrant(oauth_server.JwtAuthorizationCodeGrant):
    CODE_TYP = CODE_TYP

    def create_authorization_response(self, redirect_uri, grant_user):
        # out of band flow for non-web clients that can't show a webview
        if redirect_uri == oauth_server.OOB_REDIRECT_URI:
            logger.info('oob flow, rendering an authorization code')

            if not grant_user:
                raise AccessDeniedError(redirect_uri=redirect_uri)

            self.request.user = grant_user
            code = self.generate_authorization_code()
            return OAuth2Response(200, render_template('mastodon_oauth_code.html', code=code))

        return super().create_authorization_response(redirect_uri, grant_user)


class CodeChallenge(rfc7636.CodeChallenge):
    """Makes PKCE optional, like Mastodon does.

    https://docs.joinmastodon.org/spec/oauth/#pkce
    """
    def is_code_challenge_required(self, request):
        return False


class Token(TokenMixin):
    """In-memory :class:`authlib.oauth2.rfc6749.TokenMixin`.

    The access token itself is a self-contained JWT and provides all data.
    """
    def __init__(self, payload):
        self.jti = payload.get('jti')
        self.user_key = Key(urlsafe=payload['user_key'])
        self.scope = payload.get('scope') or ''
        # .get: tokens issued before we started including it don't have it, and
        # they never expire
        self.client_id_hash = payload.get('client_id_hash')

    def get_scope(self):
        return self.scope

    def get_expires_in(self):
        return 0

    def is_expired(self):
        return False

    def is_revoked(self):
        # TODO: check a datastore denylist of revoked jtis, once we add
        # POST /oauth/revoke. Storing only revocations keeps this stateless in
        # the common case.
        return False

    def get_user(self):
        return self.user_key.get()

    def check_client(self, client):
        """Only the client this token was issued to may revoke it."""
        return self.client_id_hash == hash_client_id(client.get_client_id())


class BearerValidator(BearerTokenValidator):
    def authenticate_token(self, token):
        if payload := decode_jwt(token, TOKEN_TYP):
            return Token(payload)


def query_client(client_id):
    if ((payload := decode_jwt(client_id, CLIENT_TYP))
            # clients registered before create_app started checking this
            and all(oauth_server.valid_redirect_uri(uri)
                    for uri in payload['redirect_uris'])):
        return Client(client_id, payload)
    logger.info(f'query_client: no client for {client_id}')


def generate_bearer_token(grant_type, client, user=None, scope=None,
                          expires_in=None, include_refresh_token=True,
                          request=None):
    token = encode_jwt({
        # https://datatracker.ietf.org/doc/html/rfc7519#section-5.1
        'typ': TOKEN_TYP,
        # unique nonce, https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.7
        'jti': secrets.token_urlsafe(16),
        'user_key': user.key.urlsafe().decode(),
        'client_id_hash': hash_client_id(client.get_client_id()),
        'scope': scope,
    })
    return {
        'access_token': token,
        'token_type': 'Bearer',
        'scope': scope or '',
        'created_at': int(time.time()),
    }


server = oauth_server.JsonAwareAuthorizationServer(
    app, query_client=query_client,
    # noop; our tokens are self-contained, not stored
    save_token=lambda token, request: None)
server.register_token_generator('default', generate_bearer_token)
server.register_grant(AuthorizationCodeGrant, [CodeChallenge()])

require_oauth = oauth_server.ResourceProtector()
require_oauth.register_token_validator(BearerValidator())


class Proxy(oauth_server.Proxy):
    SERVER = server
    AUTHORIZE_PATH = '/oauth/authorize'
    PROTO = ActivityPub
    # you can't log in with a fediverse account to use a fediverse account
    HIDE_LOGINS = ('mastodon', 'pixelfed')

    @classmethod
    def describe_scopes(cls, scope):
        scopes = scope.split()
        # skip redundant scopes, eg read:accounts if we're also granting read
        return [SCOPES[s] for s in scopes
                if not (covering_scopes(s) - {s}) & set(scopes)]


def metadata():
    """Returns our authorization server metadata document.

    The ``/.well-known/oauth-authorization-server`` route that serves this is in
    :mod:`app`, since :mod:`atproto_oauth` serves its own on our PDS host.
    """
    metadata = AuthorizationServerMetadata({
        'issuer': domains.host_url(),
        'authorization_endpoint': domains.host_url('/oauth/authorize'),
        'token_endpoint': domains.host_url('/oauth/token'),
        'response_types_supported': ['code'],
        'grant_types_supported': ['authorization_code'],
        'token_endpoint_auth_methods_supported': [
            'client_secret_basic',
            'client_secret_post',
        ],
        'code_challenge_methods_supported': ['S256', 'plain'],
        'scopes_supported': list(SCOPES),
    })
    metadata.validate()
    return metadata


def request_params():
    """Returns the current request's parameters, from its JSON body, form, or query.

    Returns:
      dict:
    """
    params = request.get_json(silent=True) or request.values
    if not isinstance(params, dict):
        error('JSON body must be an object', status=400)
    return params


@app.post('/api/v1/apps')
@log_request_response
def create_app():
    params = request_params()

    if not (client_name := params.get('client_name')):
        error('Missing required parameter: client_name', status=400)
    if not (redirect_uris := params.get('redirect_uris')):
        error('Missing required parameter: redirect_uris', status=400)
    if isinstance(redirect_uris, str):
        redirect_uris = redirect_uris.split()
    if (not isinstance(redirect_uris, list)
            or not all(isinstance(uri, str) for uri in redirect_uris)):
        error('redirect_uris must be a string or list of strings', status=400)

    for uri in redirect_uris:
        if not oauth_server.valid_redirect_uri(uri):
            error(f'Invalid redirect_uri {uri}', status=400)

        # https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2
        if '#' in uri:
            error(f"redirect_uri {uri} can't have a fragment", status=400)
        if urlparse(uri).scheme in BAD_REDIRECT_SCHEMES:
            error(f'redirect_uri {uri} has an unsupported scheme', status=400)

    scopes = params.get('scopes') or DEFAULT_SCOPE
    if not isinstance(scopes, str):
        error('scopes must be a string', status=400)
    scopes = [s for s in scopes.split() if s in SCOPES]

    website = params.get('website') or ''
    client_id = encode_jwt({
        'typ': CLIENT_TYP,
        'client_name': client_name,
        'website': website,
        'redirect_uris': redirect_uris,
        'scopes': ' '.join(scopes),
    })
    return {
        'id': hash_client_id(client_id)[:16],
        'name': client_name,
        'website': website,
        'redirect_uri': '\n'.join(redirect_uris),
        'redirect_uris': redirect_uris,
        'scopes': scopes,
        'client_id': client_id,
        'client_secret': client_secret_for(client_id),
        'vapid_key': '',
    }


@canonicalize_request_domain(domains.PRIMARY_DOMAIN)
def authorize():
    """Serves the login form.

    The ``GET /oauth/authorize`` route that serves this is in :mod:`app`, since
    :mod:`atproto_oauth` serves that path on our PDS host.
    """
    return Proxy.authorize_response()


@app.post('/oauth/authorize')
@log_request_response
def oauth_authorize_consent():
    """Shows the authorization consent prompt."""
    return Proxy.consent_response(get_required_param('state'))


def token():
    """Exchanges an authorization code or refresh token for an access token.

    The ``POST /oauth/token`` route that serves this is in :mod:`app`, since
    :mod:`atproto_oauth` serves that path on our PDS host.
    """
    return server.create_token_response()


#
# IndieAuth backend
#

class ProxyIndieAuthStart(FlashErrors, indieauth.Start):
    ON_ERROR_REDIRECT_TO = '/'
    DEFAULT_SCOPE = oauth_server.INDIEAUTH_SCOPE


class ProxyIndieAuthCallback(Proxy, FlashErrors, indieauth.Callback):
    pass


app.add_url_rule(
    '/oauth/authorize/indieauth/start',
    view_func=ProxyIndieAuthStart.as_view(
        'proxy_indieauth_start', '/oauth/authorize/indieauth/finish'),
    methods=['POST'])
app.add_url_rule(
    '/oauth/authorize/indieauth/finish',
    view_func=ProxyIndieAuthCallback.as_view(
        'proxy_indieauth_finish', '/oauth/authorize'))


#
# ATProto backend
#

class ProxyAtprotoStart(FlashErrors, oauth_dropins.bluesky.OAuthStart):
    ON_ERROR_REDIRECT_TO = '/'
    SCOPE = atproto.OAUTH_WRITE_SCOPE

    @property
    def CLIENT_METADATA(self):
        return atproto.oauth_client_metadata()


class ProxyAtprotoCallback(Proxy, FlashErrors, oauth_dropins.bluesky.OAuthCallback):
    @property
    def CLIENT_METADATA(self):
        return atproto.oauth_client_metadata()


app.add_url_rule(
    '/oauth/authorize/atproto/start',
    view_func=ProxyAtprotoStart.as_view(
        'proxy_atproto_start', '/oauth/authorize/atproto/finish'),
    methods=['POST'])
app.add_url_rule(
    '/oauth/authorize/atproto/finish',
    view_func=ProxyAtprotoCallback.as_view(
        'proxy_atproto_finish', '/oauth/authorize'))
