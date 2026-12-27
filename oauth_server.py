"""Common code for our OAuth server implementations.

We serve OAuth for more than one protocol - Mastodon in :mod:`mastodon_oauth`,
ATProto in :mod:`atproto_oauth` - and they both work the same way: we're the
authorization server, but we don't have any credentials of our own for the user,
so we authenticate them by passing through to whatever auth their original
account supports, eg IndieAuth for web users.
"""
from datetime import timedelta
import hashlib
import logging
import secrets
import time
from urllib.parse import parse_qsl, urldefrag, urljoin, urlparse

from arroba import permissions
from authlib.common.urls import is_valid_url
from authlib.integrations import flask_oauth2
from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.integrations.flask_oauth2.errors import raise_http_exception
from authlib.integrations.flask_oauth2.requests import FlaskOAuth2Request
from authlib.oauth2 import OAuth2Error
from authlib.oauth2.rfc6749 import (
    AuthorizationCodeGrant,
    AuthorizationCodeMixin,
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    MissingAuthorizationError,
    OAuth2Request,
)
from authlib.oauth2.rfc6749.requests import BasicOAuth2Payload
from flask import redirect, request
from google.cloud import ndb
from google.cloud.ndb.key import Key
from google.protobuf.message import DecodeError
from granary import bluesky
from granary.mastodon import Mastodon
from granary.micropub import Micropub
from granary.pixelfed import Pixelfed
from granary.source import Source
import jwt
from oauth_dropins import indieauth
from oauth_dropins.bluesky import BlueskyAuth
from oauth_dropins.mastodon import MastodonAuth
from oauth_dropins.pixelfed import PixelfedAuth
from webutil import util
from webutil.flask_util import flash
from webutil.util import json_dumps
from werkzeug.exceptions import HTTPException

from activitypub import ActivityPub
import atproto
from atproto import ATProto
import common
import config
import domains
import memcache
import pages
from web import Web

logger = logging.getLogger(__name__)

JWT_ALG = 'HS256'

# an empty key would let anyone forge tokens
if len(config.OAUTH_SECRET_KEY or '') < 32:
    raise RuntimeError('oauth_secret_key is missing or under 32 characters')

# https://micropub.spec.indieweb.org/#scope
# https://indieauth.spec.indieweb.org/#requesting-profile-information
# media isn't in either spec, only here:
# https://indieweb.org/scope#Micropub_Scopes
INDIEAUTH_SCOPE = 'profile create update delete media'

# out of band: we show the user the code, and they copy it into the app
OOB_REDIRECT_URI = 'urn:ietf:wg:oauth:2.0:oob'


def log_request_response(fn):
    """Logs the full request and response for this view."""
    def wrapper(*args, **kwargs):
        logger.info(f'>> {request.method} {request.url}')
        logger.info(f'>> headers: {util.redact(request.headers)}')
        if request.form:
            logger.info(f'>> form: {util.redact(request.form)}')
        elif body := request.get_json(silent=True):
            logger.info(f'>> body: {util.redact(body)}')

        try:
            resp = fn(*args, **kwargs)
        except HTTPException as e:
            # authlib's own HTTPException subclass carries the real error body in
            # .body instead of .description
            body = getattr(e, 'body', None) or e.description
            logger.info(f'<< {e.code}: {body}')
            raise

        if isinstance(resp, dict):
            logger.info(f'<< {util.redact(resp)}')
        elif not isinstance(resp, str):
            logger.info(f'<< {resp}')
            # errors are the interesting ones, and a Response's repr is just its size
            if getattr(resp, 'status_code', 200) >= 400:
                logger.info(f'<< body: {resp.get_data(as_text=True)}')

        return resp

    wrapper.__name__ = fn.__name__
    return wrapper


def encode_jwt(val):
    return jwt.encode(val, key=config.OAUTH_SECRET_KEY, algorithm=JWT_ALG)


def decode_jwt(val, typ):
    """Decodes a JWT and checks its ``typ``."""
    try:
        payload = jwt.decode(val, key=config.OAUTH_SECRET_KEY, algorithms=[JWT_ALG])
    except jwt.InvalidTokenError as e:
        logger.info(f'decode failed for {util.redact(val)}: {e}')
        return None

    if payload.get('typ') != typ:
        logger.info(f"expected type {typ} but got {payload.get('typ')} in {util.redact(val)}")
        return None

    return payload


def parse_authorize_query(query):
    """Parses an authorization request's query string.

    Rejects repeated parameters, as RFC 6749 section 3.1 requires. Otherwise, the
    app we show in the authorization prompt might not be the app we grant to.

    Args:
      query (str)

    Returns:
      dict: {str parameter: str value}

    Raises:
      authlib.oauth2.rfc6749.InvalidRequestError: if a parameter is repeated
    """
    params = parse_qsl(query, keep_blank_values=True)
    parsed = dict(params)
    if len(parsed) != len(params):
        raise InvalidRequestError('Repeated parameter in request')
    return parsed


def valid_redirect_uri(uri):
    """Returns whether we allow an OAuth client to use a redirect URI.

    Browsers and :mod:`urllib` parse some malformed URLs differently, eg
    ``https://evil.example\\@good.example/`` goes to ``evil.example`` in browsers,
    but ``urllib`` says its host is ``good.example``. Reject those, so that the host
    that we show in the authorization prompt is where the user will actually go.

    Args:
      uri (str)

    Returns:
      bool:
    """
    # is_valid_url doesn't catch these
    if '\\' in uri:
        return False

    try:
        parsed = urlparse(uri)
        parsed.port  # raises ValueError if it's invalid
        scheme = parsed.scheme
    except ValueError:
        return False

    if scheme in ('http', 'https'):
        return util.is_web(uri) and is_valid_url(uri)

    # custom scheme, eg for a native app. these don't need a host
    # TODO: collapse this down to just is_valid_url in authlib 1.10
    return bool(scheme)


def hash_client_id(client_id):
    return hashlib.sha256(client_id.encode()).hexdigest()


def granary_source_for(user_key):
    """Returns a :class:`granary.source.Source` for a user.

    Uses the user's own credentials from their oauth-dropins auth entity.

    Args:
      user_key (google.cloud.ndb.key.Key)

    Returns:
      granary.source.Source or None: None if we don't have a stored login for the
      user, or if we don't support writes for their protocol. If they're logged in
      but we can't write to their account, eg a web site without Micropub, this is
      a plain :class:`granary.source.Source`, which raises
      :class:`NotImplementedError` for all writes.
    """
    if user_key.kind() == ATProto._get_kind():
        if auth := BlueskyAuth.get_by_id(user_key.id()):
            return bluesky.Bluesky.from_auth(
                auth, client_metadata=atproto.oauth_client_metadata())

    elif user_key.kind() == Web._get_kind():
        url = f'https://{user_key.id()}'
        if auth := (indieauth.IndieAuth.get_by_id(url)
                    or indieauth.IndieAuth.get_by_id(url + '/')):
            token = auth.access_token()
            endpoint = user_key.get().micropub_endpoint()
            if not token or not endpoint:
                logger.info(f"Can't write to {user_key.id()} , Micropub endpoint {endpoint} , access token {bool(token)}")
                return Source()
            return Micropub(endpoint, token)

    elif user_key.kind() == ActivityPub._get_kind():
        if user := user_key.get():
            for auth_cls, source_cls in ((MastodonAuth, Mastodon),
                                         (PixelfedAuth, Pixelfed)):
                auth = auth_cls.get_by_id(user.handle)
                if auth and pages.login_to_user_key(auth) == user_key:
                    return source_cls(auth.instance(), auth.access_token_str,
                                      user_id=auth.user_id())

    logger.info(f"No auth for {user_key}, or it doesn't support writes yet")


def _cred_memcache_key(kind, value):
    return memcache.key(f'oauth-used-{kind}-'
                        + hashlib.sha256(value.encode()).hexdigest())


def mark_used(kind, value, expires_at):
    """Marks a single use credential as used, and reports whether it already was.

    Args:
      kind (str): credential type or namespace (eg client id)
      value (str): credential's unique id, eg ``jti``. *Not* the encoded credential
        itself, since different strings can decode to the same JWT.
      expires_at (int): epoch seconds when the credential expires

    Returns:
      bool: False if it was already used
    """
    expire = max(int(expires_at - time.time()), 1)
    return bool(memcache.memcache.add(_cred_memcache_key(kind, value), 'used',
                                      expire=expire))


def used(kind, value):
    """Returns whether a single use credential has already been used.

    Only for credentials that can't be used at the point they're checked. See
    :func:`mark_used`, which is atomic and should be preferred.

    Args:
      kind (str): type of credential
      value (str): credential's unique id, eg ``jti``

    Returns:
      bool:
    """
    return bool(memcache.memcache.get(_cred_memcache_key(kind, value)))


class JsonAwareOAuth2Request(FlaskOAuth2Request):
    """Like :class:`FlaskOAuth2Request`, but also reads JSON bodies.

    Technically this shouldn't be necessary. OAuth 2 (RFC 6749 section 4.1.3) and PAR
    (RFC 9126 section 2) both say request bodies *have* to be form-encoded, but
    Mastodon and the Bluesky reference PDS evidently accept JSON too, so lots of
    clients do that instead.
    """
    def __init__(self, flask_request):
        super().__init__(flask_request)
        if flask_request.is_json and (data := flask_request.get_json(silent=True)):
            if (not isinstance(data, dict)
                    or not all(isinstance(val, str | None) for val in data.values())):
                raise InvalidRequestError('JSON body must be an object with string values')
            self._json_data = data
            self.payload = BasicOAuth2Payload(data)

    @property
    def form(self):
        if hasattr(self, '_json_data'):
            return self._json_data
        return super().form


class JsonAwareAuthorizationServer(AuthorizationServer):
    # raise errors immediately, not after the user logs in. Proxy.authorize_response
    # sends the user to the home page instead of redirecting to the client
    defer_anonymous_errors = False

    def create_oauth2_request(self, _):
        return JsonAwareOAuth2Request(request)


class ResourceProtector(flask_oauth2.ResourceProtector):
    """Adds a JSON error body to 401s for requests without credentials.

    authlib leaves it empty, since RFC 6750 section 3.1 says those responses
    shouldn't include an error code, but Mastodon and XRPC clients expect one.
    """
    def raise_error_response(self, error):
        if isinstance(error, MissingAuthorizationError):
            raise_http_exception(error.status_code, json_dumps({
                'error': error.error,
                'error_description': error.description,
            }), error.get_headers())

        super().raise_error_response(error)


class AuthCode(AuthorizationCodeMixin):
    """In-memory :class:`authlib.oauth2.rfc6749.AuthorizationCodeMixin`.

    The authorization code is a self-contained JWT that provides all data.
    """
    def __init__(self, payload):
        self.user_key = Key(urlsafe=payload['user_key'])
        self.redirect_uri = payload['redirect_uri']
        self.scope = payload.get('scope') or ''
        self.code_challenge = payload.get('code_challenge')
        self.code_challenge_method = payload.get('code_challenge_method')
        self.dpop_jkt = payload.get('dpop_jkt')
        self.exp = payload['exp']
        self.jti = payload['jti']

    def get_redirect_uri(self):
        return self.redirect_uri

    def get_scope(self):
        return self.scope

    def get_dpop_jkt(self):
        """None unless the client bound this code to a DPoP key."""
        return self.dpop_jkt


class JwtAuthorizationCodeGrant(AuthorizationCodeGrant):
    """Authorization code grant whose codes are self-contained JWTs.

    Nothing is stored: the code carries all its own data, signed with our key,
    and expires on its own. Subclasses set :attr:`CODE_TYP`.
    """
    CODE_TYP = None
    """str: ``typ`` for this server's code JWTs, eg ``mastodon-oauth-code``."""
    CODE_MAX_AGE = timedelta(seconds=60)

    def generate_authorization_code(self):
        payload = self.request.payload
        return encode_jwt({
            'typ': self.CODE_TYP,
            # real wall-clock time, not util.now(): PyJWT checks 'exp' against real
            # time regardless of any test-time mocking
            'exp': int(time.time() + self.CODE_MAX_AGE.total_seconds()),
            # without this, two codes for the same user, client, scope, and second
            # would be identical, and the second would look like a replay of the
            # first. also the entropy RFC 6749 section 10.5 asks for.
            'jti': secrets.token_urlsafe(16),
            'user_key': self.request.user.key.urlsafe().decode(),
            'client_id_hash': hash_client_id(self.request.client.get_client_id()),
            # same defaulting as authlib itself, in create_authorization_response();
            # the resolved redirect_uri isn't otherwise available here
            'redirect_uri': (payload.redirect_uri
                             or self.request.client.get_default_redirect_uri()),
            'scope': self.request.scope,
            'code_challenge': payload.data.get('code_challenge'),
            'code_challenge_method': payload.data.get('code_challenge_method'),
            # DPoP key the client bound this code to, if any
            'dpop_jkt': payload.data.get('dpop_jkt'),
        })

    def save_authorization_code(self, code, request):
        pass

    def query_authorization_code(self, code, client):
        if not (payload := decode_jwt(code, self.CODE_TYP)):
            return None

        client_id_hash = hash_client_id(client.get_client_id())
        if payload['client_id_hash'] != client_id_hash:
            logger.info(f"query_authorization_code: client_id_hash mismatch, code was issued to {payload['client_id_hash']}, token request is from {client.get_client_id()} (hash {client_id_hash})")
            return None

        if used(self.CODE_TYP, payload['jti']):
            logger.warning('code was already used!')
            return None

        return AuthCode(payload)

    def delete_authorization_code(self, authorization_code):
        """RFC 6749 section 4.1.2: codes are single use.

        Here and not in :meth:`query_authorization_code` because marking it used
        there would burn it code before the client's retry could use it.
        """
        if not mark_used(self.CODE_TYP, authorization_code.jti, authorization_code.exp):
            logger.warning('code was already used by a simultaneous request!')
            raise InvalidGrantError('Code was already used')

    def authenticate_user(self, authorization_code):
        return authorization_code.user_key.get()


class Proxy:
    """One OAuth server's proxy login.

    Each OAuth server subclasses this once, filling in the class attrs below.
    That subclass then also serves as a base class for the server's proxy login
    ``Callback`` views, which is how they get :meth:`finish`.
    """
    SERVER = None
    """authlib.oauth2.rfc6749.AuthorizationServer: this server."""
    AUTHORIZE_PATH = None
    """str: this server's authorization endpoint, eg ``/oauth/authorize``."""
    PROTO = None
    """protocol.Protocol: users must be bridged into this to log in here."""
    HIDE_LOGINS = ()
    """sequence of str: login buttons to hide, eg ``('mastodon', 'pixelfed')``."""

    # for oauth_dropins' FlashErrors
    ON_ERROR_REDIRECT_TO = '/'

    @classmethod
    def deny_reason(cls, user, params=None):
        """Returns why ``user`` isn't allowed to use this server, if they're not.

        The returned string is appropriate to show to the user.

        Checked at login and also afterward, eg on API requests and token
        refreshes, so that eg lapsed Bridgy Plus members lose access.

        Args:
          user (models.User)
          params (dict): the authorization request's parameters, if we're logging in

        Returns:
          str or None: None if they're allowed
        """
        reason = None

        # TODO: uncomment for Login with Bridgy launch
        if user.key.id() not in common.BETA_USER_IDS:  # and not user.is_donor:
            reason = 'Logging into apps requires Bridgy Plus.'

        # we bridge other protocols into PROTO, not PROTO into itself
        if isinstance(user, cls.PROTO):
            reason = f"{user.handle_or_id()} is already on {cls.PROTO.PHRASE}. Log in with an account from another network instead."

        if not user.is_enabled(cls.PROTO):
            reason = f"{user.handle_or_id()} isn't bridged to {cls.PROTO.PHRASE} yet."

        if reason:
            logger.info(reason)

        return reason

    @classmethod
    def grant_or_deny(cls, grant_user, state):
        """Finishes, or denies, the authorization request captured in ``state``.

        If :meth:`deny_reason` rejects ``grant_user``, flashes the reason and
        redirects back to the login page so that the user can choose another account.
        If the request is expired or invalid and doesn't have a usable redirect URI,
        flashes that and redirects to the home page. Other errors go back to the client.

        Args:
          grant_user (models.User): the resolved Bridgy Fed user, or None to deny
          state (str): the original authorize request's query string
        """
        req = OAuth2Request('GET', domains.host_url(cls.AUTHORIZE_PATH))

        try:
            req.payload = BasicOAuth2Payload(parse_authorize_query(state or ''))
            # get the grant first: it's what resolves a PAR request_uri back
            # into the parameters the client actually pushed, which is what
            # deny_reason needs to see
            grant = cls.SERVER.get_authorization_grant(req)
            if grant_user and (reason := cls.deny_reason(grant_user, req.payload.data)):
                flash(reason)
                return redirect(f'{cls.AUTHORIZE_PATH}?{state}')

            resp = cls.SERVER.create_authorization_response(
                request=req, grant_user=grant_user, grant=grant)
        except OAuth2Error as err:
            logger.info(err)
            resp = cls.SERVER.handle_error_response(None, err)

        # the code may be in the Location query or fragment or in the response body
        location, _ = urldefrag(resp.headers.get('Location', ''))
        location, _ = util.remove_query_param(location, 'code')
        body = resp.get_data(as_text=True) if resp.status_code >= 400 else ''
        logger.info(f'<< {resp.status_code} {body} Location: {location}')

        # we couldn't return this error to the client
        if resp.status_code >= 400:
            flash("This login request expired or isn't valid. Go back to the app and try again.")
            return redirect('/')

        return resp

    @classmethod
    def describe_scopes(cls, scope):
        """Describes requested scopes in English, to show the user.

        Args:
          scope (str): space-separated scopes

        Returns:
          list of str: Short phrases that explain each scope, eg "Know which account
          is yours" and "Create, update, and delete foo.bar records". Capitalized,
          without trailing periods. Empty if this server doesn't describe its scopes.
        """
        return []

    @classmethod
    def authorize_response(cls):
        """Renders the authorization prompt's login page."""
        try:
            parse_authorize_query(request.query_string.decode())
            grant = cls.SERVER.get_consent_grant()
        except OAuth2Error as err:
            logger.info(err)
            # anyone can register a client, so redirecting to it before the user has
            # done anything would be an open redirect
            # https://datatracker.ietf.org/doc/html/rfc9700#section-4.11.2
            if isinstance(err, InvalidClientError):
                # many Mastodon apps cache their client id and never re-register.
                # name and domain are unverified, so only use them as text here
                name = 'this app'
                try:
                    payload = jwt.decode(request.args.get('client_id'),
                                         options={'verify_signature': False})
                    name = payload.get('client_name') or name
                except jwt.InvalidTokenError:
                    pass

                domain = 'the app'
                redirect_uri = request.args.get('redirect_uri', '')
                if util.is_web(redirect_uri) and valid_redirect_uri(redirect_uri):
                    domain = urlparse(redirect_uri).hostname

                flash(f"Bridgy Fed doesn't recognize {name}'s registration. Clear {domain}'s data, eg its cookies and site data in your browser, and then try again. This may log you out of other accounts in the app.")
            else:
                flash("This login request expired or isn't valid. Go back to the app and try again.")
            return redirect('/')

        # only offer accounts that are bridged. deny_reason checks the rest
        auths = pages.get_logins()
        keys = [key for l in auths if (key := pages.login_to_user_key(l))]
        logins = [l for l in ndb.get_multi(keys)
                  if l and not isinstance(l, cls.PROTO) and l.is_enabled(cls.PROTO)]

        # ATProto logins that can't write, eg from /login, need to redo OAuth.
        # compare permissions, not strings, since eg transition:generic is enough
        needed = [perm for scope in atproto.OAUTH_WRITE_SCOPE.split()
                  for perm in permissions.parse(scope)]
        need_reauthorize = []
        for auth in auths:
            if isinstance(auth, BlueskyAuth) and auth.dpop_token:
                granted = (auth.scope() or '').split()
                if not all(permissions.allows(granted, perm) for perm in needed):
                    logger.info(f'{auth.key.id()} needs to redo OAuth, only has scope {granted}')
                    need_reauthorize.append(pages.login_to_user_key(auth))

        client = grant.client
        client_id = client.get_client_id()
        client_uri = client.client_metadata.get('client_uri')
        if not util.is_web(client_uri):
            client_uri = urljoin(client_id, '/') if util.is_web(client_id) else None

        client_name = (client.client_metadata.get('client_name')
                       or util.domain_from_link(client_uri)
                       or client_id)

        # client_name and client_uri are self-asserted, so show where the code
        # will actually go
        redirect_url = redirect_host = redirect_scheme = None
        parsed = urlparse(grant.redirect_uri)
        if util.is_web(grant.redirect_uri):
            redirect_url = urljoin(grant.redirect_uri, '/')
            # not util.domain_from_link, it returns None for some hosts, eg [::1]
            redirect_host = parsed.hostname
        elif grant.redirect_uri != OOB_REDIRECT_URI:
            redirect_scheme = parsed.scheme

        return common.render_template(
            'oauth_login.html',
            client_name=client_name,
            client_url=client_uri,
            redirect_url=redirect_url,
            redirect_host=redirect_host,
            redirect_scheme=redirect_scheme,
            state=request.query_string.decode(),
            permissions=cls.describe_scopes(grant.request.scope),
            existing_logins=logins,
            need_reauthorize=need_reauthorize,
            authorize_path=cls.AUTHORIZE_PATH,
            hide=cls.HIDE_LOGINS)

    @classmethod
    def consent_response(cls, state):
        """Handles the authorization prompt's consent POST.

        The user must be logged into the account they're granting, in this
        browser session. Otherwise anyone could POST someone else's ``user_key``
        and get an authorization code for their account.

        Args:
          state (str): the original authorize request's query string
        """
        grant_user = None

        if not request.form.get('deny') and (key := request.form.get('user_key')):
            try:
                key = Key(urlsafe=key)
            except (DecodeError, ValueError):
                logger.warning(f"couldn't decode user_key {key}")
                key = None

            if key in [pages.login_to_user_key(l) for l in pages.get_logins()]:
                grant_user = key.get()
            else:
                logger.warning(f'not logged in as {key}')

        return cls.grant_or_deny(grant_user, state)

    def finish(self, auth_entity, state=None):
        """``finish()`` for every backend's proxy login callback view.

        Resolves the oauth-dropins auth entity to a Bridgy Fed user via
        :func:`pages.login_to_user_key`, then hands off to :meth:`grant_or_deny`.
        """
        logger.info(f'auth_entity: {auth_entity.key if auth_entity else None}, state: {state}')

        if not auth_entity:
            flash("OK, you're not logged in.")
            return redirect('/')

        if (not (user_key := pages.login_to_user_key(auth_entity))
                or not (grant_user := user_key.get())):
            flash("That account isn't set up on Bridgy Fed yet.")
            return redirect(f'{self.AUTHORIZE_PATH}?{state}')

        return self.grant_or_deny(grant_user, state)
