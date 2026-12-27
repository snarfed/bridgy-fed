"""Flask application for frontend.

app.py has the full app with all modules imported. This is separate so that
we can import it in those modules without causing a circular import.
"""
import json
import logging
from pathlib import Path
import sys
from urllib.parse import urljoin

import arroba.server
from arroba import xrpc_identity, xrpc_actor, xrpc_repo, xrpc_server, xrpc_sync
from flask import Blueprint, Flask, g, request
from flask_caching import Cache
from werkzeug.middleware.proxy_fix import ProxyFix
from google.api_core.exceptions import PermissionDenied
from google.cloud.ndb import Key
from lexrpc.server import Redirect, Server
import oauth_dropins
from webutil import (
    appengine_info,
    appengine_config,
    flask_util,
)

import common
import memcache

logger = logging.getLogger(__name__)

app_dir = Path(__file__).parent

app = Flask(__name__, static_folder='static')
app.template_folder = './templates'
app.json.compact = False
app.config.from_pyfile(app_dir / 'config.py')
app.url_map.converters['regex'] = flask_util.RegexConverter
app.after_request(flask_util.default_modern_headers)
app.after_request(flask_util.no_cache_sessions)
app.post(flask_util.CSP_REPORT_PATH)(flask_util.csp_report)

# HTTP response cache. use with flask_util.cached
cache = Cache(app, config={
    'CACHE_TYPE': 'MemcachedCache',
    'CACHE_MEMCACHED_SERVERS': memcache.pickle_memcache,
})

# quick and dirty WAF, so that we don't incur the complexity and cost of using
# a GCP LB and Cloud Armor
#
# blocking abusive bots that ignore robots.txt. these replace the IP blocks we had in
# the App Engine firewall before this service moved to Cloud Run.
#
# TODO: move to datastore with webutil.models.Reloader?
# TODO: move to GCP ALB
BLOCKED_CIDRS = (
    # '2a03:2880::/32',     # Meta/Facebook
    # '57.141.0.0/16',      # Meta/Facebook
)
BLOCKED_USER_AGENTS = (
    'meta-externalagent',
)
app.before_request(flask_util.block(cidrs=BLOCKED_CIDRS,
                                    user_agents=BLOCKED_USER_AGENTS))

# CSRF protection. exempt endpoints that browser clients on other sites call with
# their own credentials, eg bearer tokens, not our session cookie
app.before_request(flask_util.block_cross_origin(exempt_paths=(
    '/api/',
    '/oauth/atproto/par',
    '/oauth/atproto/token',
    '/oauth/par',
    '/oauth/token',
    # embedded remote follow forms on users' own sites
    '/remote-follow',
    '/webmention',
    '/xrpc/',
)))

app.register_error_handler(Exception, flask_util.handle_exception)
app.register_error_handler(PermissionDenied, flask_util.handle_read_only_permission_denied)

od_path = Path(oauth_dropins.__file__).parent
app.register_blueprint(Blueprint(
    'oauth_dropins_static', __name__, static_folder=od_path / 'static',
    static_url_path='/oauth_dropins_static'))
app.register_blueprint(Blueprint(
    'oauth_dropins_fonts', __name__, static_folder=od_path / 'fonts',
    static_url_path='/fonts'))

@app.get('/.well-known/security.txt')
def security_txt():
    return app.send_static_file('security.txt')

@app.get('/<any(favicon.ico,robots.txt):filename>')
def static_file(filename):
    return app.send_static_file(filename)


# don't redirect API requests with blank path elements
app.url_map.merge_slashes = False
app.url_map.redirect_defaults = False

def cache_policy(key):
    """In memory ndb cache for the frontend: only DID doc Objects.

    We otherwise disable it here to save memory, but DID docs are small and
    loaded repeatedly within a request, eg by ATProto.status and handle.
    """
    if isinstance(key, Key):
        # https://github.com/googleapis/python-ndb/issues/987
        key = key._key

    return key and key.kind == 'Object' and str(key.id_or_name).startswith('did:')


ndb_context_kwargs = {
    **common.NDB_CONTEXT_KWARGS,
    'cache_policy': cache_policy,
}
app.wsgi_app = flask_util.ndb_context_middleware(
    app.wsgi_app, client=appengine_config.ndb_client, **ndb_context_kwargs)

# make Flask's request info (request.url etc) reflect the actual end user's HTTP
# request (https, host, etc), based on X-Forwarded-* etc headers
#
# https://docs.cloud.google.com/functions/docs/reference/headers
# https://werkzeug.palletsprojects.com/en/stable/middleware/proxy_fix/
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_for=1)

# we don't support password login. atproto_oauth implements getSession on OAuth.
for nsid in (
    'com.atproto.server.createSession',
    'com.atproto.server.refreshSession',
):
    del arroba.server.server._methods[nsid]


@arroba.server.server.method('com.atproto.sync.getRepo', override=True)
def get_repo(input, **kwargs):
    """Redirects to Hubble, since getRepo is too expensive for us to serve.

    https://github.com/snarfed/arroba/issues/93
    """
    if request.headers.get('Authorization'):
        return xrpc_sync.get_repo(input, **kwargs)

    raise Redirect(
        urljoin('https://bridgy-hubble.microcosm.blue/', request.full_path),
        status=302)
