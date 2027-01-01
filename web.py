"""Webmention protocol with microformats2 in HTML, aka the IndieWeb stack."""
from datetime import timedelta, timezone
import difflib
import logging
import re
import statistics
import urllib.parse
from urllib.parse import quote, urlencode, urljoin, urlparse
from xml.etree import ElementTree

import brevity
from flask import redirect, request
from google.cloud import ndb
from google.cloud.ndb import ComputedProperty
from google.cloud.ndb.key import _MAX_KEYPART_BYTES
from granary import as1, as2, atom, microformats2, rss
from markupsafe import Markup
import mf2util
from oauth_dropins import indieauth
from webutil import flask_util, util
from webutil.appengine_config import tasks_client
from webutil import appengine_info
from webutil.flask_util import (
    canonicalize_request_domain,
    cloud_tasks_only,
    error,
    flash,
    FlashErrors,
)
from webutil.util import domain_from_link, json_dumps, json_loads
from webutil import webmention
from requests import HTTPError, RequestException
from requests.auth import HTTPBasicAuth
from werkzeug.exceptions import BadGateway, BadRequest, HTTPException, NotFound

import common
from common import (
    CACHE_CONTROL,
    create_task,
    disable_if_read_only,
    render_template,
)
import domains
from domains import (
    DOMAIN_RE,
    DOMAINS,
    host_url,
    PRIMARY_DOMAIN,
    PROTOCOL_DOMAINS,
    SUPERDOMAIN,
)
from flask_app import app
import ids
import memcache
import models
from models import Object, PROTOCOLS, User
from protocol import Protocol

logger = logging.getLogger(__name__)

FEED_TYPES = {
    atom.CONTENT_TYPE.split(';')[0]: 'atom',
    rss.CONTENT_TYPE.split(';')[0]: 'rss',
    rss.CONTENT_TYPE_RDF.split(';')[0]: 'rss',
    # https://stackoverflow.com/questions/4832357/whats-the-difference-between-text-xml-vs-application-xml-for-webservice-respons
    'application/xml': 'xml',
    'text/xml': 'xml',
    # https://indieweb.org/h-feed#Discovery
    'text/mf2+html': 'html',
}
MIN_FEED_POLL_PERIOD = timedelta(hours=2)
MAX_FEED_POLL_PERIOD = timedelta(days=1)
MAX_FEED_ITEMS_PER_POLL = 10

# populated into Web.redirects_error
OWNS_WEBFINGER = 'This site serves its own Webfinger, and likely ActivityPub too.'

HOST_META_CONTENT_TYPES = {
    # https://datatracker.ietf.org/doc/html/rfc6415#section-3
    'application/xrd+xml',
    'application/xml',
    # https://datatracker.ietf.org/doc/html/rfc6415#appendix-A
    'application/json',
    'application/jrd+json',
}


def is_valid_domain(domain, allow_internal=True):
    """Returns True if this is a valid domain we can use, False otherwise.

    Args:
      domain (str):
      allow_internal (bool): whether to return True for internal domains
        like ``fed.brid.gy``, ``bsky.brid.gy``, etc

    Valid means TLD is ok, not blacklisted, etc.
    """
    if not domain or not DOMAIN_RE.fullmatch(domain):
        # logger.debug(f"{domain} doesn't look like a domain")
        return False

    if Web.is_blocklisted(domain, allow_internal=allow_internal):
        # logger.debug(f'{domain} is blocklisted')
        return False

    tld = domain.split('.')[-1]
    if tld not in brevity.TLDS:
        # logger.info(f"{domain} looks like a domain but {tld} isn't a TLD")
        return False

    return True


class Web(User, Protocol):
    """Web user and webmention protocol implementation.

    The key name is the domain.
    """
    ABBREV = 'web'
    ''
    PHRASE = 'the web'
    ''
    OTHER_LABELS = ('webmention',)
    ''
    LOGO_EMOJI = '🌐'  # used to be 🕸️
    ''
    CONTENT_TYPE = common.CONTENT_TYPE_HTML
    ''
    MIME_TYPES = (common.CONTENT_TYPE_HTML.split(';')[0], *FEED_TYPES)
    ''
    DEFAULT_ENABLED_PROTOCOLS = ()
    ''
    SUPPORTED_AS1_TYPES = (
        tuple(as1.ACTOR_TYPES)
        + tuple(as1.POST_TYPES)
        + tuple(as1.CRUD_VERBS)
        + tuple(as1.RSVP_VERB_TO_COLLECTION)
        + ('audio', 'bookmark', 'event', 'follow', 'image', 'like', 'share',
           'stop-following', 'video')
    )
    ''
    USES_OBJECT_FEED = True
    ''
    HTML_PROFILES = True
    ''
    CHECK_FETCHED_IDS = False
    "web pages are also loaded for link previews and to determine protocols, so their final URLs after redirects are often legitimately on other domains, eg URL shorteners. :meth:`models.Object.as1` handles redirects to other domains instead."

    has_redirects = ndb.BooleanProperty()
    ''
    redirects_error = ndb.TextProperty()
    ''
    last_webmention_in = ndb.DateTimeProperty(tzinfo=timezone.utc)
    ''
    last_polled_feed = ndb.DateTimeProperty(tzinfo=timezone.utc)
    ''
    feed_last_item = ndb.StringProperty()
    """str: feed item id (URL)"""
    feed_etag = ndb.StringProperty()
    ''
    feed_last_modified = ndb.StringProperty()
    ''

    atproto_last_chat_log_cursor = ndb.StringProperty()
    """Only used by protocol bot users in Bluesky, for polling their chat
    messages with ``chat.bsky.convo.getLog``.
    """

    ap_subdomain = ndb.StringProperty(
        choices=[domain.removesuffix('.brid.gy')
                 for domain in PROTOCOL_DOMAINS + (PRIMARY_DOMAIN,)],
        default='web')
    """Originally, BF served Web users' AP actor ids on fed.brid.gy, eg
    https://fed.brid.gy/snarfed.org . When we started adding new protocols, we
    switched to per-protocol subdomains, eg https://web.brid.gy/snarfed.org .
    However, we need to preserve the old users' actor ids as is.

    Also, our per-protocol bot accounts in ActivityPub are on their own
    subdomains, eg @bsky.brid.gy@bsky.brid.gy.

    So, this property tracks which subdomain a given Web user's AP actor uses.
    """

    # OLD. some stored entities still have these; do not reuse.
    # superfeedr_subscribed = ndb.DateTimeProperty(tzinfo=timezone.utc)
    # superfeedr_subscribed_feed = ndb.StringProperty()
    # has_hcard = ndb.BooleanProperty()

    @classmethod
    def _get_kind(cls):
        return 'MagicKey'

    def _pre_put_hook(self):
        """Validate domain id, don't allow upper case or invalid characters."""
        super()._pre_put_hook()
        id = self.key.id()
        assert is_valid_domain(id), id
        assert id.lower() == id, f'upper case is not allowed in Web key id: {id}'

    @classmethod
    def get_or_create(cls, id, allow_opt_out=False, verify=None, **kwargs):
        """Normalize domain, then pass through to :meth:`User.get_or_create`.

        Normalizing currently consists of lower casing and removing leading and
        trailing dots.

        Args:
          verify (bool): whether to call :meth:`verify` to load h-card, check
            redirects, etc. Defaults to calling it only if the user is new.
        """
        # normalize id (domain)
        if not (key := cls.key_for(id, allow_opt_out=True)):
            return None

        domain = key.id()
        is_bot = util.domain_or_parent_in(domain, [SUPERDOMAIN.strip('.')])
        if is_bot and not appengine_info.DEBUG:
            return super().get_by_id(domain)

        user = super().get_or_create(domain, allow_opt_out=True, **kwargs)
        if not user:
            return None

        if verify or (verify is None and not user.existing):
            user = user.verify()

        if not allow_opt_out and user.status:
            return None

        # don't poll a new user's feed until they've opted into bridging
        if not user.existing and not is_bot and user.enabled_protocols:
            create_task(queue='poll-feed', domain=user.key.id())

        return user

    @ndb.ComputedProperty
    def handle(self):
        """Returns this user's domain, eg ``user.com``.

        Ignores any custom username; use :meth:`username` for that.
        """
        return self.key.id()

    @ndb.ComputedProperty
    def verified_domain(self):
        """Returns this user's domain, ie the key id."""
        return self.key.id()

    def handle_as(self, to_proto, short=False):
        """Special case ActivityPub to use custom username."""
        if to_proto in ('activitypub', 'ap', PROTOCOLS['ap']):
            if self.has_redirects:
                handle = f'@{self.username()}@{self.key.id()}'
            else:
                handle = f'@{self.key.id()}@{self.ap_subdomain}{SUPERDOMAIN}'
            return handle.rsplit('@', maxsplit=1)[0] if short else handle

        return super().handle_as(to_proto, short=short)

    def id_as(self, to_proto):
        """Special case ActivityPub to use ``ap_subdomain``."""
        if isinstance(to_proto, str):
            to_proto = PROTOCOLS[to_proto]

        converted = ids.translate_user_id(id=self.key.id(), from_=self,
                                          to=to_proto)

        if to_proto.LABEL == 'activitypub':
            other = 'web' if self.ap_subdomain == 'fed' else 'fed'
            converted = converted.replace(f'https://{other}.brid.gy/',
                                          f'https://{self.ap_subdomain}.brid.gy/')

        return converted

    web_url = User.profile_id

    def id_uri(self):
        return self.web_url()

    def is_web_url(self, url):
        return super().is_web_url(url, ignore_www=True)

    def is_profile(self, obj):
        if obj.key and self.is_web_url(obj.key.id()):
            return True

        return super().is_profile(obj)

    def user_page_path(self, rest=None, **kwargs):
        """Always prefer domain (id)."""
        kwargs['prefer_id'] = True
        return super().user_page_path(rest=rest, **kwargs)

    def username(self):
        """Returns the user's preferred username.

        Uses stored representative h-card if available, falls back to id.

        Returns:
          str:
        """
        id = self.key.id()

        if self.obj and self.obj.as1:
            for url in (util.get_list(self.obj.as1, 'url') +
                        util.get_list(self.obj.as1, 'urls')):
                url = url.get('value') if isinstance(url, dict) else url
                if url and url.startswith('acct:'):
                    try:
                        urluser, urldomain = util.parse_acct_uri(url)
                    except ValueError as e:
                        continue
                    if urldomain == id:
                        logger.info(f'Found custom username: {urluser}')
                        return urluser

        # logger.debug(f'Defaulting username to key id {id}')
        return id

    @ndb.ComputedProperty
    def status(self):
        if self.key.id() in DOMAINS:
            return None

        if self.manual_opt_out is not None:
            return super().status

        if self.redirects_error == OWNS_WEBFINGER:
            # looks like this site is already its own fediverse server
            return 'owns-webfinger'

        url, _ = self.feed_url()
        if (not url and not self.webmention_endpoint() and not self.last_webmention_in
                and not self.has_redirects):
            return 'no-feed-or-webmention'

        return super().status

    def verify(self):
        """Fetches site a couple ways to check for redirects and h-card.

        If the webfinger fetch fails temporarily, keeps the existing
        :attr:`has_redirects` and :attr:`redirects_error`.

        Returns:
          web.Web: self
        """
        domain = self.key.id()
        logger.info(f'Verifying {domain}')

        # check webfinger redirect
        path = f'/.well-known/webfinger?resource=acct:{domain}@{domain}'
        try:
            url = urljoin(self.web_url(), path)
            resp = util.requests_get(url, gateway=False)
            domain_urls = ([f'https://{domain}/' for domain in DOMAINS]
                           + [domains.host_url()])
            expected = [urljoin(url, path) for url in domain_urls]
            got = urllib.parse.unquote(resp.url or '')

            err = HTTPError(response=resp)
            if got not in expected and util.is_temporary_failure(err):
                raise err

            self.has_redirects = got in expected
            if resp.url:
                if self.has_redirects:
                    self.redirects_error = None
                else:
                    # check host-meta to see if they serve their own Webfinger
                    resp = util.requests_get(
                        urljoin(self.web_url(), '/.well-known/host-meta'),
                        gateway=False)
                    err = HTTPError(response=resp)
                    if util.is_temporary_failure(err):
                        raise err

                    if (resp.status_code == 200
                            and util.content_type(resp) in HOST_META_CONTENT_TYPES
                            and domain_from_link(resp.url) not in DOMAINS):
                        logger.info(f"{domain} serves Webfinger! probably a fediverse server")
                        self.redirects_error = OWNS_WEBFINGER
                    else:
                        diff = '\n'.join(difflib.Differ().compare([got], [expected[0]]))
                        self.redirects_error = f'Current vs expected:\n{diff}'
            else:
                lines = [url, f'  returned HTTP {resp.status_code}']
                if resp.url and resp.url != url:
                    lines[1:1] = ['  redirected to:', resp.url]
                self.redirects_error = '\n'.join(lines)
        except RequestException as e:
            logger.info(f"Couldn't check {domain}'s webfinger", exc_info=True)
            if not util.is_temporary_failure(e):
                self.has_redirects = False
                self.redirects_error = None

        # check home page
        if not getattr(self, 'existing', None) == False:  # ie this is a new user
            self.reload_profile(gateway=True, raise_=False)

        self.update(has_redirects=self.has_redirects,
                    redirects_error=self.redirects_error)
        return self

    @classmethod
    def key_for(cls, id, allow_opt_out=False):
        """Returns the :class:`ndb.Key` for a given id.

        If id is a domain, uses it as is. If it's a home page URL or fed.brid.gy
        or web.brid.gy AP actor URL, extracts the domain and uses that. Strips
        leading ``www.`` unless the domain is in :const:`ids.WWW_DOMAINS`.
        Otherwise, returns None.

        Args:
          id (str)
          allow_opt_out (bool): whether to allow users who are currently opted out

        Returns:
        ndb.Key or None:
        """
        if not id:
            return None

        id = id.lower().strip('.')
        if util.is_web(id):
            parsed = urlparse(id)
            if parsed.path in ('', '/'):
                id = parsed.netloc

        if is_valid_domain(id, allow_internal=True):
            id = ids.normalize_user_id(id=id, proto=cls)
            return super().key_for(id, allow_opt_out=allow_opt_out)

        return None

    @classmethod
    def owns_id(cls, id):
        """Returns True on domains and internal URLs, None on other URLs.

        All web pages are http(s) URLs, but not all http(s) URLs are web pages.
        """
        if not id:
            return False
        elif is_valid_domain(id, allow_internal=True):
            return True

        if not util.is_web(id):
            return False

        domain = domain_from_link(id)
        if domain == PRIMARY_DOMAIN or domain in PROTOCOL_DOMAINS:
            return True

        # we allowed internal domains for protocol bot actors above, but we
        # don't want to allow non-homepage URLs on those domains, eg
        # https://bsky.brid.gy/foo, so don't allow internal here
        if is_valid_domain(domain, allow_internal=False):
            return None

        return False

    @classmethod
    def id_type(cls, id):
        """Bare domains are users, other URLs are web pages.

        A home page URL is unclear: it identifies the user, but it's also that
        user's profile object id.
        """
        if is_valid_domain(id, allow_internal=True):
            return ids.IdType.USER
        elif cls.owns_id(id) is not False and not util.is_homepage(id):
            return ids.IdType.OBJECT

    @classmethod
    def owns_handle(cls, handle, allow_internal=False):
        if handle == PRIMARY_DOMAIN or handle in PROTOCOL_DOMAINS:
            return True
        elif not is_valid_domain(handle, allow_internal=allow_internal):
            return False

    @classmethod
    def handle_to_id(cls, handle):
        assert cls.owns_handle(handle) is not False
        return handle

    @classmethod
    def target_for(cls, obj, shared=False):
        """Returns `obj`'s id, as a URL webmention target."""
        # TODO: we have entities in prod that fail this, eg
        # https://indieweb.social/users/bismark has source_protocol webmention
        # assert obj.source_protocol in (cls.LABEL, cls.ABBREV, 'ui', None), str(obj)

        if not util.is_web(obj.key.id()):
            logger.warning(f"{obj.key.id()} is source_protocol web but id isn't a URL!")
            return None

        return obj.key.id()

    def feed_url(self):
        """Returns this web site's RSS, Atom, or HTML h-feed URL and type, if any.

        Prefers RSS and Atom, then ``rel="alternate"`` links with type
        ``text/mf2+html``, then an h-feed on the home page itself.

        Uses a ``has-h-feed`` top level boolean field in ``self.obj.mf2``,
        set in :meth:`Web.fetch``.

        Returns:
          (str, type) or (None, None): type is ``atom``, ``rss``, ``xml``, or
          ``html``
        """
        if not self.obj or not self.obj.mf2:
            return None, None

        feeds = []
        for url, info in self.obj.mf2.get('rel-urls', {}).items():
            type = FEED_TYPES.get(info.get('type', '').split(';')[0])
            if 'alternate' in info.get('rels', []) and type:
                feeds.append((url, type))

        # sort is stable, so this keeps page order otherwise
        feeds.sort(key=lambda feed: feed[1] == 'html')
        if feeds:
            return feeds[0]

        if self.obj.mf2.get('has-h-feed'):
            return self.profile_id(), 'html'

        return None, None

    def webmention_endpoint(self):
        """Returns this web site's webmention endpoint, if any.

        Returns:
          str: webmention endpoint URL
        """
        if self.obj and self.obj.mf2:
            for url, info in self.obj.mf2.get('rel-urls', {}).items():
                if 'webmention' in info.get('rels', []):
                    return url

    def micropub_endpoint(self):
        """Returns this web site's Micropub endpoint, if any.

        Reloads the stored home page first if it's older than
        :const:`protocol.OBJECT_REFRESH_AGE`. If that fails, uses the stored copy.

        https://micropub.spec.indieweb.org/#endpoint-discovery

        Returns:
          str: Micropub endpoint URL
        """
        if obj := self.load(self.profile_id(), raise_=False):
            self.obj = obj

        if self.obj and self.obj.mf2:
            for url, info in self.obj.mf2.get('rel-urls', {}).items():
                if 'micropub' in info.get('rels', []):
                    return url

    @classmethod
    def send(to_cls, obj, target, from_user=None, orig_obj_id=None, **kwargs):
        """Sends a webmention to a given webmention target URL.

        See :meth:`Protocol.send` for details.

        Returns False if the target URL doesn't advertise a webmention endpoint,
        or if webmention/microformats2 don't support the activity type.
        https://fed.brid.gy/docs#error-handling
        """
        targets = as1.targets(obj.as1)
        if not (target in targets or
                # homepage, check domain too
                (urlparse(target).path.strip('/') == ''
                 and domain_from_link(target) in targets)):
            logger.debug(f'Skipping sending to {target} , not a target in the object')
            return False

        if to_cls.is_blocklisted(target):
            logger.info(f'Skipping sending to blocklisted {target}')
            return False

        source_id = ids.translate_object_id(
            id=obj.key.id(), from_=PROTOCOLS.get(obj.source_protocol), to=Web)
        source_url = quote(source_id, safe=':/%+')
        logger.info(f'Sending webmention from {source_url} to {target}')

        # we only send webmentions for responses. for sending normal posts etc
        # to followers, we just update our stored objects (elsewhere) and web
        # users consume them via feeds.
        endpoint = webmention_discover(target).endpoint
        if not endpoint:
            return False

        webmention.send(endpoint, source_url, target)
        return True

    @classmethod
    def load(cls, id, **kwargs):
        """Wrap :meth:`Protocol.load` to convert domains to homepage URLs."""
        if DOMAIN_RE.fullmatch(id):
            id = f'https://{id}/'

        return super().load(id, **kwargs)

    @classmethod
    def native_id(cls, obj):
        """Returns the fetched page's final URL, after redirects."""
        if obj.mf2:
            return obj.mf2.get('url')

    @classmethod
    def fetch(cls, obj, gateway=False, check_backlink=False, internal=False,
              authorship_fetch_mf2=True, metaformats=None, csv=False, **kwargs):
        """Fetches a URL over HTTP and extracts its microformats2.

        Follows redirects, but doesn't change the original URL in ``obj``'s id!
        :class:`google.cloud.ndb.model.Model` doesn't allow that anyway, but more
        importantly, we want to preserve that original URL becase other objects
        may refer to it instead of the final redirect destination URL.

        See :meth:`Protocol.fetch` for other background.

        Args:
          obj (Object)
          gateway (bool): passed through to
            :func:`webutil.util.fetch_mf2`
          check_backlink (bool): optional, whether to require a link to Bridgy
            Fed. Ignored if the URL is a homepage, ie has no path.
          authorship_fetch_mf2 (bool): optional, when running the authorship
            algorithm, fetch author URL if necessary
          csv (bool): if True, fetch CSV instead of microformatted HTML
          internal (bool): whether to allow internal domains like bsky.brid.gy
          kwargs: ignored
        """
        url = obj.key.id()

        if (id := models.maybe_truncate_key_id(url)) != url:
            obj.key = Object(id=id).key

        if not util.is_web(url) or not util.is_url(url):
            logger.info(f'{url} is not a URL')
            return False

        if csv:
            return cls._fetch_csv(obj, url, gateway=gateway)

        is_homepage = util.is_homepage(url)
        if is_homepage:
            domain = domain_from_link(url)
            if domain == PRIMARY_DOMAIN or domain in PROTOCOL_DOMAINS:
                profile = util.read(f'{domain}.as2.json')
                if profile:
                    obj.as2 = json_loads(profile)
                    return True
                return False

        if not internal and util.domain_or_parent_in(url, DOMAINS):
            return False

        require_backlink = (domains.host_url().rstrip('/')
                            if check_backlink and not is_homepage
                            else None)
        if metaformats is None:
            # default to only for homepages
            metaformats = is_homepage

        try:
            parsed = util.fetch_mf2(url, gateway=gateway, metaformats=metaformats,
                                    require_backlink=require_backlink, cache=True)
        except ValueError as e:
            error(str(e))

        if parsed is None or not parsed.get('items'):
            if parsed and not Object.get_by_id(obj.key.id()):
                # we got valid HTML. save the Object so that we know this URL is web.
                # don't overwrite an existing Object, we'd lose its copies etc!
                # https://github.com/snarfed/bridgy-fed/issues/2813
                obj.source_protocol = 'web'
                obj.put()
            logger.info(f'No microformats2 found in {url}')
            return False

        # find mf2 item
        if is_homepage:
            logger.info(f"{url} is user's web url")
            parsed_url = (parsed['url'] or '').rstrip('/')
            # try both with and without trailing slash
            entry = (mf2util.representative_hcard(parsed, parsed_url)
                     or mf2util.representative_hcard(parsed, parsed_url + '/'))
            if not entry:
                if parsed.get('rel-urls'):
                    # No h-card, but the page may still have feed/webmention
                    # links. Fall back to a minimal profile so that we still
                    # pick up rel=alternate feeds in feed_url() instead of
                    # falsely reporting no-feed-or-webmention.
                    logger.info(f"No representative h-card on {parsed['url']}, "
                                "falling back to minimal profile")
                    entry = {'type': ['h-card'],
                             'properties': {'url': [url]}}
                else:
                    error(f"Couldn't find a representative h-card (http://microformats.org/wiki/representative-h-card-parsing) on {parsed['url']}")
            logger.info(f'Found representative h-card')
            # handle when eg https://user.com/ redirects to https://www.user.com/
            # we need to store this as https://user.com/
            if parsed['url'] != url:
                logger.info(f'overriding {parsed["url"]} with {url}')
                entry['properties'].setdefault('url', []).insert(0, url)
                if rel_url := parsed['rel-urls'].pop(parsed['url'], None):
                    parsed['rel-urls'][url] = rel_url
                parsed['url'] = url

        else:
            entry = mf2util.find_first_entry(parsed, ['h-entry'])
            if not entry:
                error(f'No microformats2 h-entry found in {url}')

        # discard uid if set; we use URL as id
        props = entry.setdefault('properties', {})
        if 'uid' in props:
            logger.info(f'Discarding uid property: {props["uid"]}')
            props.pop('uid')

        # store final URL in mf2 object
        # also store `has-h-feed` boolean if there's an h-feed on the page.
        # used in feed_url, poll_feed
        if is_homepage:
            entry.setdefault('rel-urls', {}).update(parsed.get('rel-urls', {}))
            entry.setdefault('type', ['h-card'])
            if mf2util.find_first_entry(parsed, ['h-feed']):
                logger.info('Found h-feed')
                entry['has-h-feed'] = True
        else:
            # only keep rel alternate and canonical, ie potential
            # FEP-fffd proxy links
            if rel_urls := {
                    url: info for url, info in parsed.get('rel-urls', {}).items()
                    if set(info.get('rels', [])) & set(as1.PROXY_LINK_RELS)}:
                entry['rel-urls'] = rel_urls
        if parsed['url']:
            entry['url'] = parsed['url']
        logger.info(f'Extracted microformats2 entry: {json_dumps(entry)[:500]}')

        if not is_homepage:
            # default actor/author to home page URL
            authors = props.setdefault('author', [])
            if not microformats2.get_string_urls(authors):
                homepage = urljoin(parsed.get('url') or url, '/')
                logger.info(f'Defaulting author URL to {homepage}')
                if authors and isinstance(authors[0], dict):
                    authors[0]['properties']['url'] = [homepage]
                else:
                    authors.insert(0, homepage)

            # run full authorship algorithm if necessary:
            # https://indieweb.org/authorship
            # duplicated in microformats2.json_to_object
            author = util.get_first(props, 'author')
            if not isinstance(author, dict):
                logger.info(f'Fetching full authorship for author {author}')
                fetch_fn = util.fetch_mf2 if authorship_fetch_mf2 else None
                try:
                    author = mf2util.find_author({'items': [entry]}, hentry=entry,
                                                 fetch_mf2_func=fetch_fn)
                except (ValueError, TypeError) as e:
                    logger.warning(e)
                    author = None
                logger.debug(f'Got: {author}')
                if author:
                    props['author'] = util.trim_nulls([{
                        "type": ['h-card'],
                        'properties': {
                            field: [author[field]] if author.get(field) else []
                            for field in ('name', 'photo', 'url')
                        },
                    }])

        obj.mf2 = entry
        return True

    @classmethod
    def _fetch_csv(cls, obj, url, gateway=False):
        """Fetches a CSV URL over HTTP.

        See :meth:`fetch` for background.

        Args:
          obj (Object)
          url (str)
          gateway (bool): passed through to
            :func:`webutil.util.requests_get`
        """
        resp = util.requests_get(url, gateway=gateway)

        type = util.content_type(resp)
        if type not in ('text/csv', 'text/plain'):
            logging.warning(f'{url} is {type}, expected text/csv or text/plain')
            return False

        obj.populate(csv=resp.text, is_csv=True, source_protocol='web')
        return True

    @classmethod
    def _convert(cls, obj, from_user=None, **kwargs):
        """Converts a :class:`Object` to HTML.

        Args:
          obj (models.Object)
          from_user (models.User): user (actor) this activity/object is from
          kwargs: unused

        Returns:
          str:
        """
        if not obj or not obj.as1:
            return ''

        obj_as1 = obj.as1
        if from_user and not from_user.is_enabled(cls):
            error(f'{from_user.key.id()} => {cls.LABEL} not enabled')

        if from_proto := obj.owner_protocol():
            # fill in author/actor if available
            for field in 'author', 'actor':
                val = as1.get_object(obj_as1, field)
                if val.keys() == set(['id']) and val['id']:
                    loaded = from_proto.load(
                        ids.profile_id(id=val['id'], proto=from_proto), raise_=False)
                    if loaded and loaded.as1:
                        obj_as1 = {**obj_as1, field: {**loaded.as1, 'id': val['id']}}
        else:
            logger.debug(f'Not hydrating actor or author due to source_protocol {obj.source_protocol}')

        extra = ''
        if from_user and from_user.is_profile(obj):
            for uri in from_user.all_ids(default_protocols=True, except_=cls):
                extra += f'<a rel="me" href="{uri}"></a>\n'

        html = microformats2.activities_to_html([cls.translate_ids(obj_as1)],
                                                extra=extra)

        # add HTML meta redirect to source page. should trigger for end users in
        # browsers but not for webmention receivers (hopefully).
        url = util.get_url(obj_as1) or obj_as1.get('id') or obj.key.id()
        if util.is_web(url):
            utf8 = '<meta charset="utf-8">'
            refresh = f'<meta http-equiv="refresh" content="0;url={url}">'
            html = html.replace(utf8, utf8 + '\n' + refresh)

        return html


@app.get('/web-site')
@canonicalize_request_domain(PRIMARY_DOMAIN)
@flask_util.headers(CACHE_CONTROL)
@disable_if_read_only
def enter_web_site():
    return render_template('enter_web_site.html')


@app.post('/web-site')
@disable_if_read_only
def enable_web_site():
    common.log_request()
    url = request.values['url']

    # this normalizes and lower cases domain
    try:
        domain = ids.normalize_user_id(id=url, proto=Web)
    except (ValueError, AssertionError):
        logger.info(f'bad web id? {url}', exc_info=True)
        domain = None

    invalid_msg = Markup('{} is not a <a href="/docs#web-get-started">valid or supported web site</a>').format(
        util.linkify(url, pretty=True))
    if not domain or not is_valid_domain(domain, allow_internal=False):
        flash(invalid_msg)
        return render_template('enter_web_site.html'), 400

    if util.is_web(url) and urlparse(url).path.strip('/'):
        flash('Only top-level web sites and domains are supported.')
        return render_template('enter_web_site.html'), 400

    try:
        user = Web.get_or_create(domain, allow_opt_out=True, reload=True,
                                 verify=True)
    except BaseException as e:
        code, body = util.interpret_http_exception(e)
        if code:
            flash(f"Couldn't load {url}: {e}")
            return render_template('enter_web_site.html')
        raise

    if not user:
        flash(invalid_msg)
        return render_template('enter_web_site.html'), 400

    user.update()

    if user.redirects_error == OWNS_WEBFINGER:
        flash(f'{url} looks like a fediverse server! Try a normal web site.')
        return render_template('enter_web_site.html'), 400

    if user.status:
        desc = user.status_description() or user.status
        flash(Markup('Sorry, we can\'t bridge {domain}: {desc}. <a href="/docs#web-get-started">More details.</a>').format(domain=domain, desc=desc))
        return render_template('enter_web_site.html'), 400

    # only actually bridge once the user has confirmed on confirm_web_site.html
    if not request.values.get('confirm'):
        if {'activitypub', 'atproto'} <= set(user.enabled_protocols):
            flash(f'{domain} is already bridged!')
            return redirect(user.user_page_path())

        return render_template(
            'confirm_web_site.html',
            user=user,
            PROTOCOLS=PROTOCOLS,
            Nostr=PROTOCOLS['nostr'],
            Farcaster=PROTOCOLS['farcaster'],
        )

    for label in 'activitypub', 'atproto':
        proto = PROTOCOLS[label]
        try:
            user.enable_protocol(proto)
        except BaseException as e:
            code, _ = util.interpret_http_exception(e)
            if not code:
                raise
            msg = str(e)
            if (isinstance(e, common.ErrorButDoNotRetryTask)
                    and (resp := e.get_response()) and resp.is_json):
                msg = resp.json['error']
            logger.info(f"Couldn't enable {label} for {domain}: {msg}")
            flash(f"Couldn't enable bridging to {proto.PHRASE}: {msg}")

    create_task(queue='poll-feed', domain=domain)
    return redirect(user.user_page_path())


@app.post('/webmention')
def webmention_external():
    """Handles inbound webmentions, enqueues tasks to process."""
    common.log_request()

    source = flask_util.get_required_param('source').strip()
    if Web.owns_id(source) is False:
        error(f'Bad URL {source}')
    elif urlparse(source).scheme != 'https':
        error('source URLs must be https (with SSL)')

    domain = domain_from_link(source, minimize=False)
    if not domain:
        error(f'Bad source URL {source}')

    user = Web.get_by_id(domain)
    if not user:
        error(f'No user found for domain {domain}')

    if not appengine_info.READ_ONLY:
        user.update(last_webmention_in=util.now())

    form = request.form.to_dict()
    form.pop('internal', None)  # don't let external clients set internal
    if request.headers.get('Authorization') == app.config['SECRET_KEY']:
        form['internal'] = 'true'

    return create_task('webmention', **form)


def poll_feed(user, feed_url, rel_type):
    """Fetches a :class:`Web` site's feed and delivers new/updated posts.

    Args:
      user (Web)
      feed_url (str)
      rel_type (str): feed type from :meth:`Web.feed_url`, usually ``atom``,
        ``rss``, or ``html``

    Returns:
      list of dict AS1 activities: the first :const:`MAX_FEED_ITEMS_PER_POLL`
      items in the feed, including ones we've already seen, for estimating
      posting frequency
    """
    user.last_polled_feed = util.now()

    # fetch feed
    headers = {}
    if user.feed_etag:
        headers['If-None-Match'] = user.feed_etag
    if user.feed_last_modified:
        headers['If-Modified-Since'] = user.feed_last_modified
    resp = util.requests_get(feed_url, headers=headers, gateway=True)

    # update user
    user.feed_etag = resp.headers.get('ETag')
    user.feed_last_modified = resp.headers.get('Last-Modified')

    # parse feed
    content_type = util.content_type(resp)
    type = FEED_TYPES.get(content_type)
    if resp.status_code == 304:
        logger.info('Feed is unchanged since last poll')
        return []
    elif rel_type == 'html':
        activities = microformats2.html_hfeed_to_as1(resp, implied=False)
        if not activities:
            # has-h-feed is set in Web.fetch
            if user.obj.mf2.get('has-h-feed'):
                logger.info('Home page no longer has an h-feed with entries')
                user.obj.update(lambda obj: obj.mf2.pop('has-h-feed', None))
            raise ValueError(f'No h-feed with entries in {feed_url}')
    elif type == 'atom' or (type == 'xml' and rel_type == 'atom'):
        activities = atom.atom_to_activities(resp.text)
    elif type == 'rss' or (type == 'xml' and rel_type == 'rss'):
        activities = rss.to_activities(resp.text)
    else:
        raise ValueError(f'Unknown feed type {content_type}')

    items = []  # (id, activity) tuples
    for activity in activities:
        # default actor and author to user
        activity.setdefault('actor', {}).setdefault('id', user.profile_id())
        obj = activity.setdefault('object', {})
        obj.setdefault('author', {}).setdefault('id', user.profile_id())

        # use URL as id since some feeds use non-URL (eg tag URI) ids
        for elem in obj, activity:
            if url := elem.get('url'):
                elem['id'] = elem['url']
        activity.setdefault('id', obj.get('id'))

        logger.debug(f'Converted to AS1: {json_dumps(activity, indent=2)}')

        id = Object(our_as1=activity).as1.get('id')
        if not id:
            logger.warning('No id or URL!')
        elif Web.owns_id(id) is False:
            logger.warning(f'Skipping bad id {id}')
        else:
            items.append((id, activity))

    if rel_type == 'html':
        # h-feeds aren't always reverse chronological, eg h-events are often sorted
        # by start time (eg events.indieweb.org), so we can't use feed_last_item.
        # skip items we've already seen instead.
        keys = [Object(id=id).key for id, _ in items]
        seen = [obj.key.id() for obj in ndb.get_multi(keys) if obj]
        if seen:
            logger.info(f'Already seen {len(seen)} h-feed items, skipping them')
        items = [(id, activity) for id, activity in items if id not in seen]

    if len(items) > MAX_FEED_ITEMS_PER_POLL:
        logger.info(f'Got {len(items)} feed items, only processing the first {MAX_FEED_ITEMS_PER_POLL}')
        items = items[:MAX_FEED_ITEMS_PER_POLL]

    # create receive tasks
    last_item = user.feed_last_item
    for i, (id, activity) in enumerate(items):
        if rel_type != 'html':
            if id == last_item:
                logger.info(f'Already seen {id}, skipping rest of feed')
                break
            elif i == 0:
                logger.info(f'Setting feed_last_item to {id}')
                user.feed_last_item = id

        obj = activity['object']
        if not obj.get('image'):
            # fetch and check the post itself
            logger.info(f'No image in {id} , trying metaformats')
            post = Object(id=id)
            try:
                fetched = Web.fetch(post, metaformats=True,
                                    authorship_fetch_mf2=False)
            except (RequestException, HTTPException):
                fetched = False
            if fetched and post.as1:
                profile_images = (as1.get_ids(user.obj.as1, 'image')
                                  if user.obj.as1 else [])
                obj['image'] = [img for img in as1.get_ids(post.as1, 'image')
                                if img not in profile_images]

        create_task(queue='receive', id=id, our_as1=activity,
                    source_protocol=Web.ABBREV, authed_as=user.key.id(),
                    received_at=util.now().isoformat())

    return activities[:MAX_FEED_ITEMS_PER_POLL]


@cloud_tasks_only(log=None)
def poll_feed_task():
    """Task handler for polling a :class:`Web` user's feed.

    Params:
      ``domain`` (str): key id of the :class:`Web` user
      ``last_polled`` (str): should match the user's ``last_polled_feed``. Used to detect duplicate poll tasks for the same user.
    """
    common.log_request()

    domain = flask_util.get_required_param('domain')
    logger.info(f'Polling feed for {domain}')

    user = Web.get_by_id(domain)
    if not (user and user.obj and user.obj.mf2):
        error(f'No Web user or object found for domain {domain}', status=304)
    elif user.last_webmention_in:
        logger.info(f'Dropping since last_webmention_in is set')
        return 'OK'

    logger.info(f'Last poll: {user.last_polled_feed}')
    last_polled = request.form.get('last_polled')
    if (last_polled and user.last_polled_feed
            and last_polled < user.last_polled_feed.isoformat()):
        logger.warning('duplicate poll feed task! deferring to other task')
        return '', 204

    # discover feed URL
    url, rel_type = user.feed_url()
    if not url:
        msg = f"User {user.key.id()} has no feed URL, can't fetch feed"
        logger.info(msg)
        return msg

    # go go go!
    activities = []
    status = 200
    try:
        activities = poll_feed(user, url, rel_type)
    except (ValueError, ElementTree.ParseError) as e:
        logger.error(f"Couldn't parse feed: {e}")
        status = 204
    except BaseException as e:
        code, _ = util.interpret_http_exception(e)
        if code or util.is_connection_failure(e):
            logger.error(f"Couldn't fetch feed: {e}")
            status = 204
        else:
            raise

    user.update(last_polled_feed=user.last_polled_feed,
                feed_etag=user.feed_etag,
                feed_last_modified=user.feed_last_modified,
                feed_last_item=user.feed_last_item)

    if not user.feed_url()[0]:
        logger.info('No feed URL any more, not polling again')
        return 'OK', status

    # determine posting frequency
    published_last = None
    published_deltas = []  # timedeltas between entry published times
    for activity in activities:
        try:
            published = util.parse_iso8601(activity['object']['published'])
            if published.tzinfo is None:
                published = published.replace(tzinfo=timezone.utc)
        except (KeyError, ValueError):
            continue

        if published_last:
            published_deltas.append(abs(published - published_last))
        published_last = published

    # create next poll task
    def clamp(delay):
        return max(min(delay, MAX_FEED_POLL_PERIOD), MIN_FEED_POLL_PERIOD)

    if published_deltas:
        delay = clamp(timedelta(seconds=statistics.mean(
            t.total_seconds() for t in published_deltas)))
    else:
        delay = clamp(util.now() -
                      (user.last_polled_feed if user.last_polled_feed and activities
                       else user.created.replace(tzinfo=timezone.utc)))

    create_task(queue='poll-feed', delay=delay, domain=user.key.id(),
                last_polled=user.last_polled_feed.isoformat())
    return 'OK', status


@cloud_tasks_only(log=None)
def webmention_task():
    """Handles inbound webmention task.

    Params:
      ``source`` (str): URL
      ``internal`` (bool): whether this webmention came from us, in which case we
        allow source URLs on brid.gy subdomains
    """
    common.log_request()

    # load user
    source = flask_util.get_required_param('source').strip()
    domain = domain_from_link(source, minimize=False)
    logger.info(f'webmention from {domain}')

    internal = flask_util.bool_param('internal')
    if domain in DOMAINS and not internal:
        error(f'URL not supported: {source}')

    user = Web.get_by_id(domain)
    if not user:
        error(f'No user found for domain {domain}', status=304)
    logger.info(f'User: {user.key.id()}')

    # fetch source page
    try:
        obj = Web.load(source, internal=internal, remote=True,  # ...to force fetch
                       check_backlink=not appengine_info.LOCAL_SERVER)
    except BadRequest as e:
        error(str(e.description), status=304)
    except RequestException as e:
        code, body = util.interpret_http_exception(e)
        if code not in ('410', '404') or user.is_web_url(source):
            error(f'{e} ; {e.response.text if e.response else ""}', status=502)

        id = f'{source}#bridgy-fed-delete-{util.now().isoformat()}'
        obj = Object(id=id, source_protocol='web', our_as1={
            'id': id,
            'objectType': 'activity',
            'verb': 'delete',
            'actor': user.web_url(),
            'object': source,
        })

    if not obj or (not obj.mf2 and obj.type != 'delete'):
        error(f"Couldn't load {source} as microformats2 HTML", status=304)
    elif obj.mf2 and 'h-entry' in obj.mf2.get('type', []):
        authors = obj.mf2['properties'].setdefault('author', [])
        author_urls = microformats2.get_string_urls(authors)
        if not author_urls:
            authors.append(user.web_url())
        elif not user.is_web_url(author_urls[0]):
            logger.info(f'Overriding author {author_urls[0]} with {user.web_url()}')
            if isinstance(authors[0], dict):
                authors[0]['properties']['url'] = [user.web_url()]
            else:
                authors[0] = user.web_url()
            if obj.our_as1:
                field = ('actor' if obj.our_as1.get('objectType') == 'activity'
                         else 'author')
                obj.our_as1[field] = user.web_url()
            # Web.receive checks the stored object's owner
            obj.put()

    # always default to handling web objects. we might have fetched them before for a
    # link preview, or something else, so if the Object already exists, that doesn't
    # guarantee that we've run receive on it
    # https://github.com/snarfed/bridgy-fed/issues/1835
    obj.new = True
    try:
        return Web.receive(obj, authed_as=user.key.id(), internal=internal)
    except ValueError as e:
        logger.warning(e, exc_info=True)
        error(e, status=304)


def webmention_endpoint_cache_key(url):
    """Returns cache key for a cached webmention endpoint for a given URL.

    Just the domain by default. If the URL is the home page, ie path is ``/``,
    the key includes a ``/`` at the end, so that we cache webmention endpoints
    for home pages separate from other pages.
    https://github.com/snarfed/bridgy/issues/701

    Example: ``snarfed.org /``

    https://github.com/snarfed/bridgy-fed/issues/423

    Adapted from ``bridgy/util.py``.
    """
    parsed = urllib.parse.urlparse(url)
    key = parsed.netloc
    if parsed.path in ('', '/'):
        key += ' /'

    logger.debug(f'wm cache key {key}')
    return key


@memcache.memoize(expire=timedelta(hours=2), key=webmention_endpoint_cache_key)
def webmention_discover(url, **kwargs):
    """Thin cache around :func:`webutil.webmention.discover`."""
    # discard the response since we don't use it and it's occasionally too big for
    # memcache
    return webmention.discover(url, **kwargs)._replace(response=None)


@cloud_tasks_only(log=None)
def reload_csvs():
    """Reloads all CSV :class:`models.Object`s.

    Queries for all Objects with ``is_csv`` True and reloads each one from its
    original URL.
    """
    logger.info('Reloading CSV Objects')

    for key in Object.query(Object.is_csv == True).iter(keys_only=True):
        try:
            result = Web.load(key.id(), csv=True, remote=True)
            if result is None:
                logger.warning(f"couldn't reload {key.id()}")
        except BaseException as e:
            code, body = util.interpret_http_exception(e)
            if code:
                logger.warning(f'error reloading {key.id()}: {e}')
            else:
                raise

    return 'OK'


#
# OAuth
#
class IndieAuthStart(FlashErrors, indieauth.Start):
    pass


class IndieAuthCallback(FlashErrors, indieauth.Callback):
    pass


app.add_url_rule('/oauth/indieauth/start', view_func=IndieAuthStart.as_view(
                     '/oauth/indieauth/start', '/oauth/indieauth/finish'),
                 methods=['POST'])
app.add_url_rule('/oauth/indieauth/finish', view_func=IndieAuthCallback.as_view(
                     '/oauth/indieauth/finish', '/settings'))
