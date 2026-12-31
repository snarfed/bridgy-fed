"""ActivityPub protocol implementation."""
from base64 import b64decode, b64encode, urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime, timedelta, UTC
from email.utils import parsedate_to_datetime
from functools import partial
from hashlib import sha256
import itertools
import logging
import os
import re
from types import SimpleNamespace
from urllib.parse import quote_plus, urljoin, urlparse
from unittest.mock import MagicMock

import cryptography.exceptions
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)
from flask import abort, g, redirect, request
from google.cloud import ndb
from google.cloud.ndb.query import FilterNode, OR, Query
from granary import as1, as2
import http_message_signatures
from http_message_signatures import (
    algorithms,
    HTTPMessageVerifier,
    MappingKeyResolver,
)
import http_sf
from markupsafe import Markup
import oauth_dropins.mastodon
import oauth_dropins.pixelfed
import oauth_dropins.threads
import requests
from requests import TooManyRedirects
from requests.models import DEFAULT_REDIRECT_LIMIT
import requests_http_signature
from webutil import appengine_info, flask_util, util
from webutil.flask_util import bool_param, FlashErrors, MovedPermanently
from webutil.util import (
    add,
    domain_from_link,
    fragmentless,
    json_dumps,
    json_loads,
)
from werkzeug.exceptions import BadGateway, HTTPException
from werkzeug.http import parse_dict_header

from flask_app import app, cache
import common
from common import (
    CACHE_CONTROL,
    CACHE_CONTROL_VARY_ACCEPT,
    COLLAPSED_SCHEME_RE,
    CONTENT_TYPE_HTML,
    create_task,
    error,
    FlashErrors,
    report_error,
)
import domains
from domains import (
    DOMAINS,
    DOMAIN_RE,
    LOCAL_DOMAINS,
    PRIMARY_DOMAIN,
    PROTOCOL_DOMAINS,
    redirect_wrap,
    subdomain_wrap,
    unwrap,
)
import ids
import memcache
import models
from models import filter_for_proto, Follower, Object, PROTOCOLS, User
from protocol import activity_id_memcache_key, DELETE_TASK_DELAY, Protocol
import webfinger

logger = logging.getLogger(__name__)

CONNEG_HEADERS_AS2_HTML = {
    'Accept': f'{as2.CONNEG_HEADERS["Accept"]}, {CONTENT_TYPE_HTML}; q=0.5'
}

# (request-target) here is a special HTTP Signatures header that some fediverse
# implementations require, eg Peertube.
# https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12#section-2.3
# https://docs.joinmastodon.org/spec/security/#http
HTTP_SIG_HEADERS = ('Date', 'Host', 'Digest', '(request-target)')

# for verifying both RFC 9421 and draft-cavage-12 HTTP Signatures
# (for comparison, Mastodon uses 1h/12h,
# https://docs.joinmastodon.org/spec/security/#http-message-signatures )
#
# skew is slightly over an hour for servers with time zone or DST misconfigurations
# https://swicg.github.io/activitypub-http-signature/#how-to-verify-a-signature
HTTP_SIG_MAX_CLOCK_SKEW = timedelta(minutes=75)
HTTP_SIG_MAX_AGE = timedelta(days=1)

# when a sig doesn't verify with a stored key, only refetch the key, in case it
# was rotated, if we last fetched it longer ago than this
HTTP_SIG_KEY_REFETCH_MIN_AGE = timedelta(hours=1)

# how long to store in memcache which HTTP Signature version a host accepted
HTTP_SIG_FN_EXPIRE = timedelta(days=1)

# Allowlist of RFC 9421 algorithms we accept. When a signature doesn't specify
# alg, we try these in order, skipping any that don't match the key type, so
# they're ordered by adoption in the fediverse:
# * rsa-v1_5-sha256 is the only algorithm Mastodon supports
#   https://docs.joinmastodon.org/spec/security/#http-message-signatures
# * rsa-pss-sha512 is used by Mastodon's FASPs, eg discovery.joinmastodon.org
# * ed25519 is "not yet widely supported," but Mastodon 4.7 adds it
#   https://swicg.github.io/activitypub-http-signature/#how-to-sign-a-request
# * ecdsa-* has no known fediverse usage
#
# https://www.rfc-editor.org/rfc/rfc9421.html#section-3.3
#
# Never include hmac-sha256! It would treat the actor's public key as the
# shared secret, so anyone could forge signatures. For the same reason, don't
# populate this automatically from http_message_signatures's algorithms.
RFC9421_ALGORITHMS = (
    algorithms.RSA_V1_5_SHA256,
    algorithms.RSA_PSS_SHA512,
    algorithms.ED25519,
    algorithms.ECDSA_P256_SHA256,
    algorithms.ECDSA_P384_SHA384,
)

SECURITY_CONTEXT = 'https://w3id.org/security/v1'

# https://www.w3.org/ns/activitystreams#did-core
# https://docs.joinmastodon.org/spec/activitypub/#properties-used-1
AKA_CONTEXT = {'alsoKnownAs': {'@id': 'as:alsoKnownAs', '@type': '@id'}}

# FEP-044f quote posts. currently we let anyone quote anything.
# https://codeberg.org/fediverse/fep/src/branch/main/fep/044f/fep-044f.md
# https://github.com/snarfed/bridgy-fed/issues/1956
INTERACTION_POLICY = {'canQuote': {'automaticApproval': [as2.PUBLIC_AUDIENCE]}}
INTERACTION_POLICY_CONTEXT = {
    'gts': 'https://gotosocial.org/ns#',
    'interactionPolicy': {'@id': 'gts:interactionPolicy', '@type': '@id'},
    'canQuote': {'@id': 'gts:canQuote', '@type': '@id'},
    'automaticApproval': {'@id': 'gts:automaticApproval', '@type': '@id'},
}
FEP044F_QUOTE_POST_CONTEXT = {
    'quoteAuthorization': {
        '@id': 'https://w3id.org/fep/044f#quoteAuthorization',
        '@type': '@id',
    },
}
FEP044F_QUOTE_REQUEST_CONTEXT = {
    'QuoteRequest': 'https://w3id.org/fep/044f#QuoteRequest',
}
QUOTE_REQUEST_ID_SUFFIX = '#quote-request'
FEP044F_QUOTE_AUTH_CONTEXT = {
    'QuoteAuthorization': 'https://w3id.org/fep/044f#QuoteAuthorization',
    'gts': 'https://gotosocial.org/ns#',
    'interactingObject': {'@id': 'gts:interactingObject', '@type': '@id'},
    'interactionTarget': {'@id': 'gts:interactionTarget', '@type': '@id'},
}

# https://seb.jambor.dev/posts/understanding-activitypub-part-4-threads/#the-instance-actor
_INSTANCE_ACTOR = None

OLD_ACCOUNT_EXEMPT_DOMAINS = (
    'channel.org',
    'findout.media',
    'leicester.chat',
    'mo-me.social',
    'newsmast.community',
    'newsmast.org',
    'patchwork.io',
    'pixelfed.social',
    'thebristolcable.social',
    'theforkiverse.com',
    'stefanbohacek.online',
    'xemele.social',
)

# domains that we can't yet authorize activities from. currently none.
#
# historical:
# * a.gup.pe groups signed with the group's actor but use the external author as
#   actor and attributedTo, and don't include an LD Sig. a.gup.pe is now shut down.
#   https://github.com/snarfed/bridgy-fed/issues/566#issuecomment-2130714037
NO_AUTH_DOMAINS = ()

# all of our Mastodon and Pixelfed OAuth callbacks, for both web UI login and
# atproto_oauth pass-through login. every flow's client app shares these, since
# oauth-dropins looks up apps by instance and app_url, which is the same for all.
OAUTH_REDIRECT_PATHS = (
    # web UI login; routes at the bottom of this file
    '/oauth/mastodon/finish',
    '/oauth/pixelfed/finish',
    # pass-through for ATProto OAuth; routes in atproto_oauth.py
    '/oauth/atproto/authorize/mastodon/finish',
    '/oauth/atproto/authorize/pixelfed/finish',
)
# last time OAUTH_REDIRECT_PATHS, or oauth-dropins's redirect URIs, changed
OAUTH_EXPIRE_APPS_BEFORE = datetime(2026, 12, 25, 18, 1)  # UTC

FEDI_URL_RE = re.compile(r'https://(?P<domain>[^/]+)/(@|users/)(?P<handle>[^/@]+)(@[^/@]+)?(?P<post_id>/(?:statuses/)?[0-9]+)?')

OUTBOX_AS1_TYPES = ('article', 'comment', 'event', 'note', 'share')
REPLIES_AS1_TYPES = as1.POST_TYPES | {'event', 'question'}
REPLIES_PAGE_SIZE = 50

# dict mapping (cavage_auth or rfc9421_auth, string keyId) to auth. global
# cache for signing outbound HTTP requests. big optimization because parsing
# private key PEMs is surprisingly expensive, ~12% of *all* router CPU as of
# 5/2026! https://github.com/snarfed/bridgy-fed/issues/2488
http_signature_auths = {}


class NeedsAlias(ValueError):
    """Raised when a user can't migrate out because the destination account is
    missing an ``alsoKnownAs`` alias back to their bridged actor."""


def instance_actor():
    global _INSTANCE_ACTOR

    if _INSTANCE_ACTOR is None:
        import web
        _INSTANCE_ACTOR = web.Web.get_or_create(PRIMARY_DOMAIN, verify=False)
        assert _INSTANCE_ACTOR

    return _INSTANCE_ACTOR


class ActivityPub(User, Protocol):
    """ActivityPub protocol class.

    Key id is AP/AS2 actor id URL. (*Not* fediverse/WebFinger @-@ handle!)
    """
    ABBREV = 'ap'
    ''
    PHRASE = 'the fediverse'
    ''
    LOGO_EMOJI = '⁂'
    ''
    LOGO_HTML = Markup('<img src="/static/fediverse_logo.svg">')
    ''
    CONTENT_TYPE = as2.CONTENT_TYPE_LD_PROFILE
    ''
    MIME_TYPES = as2.CONTENT_TYPES
    'https://w3c.github.io/activitypub/#retrieving-objects'
    REQUIRES_NAME = False
    ''
    DEFAULT_ENABLED_PROTOCOLS = ('web',)
    ''
    SUPPORTED_AS1_TYPES = (
        tuple(as1.ACTOR_TYPES)
        + tuple(as1.POST_TYPES)
        + tuple(as1.CRUD_VERBS)
        + tuple(as1.VERBS_WITH_OBJECT)
        + ('add', 'audio', 'bookmark', 'event', 'image', 'move', 'remove', 'video')
        # TODO
        # 'question', 'video', 'vote')
    )
    ''
    SUPPORTED_AS2_TYPES = tuple(
        as2.OBJECT_TYPE_TO_TYPE.get(t) or as2.VERB_TO_TYPE.get(t)
        for t in SUPPORTED_AS1_TYPES
    ) + ('QuoteRequest',)
    ''
    SUPPORTS_DMS = True
    ''
    SEND_REPLIES_TO_ORIG_POSTS_MENTIONS = True
    'https://github.com/snarfed/bridgy-fed/issues/1608 , https://github.com/snarfed/bridgy-fed/issues/1218'
    HTML_PROFILES = True
    ''
    BOTS_FOLLOW_BACK = True
    ''

    webfinger_addr = ndb.StringProperty()
    """Populated by :meth:`update_profile`."""

    @property
    def REQUIRES_AVATAR(self):
        ''
        return not util.domain_or_parent_in(self.key.id(), ids.ATPROTO_HANDLE_DOMAINS)

    @property
    def REQUIRES_OLD_ACCOUNT(self):
        ''
        return not util.domain_or_parent_in(
            self.key.id(), OLD_ACCOUNT_EXEMPT_DOMAINS + ids.ATPROTO_HANDLE_DOMAINS)

    def _pre_put_hook(self):
        r"""Validate id, require URL, don't allow Bridgy Fed domains.

        TODO: normalize scheme and domain to lower case. Add that to
        :class:`webutil.util.UrlCanonicalizer`\?
        """
        super()._pre_put_hook()
        id = self.key.id()
        assert id
        assert util.is_web(id), f'{id} is not a URL'
        domain = domain_from_link(id)
        assert domain, 'missing domain'
        assert not self.is_blocklisted(domain), f'{id} is a blocked domain'

    def web_url(self):
        """Returns this user's web URL aka web_url, eg ``https://foo.com/``."""
        if self.obj and self.obj.as1:
            url = as1.get_url(self.obj.as1)
            if util.is_web(url):
                return url

        return self.key.id()

    @ndb.ComputedProperty
    def handle(self):
        """Returns this user's ActivityPub address, eg ``@user@foo.com``."""
        if self.webfinger_addr:
            assert self.webfinger_addr.startswith('@')
            return self.webfinger_addr

        if self.obj and self.obj.as1:
            addr = as2.address(self._convert(self.obj, from_user=self))
            if addr:
                return addr

        return as2.address(self.key.id())

    @ndb.ComputedProperty
    def status(self):
        if self.obj and self.obj.as2 and as2.is_server_actor(self.obj.as2):
            return None

        return super().status

    def update_profile(self, obj, **props):
        """Also resolves this user's webfinger subject and verified domain.

        1. fetch Webfinger with preferredUsername
        2. re-fetch Webfinger with subject from first Webfinger, check that it links
           back to this user
        3. if a profile URL is a top-level URL (ie home page), check that it serves
           this AP user, and if so, set verified_domain

        If a fetch fails temporarily, keeps the existing value.

        https://www.w3.org/community/reports/socialcg/CG-FINAL-apwf-20240608/#reverse-discovery
        https://correct.webfinger-canary.fietkau.software/#developers
        """
        # these determine self.handle
        orig_webfinger_addr = self.webfinger_addr
        self.obj = obj
        self.webfinger_addr = None

        # webfinger
        webfinger_addr = subject = profile = None
        if self.handle:
            try:
                if subject := webfinger.fetch(self.handle).get('subject'):
                    profile = webfinger.fetch(subject.removeprefix('acct:'))
            except (OSError, ValueError) as e:  # OSError includes RequestException
                logger.info(f"Couldn't resolve webfinger for {self.key.id()}",
                            exc_info=True)
                if util.is_temporary_failure(e):
                    webfinger_addr = orig_webfinger_addr

        if profile and profile.get('subject') == subject:
            # check that it links back to this user, otherwise anyone could claim
            # anyone else's address
            if any(link.get('rel') == 'self' and link.get('href') == self.key.id()
                   for link in profile.get('links') or []):
                logger.info(f'resolved webfinger subject to {subject}')
                webfinger_addr = '@' + subject.removeprefix('acct:').removeprefix('@')

        # verified domain
        verified_domain = None
        if obj and obj.as1:
            for url in as1.object_urls(obj.as1):
                try:
                    if urlparse(url).path.strip('/'):
                        continue  # not a home page
                    home_page = Object(id=url)
                    self.fetch(home_page)
                # OSError includes RequestException
                except (HTTPException, OSError, ValueError) as e:
                    logger.info(f"Couldn't fetch {url}", exc_info=True)
                    if (util.is_temporary_failure(e)
                            and domain_from_link(url) == self.verified_domain):
                        verified_domain = self.verified_domain
                        break
                    continue

                if home_page.key.id() == self.key.id():
                    verified_domain = domain_from_link(url)
                    logger.info(f'{url} serves AP actor {self.key.id()}; setting verified_domain to {verified_domain}')
                    break

        super().update_profile(obj, webfinger_addr=webfinger_addr,
                               verified_domain=verified_domain, **props)

    @classmethod
    def owns_id(cls, id):
        """Returns None if ``id`` is an http(s) URL, False otherwise.

        All AP ids are http(s) URLs, but not all http(s) URLs are AP ids.

        https://www.w3.org/TR/activitypub/#obj-id

        I used to include a heuristic here that no actor is the root path on its
        host, which was nice because it let us assume that home pages are Web
        users without making any network requests...but then I inevitably ran
        into AP actors that _are_ the root path, eg microblog.pub sites like
        https://bw3.dev/ .

        https://docs.microblog.pub/user_guide.html#activitypub
        """
        if util.is_web(id) and util.is_url(id) and not cls.is_blocklisted(id):
            return None

        return False

    @classmethod
    def owns_handle(cls, handle, allow_internal=False):
        """Returns True if handle is a WebFinger ``@-@`` handle, False otherwise.

        Example: ``@user@instance.com``. The leading ``@`` is optional.

        https://datatracker.ietf.org/doc/html/rfc7033#section-3.1
        https://datatracker.ietf.org/doc/html/rfc7033#section-4.5
        """
        if handle and cls.is_user_at_domain(handle.removeprefix('@'),
                                            allow_internal=allow_internal):
            return True if handle.startswith('@') else None

        return False

    @classmethod
    def handle_to_id(cls, handle):
        """Looks in the datastore first, then queries WebFinger."""
        assert cls.owns_handle(handle) is not False, (cls.LABEL, handle)

        if not handle.startswith('@'):
            handle = '@' + handle

        user = ActivityPub.query(ActivityPub.handle == handle).get()
        if user:
            return user.key.id()

        return webfinger.fetch_actor_url(handle)

    @classmethod
    def resolve_user_id(cls, id):
        """Fetches ``id`` and returns its AP actor id.

        Notably, resolves profile URLs like ``https://mastodon.example/@alice``
        to AP actor ids like ``https://mastodon.example/users/123``.
        """
        if obj := cls.load(id, remote=True, raise_=False):
            id = obj.key.id()

        return ids.normalize_user_id(id=id, proto=cls)

    @classmethod
    def resolve_object_id(cls, id):
        """Fetches ``id`` and returns its AP object id.

        Notably, resolves user-facing URLs like
        ``https://mastodon.example/@alice/123`` to AP object ids like
        ``https://mastodon.example/users/alice/statuses/123``.
        """
        if obj := cls.load(id, remote=True, raise_=False):
            id = obj.key.id()

        return ids.normalize_object_id(id=id, proto=cls)

    def user_page_path(self, rest=None, **kwargs):
        """Always prefer handle, since id is a full URL."""
        kwargs['prefer_id'] = False
        return super().user_page_path(rest=rest, **kwargs)

    @classmethod
    def target_for(cls, obj, shared=False):
        """Returns ``obj``'s or its author's/actor's inbox, if available.

        TODO: this recurses into the author/actor with no depth limit or visited
        set. The only cycle guard is the inner id check below, which a cyclic
        author chain gets past, eg when :meth:`fetch` rewrote an object's key to
        a different id on the same origin. That blows the stack.
        """
        # use as2 first if we have it. converting to AS1 isn't cheap, it can add
        # up to minutes in inbox delivery for accounts with many followers:
        # https://github.com/snarfed/bridgy-fed/issues/2154
        if (obj.as2 and not obj.our_as1 and not obj.extra_as1
                and util.get_first(obj.as2, 'type') in as2.ACTOR_TYPES):
            if shared:
                if inbox := as1.get_object(obj.as2, 'endpoints').get('sharedInbox'):
                    return unwrap(inbox)
            inbox = obj.as2.get('publicInbox') or obj.as2.get('inbox')
            return unwrap(inbox) if inbox else None

        # Object.as1 is expensive and not memoized, so only read it once
        if not (obj_as1 := obj.as1):
            return None

        type = as1.object_type(obj_as1)
        if type not in as1.ACTOR_TYPES:
            for field in 'actor', 'author', 'attributedTo':
                inner_obj = as1.get_object(obj_as1, field)
                inner_id = inner_obj.get('id') or as1.get_url(inner_obj)
                if (not inner_id
                        or inner_id == obj_as1.get('id')
                        or (obj.key and inner_id == obj.key.id())):
                    continue

                actor = cls.load(inner_id, raise_=False)
                if actor and actor.as1:
                    target = cls.target_for(actor, shared=shared)
                    if target:
                        logger.info(f'Target for {obj.key} via {inner_id} is {target}')
                        return target

            logger.info(f'{obj.key} type {type} is not an actor and has no author or actor with inbox')

        actor = obj_as1
        if shared:
            if endpoints := actor.get('endpoints'):
                if shared_inbox := endpoints.get('sharedInbox'):
                    return shared_inbox

        return actor.get('publicInbox') or actor.get('inbox')

    @classmethod
    def bridged_web_url_for(cls, user, fallback=False):
        """Returns the user's bridged AP id.

        There's no single canonical web URL for a user bridged into ActivityPub. So,
        we want some URL that's reasonable, and when it's used in a link in a
        fediverse post, eg in an @-mention, we ideally want it to open that local
        instance's view of the remote bridged user. In general, that means it needs
        to serve the AP actor when requested with AP conneg.

        Our translated AP actor ids, served by ``/actor`` below, satisfy this. They
        serve the actor via conneg, and otherwise redirect to the user's profile in
        their native protocol.
        """
        if not isinstance(user, ActivityPub):
            if ap_id := user.id_as(ActivityPub):
                return ap_id

        return super().bridged_web_url_for(user, fallback=fallback)

    @classmethod
    def send(to_cls, obj, inbox_url, from_user=None, orig_obj_id=None):
        """Delivers an activity to an inbox URL.

        If ``obj.recipient_obj`` is set, it's interpreted as the receiving actor
        who we're delivering to and its id is populated into ``cc``.
        """
        if not from_user:
            logger.info('Skipping sending, no from_user!')
            return False
        elif to_cls.is_blocklisted(inbox_url):
            logger.info(f'Skipping sending to blocklisted {inbox_url}')
            return False

        # if this is a quote post, the send task has a snapshot of it from when it
        # was first received. reload it in case we've gotten a FEP-044f
        # quoteAuthorization for it since then.
        if obj.type == 'post' and as1.quoted_posts(obj.as1):
            stored = Object.get_by_id(as1.get_object(obj.as1).get('id'))
            if stored and stored.extra_as1:
                obj.our_as1 = {**obj.as1, 'object': stored.as1}

        orig_obj = None
        if orig_obj_id:
            orig_obj = to_cls.convert(Object.get_by_id(orig_obj_id),
                                      from_user=from_user)
        activity = to_cls.convert(obj, from_user=from_user, orig_obj=orig_obj)

        first = bool_param('first')
        if first and activity.get('type') == 'Create':
            to_cls.maybe_send_quote_request(activity, from_user=from_user)

        resp = signed_post(inbox_url, data=activity, from_user=from_user,
                           gateway=True, log_data=first)
        return resp.ok

    @classmethod
    def maybe_send_quote_request(to_cls, create, from_user):
        """Sends a FEP-044f ``QuoteRequest`` for a quote of a native fediverse post.

        Does nothing if ``create``'s object isn't a quote post, or it already has
        ``quoteAuthorization``, or the quoted post isn't native ActivityPub.

        The ``Accept`` response is handled by :func:`handle_quote_accept`,
        in :meth:`ActivityPub.receive`.

        https://codeberg.org/fediverse/fep/src/branch/main/fep/044f/fep-044f.md
        https://github.com/snarfed/bridgy-fed/issues/1956

        Args:
          create (dict): AS2 ``Create`` activity
          from_user (models.User): ``create`` 's actor
        """
        post = as1.get_object(create)
        quoted_id = post.get('quote')
        if (not quoted_id or not post.get('id') or post.get('quoteAuthorization')
                or Protocol.for_bridgy_subdomain(quoted_id, fed='web')):
            return

        if not (quoted := to_cls.load(quoted_id, raise_=False)):
            return

        if not (inbox := to_cls.target_for(quoted)) or to_cls.is_blocklisted(inbox):
            return

        quote_request = {
            '@context': as2.CONTEXT + [FEP044F_QUOTE_REQUEST_CONTEXT],
            'type': 'QuoteRequest',
            'id': f'{post["id"]}{QUOTE_REQUEST_ID_SUFFIX}',
            'actor': create['actor'],
            'object': quoted_id,
            'instrument': post,
        }
        create_task(queue='send', id=quote_request['id'], as2=quote_request,
                    url=inbox, protocol=to_cls.LABEL, user=from_user.key.urlsafe())

    @classmethod
    def receive(from_cls, obj, authed_as=None, **kwargs):
        """Handles FEP-044f ``Accept``s of our ``QuoteRequest``s separately."""
        if obj.type == 'accept' and obj.as2 and obj.as2.get('result'):
            obj_id = as1.get_id(obj.as2, 'object')
            if obj_id and obj_id.endswith(QUOTE_REQUEST_ID_SUFFIX):
                return maybe_handle_quote_accept(obj.as2)

        return super().receive(obj, authed_as=authed_as, **kwargs)

    @classmethod
    def native_id(cls, obj):
        """Returns the fetched AS2 object's id."""
        if obj.as2:
            return obj.as2.get('id')

    @classmethod
    def fetch(cls, obj, use_fetched_id=True, **_):
        """Tries to fetch an AS2 object.

        Assumes ``obj.key.id`` is a URL. Any fragment at the end is stripped before
        loading. This is currently underspecified and somewhat inconsistent
        across AP implementations:

        * https://socialhub.activitypub.rocks/t/problems-posting-to-mastodon-inbox/801/11
        * https://socialhub.activitypub.rocks/t/problems-posting-to-mastodon-inbox/801/23
        * https://socialhub.activitypub.rocks/t/s2s-create-activity/1647/5
        * https://github.com/mastodon/mastodon/issues/13879 (open!)
        * https://github.com/w3c/activitypub/issues/224

        Uses HTTP content negotiation via the ``Content-Type`` header. If the
        url is HTML and it has a ``rel-alternate`` link with an AS2 content
        type, fetches and returns that URL.

        If the fetched AS2 object's ``id`` is different from ``obj.key.id``, this
        method defaults to overwriting ``obj.key.id`` with the fetched id! You can
        disable that with ``use_fetched_id=False``. If the fetched id is on a
        different domain than ``obj.key.id``, refetches it from that id's origin
        first. :meth:`protocol.Protocol.load` then checks that the result's id
        matches, via :meth:`native_id`.

        Includes an HTTP Signature with the request.

        * https://w3c.github.io/activitypub/#authorization
        * https://tools.ietf.org/html/draft-cavage-http-signatures-07
        * https://github.com/mastodon/mastodon/pull/11269

        Mastodon requires this signature if ``AUTHORIZED_FETCH`` aka secure mode
        is on: https://docs.joinmastodon.org/admin/config/#authorized_fetch

        Signs the request with the current user's key. If not provided, defaults to
        using @snarfed.org@snarfed.org's key.

        See :meth:`protocol.Protocol.fetch` for more details.

        TODO: stop using ``gateway=True``, raise :class:`requests.RequestException`
        etc instead of :class:`werkzeug.exceptions.BadGateway`, like
        :meth:`web.Web.fetch`. Callers that catch ``BadGateway`` or use
        ``requests_response`` will need to change too.

        Args:
          obj (models.Object): with the id to fetch. Fills data into the as2
            property.
          use_fetched_id (bool): whether to override ``obj``'s key id with the
            returned object's id if it differs. Defaults to True.
          kwargs: ignored

        Returns:
          bool: True if the object was fetched and populated successfully,
          False otherwise

        Raises:
          requests.HTTPError:
          werkzeug.exceptions.HTTPException: will have an additional
            ``requests_response`` attribute with the last
            :class:`requests.Response` we received.
        """
        id = obj.key.id()
        if not util.is_web(id):
            logger.info(f'{id} is not a URL')
            return False
        elif '#' in id:
            logger.info(f'{id} has a fragment, cowardly refusing to fetch')
            return False

        resp = None

        def _fetch(url, **kwargs):
            nonlocal resp

            resp, obj.as2 = cls._get(url, **kwargs)
            if obj.as2:
                got_id = obj.as2.get('id')
                if not (use_fetched_id and util.is_web(got_id)):
                    return True

                # if the object's id is on a different domain than the id we
                # requested, even after redirects or a rel-alternate link, refetch
                # it from its own origin. Protocol.load then checks that the
                # refetched id matches.
                if domain_from_link(got_id) != domain_from_link(id):
                    logger.info(f'{url} returned id {got_id} on a different domain, refetching from its origin')
                    resp, obj.as2 = cls._get(got_id)
                    if not obj.as2:
                        return False

                if got_id != url:
                    logger.info(f'overriding fetched id {url} with returned id {got_id}')
                    obj.key = Object(id=got_id).key
                return True
            elif not resp:
                return False

        fetched = _fetch(id, headers=CONNEG_HEADERS_AS2_HTML)
        if fetched in (True, False):
            return fetched

        # look in HTML to find AS2 link
        assert resp
        if util.content_type(resp) != 'text/html':
            logger.debug('no AS2 available')
            return False

        parsed = util.parse_html(resp)
        link = parsed.find('link', rel=('alternate', 'self'), type=(
            as2.CONTENT_TYPE, as2.CONTENT_TYPE_LD))
        if not (link and link['href']):
            logger.debug('no AS2 available')
            return False

        return _fetch(link['href'])

    @classmethod
    def _get(cls, url, headers=as2.CONNEG_HEADERS):
        """Fetches a URL as AS2.

        Args:
          url (str)
          headers (dict)

        Returns:
          (requests.Response, dict JSON response body or None) tuple:
        """
        def _error(extra_msg=None):
            msg = f"Couldn't fetch {url} as ActivityStreams 2"
            if extra_msg:
                msg += ': ' + extra_msg
            logger.warning(msg)
            # protocol.for_id depends on us raising this when an AP network
            # fetch fails. if we change that, update for_id too!
            err = BadGateway(msg)
            err.requests_response = resp
            raise err

        resp = None
        try:
            resp = signed_get(url, headers=headers, gateway=True)
        except BadGateway as e:
            if (e.requests_response is not None
                    and e.requests_response.status_code == 406):
                return resp, None
            raise

        if not resp.content:
            _error('empty response')
        # TODO: check profile
        # right now, we don't, so we accept non-AS2 JSON-LD, eg:
        # Content-Type: application/ld+json; charset=UTF-8
        elif util.content_type(resp) in as2.CONTENT_TYPES:
            try:
                obj = resp.json()
            except requests.JSONDecodeError:
                _error("Couldn't decode as JSON")
            if not isinstance(obj, dict):
                logger.warning(f'Got non-object: {obj}')
                return resp, None

            cls._hydrate(obj)
            return resp, obj

        return resp, None

    @classmethod
    def _hydrate(cls, obj, get_fn=None):
        """Hydrates compacted values in ``obj``, in place.

        Very minimal and incomplete! Right now only handles the ``featured``
        collection (pinned posts) in actors.

        Args:
          obj (dict): AS2 object
          get_fn (callable): passed through to
            :func:`granary.as2.maybe_hydrate_collection`. Defaults to
            :func:`signed_get`.
        """
        if util.get_first(obj, 'type') not in as2.ACTOR_TYPES:
            return

        as2.maybe_hydrate_collection(obj, 'featured', get_fn=get_fn or signed_get)

        # reduce pinned posts to just their ids. including the posts themselves can
        # push the actor over MAX_ENTITY_SIZE
        if isinstance(featured := obj.get('featured'), dict):
            for field in 'items', 'orderedItems':
                if items := as1.get_objects(featured, field):
                    featured[field] = [item['id'] for item in items if item.get('id')]

    @classmethod
    def _convert(cls, obj, orig_obj=None, from_user=None, remote=True, **kwargs):
        """Convert a :class:`models.Object` to AS2.

        Args:
          obj (models.Object)
          orig_obj (dict): AS2 object, optional. The target of activity's
            ``inReplyTo`` or ``Like``/``Announce``/etc object, if any. Passed
            through to :func:`postprocess_as2`.
          from_user (models.User): user (actor) this activity/object is from
          remote (bool): passed through to :meth:`Protocol.translate_ids`
          kwargs: unused

        Returns:
          dict: AS2 JSON
        """
        if not obj or not obj.as1:
            return {}

        if obj.as2:
            return {
                # add back @context since we strip it when we store Objects
                '@context': as2.CONTEXT + [SECURITY_CONTEXT],
                **obj.as2,
            }

        translated = cls.translate_ids(obj.as1, remote=remote)

        # compact actors to just string id for compatibility, since many other
        # AP implementations choke on objects.
        # https://github.com/snarfed/bridgy-fed/issues/658
        #
        # TODO: expand this to general purpose compact() function and use
        # elsewhere, eg in models.resolve_id
        for o in translated, as1.get_object(translated):
            for field in 'actor', 'attributedTo', 'author':
                actors = as1.get_objects(o, field)
                ids = [a['id'] for a in actors if a.get('id')]
                o[field] = ids[0] if len(ids) == 1 else ids

        converted = as2.from_as1(translated)

        if obj.source_protocol in ('ap', 'activitypub'):
            return converted

        # special cases where obj or obj['object'] or obj['object']['object']
        # are an actor
        if from_user:
            if as1.object_type(obj.as1) in as1.ACTOR_TYPES:
                return postprocess_as2_actor(converted, user=from_user)

            inner_obj = as1.get_object(obj.as1)
            if as1.object_type(inner_obj) in as1.ACTOR_TYPES:
                converted['object'] = postprocess_as2_actor(converted['object'],
                                                            user=from_user)

            # eg Accept of a Follow
            if from_user.is_web_url(as1.get_object(inner_obj).get('id')):
                converted['object']['object'] = from_user.id_as(ActivityPub)

        # convert!
        converted = postprocess_as2(converted, orig_obj=orig_obj)
        if (converted.get('interactionPolicy')
                or as1.get_object(converted).get('interactionPolicy')):
            add(converted.setdefault('@context', []), INTERACTION_POLICY_CONTEXT)

        # include FEP-044f quoteAuthorization for quote of bridged posts
        # https://codeberg.org/fediverse/fep/src/branch/main/fep/044f/fep-044f.md
        converted_base = converted
        obj_as1 = obj.as1
        if obj.type in ('post', 'update'):
            converted_base = as1.get_object(converted)
            obj_as1 = as1.get_object(obj_as1)

        id = converted_base.get('id')
        quote = converted_base.get('quote')
        if (id and quote
                and (proto := Protocol.for_bridgy_subdomain(quote, fed='web'))
                and proto != ActivityPub):
            _, stamp_id = quote_stamp(quote, id, remote=None if remote else False)
            if stamp_id:
                converted_base['quoteAuthorization'] = stamp_id
                add(converted.setdefault('@context', []), FEP044F_QUOTE_POST_CONTEXT)
            else:
                # quoted post isn't bridged into ActivityPub. remove the quote
                # fields, fall back to just the inline RE: ... link in content, and
                # make the quote tag a normal link to the quoted post's web URL
                logger.debug(f"Quoted post {quote} isn't bridged to activitypub, removing quote fields")
                for field in as2.QUOTE_FIELDS:
                    converted_base.pop(field, None)

                quoted = [a for a in as1.get_objects(obj_as1, 'attachments')
                          if a.get('objectType') == 'note']
                url = as1.get_url(quoted[0]) if quoted else None
                for tag in util.get_list(converted_base, 'tag'):
                    if tag.get('type') == 'Link' and tag.get('href') == quote:
                        tag.pop('mediaType', None)
                        if url:
                            tag['href'] = url

        # replies collection
        # https://github.com/snarfed/bridgy-fed/issues/1739
        if (as1.object_type(obj_as1) in REPLIES_AS1_TYPES
                and as1.is_public(obj_as1, unlisted=False)
                and (native_id := obj_as1.get('id'))):
            id_b64 = urlsafe_b64encode(native_id.encode()).decode()
            converted_base['replies'] = urljoin(id, f'/ap/replies/{id_b64}')

        return converted

    @classmethod
    def _migrate_in(cls, user, from_user_id, **kwargs):
        """Migrates an external fediverse account in to be a bridged account.

        Just sets ``alsoKnownAs`` on this user's profile object. After calling this,
        the user must trigger the migration themselves, interactively, on the
        ``from_user_id`` account's instance!

        Args:
          user (models.User): native user on another protocol to attach the
            newly imported bridged account to
          from_user_id (str)
          kwargs: additional protocol-specific parameters
        """
        if not user.obj or not user.obj.as1:
            raise ValueError(f'No profile object for {user.key.id()}')

        logger.info(f"Adding {from_user_id} to {user.key.id()} 's alsoKnownAs")

        def add_alias(profile):
            if not profile.extra_as1:
                profile.extra_as1 = {}
            util.add(profile.extra_as1.setdefault('alsoKnownAs', []), from_user_id)
            # from an earlier migrate_out
            profile.extra_as1.pop('movedTo', None)

        user.obj = user.obj.update(add_alias)
        memcache.evict(user.obj_key)

    @classmethod
    def migrate_out(cls, user, to_user_id):
        """Migrates a bridged account out to be a native account.

        * https://www.manton.org/2022/12/02/moving-from-mastodon.html
        * https://docs.joinmastodon.org/user/moving/#migration
        * https://docs.joinmastodon.org/spec/activitypub/#Move
        * https://www.w3.org/TR/activitystreams-vocabulary/#dfn-move

        Disables ``user`` bridging to ActivityPub. We still serve their bridged actor,
        with ``movedTo``, so that other servers can verify and handle the ``Move``.

        Args:
          user (models.User)
          to_user_id (str)

        Raises:
          ValueError: eg if ``ActivityPub`` doesn't own ``to_user_id``
        """
        user_ap_id = user.id_as(cls)
        logger.info(f"Migrating {user.key.id()} 's bridged AP actor {user_ap_id} to {to_user_id}")

        cls.check_can_migrate_out(user, to_user_id)

        # send a Move activity to all followers' inboxes
        id = f'{user_ap_id}#move-{to_user_id}'
        move = Object(id=id, as2={
            'type': 'Move',
            'id': id,
            'actor': user_ap_id,
            'object': user_ap_id,
            'target': to_user_id,
            'to': [as2.PUBLIC_AUDIENCE],
        })
        move.put()
        logger.info(f'Delivering to AP followers: {move.as2}')
        ret = user.deliver(move, from_user=user, to_proto=cls)

        # set the bridged actor's alsoKnownAs, movedTo. use extra_as1 because our_as1
        # gets cleared when we reload the profile
        def set_moved(profile):
            if not profile.extra_as1:
                profile.extra_as1 = {}
            profile.extra_as1['movedTo'] = to_user_id
            util.add(profile.extra_as1.setdefault('alsoKnownAs', []), to_user_id)

        user.obj.update(set_moved)
        user.disable_protocol(cls)

        return ret

    @classmethod
    def check_can_migrate_out(cls, user, to_user_id):
        """Raises an exception if a user can't yet migrate to a native AP account.

        For example, if ``to_user_id`` isn't an ActivityPub actor id, or if it
        doesn't have ``user``'s bridged AP id in its ``alsoKnownAs``.

        Args:
          user (models.User)
          to_user_id (str)

        Raises:
          ValueError: if ``user`` can't migrate to ActivityPub or ``to_user_id`` yet
        """
        logger.info(f'Checking that {user.key} can migrate to {to_user_id}')
        super().check_can_migrate_out(user, to_user_id)

        # check that the destination actor has an alias to the bridged actor
        if not (to_actor := cls.load(to_user_id, remote=True)):
            raise ValueError(f"Couldn't fetch {to_user_id}")

        aka = util.get_list(to_actor.as2, 'alsoKnownAs')
        user_ap_id = user.id_as(cls)
        if user_ap_id not in aka:
            msg = f"{to_user_id} 's alsoKnownAs doesn't contain {user_ap_id}: {aka}"
            logger.warning(msg)
            raise NeedsAlias(msg)

    @classmethod
    def authed_user_for_request(cls):
        """Returns the AP actor id of the user who signed the current request.

        Verifies the current request's HTTP Signature. Logs details of the result.

        https://swicg.github.io/activitypub-http-signature/

        Returns:
          str or None: signing AP actor id, or None if the request isn't signed

        Raises:
          RuntimeError: if the signature is invalid or can't be verified
        """
        if not request.headers.get('Signature'):
            if appengine_info.DEBUG:
                logger.info('No HTTP Signature, allowing due to DEBUG=true')
                return '-'
            return None

        # https://swicg.github.io/activitypub-http-signature/#how-to-upgrade-supported-versions
        rfc9421_err = None
        if request.headers.get('Signature-Input'):
            try:
                return verify_rfc9421_sig()
            except RuntimeError as e:
                logger.debug(f"HTTP Signature didn't verify as RFC 9421, falling back to cavage: {e}")
                rfc9421_err = e

        try:
            return verify_cavage_sig()
        except RuntimeError as e:
            raise rfc9421_err or e  # http_message_signatures's exceptions are better


def verify_rfc9421_sig():
    """Verifies the current request's RFC 9421 HTTP Message Signature.

    https://www.rfc-editor.org/rfc/rfc9421.html

    Returns:
      str: signing AP actor id

    Raises:
      RuntimeError: if the signature is invalid or can't be verified
    """
    try:
        sig_inputs = http_sf.parse(request.headers['Signature-Input'].encode(),
                                   tltype='dictionary')
    except ValueError as e:
        raise RuntimeError(f'RFC 9421 sig failed: invalid Signature-Input: {e}')

    # RFC 9421 allows multiple signatures, eg from intermediaries, but no one in
    # the fediverse sends more than one yet
    if len(sig_inputs) != 1:
        raise RuntimeError(f'RFC 9421 sig failed: expected one signature, got {len(sig_inputs)}')

    [(_, params)] = sig_inputs.values()
    if not (key_id := params.get('keyid')):
        raise RuntimeError('RFC 9421 sig missing keyid')

    logger.debug(f'Verifying RFC 9421 HTTP Signature: {request.url} {key_id} {json_dumps(dict(request.headers), indent=2)}')

    # same as Mastodon
    # https://docs.joinmastodon.org/spec/security/#http-message-signatures
    kwargs = {'require_components': ['@method', '@target-uri']}
    if request.method == 'POST':
        kwargs['require_components'].append('content-digest')
        kwargs['body'] = request.get_data()

    # the load balancer may have collapsed :// down to :/ after the client
    # signed, so try the expanded URL too
    urls = [request.url]
    if (expanded := COLLAPSED_SCHEME_RE.sub(r'\1/', request.url)) != request.url:
        urls.append(expanded)

    # if the sig doesn't match our stored key, the actor may have rotated it, so
    # refetch and try again
    # https://swicg.github.io/activitypub-http-signature/#key-rotation
    key = err = None
    for remote in None, True:
        actor_id, new_key = load_public_key(key_id, remote=remote)
        if new_key == key:
            break
        key = new_key
        err = None

        # http_message_signatures rejects algorithms that don't match the key type
        for alg in RFC9421_ALGORITHMS:
            if params.get('alg') not in (None, alg.algorithm_id):
                continue

            verifier = HTTPMessageVerifier(
                signature_algorithm=alg,
                key_resolver=MappingKeyResolver(public_keys={key_id: key.encode()},
                                                private_keys={}))
            verifier.max_clock_skew = HTTP_SIG_MAX_CLOCK_SKEW

            for url in urls:
                logger.debug(f'Verifying signature with {alg.algorithm_id} for URL {url} with key {key_id}')
                message = SimpleNamespace(method=request.method, url=url,
                                          headers=request.headers)
                try:
                    verifier.verify(message, max_age=HTTP_SIG_MAX_AGE, **kwargs)
                    logger.debug('sig ok')
                    return actor_id
                except http_message_signatures.InvalidSignature as e:
                    if not err:
                        err = e

        if not (err and isinstance(err.__cause__,
                                   cryptography.exceptions.InvalidSignature)):
            # only refetch key if signature verification itself failed
            break

    if not err:
        raise RuntimeError(f"RFC 9421 sig failed: unsupported alg {params.get('alg')}")

    # cryptography's InvalidSignature has no message
    raise RuntimeError(f"RFC 9421 sig failed: {str(err) or 'signature does not match'}")


def verify_cavage_sig():
    """Verifies the current request's draft-cavage-12 HTTP Signature.

    https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12

    Returns:
      str: signing AP actor id

    Raises:
      RuntimeError: if the signature is invalid or can't be verified
    """
    headers = request.headers
    sig_fields = {name.lower(): value for name, value
                  in parse_dict_header(headers['Signature']).items()}
    key_id = sig_fields.get('keyid')
    if not key_id:
        raise RuntimeError('sig missing keyId')

    logger.debug(f'Verifying cavage-12 HTTP Signature: {request.url} {key_id} {json_dumps(dict(headers), indent=2)}')

    # TODO: right now, assume hs2019 is rsa-sha256. the real answer is...
    # ...complicated and unclear. 🤷
    # https://github.com/snarfed/bridgy-fed/issues/430#issuecomment-1510462267
    # https://arewehs2019yet.vpzom.click/
    # https://socialhub.activitypub.rocks/t/state-of-http-signatures/754/23
    # https://socialhub.activitypub.rocks/t/http-signatures-libraray/2087/2
    # https://github.com/mastodon/mastodon/pull/14556
    #
    # same if algorithm is missing. cavage-12 says it's optional, and to derive
    # it from the key.
    # https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12#section-2.1.3
    #
    # never allow HMAC! its shared secret would be the signer's public key, so
    # anyone could forge signatures.
    algorithm = sig_fields.get('algorithm')
    if algorithm and algorithm not in ('hs2019', 'rsa-sha256'):
        raise RuntimeError(f'unsupported algorithm {algorithm}')

    if not (signature := sig_fields.get('signature')):
        raise RuntimeError('sig missing signature')
    try:
        signature = b64decode(signature, validate=True)
    except ValueError as e:
        raise RuntimeError(f'invalid signature: {e}')

    if not (date := headers.get('Date')):
        raise RuntimeError('Missing Date')
    try:
        date = parsedate_to_datetime(date)
    except (TypeError, ValueError):
        raise RuntimeError(f'Invalid Date {date}')

    if not date.tzinfo:
        date = date.replace(tzinfo=UTC)
    now = util.now()
    if date > now + HTTP_SIG_MAX_CLOCK_SKEW:
        raise RuntimeError('Date is in the future')
    elif date < now - HTTP_SIG_MAX_AGE - HTTP_SIG_MAX_CLOCK_SKEW:
        raise RuntimeError(f'Date is more than {HTTP_SIG_MAX_AGE} old')

    # https://swicg.github.io/activitypub-http-signature/#how-to-verify-a-signature
    required_headers = ['date', '(request-target)']
    if request.method == 'POST':
        required_headers.append('digest')
        digest = headers.get('Digest')
        if not digest:
            raise RuntimeError('Missing Digest')

        expected = b64encode(sha256(request.data).digest()).decode()
        if digest.removeprefix('SHA-256=').removeprefix('sha-256=') != expected:
            raise RuntimeError('Invalid Digest')

    # https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12#section-2.1.6
    signed_headers = (sig_fields.get('headers') or '(created)').lower().split()
    for header in required_headers:
        if header not in signed_headers:
            raise RuntimeError(f'sig must cover {header}')

    for header in signed_headers:
        if header != '(request-target)' and header not in headers:
            raise RuntimeError(f'sig covers missing header {header}')

    # can't use request.full_path because it includes a trailing ? even if
    # it wasn't in the request. https://github.com/pallets/flask/issues/2867
    path_query = request.url.removeprefix(request.host_url.rstrip('/'))

    # the load balancer may have collapsed :// down to :/ after the client
    # signed, so try the expanded path too. clients that collapsed it
    # themselves before signing still verify against the path as received.
    paths = [path_query]
    if (expanded := COLLAPSED_SCHEME_RE.sub(r'\1/', path_query)) != path_query:
        paths.append(expanded)

    # if the sig doesn't verify with our stored key, the actor may have rotated
    # it, so refetch and try again
    # https://swicg.github.io/activitypub-http-signature/#key-rotation
    key = None
    for remote in None, True:
        actor_id, new_key = load_public_key(key_id, remote=remote)
        if new_key == key:
            break
        key = new_key

        try:
            public_key = load_pem_public_key(key.encode())
        except (ValueError, cryptography.exceptions.UnsupportedAlgorithm) as e:
            raise RuntimeError(f'invalid public key: {e}')
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise RuntimeError(f'unsupported key type {public_key}')

        for path in paths:
            logger.debug(f'Verifying signature for {path} with key {key_id}')
            # https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12#section-2.3
            #
            # the spec joins repeated headers with ', ', but gunicorn merges them
            # with ',' before we see them, so sigs over those headers fail. we can't
            # safely re-split, since values like Date contain commas. doesn't matter
            # in practice, since our required headers aren't repeated.
            signing_string = '\n'.join(
                (f'{header}: {request.method.lower()} {path}'
                 if header == '(request-target)'
                 else f'{header}: {headers[header]}')
                for header in signed_headers)
            try:
                public_key.verify(signature, signing_string.encode(),
                                  PKCS1v15(), SHA256())
                logger.debug('sig ok')
                return actor_id
            except cryptography.exceptions.InvalidSignature:
                pass

    raise RuntimeError('sig verification failed')


def load_public_key(key_id, remote=None):
    """Loads the public key and actor for an HTTP Signature's key id.

    Aborts with HTTP 202 if the signer has been deleted.

    https://swicg.github.io/activitypub-http-signature/#how-to-obtain-a-signature-s-public-key

    Args:
      key_id (str): ``keyId`` or ``keyid`` from an HTTP Signature
      remote (bool): passed through to :meth:`Protocol.load`. If True, only
        refetches if we last fetched the key more than
        ``HTTP_SIG_KEY_REFETCH_MIN_AGE`` ago.

    Returns:
      (str, str) tuple: (AP actor id, public key PEM)

    Raises:
      RuntimeError: if the key can't be loaded
    """
    orig_key_id = key_id
    key_id = fragmentless(key_id)

    if remote:
        stored = ActivityPub.load(key_id, remote=False)
        if (stored and stored.updated
                >= util.as_utc(util.now() - HTTP_SIG_KEY_REFETCH_MIN_AGE)):
            logger.info(f"sig didn't verify with stored key, but we fetched {key_id} at {stored.updated}, not refetching")
            remote = None
        else:
            logger.info(f"sig didn't verify with stored key, refetching {key_id} in case it was rotated")

    try:
        key_actor = ActivityPub.load(key_id, remote=remote, use_fetched_id=False)
        if key_actor and key_actor.as1:
            actor_as2 = as2.from_as1(key_actor.as1)
            key = find_public_key(actor_as2, orig_key_id) or {}
            owner = key.get('controller') or key.get('owner')
            if not owner and key_actor.type not in as1.ACTOR_TYPES:
                owner = actor_as2.get('controller') or actor_as2.get('owner')

            if owner and (owner := fragmentless(owner)) != key_id:
                logger.debug(f'keyId {key_id} has controller/owner {owner}, fetching that')
                key_actor = ActivityPub.load(owner, remote=remote,
                                             use_fetched_id=False)
    except BadGateway as e:
        # only 410 means the actor is definitely deleted
        # https://swicg.github.io/activitypub-http-signature/#handling-deletes-of-actors
        resp = getattr(e, 'requests_response', None)
        if (resp is not None and resp.status_code == 410
                and request.method == 'POST' and request.is_json
                and request.json and request.json.get('type') == 'Delete'
                and (obj_id := as1.get_object(request.json).get('id'))
                and key_id == fragmentless(obj_id)):
            logger.info('Object/actor being deleted is also keyId')
            key_actor = Object.get_or_create(
                id=key_id, authed_as=key_id, source_protocol='activitypub',
                deleted=True)
        else:
            raise

    if key_actor and key_actor.deleted:
        abort(202, f'Ignoring, signer {key_id} is already deleted')
    elif not key_actor or not key_actor.as1:
        raise RuntimeError(f"Couldn't load {key_id} to verify signature")

    # don't ActivityPub.convert since we don't want to postprocess_as2.
    # TODO: also support FEP-521a Multikeys in assertionMethod, eg Ed25519 keys
    # https://codeberg.org/fediverse/fep/src/branch/main/fep/521a/fep-521a.md
    if not ((key := find_public_key(as2.from_as1(key_actor.as1), orig_key_id,
                                    remote=remote))
            and (pem := key.get('publicKeyPem'))):
        raise RuntimeError(f'No public key for {orig_key_id}')

    return key_actor.key.id(), pem


def find_public_key(actor, key_id, remote=None):
    """Finds the ``publicKey`` in an actor that matches an HTTP Signature key id.

    ``publicKey`` may be an object, an id, or a list of either. If no key's id
    matches ``key_id`` but the actor has exactly one key, returns that key. If
    the key is only an id, loads it.

    https://swicg.github.io/activitypub-http-signature/#how-to-obtain-a-signature-s-public-key

    Args:
      actor (dict): AS2 actor
      key_id (str): ``keyId`` or ``keyid`` from an HTTP Signature
      remote (bool): passed through to :meth:`Protocol.load` if the key is
        only an id

    Returns:
      dict or None: AS2 key object
    """
    assert key_id

    if not (keys := as1.get_objects(actor, 'publicKey')):
        return None

    for key in keys:
        if (id := key.get('id')) == key_id:
            break
    else:
        if len(keys) > 1:
            return None
        key = keys[0]

    if (not key.get('publicKeyPem') and fragmentless(id) != actor.get('id')):
        logger.debug(f'Loading public key {id}')
        key_obj = ActivityPub.load(fragmentless(id), remote=remote,
                                   use_fetched_id=False)
        if key_obj and key_obj.as1:
            return as2.from_as1(key_obj.as1)
        return None

    return key


def signed_get(url, from_user=None, headers=as2.CONNEG_HEADERS, gateway=False,
               **kwargs):
    # enable request-local cache of HTTP responses
    return signed_request(util.requests_get, url, cache=True, headers=headers,
                          gateway=gateway, from_user=from_user, **kwargs)


def signed_post(url, from_user, **kwargs):
    assert from_user
    return signed_request(util.requests_post, url, from_user=from_user, **kwargs)


def signed_request(fn, url, data=None, headers=None, from_user=None,
                   _redirect_count=None, **kwargs):
    """Wraps ``requests.*`` and adds HTTP Signature.

    https://swicg.github.io/activitypub-http-signature/

    Double knocks: signs with draft-cavage-12 first, then retries with RFC 9421
    if the server rejects it with 400 or 401.
    https://swicg.github.io/activitypub-http-signature/#how-to-upgrade-supported-versions

    Tries cavage first, not RFC 9421 first like SWICG suggests, because double
    knocking depends on the server verifying signatures synchronously and rejecting
    bad ones. A server that accepts a request and then verifies its signature
    asynchronously would silently drop requests signed with a version it doesn't
    support. cavage is supported nearly everywhere today, and only ~1% of the signed
    requests we receive use RFC 9421, as of 2026-12. Mastodon 4.7 does the same.

    Also, and worse, as of Dec 2026, Sharkey doesn't support RFC 9421, so when it
    receives an authorized fetch with an RFC 9421 sig, it returns HTTP 200 with an
    empty object response (!). Not good, and not really easy/feasible to detect.
    https://activitypub.software/TransFem-org/Sharkey/-/work_items/1324

    We remember in memcache which version each host accepted when it rejected the
    first one, and sign with that version first for that host. We still knock
    twice, the cache only sets the order.

    Args:
      fn (callable): :func:`util.requests_get` or  :func:`util.requests_post`
      url (str):
      data (dict): optional AS2 object
      from_user (models.User): user to sign request as; optional. If not
        provided, uses the default user ``@fed.brid.gy@fed.brid.gy``.
      _redirect_count: internal, used to count redirects followed so far
      kwargs: passed through to requests

    Returns:
      requests.Response:
    """
    host = domain_from_link(url, minimize=False)
    if not host or ActivityPub.owns_id(url) is False:
        abort(400, f'Invalid URL: {url}')

    if headers is None:
        headers = {}

    # prepare HTTP Signature and headers
    if not from_user or isinstance(from_user, ActivityPub):
        # ActivityPub users are remote, so we don't have their keys
        from_user = instance_actor()

    if data:
        logger.debug(f'Sending AS2 object: {json_dumps(data, indent=2)}')
        data = json_dumps(data).encode()

    headers = {
        **headers,
        # required for HTTP Signature
        # https://tools.ietf.org/html/draft-cavage-http-signatures-07#section-2.1.3
        'Date': util.now().strftime('%a, %d %b %Y %H:%M:%S GMT'),
        # required by Mastodon
        # https://github.com/tootsuite/mastodon/pull/14556#issuecomment-674077648
        # https://github.com/saleor/requests-hardened/issues/59
        'Host': host,
        'Content-Type': as2.CONTENT_TYPE_LD_PROFILE,
        # required for cavage HTTP Signature and Mastodon
        'Digest': f'SHA-256={b64encode(sha256(data or b"").digest()).decode()}',
    }

    logger.debug(f"Signing with {from_user.key.id()} 's key")
    key_id = f'{from_user.id_as(ActivityPub)}#key'

    # double knock, starting with the version this host last accepted, if any
    fn_key = memcache.key(f'http-sig-fn-{host}')
    auth_fns = (cavage_auth, rfc9421_auth)
    if memcache.memcache.get(fn_key) == b'rfc9421_auth':
        auth_fns = (rfc9421_auth, cavage_auth)

    attempts = []
    for auth_fn in auth_fns:
        if not (auth := http_signature_auths.get((auth_fn, key_id))):
            auth = http_signature_auths[(auth_fn, key_id)] = auth_fn(from_user, key_id)

        try:
            resp = fn(url, data=data, auth=auth, allow_redirects=False,
                      headers=headers, **kwargs)
            err = None
        except BadGateway as e:
            resp = e.requests_response
            err = e

        attempts.append((resp, err))
        if resp is None or resp.status_code not in (400, 401):
            if len(attempts) > 1 and resp and resp.ok:
                logger.info(f'{host} accepted {auth_fn.__name__} instead, using it first from now on')
                memcache.memcache.set(fn_key, auth_fn.__name__,
                                      expire=int(HTTP_SIG_FN_EXPIRE.total_seconds()))
            break

        # only retry on 400 or 401, not 403, which is mostly blocks. Mastodon 4.7
        # does the same. 400s are mostly not signature failures, more eg activity
        # validation, but they're low volume, so retrying is cheap overall.
        logger.info(f'{url} returned {resp.status_code} for {auth_fn.__name__} sig')
        # the request-local HTTP cache would just return the same response
        kwargs['cache'] = False

    else:
        # both knocks failed. return the first, since it's what we'd have gotten
        # without double knocking
        resp, err = attempts[0]

    if err:
        raise err

    if fn == util.requests_get:
        assert not isinstance(resp, MagicMock), \
            f'unit test missing a mock HTTP response for {url}'

    # handle GET redirects manually so that we generate a new HTTP signature
    if resp.is_redirect and fn == util.requests_get:
        new_url = urljoin(url, resp.headers['Location'])
        if _redirect_count is None:
            _redirect_count = 0
        elif _redirect_count > DEFAULT_REDIRECT_LIMIT:
            raise TooManyRedirects(response=resp)

        return signed_request(fn, new_url, data=data, from_user=from_user,
                              headers=headers, _redirect_count=_redirect_count + 1,
                              **kwargs)

    type = util.content_type(resp)
    if (type and type != 'text/html' and
        (type.startswith('text/') or type.endswith('+json')
         or type.endswith('/json'))):
        logger.debug(resp.text)

    return resp


def cavage_auth(from_user, key_id):
    """Returns an auth for signing draft-cavage-12 HTTP Signatures.

    https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12

    Args:
      from_user (models.User): user to sign as
      key_id (str)

    Returns:
      callable: :mod:`requests` auth that adds a ``Signature`` header
    """
    # parse the key once, not on every request. skipping validation is safe because
    # we generated these key ourselves.
    # https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#cryptography.hazmat.primitives.serialization.load_pem_private_key
    key = load_pem_private_key(from_user.private_pem(), password=None,
                               unsafe_skip_rsa_key_validation=True)

    def auth(req):
        """
        Args:
          req (requests.Request)

        Returns:
          requests.Request:
        """
        lines = []
        for header in HTTP_SIG_HEADERS:
            value = (f'{req.method.lower()} {req.path_url}'
                     if header == '(request-target)'
                     else req.headers[header])
            lines.append(f'{header.lower()}: {value}')

        sig = key.sign('\n'.join(lines).encode(), PKCS1v15(), SHA256())
        req.headers['Signature'] = f'keyId="{key_id}",algorithm="rsa-sha256",signature="{b64encode(sig).decode()}",headers="{" ".join(HTTP_SIG_HEADERS).lower()}"'
        return req

    return auth


def rfc9421_auth(from_user, key_id):
    """Returns an auth for signing RFC 9421 HTTP Message Signatures.

    Covers ``@method``, ``@authority``, ``@target-uri``, ``date``, and
    ``content-digest``. The auth adds ``Content-Digest`` itself, so the
    ``Digest`` header that :func:`signed_request` adds for cavage is extra,
    unused, and harmless here.

    https://www.rfc-editor.org/rfc/rfc9421.html

    Args:
      from_user (models.User): user to sign as
      key_id (str)

    Returns:
      requests_http_signature.HTTPSignatureAuth:
    """
    # pass a parsed key, not PEM, so that it doesn't parse it on every request.
    # skipping validation is safe because we generated these key ourselves.
    # https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#cryptography.hazmat.primitives.serialization.load_pem_private_key
    key = load_pem_private_key(from_user.private_pem(), password=None,
                               unsafe_skip_rsa_key_validation=True)
    return requests_http_signature.HTTPSignatureAuth(
        signature_algorithm=algorithms.RSA_V1_5_SHA256, key_id=key_id,
        key_resolver=MappingKeyResolver(private_keys={key_id: key}, public_keys={}))


def postprocess_as2(activity, orig_obj=None, wrap=True):
    """Prepare an AS2 object to be served or sent via ActivityPub.

    TODO: get rid of orig_obj! https://github.com/snarfed/bridgy-fed/issues/1257

    Args:
      activity (dict): AS2 object or activity
      orig_obj (dict): AS2 object, optional. The target of activity's
        ``inReplyTo`` or ``Like``/``Announce``/etc object, if any.
      wrap (bool): whether to wrap ``id``, ``url``, ``object``, ``actor``, and
       ``attributedTo``
    """
    if not activity or isinstance(activity, str):
        return redirect_wrap(activity) if wrap else activity
    elif activity.keys() == {'id'}:
        return redirect_wrap(activity['id']) if wrap else activity['id']

    type = activity.get('type')

    # inReplyTo: singly valued, prefer id over url
    orig_id = orig_obj.get('id') if orig_obj else None
    in_reply_to = as1.get_object(activity, 'inReplyTo')
    if in_reply_to:
        # AS2 inReplyTo can be multiply valued, it's not marked Functional:
        # https://www.w3.org/TR/activitystreaams-vocabulary/#dfn-inreplyto
        # ...but many fediverse projects don't support that, and Mastodon,
        # Misskey, and Mitra drop the activity entirely. always singly valued,
        # even for a single element list, since Mastodon raises a TypeError on
        # any list at all. https://github.com/snarfed/bridgy-fed/issues/1257
        #
        # prefer orig_obj's id: it's the one this delivery is actually for, which
        # matters when inReplyTo is multiply valued, eg a web post with multiple
        # u-in-reply-to links. otherwise fall back to the first.
        activity['inReplyTo'] = (orig_id or in_reply_to.get('id')
                                 or util.get_first(in_reply_to, 'url'))

        # Mastodon evidently requires a Mention tag for replies to generate a
        # notification to the original post's author. also include the original
        # post's own Mention tags to notify other people involved in the thread.
        # not required for likes, reposts, etc.
        # https://github.com/snarfed/bridgy-fed/issues/34
        # https://github.com/snarfed/bridgy-fed/issues/1608
        if orig_obj and ActivityPub.owns_id(orig_id) is not False:
            orig_mentions = [t.get('href') for t in as1.get_objects(orig_obj, 'tag')
                             if t.get('type') == 'Mention']
            for to in (util.get_list(orig_obj, 'attributedTo') +
                       util.get_list(orig_obj, 'author') +
                       util.get_list(orig_obj, 'actor') +
                       orig_mentions):
                if isinstance(to, dict):
                    to = util.get_first(to, 'url') or to.get('id')
                if to:
                    add(activity.setdefault('tag', []), {
                        'type': 'Mention',
                        'href': to,
                    })

    # activity objects (for Like, Announce, etc): prefer id over url
    obj = as1.get_object(activity)
    if not obj.get('id'):
        obj['id'] = util.get_first(obj, 'url')

    # inline most objects as bare string ids, not composite objects, for interop.
    # not Accept/Reject/Undo though; their objects are themselves activities, which
    # the receiving server needs in full to match against its own pending state.
    # https://github.com/snarfed/bridgy-fed/issues/1257
    if type in as2.TYPES_WITH_OBJECT and type not in ('Accept', 'Reject', 'Undo'):
        if object_id := orig_id or obj.get('id'):
            activity['object'] = object_id

    # id is required for most things. default to url if it's not set.
    if not activity.get('id'):
        activity['id'] = util.get_first(activity, 'url')

    if wrap:
        # some fediverse servers (eg Misskey) require activity id and actor id
        # to be on the same domain
        # https://github.com/snarfed/bridgy-fed/issues/1093#issuecomment-2299247639
        redirect_domain = domain_from_link(as1.get_id(activity, 'actor'))
        if redirect_domain not in DOMAINS:
            redirect_domain = None
        activity['id'] = redirect_wrap(activity.get('id'), domain=redirect_domain)
        # don't wrap Links, eg FEP-fffd proxy links
        activity['url'] = [redirect_wrap(u) if isinstance(u, str) else u
                           for u in util.get_list(activity, 'url')]
        if len(activity['url']) == 1:
            activity['url'] = activity['url'][0]

    # TODO: find a better way to check this, sometimes or always?
    # removed for now since it fires on posts without u-id or u-url, eg
    # https://chrisbeckstrom.com/2018/12/27/32551/
    # assert activity.get('id') or (isinstance(obj, dict) and obj.get('id'))

    # if we inlined the object as a bare id above, it's no longer part of the
    # activity, so these fields have to go on the activity itself
    obj_or_activity = (obj if obj.keys() > set(['id'])
                       and not isinstance(activity.get('object'), str)
                       else activity)

    # copy Link attachments to links in content below, after render_content,
    # since many fediverse instances only generate link previews from content.
    # keep the attachments too for FEP-8967.
    # https://github.com/snarfed/bridgy-fed/issues/958
    # https://github.com/snarfed/bridgy-fed/issues/2286
    obj_or_activity['attachment'] = util.pop_list(obj_or_activity, 'attachment')
    link_atts = [a for a in obj_or_activity['attachment'] if a.get('type') == 'Link']

    # copy image(s) into attachment(s). may be Mastodon-specific.
    # https://github.com/snarfed/bridgy-fed/issues/33#issuecomment-440965618
    imgs = util.get_list(obj_or_activity, 'image')
    if imgs:
        atts = obj_or_activity['attachment']
        for img in imgs:
            if isinstance(img, str):
                img = {'url': img}
            add(atts, img)

    # determine whether this is a DM *before* we modify the cc field, below
    #
    # WARNING: activity and obj here are AS2, but we're using as1.is_dm. right now
    # the logic is effectively the same for our purposes, but watch out here if that
    # ever changes.
    if not as1.is_dm(activity):
        # to public, since Mastodon interprets to public as public, cc public as
        # unlisted:
        # https://socialhub.activitypub.rocks/t/visibility-to-cc-mapping/284
        # https://wordsmith.social/falkreon/securing-activitypub
        add(activity.setdefault('to', []), as2.PUBLIC_AUDIENCE)
        if obj and type in as2.CRUD_VERBS:
            add(obj.setdefault('to', []), as2.PUBLIC_AUDIENCE)
        if type in ('Article', 'Note', 'Question'):
            activity['interactionPolicy'] = INTERACTION_POLICY

    # cc target's author(s), recipients, mentions
    # https://www.w3.org/TR/activitystreams-vocabulary/#audienceTargeting
    # https://w3c.github.io/activitypub/#delivery
    # https://docs.joinmastodon.org/spec/activitypub/#Mention
    cc = obj_or_activity.setdefault('cc', [])

    tags = util.get_list(activity, 'tag') + util.get_list(obj, 'tag')
    for tag in tags:
        href = tag.get('href')
        if (tag.get('type') == 'Mention'
                and href
                and href not in util.get_list(obj_or_activity, 'to')
                and not ActivityPub.is_blocklisted(href)):
            add(cc, href)

    if orig_obj and type in as2.TYPE_TO_VERB:
        for field in 'actor', 'attributedTo', 'to', 'cc':
            for recip in as1.get_objects(orig_obj, field):
                add(cc, util.get_url(recip) or recip.get('id'))

    # for some activities, Pleroma (and Akkoma?) seem to crash if the activity's
    # to and cc aren't exactly the same as the object's. (I think?)
    # https://indieweb.social/@diego@lounge.collabfc.com/112977955332152430
    # https://git.pleroma.social/pleroma/pleroma/-/issues/3206#note_108296
    # https://github.com/snarfed/bridgy-fed/issues/12#issuecomment-2302776658
    if type in ('Create', 'Update'):
        activity['to'] = util.get_list(obj, 'to')
        activity['cc'] = util.get_list(obj, 'cc')

    # hashtags. Mastodon requires:
    # * type: Hashtag
    # * name starts with #
    # * href is set to a valid, fully qualified URL
    #
    # If content has an <a> tag with a fully qualified URL and the hashtag name
    # (with leading #) as its text, Mastodon will rewrite its href to the local
    # instance's search for that hashtag. If content doesn't have a link for a
    # given hashtag, Mastodon won't add one, but that hashtag will still be
    # indexed in search.
    #
    # https://docs.joinmastodon.org/spec/activitypub/#properties-used
    # https://github.com/snarfed/bridgy-fed/issues/45
    for tag in tags:
        name = tag.get('name')
        if name and tag.get('type', 'Tag') == 'Tag':
            tag['type'] = 'Hashtag'
            url_path = f'/hashtag/{quote_plus(name.removeprefix("#"))}'
            tag.setdefault('href', urljoin(activity['id'], url_path))
            if not name.startswith('#'):
                tag['name'] = f'#{name}'

    as2.render_content(obj_or_activity)

    # copy Link attachments to links in content. MUST be after render_content,
    # which requires plain text content and does the whole plain => HTML
    # conversion; here we just concatenate trusted HTML onto its output.
    # https://github.com/snarfed/bridgy-fed/issues/958
    if link_atts:
        content = obj_or_activity.get('content', '')
        # we may postprocess the same object more than once, so skip links that
        # are already in content
        linked = ({a.get('href') for a in util.parse_html(content).find_all('a')}
                  if content else set())
        for link in link_atts:
            for url in util.get_list(link, 'href'):
                if url in linked:
                    continue
                if content:
                    content += '<br><br>'
                # not +=, since str + Markup escapes the str
                content = f"{content}{util.pretty_link(url, text=link.get('name'))}"
        as2.set_content(obj_or_activity, content)

    activity['object'] = [
        postprocess_as2(o, orig_obj=orig_obj,
                        wrap=wrap and type in ('Create', 'Update', 'Delete'))
        for o in as1.get_objects(activity)]
    if len(activity['object']) == 1:
        activity['object'] = activity['object'][0]

    if content := obj_or_activity.get('content'):
        # language, in contentMap
        # https://github.com/snarfed/bridgy-fed/issues/681
        obj_or_activity.setdefault('contentMap', {'en': content})

        # wrap in <p>. Mastodon needs this to de-dupe the inline RE: ... quote
        # link against the quote it renders natively from quoteUrl/FEP-e232;
        # without it, the quote shows twice.
        # https://github.com/snarfed/bridgy-fed/issues/2521
        if not content.startswith('<p>'):
            as2.set_content(obj_or_activity, f'<p>{content}</p>')

    activity.pop('content_is_html', None)
    return as1.trim_nulls(activity)


def postprocess_as2_actor(actor, user):
    """Prepare an AS2 actor object to be served or sent via ActivityPub.

    Modifies actor in place.

    Args:
      actor (dict): AS2 actor object
      user (models.User): current user

    Returns:
      actor dict
    """
    if not actor:
        return actor

    assert isinstance(actor, dict)
    assert user

    # remove acct: urls, set default url. keep FEP-fffd proxy links as is
    proxy_links = []
    other_urls = []
    for u in util.get_list(actor, 'url'):
        if (isinstance(u, dict)
                and set(util.get_list(u, 'rel')) & set(as1.PROXY_LINK_RELS)):
            if not (u.get('href') or '').startswith('acct:'):
                proxy_links.append(u)
        else:
            other_urls.append(u)

    urls = [u for u in as2.get_urls({'url': other_urls}) if not u.startswith('acct:')]
    url = user.web_url()
    if not urls and url:
        urls = [url]
    if urls:
        urls[0] = redirect_wrap(urls[0])
    urls += proxy_links
    actor['url'] = urls[0] if len(urls) == 1 else urls

    id = actor.get('id')
    user_id = user.key.id()
    if not id or user.is_web_url(id) or unwrap(id) in (
            user_id, user.profile_id(), f'www.{user_id}'):
        id = actor['id'] = user.id_as(ActivityPub)
        actor['@context'] = util.get_list(actor, '@context')
        add(actor['@context'], AKA_CONTEXT)

        # add this user's native id and other bridged ids to alsoKnownAs
        aka = actor.setdefault('alsoKnownAs', [])
        for uri in user.all_ids(except_=ActivityPub):
            add(aka, uri)

    # required by ActivityPub
    # https://www.w3.org/TR/activitypub/#actor-objects
    actor.setdefault('inbox', id + '/inbox')
    actor.setdefault('outbox', id + '/outbox')

    # For web, this has to be domain for Mastodon etc interop! It seems like it
    # should be the custom username from the acct: u-url in their h-card, but
    # that breaks Mastodon's Webfinger discovery.
    # Background:
    # https://docs.joinmastodon.org/spec/activitypub/#properties-used-1
    # https://docs.joinmastodon.org/spec/webfinger/#mastodons-requirements-for-webfinger
    # https://github.com/snarfed/bridgy-fed/issues/302#issuecomment-1324305460
    # https://github.com/snarfed/bridgy-fed/issues/77
    if user.LABEL == 'web':
        actor['preferredUsername'] = user.key.id()
    else:
        handle = user.handle_as(ActivityPub)
        if handle:
            actor['preferredUsername'] = handle.strip('@').split('@')[0]

    # Override the label for their home page to be "Web site"
    for att in util.get_list(actor, 'attachment'):
        if att.get('type') == 'PropertyValue':
            val = att.get('value', '')
            if ((link := util.parse_html(val).find('a'))
                    and (href := link.get('href'))):
                if url and url.rstrip('/') in [val.rstrip('/'), href.rstrip('/')]:
                    att['name'] = 'Web site'

    # required by pixelfed
    #
    # https://github.com/snarfed/bridgy-fed/issues/1893
    actor.setdefault('manuallyApprovesFollowers', False)
    # https://github.com/snarfed/bridgy-fed/issues/39
    actor.setdefault('summary', '')

    if not actor.get('publicKey') and not isinstance(user, ActivityPub):
        # underspecified, inferred from this issue and Mastodon's implementation:
        # https://github.com/w3c/activitypub/issues/203#issuecomment-297553229
        # https://github.com/tootsuite/mastodon/blob/bc2c263504e584e154384ecc2d804aeb1afb1ba3/app/services/activitypub/process_account_service.rb#L77
        actor['publicKey'] = {
            'id': f'{id}#key',
            'owner': id,
            'publicKeyPem': user.public_pem().decode(),
        }
        actor['@context'] = util.get_list(actor, '@context')
        add(actor['@context'], SECURITY_CONTEXT)

    # TODO: bring back once we figure out how to get Mastodon to support this and
    # Pleroma and Akkoma not to DDoS us
    # https://github.com/snarfed/bridgy-fed/issues/1374#issuecomment-2891993190
    #
    # featured collection, pinned posts
    if featured := actor.get('featured'):
        featured.setdefault('id', id + '/featured')

    return actor


def load_user(handle_or_id, allow_opt_out=False):
    if handle_or_id == PRIMARY_DOMAIN or handle_or_id in PROTOCOL_DOMAINS:
        from web import Web
        proto = Web
    else:
        proto = Protocol.for_request(fed='web')

    if not proto:
        error(f"Couldn't determine protocol", status=404)

    try:
        user = models.load_user(handle_or_id, proto, allow_opt_out=allow_opt_out)
    except (AttributeError, RuntimeError, ValueError) as e:
        error(str(e), status=404)

    if not allow_opt_out and (user.status or not user.is_enabled(ActivityPub)):
        error(f'{proto.LABEL} user {handle_or_id} not found', status=404)

    return user


# source protocol in subdomain.
# WARNING: the user page handler in pages.py overrides this for fediverse
# addresses with leading @ character. be careful when changing this route!
@app.get(f'/ap/<handle_or_id>')
# special case Web users on fed.brid.gy subdomain without /ap/ prefix, for
# backward compatibility
@app.get(f'/<regex("{DOMAIN_RE.pattern}"):handle_or_id>')
@flask_util.cached(cache, timedelta(hours=1), status_codes=range(200, 400),
                   extra_key=lambda **kwargs: as2_request_type())
@flask_util.headers(CACHE_CONTROL_VARY_ACCEPT)
def actor(handle_or_id):
    """Serves a user's AS2 actor from the datastore."""
    if (not request.path.startswith('/ap/')
            and request.path.strip('/') not in PROTOCOL_DOMAINS  # bot accounts
            and request.host not in ('fed.brid.gy', 'web.brid.gy', 'localhost')):
        return '', 404

    user = load_user(handle_or_id, allow_opt_out=True)
    proto = user

    # allow non-AS2 fetches even for disabled users, just redirect to bsky.app profile
    as2_type = as2_request_type()
    if not as2_type:
        return redirect(user.web_url(), code=302)

    if user.key.id() not in PROTOCOL_DOMAINS + (PRIMARY_DOMAIN,):
        # check HTTP signature
        try:
            ActivityPub.authed_user_for_request()
        except RuntimeError as err:
            error(str(err), status=401)

    # keep serving bridged accounts that have migrated out, with movedTo
    migrated_out = (user.obj and user.obj.extra_as1
                    and user.obj.extra_as1.get('movedTo'))
    if user.status or not (user.is_enabled(ActivityPub) or migrated_out):
        error(f'{proto.LABEL} user {handle_or_id} not found', status=404)

    if proto.LABEL == 'web' and request.path.startswith('/ap/'):
        # we started out with web users' AP ids as fed.brid.gy/[domain], so we
        # need to preserve those for backward compatibility
        raise MovedPermanently(location=subdomain_wrap(None, f'/{handle_or_id}'))

    id = user.id_as(ActivityPub)
    # check that we're serving from the right subdomain
    if request.host != urlparse(id).netloc:
        raise MovedPermanently(location=id)

    actor = ActivityPub.convert(user.obj, from_user=user) or {
        '@context': as2.CONTEXT,
        'type': 'Person',
    }
    actor = postprocess_as2_actor(actor, user=user)

    actor.update({
        'id': id,
        'inbox': id + '/inbox',
        'outbox': id + '/outbox',
        'endpoints': {
            'sharedInbox': urljoin(id, '/ap/sharedInbox'),
        },
    })

    # we don't currently serve follower/following collections for bot users
    if id not in ids.BOT_ACTOR_AP_IDS:
        actor.update({
            'following': id + '/following',
            'followers': id + '/followers',
        })

    logger.debug(f'Returning: {json_dumps(actor, indent=2)}')
    return actor, {
        'Content-Type': as2_type,
        'Access-Control-Allow-Origin': '*',
    }


@app.get('/ap/<user_id>/stamp/<any(quote):type>/<target_b64>/<interacting_b64>')
@flask_util.headers(CACHE_CONTROL)
def stamp(user_id, type, target_b64, interacting_b64):
    """Serves a FEP-044f ``QuoteAuthorization`` stamp.

    These are stateless. The quote post id, original post id, and original post's
    user id are all in the URL path. The quote post id and original post id are
    base64-encoded. The returned ``QuoteAuthorization`` object is generated entirely
    from those ids, without loading anything from the datastore.

    We currently let anyone quote anything, so we serve a stamp for any quote of any
    post on this host.

    https://codeberg.org/fediverse/fep/src/branch/main/fep/044f/fep-044f.md
    https://github.com/snarfed/bridgy-fed/issues/1956

    Args:
      user_id (str): id of the bridged user who owns the quoted post
      type (str): interaction type. Currently only ``quote`` is supported.
      target_b64 (str): base64url-encoded id of the quoted post, with padding
      interacting_b64 (str): base64url-encoded id of the quote post, with padding
    """
    try:
        target_id = urlsafe_b64decode(target_b64).decode()
        interacting_id = urlsafe_b64decode(interacting_b64).decode()
    except ValueError as e:
        error(f'Invalid base64: {e}', status=404)

    if not util.is_web(target_id) or not util.is_web(interacting_id):
        error(f'Expected URLs, got {target_id} {interacting_id}', status=404)
    elif urlparse(target_id).netloc != request.host:
        error(f'{target_id} is not on {request.host}', status=404)

    # web users' actor ids don't have the /ap/ prefix
    proto = Protocol.for_request(fed='web')
    if proto and proto.LABEL == 'web':
        attributed_to = f'{request.host_url}{user_id}'
    else:
        attributed_to = f'{request.host_url}ap/{user_id}'

    return {
        '@context': as2.CONTEXT + [FEP044F_QUOTE_AUTH_CONTEXT],
        'type': 'QuoteAuthorization',
        'id': request.base_url,
        'attributedTo': attributed_to,
        'interactingObject': interacting_id,
        'interactionTarget': target_id,
    }, {
        'Content-Type': ActivityPub.CONTENT_TYPE,
    }


# note that this shared inbox path overlaps with the /ap/<handle_or_id> actor
# route above, but doesn't collide because this is POST and that one is GET.
@app.post('/ap/sharedInbox')
# source protocol in subdomain
@app.post(f'/ap/<id>/inbox')
# source protocol in path; primarily for backcompat
@app.post(f'/ap/<protocol>/<id>/inbox')
# special case Web users on fed subdomain without /ap/web/ prefix
@app.post(f'/<regex("{DOMAIN_RE.pattern}"):id>/inbox')
def inbox(protocol=None, id=None):
    """Handles ActivityPub inbox delivery."""
    # parse and validate AS2 activity
    try:
        activity = request.json
        assert activity and isinstance(activity, dict)
    except (TypeError, ValueError, AssertionError):
        body = request.get_data(as_text=True)
        error(f"Couldn't parse body as non-empty JSON mapping: {body}", exc_info=True)

    # do we support this object type?
    # (this logic is duplicated in Protocol.check_supported)
    obj = as1.get_object(activity)
    inner_type = obj.get('type')
    if type := activity.get('type'):
        if (type not in ActivityPub.SUPPORTED_AS2_TYPES or
            (type in ('Create', 'Update')
             and inner_type
             and inner_type not in ActivityPub.SUPPORTED_AS2_TYPES)):
            error(f"Bridgy Fed for ActivityPub doesn't support {type} {inner_type} yet: {json_dumps(activity, indent=2)}", status=204)

    # check actor, authz actor's domain against activity and object ids
    # (this logic is duplicated in mastodon_api.fetch_outbox)
    # https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-37r7-jqmr-3472
    actor = (as1.get_object(activity, 'actor')
             or as1.get_object(activity, 'attributedTo'))
    actor_id = actor.get('id')
    if ActivityPub.owns_id(actor_id) is False:
        error(f'Bad ActivityPub actor id {actor_id}', status=400)

    actor_domain = domain_from_link(actor_id)
    # temporary, see emails w/Michael et al, and
    # https://github.com/snarfed/bridgy-fed/issues/1686
    if actor_domain == 'newsmast.community' and type == 'Undo':
        return ':(', 204

    id = activity.get('id')
    if id and ActivityPub.owns_id(id) is False:
        error(f'Bad ActivityPub activity id {id}', status=400)

    obj_id = obj.get('id')
    if id and actor_domain != domain_from_link(id):
        report_error(f'Auth: actor and activity on different domains: {json_dumps(activity, indent=2)}',
                     user=f'actor {actor_id} activity {id}')
        return f'actor {actor_id} and activity {id} on different domains', 403
    elif (type in as2.CRUD_VERBS and obj_id
          and actor_domain != domain_from_link(obj_id)):
        report_error(f'Auth: actor and object on different domains {json_dumps(activity, indent=2)}',
                     user=f'actor {actor_id} object {obj_id}')
        return f'actor {actor_id} and object {obj_id} on different domains', 403

    # are we already processing or done with this activity?
    if id:
        domain = domain_from_link(id)
        if memcache.memcache.get(activity_id_memcache_key(id)):
            logger.info(f'Already seen {id}')
            return '', 204

    # if an actor we don't know is deleting itself, there's nothing to delete.
    # Mastodon sends these to every inbox it knows, all at once, so when we get them
    # for multiple inboxes at the same time, we fetch and store the actor
    # concurrently and hit contention.
    # https://github.com/snarfed/bridgy-fed/issues/685
    if (type == 'Delete' and obj_id == actor_id
            and not ActivityPub.load(actor_id, remote=False)
            and not ActivityPub.get_by_id(actor_id, allow_opt_out=True)):
        logger.info(f"Ignoring Delete, we don't have {actor_id} stored")
        return '', 202

    # check signature, auth
    authed_as = None
    try:
        authed_as = ActivityPub.authed_user_for_request()
    except RuntimeError as err:
        error(str(err), status=401)

    if not authed_as:
        error('No HTTP Signature', status=401)
    elif util.domain_or_parent_in(authed_as, NO_AUTH_DOMAINS):
        error(f"Ignoring, sorry, we don't know how to authorize {domain_from_link(authed_as)} activities yet. https://github.com/snarfed/bridgy-fed/issues/566", status=204)

    # if we need the LD Sig to authorize this activity, bail out, we don't do
    # those yet
    if authed_as != actor_id:
        if activity.get('signature'):
            error(f"Ignoring LD Signature, sorry, we can't verify those yet. https://github.com/snarfed/bridgy-fed/issues/566", status=202)
        else:
            error(f"actor {actor_id} doesn't match signer {authed_as}", status=403)

    logger.info(f'Got {type} {id} from {actor_id}')

    if type == 'Follow':
        # rendered mf2 HTML proxy pages (in render.py) fall back to redirecting
        # to the follow's AS2 id field, but Mastodon's Accept ids are URLs that
        # don't load in browsers, eg:
        # https://jawns.club/ac33c547-ca6b-4351-80d5-d11a6879a7b0
        #
        # so, set a synthetic URL based on the follower's profile.
        # https://github.com/snarfed/bridgy-fed/issues/336
        follower_url = unwrap(util.get_url(activity, 'actor'))
        followee_url = unwrap(util.get_url(activity, 'object'))
        activity.setdefault('url', f'{follower_url}#followed-{followee_url}')

    elif type in ('Add', 'Remove'):
        return handle_pin_change(activity, authed_as)

    elif type == 'QuoteRequest':
        return handle_quote_request(activity)

    elif type in ('Create', 'Update'):
        # eg actor updates usually have the featured collection as just an id. fetch
        # it here so we don't drop the pinned post. if the fetch fails, fail with
        # HTTP 502 so the sender retries. (as2._fetch returns {} for a 200 with a
        # non-AS2 Content-Type, though, so we'll still drop the pinned post then.)
        ActivityPub._hydrate(obj, get_fn=partial(signed_get, gateway=True))

    if not id:
        id = f'{actor_id}#{type}-{obj_id or ""}-{util.now().isoformat()}'
        logger.info(f'Generated synthetic activity id {id}')

    # automatically bridge server aka instance actors into protocols that support flags
    # https://codeberg.org/fediverse/fep/src/branch/main/fep/d556/fep-d556.md
    if as2.is_server_actor(actor):
        flag_protocols = [proto.LABEL for proto in set(PROTOCOLS.values())
                          if proto and proto != ActivityPub
                          and 'flag' in proto.SUPPORTED_AS1_TYPES]
        user = ActivityPub.get_or_create(actor_id, propagate=True,
                                         enabled_protocols=flag_protocols)
        if user and not user.existing:
            logger.info(f'Automatically enabled AP server actor {actor_id}')

    delay = None
    if type == 'Delete' or (type == 'Undo' and inner_type != 'Follow'):
        delay = DELETE_TASK_DELAY

    return create_task(queue='receive', id=id, as2=activity,
                       source_protocol=ActivityPub.LABEL, authed_as=authed_as,
                       received_at=util.now().isoformat(), delay=delay)


def quote_stamp(target_id, quote_id, remote=None):
    """Generates the FEP-044f stamp id for a quote of a bridged post.

    Args:
      target_id (str): AP id of the quoted post
      quote_id (str): AP id of the quote post
      remote (bool): passed through to :meth:`Protocol.load` for the quoted post

    Returns:
      (models.User, str) tuple: the quoted post's author and the stamp id
      served by :func:`stamp`, or ``(None, None)`` if the quoted post isn't a
      bridged post from another protocol by a user who's bridged to ActivityPub
    """
    proto = Protocol.for_bridgy_subdomain(target_id, fed='web')
    if not proto or proto == ActivityPub:
        return None, None

    native_id = ids.translate_object_id(id=target_id, from_=ActivityPub, to=proto)
    target = proto.load(native_id, remote=remote, raise_=False)
    owner = as1.get_owner(target.as1) if target else None
    if not owner:
        return None, None

    user = proto.get_by_id(ids.normalize_user_id(id=owner, proto=proto))
    if not user or not user.is_enabled(ActivityPub):
        return None, None

    user_ap_id = user.id_as(ActivityPub)
    target_b64 = urlsafe_b64encode(target_id.encode()).decode()
    quote_b64 = urlsafe_b64encode(quote_id.encode()).decode()
    return user, urljoin(user_ap_id, f'/ap/{user_ap_id.rsplit("/", 1)[1]}/stamp/quote/{target_b64}/{quote_b64}')


def handle_pin_change(activity, authed_as):
    """Handles an incoming ``Add`` or ``Remove`` to a user's pinned posts.

    Applies the change directly to the user's stored ``featured`` collection
    instead of refetching it. Mastodon serves it with
    ``Cache-Control: max-age=180``, so we often get a stale copy if we refetch
    right away.

    https://docs.joinmastodon.org/spec/activitypub/#featured
    https://github.com/snarfed/bridgy-fed/issues/2102
    https://github.com/snarfed/bridgy-fed/issues/2761

    Args:
      activity (dict): AS2 ``Add`` or ``Remove`` activity
      authed_as (str): AP actor id that signed the request

    Returns:
      (str, int) tuple: Flask response
    """
    type = activity['type']
    assert type in ('Add', 'Remove')

    target = as1.get_id(activity, 'target')
    obj_id = as1.get_id(activity, 'object')
    if not target or not obj_id:
        return 'Ignored', 204

    user = ActivityPub.get_by_id(as1.get_id(activity, 'actor'))
    if not (user and user.obj and user.obj.as2
            and target == as1.get_id(user.obj.as1, 'featured')):
        return 'Ignored', 204

    logger.info(f'{type} {obj_id} to/from pinned posts {target}')

    def change_pin(profile):
        featured = profile.as2['featured'] = as1.get_object(profile.as2, 'featured')
        field = 'items' if 'items' in featured else 'orderedItems'
        items = [item for item in as1.get_ids(featured, field) if item != obj_id]
        if type == 'Add':
            items.insert(0, obj_id)
        featured[field] = items
        featured['totalItems'] = len(items)

    user.obj = user.obj.update(change_pin)

    # enqueue an update, not the bare profile object, so that it gets a unique
    # id and doesn't get de-duped
    update = ActivityPub.handle_bare_object(user.obj, authed_as=authed_as,
                                            from_user=user)
    create_task(queue='receive', authed_as=authed_as, **update.to_request())
    return 'OK', 202


def handle_quote_request(activity):
    """Handles an incoming FEP-044f ``QuoteRequest``.

    We currently let anyone quote anything, so we reply to all quote requests
    by sending an ``Accept``.

    https://codeberg.org/fediverse/fep/src/branch/main/fep/044f/fep-044f.md
    https://github.com/snarfed/bridgy-fed/issues/1956

    Args:
      activity (dict): AS2 ``QuoteRequest`` activity

    Returns:
      (str, int) tuple: Flask response
    """
    assert activity['type'] == 'QuoteRequest'

    actor_id = as1.get_id(activity, 'actor')
    obj_id = as1.get_id(activity, 'object')
    quote_id = as1.get_object(activity, 'instrument').get('id')
    if not obj_id or not quote_id:
        error('QuoteRequest needs object and instrument', status=400)

    logger.info(f'Got QuoteRequest from {actor_id} for post {quote_id} quoting {obj_id}')

    user, stamp_id = quote_stamp(obj_id, quote_id)
    if not user:
        error(f"{obj_id} isn't a bridged post", status=204)

    if not (inbox := ActivityPub.target_for(ActivityPub.load(actor_id))):
        error(f"Couldn't find inbox for {actor_id}", status=400)

    accept = {
        'type': 'Accept',
        'id': f'{stamp_id}#accept',
        'actor': user.id_as(ActivityPub),
        'to': [actor_id],
        'object': activity,
        'result': stamp_id,
    }
    create_task(queue='send', id=accept['id'], as2=accept, url=inbox,
                protocol=ActivityPub.LABEL, user=user.key.urlsafe())
    return 'OK', 202


def maybe_handle_quote_accept(accept):
    """Handles an incoming FEP-044f ``Accept`` of one of our ``QuoteRequest``s.

    Stores the ``QuoteAuthorization`` stamp in the quote post's
    :attr:`models.Object.extra_as1`, then sends an ``Update`` of the quote post
    to ActivityPub so that other instances see the stamp.

    https://codeberg.org/fediverse/fep/src/branch/main/fep/044f/fep-044f.md
    https://github.com/snarfed/bridgy-fed/issues/1956

    Args:
      accept (dict): AS2 ``Accept`` activity

    Returns:
      (str, int) tuple: Flask response
    """
    actor_id = as1.get_id(accept, 'actor')
    stamp_id = as1.get_id(accept, 'result')
    if domain_from_link(stamp_id) != domain_from_link(actor_id):
        error(f"Stamp {stamp_id} isn't on {actor_id} 's domain")

    quote_ap_id = (as1.get_object(accept)['id']
                   .removesuffix(QUOTE_REQUEST_ID_SUFFIX))
    proto = Protocol.for_bridgy_subdomain(quote_ap_id, fed='web')
    if not proto or proto == ActivityPub:
        error(f"{quote_ap_id} isn't a bridged post", status=204)

    quote_id = ids.translate_object_id(id=quote_ap_id, from_=ActivityPub, to=proto)

    logger.info(f'Adding quoteAuthorization {stamp_id} to {quote_id}')

    @ndb.transactional()
    def store_stamp():
        quote = Object.get_by_id(quote_id)
        if not quote or not quote.as1:
            error(f"We don't have {quote_id} stored", status=204)

        quoted_ids = as1.quoted_posts(quote.as1)
        for quoted_id in quoted_ids:
            quoted = ActivityPub.load(
                ids.translate_object_id(id=quoted_id, from_=proto, to=ActivityPub),
                remote=False)
            if quoted and as1.get_owner(quoted.as1) == actor_id:
                break
        else:
            error(f"{actor_id} isn't the author of any of {quote_id} 's quotes: {quoted_ids}")

        if not quote.extra_as1:
            quote.extra_as1 = {}
        if quote.extra_as1.get('quoteAuthorization') == stamp_id:
            error(f'Already have stamp {stamp_id} for {quote_id}', status=204)

        quote.extra_as1['quoteAuthorization'] = stamp_id
        add(quote.extra_as1.setdefault('@context', []), FEP044F_QUOTE_POST_CONTEXT)
        quote.put()
        return quote

    quote = store_stamp()
    memcache.evict(quote.key)

    # send Updates for this quote post with the new quoteAuthorization
    owner = as1.get_owner(quote.as1)
    author = proto.get_by_id(ids.normalize_user_id(id=owner, proto=proto))
    if not author:
        error(f"Couldn't load {quote_id} 's author {owner}", status=204)

    quote.changed = True
    update = proto.handle_bare_object(quote, authed_as=owner, from_user=author)
    return proto.deliver(update, from_user=author, crud_obj=quote,
                         to_proto=ActivityPub)


# protocol in subdomain
@app.get(f'/ap/<id>/<any(followers,following):collection>')
# special case Web users on fed.brid.gy subdomain without /ap/web/ prefix, for
# backward compatibility
@app.route(f'/<regex("{DOMAIN_RE.pattern}"):id>/<any(followers,following):collection>',
           methods=['GET', 'HEAD'])
@flask_util.cached(cache, timedelta(hours=1), status_codes=range(200, 400))
@flask_util.headers(CACHE_CONTROL)
def follower_collection(id, collection):
    """ActivityPub Followers and Following collections.

    * https://www.w3.org/TR/activitypub/#followers
    * https://www.w3.org/TR/activitypub/#collections
    * https://www.w3.org/TR/activitystreams-core/#paging

    TODO: unify page generation with outbox()
    """
    if (request.path.startswith('/ap/')
            and request.host in (PRIMARY_DOMAIN,) + LOCAL_DOMAINS):
        # UI request. unfortunate that the URL paths overlap like this!
        import pages
        return pages.followers_or_following('ap', id, collection)

    if id in PROTOCOL_DOMAINS:
        return '', 404

    user = load_user(id)

    if request.method == 'HEAD':
        return '', {'Content-Type': as2.CONTENT_TYPE_LD_PROFILE}

    # page
    followers, new_before, new_after = Follower.fetch_page(collection, user=user)
    page = {
        'type': 'CollectionPage',
        'partOf': request.base_url,
        'items': util.trim_nulls(
            [ActivityPub.convert(f.user.obj)
             for f in followers if f.user.is_enabled(ActivityPub)]),
    }
    if new_before:
        page['next'] = f'{request.base_url}?before={new_before}'
    if new_after:
        page['prev'] = f'{request.base_url}?after={new_after}'

    if 'before' in request.args or 'after' in request.args:
        page.update({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': request.url,
        })
        logger.debug(f'Returning {json_dumps(page, indent=2)}')
        return page, {'Content-Type': as2.CONTENT_TYPE_LD_PROFILE}

    num_followers, num_following = user.count_followers()
    ret = {
        '@context': 'https://www.w3.org/ns/activitystreams',
        'id': request.base_url,
        'type': 'Collection',
        'totalItems': num_followers if collection == 'followers' else num_following,
        'summary': f"{id}'s {collection}",
        'first': page,
    }

    logger.debug(f'Returning {json_dumps(collection, indent=2)}')
    return ret, {
        'Content-Type': as2.CONTENT_TYPE_LD_PROFILE,
    }


# protocol in subdomain
@app.get(f'/ap/<id>/outbox')
# special case Web users on fed.brid.gy subdomain without /ap/web/ prefix, for
# backward compatibility
@app.route(f'/<regex("{DOMAIN_RE.pattern}"):id>/outbox', methods=['GET', 'HEAD'])
@flask_util.cached(cache, timedelta(hours=1), status_codes=range(200, 400))
@flask_util.headers(CACHE_CONTROL)
def outbox(id):
    """Serves the first page of a user's AP outbox: their most recent bridged posts, replies, and reposts.

    We don't serve any more pages than that yet.

    TODO: unify page generation with follower_collection()
    """
    user = load_user(id)

    if request.method == 'HEAD':
        return '', {'Content-Type': as2.CONTENT_TYPE_LD_PROFILE}

    # check HTTP signature
    if user.key.id() not in PROTOCOL_DOMAINS + (PRIMARY_DOMAIN,):
        try:
            signer = ActivityPub.authed_user_for_request()
        except RuntimeError as err:
            error(str(err), status=401)

    # fetch and filter objects
    #
    # filter by type in memory, not in the query with IN, since ndb splits that into
    # one query per type and doesn't pass the limit down to them, which results in
    # n much heavier queries
    query = Object.query(Object.users == user.key).order(-Object.updated)
    objs = [obj for obj in query.fetch(models.PAGE_SIZE)
            if obj.type in OUTBOX_AS1_TYPES]
    items = []
    for obj in filter_for_proto(objs, to_proto=ActivityPub):
        # outbox contains activities, not bare objects
        # https://www.w3.org/TR/activitypub/#outbox
        if obj.type != 'share':
            obj = Object(our_as1={
                'objectType': 'activity',
                'verb': 'post',
                'id': f'{obj.key.id()}#bridgy-fed-create',
                'actor': user.key.id(),
                'object': obj.as1,
            })
        items.append(ActivityPub.convert(obj, from_user=user, remote=False))

    return {
        '@context': as2.CONTEXT,
        'id': request.base_url,
        'type': 'OrderedCollection',
        'summary': f"{id}'s outbox",
        'first': {
            'type': 'OrderedCollectionPage',
            'partOf': request.base_url,
            'orderedItems': util.trim_nulls(items),
        },
    }, {'Content-Type': as2.CONTENT_TYPE_LD_PROFILE}


@app.get('/ap/replies/<id_b64>')
@flask_util.cached(cache, timedelta(minutes=5), status_codes=range(200, 400))
@flask_util.headers({'Cache-Control': 'public, max-age=300'})  # 5m
def replies(id_b64):
    """Serves the first page of a post's replies collection.

    Only includes the first :const:`REPLIES_PAGE_SIZE` replies, unordered. No paging.

    Only includes ids in the returned collection, not full reply objects. We don't
    most replies, so receiving fediverse instances re-fetch instead of accepting our
    objects as authoritative anyway. And we still need to fetch full :class:`Object`s
    from the datastore so that we can filter out deleted, non-public, etc.

    https://www.w3.org/TR/activitystreams-vocabulary/#dfn-replies
    https://docs.joinmastodon.org/spec/activitypub/#properties-used
    https://github.com/snarfed/bridgy-fed/issues/1739

    Args:
      id_b64 (str): base64url-encoded native id of the parent post, with padding
    """
    try:
        id = urlsafe_b64decode(id_b64).decode()
    except ValueError as e:
        error(f'Invalid base64: {e}', status=404)

    try:
        ActivityPub.authed_user_for_request()
    except RuntimeError as err:
        error(str(err), status=401)

    query = Object.query(Object.in_reply_to == ndb.Key(Object, id))
    objs = filter_for_proto(query.fetch(REPLIES_PAGE_SIZE), to_proto=ActivityPub)
    logger.info(f'Found {len(objs)} replies to {id}')

    return {
        '@context': as2.CONTEXT,
        'id': request.base_url,
        'type': 'Collection',
        'first': {
            'type': 'CollectionPage',
            'partOf': request.base_url,
            'items': [obj.id_as(ActivityPub) for obj in objs],
        },
    }, {'Content-Type': as2.CONTENT_TYPE_LD_PROFILE}


# protocol in subdomain
@app.get('/ap/<id>/featured')
def featured(id):
    """Serves a user's AP featured collection for pinned posts.

    https://docs.joinmastodon.org/spec/activitypub/#featured

    We inline the featured collection in users' actors, but Mastodon (and
    Pleroma/Akkoma?) require it to be fetchable separately too. :(

    Serving this triggered a massive flood of requests from Pleroma and Akkoma,
    both when the collection items were compacted string ids and when they were
    expanded objects. The apparent cause was the ``at://`` URI in our actors'
    ``alsoKnownAs``, which failed Pleroma's actor validation until 2.10.0:
    https://github.com/snarfed/bridgy-fed/issues/1374#issuecomment-2891993190
    https://git.pleroma.social/pleroma/pleroma/issues/3336
    """
    # TODO: bring back once we figure out how to get Mastodon to support this and
    # Pleroma and Akkoma not to DDoS us
    # https://github.com/snarfed/bridgy-fed/issues/1374#issuecomment-2891993190
    return '', 404

    user = load_user(id)

    items = []
    if user.obj and user.obj.as1:
        for obj in as1.get_objects(user.obj.as1.get('featured', {}), 'items'):
            if set(obj.keys()) == {'id'}:
                if obj := user.load(obj['id']):
                    if obj.as1:
                        items.append(ActivityPub.convert(obj))
            elif obj:
                items.append(ActivityPub.convert(Object(our_as1=obj)))

    return {
        '@context': as2.CONTEXT,
        'type': 'OrderedCollection',
        'id': request.base_url,
        'totalItems': len(items),
        'orderedItems': items,
    }, {'Content-Type': as2.CONTENT_TYPE_LD_PROFILE}


@app.get('/.well-known/nodeinfo')
@flask_util.canonicalize_request_domain(PRIMARY_DOMAIN)
@flask_util.headers(CACHE_CONTROL)
def nodeinfo_jrd():
    """
    https://nodeinfo.diaspora.software/protocol.html
    """
    return {
        'links': [{
            'rel': 'http://nodeinfo.diaspora.software/ns/schema/2.1',
            'href': domains.host_url('nodeinfo.json'),
        }, {
            "rel": "https://www.w3.org/ns/activitystreams#Application",
            "href": instance_actor().id_as(ActivityPub),
        }],
    }, {
        'Content-Type': 'application/jrd+json',
    }


@app.get('/nodeinfo.json')
@flask_util.canonicalize_request_domain(PRIMARY_DOMAIN)
@flask_util.cached(cache, timedelta(hours=1), status_codes=range(200, 400))
@flask_util.headers(CACHE_CONTROL)
def nodeinfo():
    """
    https://nodeinfo.diaspora.software/schema.html
    """
    from atproto import ATProto
    from nostr import Nostr
    from web import Web

    atp = ATProto.query(ATProto.enabled_protocols != None).count()
    ap = ActivityPub.query(ActivityPub.enabled_protocols != None).count()
    nostr = Nostr.query(Nostr.enabled_protocols != None).count()
    web = Web.query(Web.status == None).count()
    total = atp + ap + nostr + web

    logger.info(f'Users: ap: {ap}')
    logger.info(f'Users: atproto: {atp}')
    logger.info(f'Users: web: {web}')
    logger.info(f'Users: total: {total}')

    return {
        'version': '2.1',
        'software': {
            'name': 'bridgy-fed',
            'version': os.getenv('K_REVISION'),
            'repository': 'https://github.com/snarfed/bridgy-fed',
            'homepage': 'https://fed.brid.gy/',
        },
        'protocols': [
            'activitypub',
            'atprotocol',
            'webmention',
        ],
        'services': {
            'outbound': [],
            'inbound': [],
        },
        'usage': {
            'users': {
                'total': total,
                # 'activeMonth':
                # 'activeHalfyear':
            },
            # these are too heavy
            # 'localPosts': Object.query(Object.source_protocol.IN(('web', 'webmention')),
            #                            Object.type.IN(['note', 'article']),
            #                            ).count(),
            # 'localComments': Object.query(Object.source_protocol.IN(('web', 'webmention')),
            #                               Object.type == 'comment',
            #                               ).count(),
        },
        'openRegistrations': True,
        'metadata': {
            'users': {
                'activitypub': ap,
                'atprotocol': atp,
                'webmention': web,
            },
        },
    }, {
        # https://nodeinfo.diaspora.software/protocol.html
        'Content-Type': 'application/json; profile="http://nodeinfo.diaspora.software/ns/schema/2.1#"',
    }


# TODO: move to mastodon_api.py, next to /api/v2/instance ?
@app.get('/api/v1/instance')
@flask_util.canonicalize_request_domain(PRIMARY_DOMAIN)
@flask_util.headers(CACHE_CONTROL)
def instance_info():
    """
    https://docs.joinmastodon.org/methods/instance/#v1
    """
    return {
        'uri': 'fed.brid.gy',
        'title': 'Bridgy Fed',
        'version': os.getenv('GAE_VERSION'),
        'short_description': 'Bridging the new social internet',
        'description': 'Bridging the new social internet',
        'email': 'feedback@brid.gy',
        'thumbnail': 'https://fed.brid.gy/static/bridgy_logo_with_alpha.png',
        'registrations': True,
        'approval_required': False,
        'invites_enabled': False,
        'contact_account': {
            'username': 'snarfed.org',
            'acct': 'snarfed.org',
            'display_name': 'Ryan',
            'url': 'https://snarfed.org/',
        },
    }


def as2_request_type():
    """If this request has conneg (ie the ``Accept`` header) for AS2, returns its type.

    Specifically, returns either
    ``application/ld+json; profile="https://www.w3.org/ns/activitystreams"`` or
    ``application/activity+json``.

    If the current request's conneg isn't asking for AS2, returns None.

    https://www.w3.org/TR/activitypub/#retrieving-objects
    https://snarfed.org/2023-03-24_49619-2
    """
    # offer HTML first so that it wins ties, eg */*
    match = request.accept_mimetypes.best_match((
        'text/html',
        as2.CONTENT_TYPE,
        as2.CONTENT_TYPE_LD_PROFILE,
        as2.CONTENT_TYPE_LD,
    ))
    if match == as2.CONTENT_TYPE:
        return as2.CONTENT_TYPE
    elif match in (as2.CONTENT_TYPE_LD, as2.CONTENT_TYPE_LD_PROFILE):
        return as2.CONTENT_TYPE_LD_PROFILE


#
# OAuth
#
class MastodonStart(FlashErrors, oauth_dropins.mastodon.Start):
    REDIRECT_PATHS = OAUTH_REDIRECT_PATHS
    EXPIRE_APPS_BEFORE = OAUTH_EXPIRE_APPS_BEFORE

    def app_name(self):
        return 'Bridgy Fed'

    def app_url(self):
        return 'https://fed.brid.gy/'

class MastodonCallback(FlashErrors, oauth_dropins.mastodon.Callback):
    pass

class PixelfedStart(FlashErrors, oauth_dropins.pixelfed.Start):
    REDIRECT_PATHS = OAUTH_REDIRECT_PATHS
    EXPIRE_APPS_BEFORE = OAUTH_EXPIRE_APPS_BEFORE

    def app_name(self):
        return 'Bridgy Fed'

    def app_url(self):
        return 'https://fed.brid.gy/'

class PixelfedCallback(FlashErrors, oauth_dropins.pixelfed.Callback):
    pass

# class ThreadsStart(FlashErrors, oauth_dropins.threads.Start):
#     pass

# class ThreadsCallback(FlashErrors, oauth_dropins.threads.Callback):
#     pass


app.add_url_rule('/oauth/mastodon/start', view_func=MastodonStart.as_view(
                     '/oauth/mastodon/start', '/oauth/mastodon/finish'),
                 methods=['POST'])
app.add_url_rule('/oauth/mastodon/finish', view_func=MastodonCallback.as_view(
                     '/oauth/mastodon/finish', '/settings'))

app.add_url_rule('/oauth/pixelfed/start', view_func=PixelfedStart.as_view(
                     '/oauth/pixelfed/start', '/oauth/pixelfed/finish'),
                 methods=['POST'])
app.add_url_rule('/oauth/pixelfed/finish', view_func=PixelfedCallback.as_view(
                     '/oauth/pixelfed/finish', '/settings'))

# app.add_url_rule('/oauth/threads/start', view_func=ThreadsStart.as_view(
#                      '/oauth/threads/start', '/oauth/threads/finish'),
#                  methods=['POST'])
# app.add_url_rule('/oauth/threads/finish', view_func=ThreadsCallback.as_view(
#                      '/oauth/threads/finish', '/settings'))
