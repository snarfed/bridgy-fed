"""Base protocol class and common code."""
import copy
from datetime import datetime, timedelta, timezone
import itertools
import logging
import os
import re
from threading import Lock
from urllib.parse import urljoin, urlparse

import brevity
from cachetools import cached, LRUCache
from cachetools.keys import hashkey
from flask import request
from google.cloud import ndb
from google.cloud.ndb import OR
from google.cloud.ndb.model import _entity_to_protobuf
from granary import as1, as2, source
from granary.source import html_to_text
from pymemcache.exceptions import (
    MemcacheServerError,
    MemcacheUnexpectedCloseError,
    MemcacheUnknownError,
)
from requests import RequestException
from websockets.exceptions import InvalidStatus
from webutil.appengine_info import DEBUG
from webutil.flask_util import bool_param, cloud_tasks_only
from webutil.models import MAX_ENTITY_SIZE
from webutil import util
from webutil.util import domain_from_link, is_web, json_dumps, json_loads
import werkzeug.exceptions
from werkzeug.exceptions import BadGateway, BadRequest, HTTPException

import common
from common import (
    classproperty,
    ErrorButDoNotRetryTask,
    report_error,
)
from domains import (
    DOMAINS,
    LOCAL_DOMAINS,
    PRIMARY_DOMAIN,
    PROTOCOL_DOMAINS,
    SUPERDOMAIN,
)
import dms
from domains import DOMAIN_BLOCKLIST
import ids
import memcache
from models import (
    Follower,
    get_original_user_key,
    load_user,
    Object,
    PROTOCOLS,
    PROTOCOLS_BY_KIND,
    Target,
    User,
)
import notifications

# how many followers to load users and profile objects for at a time. keep this a
# multiple of 1000, ndb's max keys per datastore lookup, so that each chunk still
# fans out into parallel lookups.
# https://github.com/snarfed/bridgy-fed/issues/2154
TARGETS_CHUNK_SIZE = 5000

OBJECT_REFRESH_AGE = timedelta(days=30)
DELETE_TASK_DELAY = timedelta(minutes=1)
CREATE_MAX_AGE = timedelta(weeks=2)
CREATE_MAX_AGE_EXEMPT_DOMAINS = (
    'alt.store',
)
# WARNING: keep this below the receive queue's min_backoff_seconds in queue.yaml!
MEMCACHE_LEASE_EXPIRATION = timedelta(seconds=25)
MEMCACHE_DOWN_TASK_DELAY = timedelta(minutes=5)
# WARNING: keep this in sync with queue.yaml's receive task_retry_limit!
TASK_RETRIES_RECEIVE = 4
# https://docs.cloud.google.com/tasks/docs/creating-appengine-handlers#reading-headers
TASK_RETRIES_HEADER = 'X-AppEngine-TaskRetryCount'
# how long to wait for a reply, repost, edit, etc's original object to be bridged.
# should be longer than the receive queue's retries take in total, currently ~6.5m
ORIGINAL_BRIDGING_MAX_AGE = timedelta(minutes=10)

# require a follow for users on these domains before we deliver anything from
# them other than their profile
LIMITED_DOMAINS = (os.getenv('LIMITED_DOMAINS', '').split()
                   or util.load_file_lines('limited_domains'))

# domains to allow non-public activities from
NON_PUBLIC_DOMAINS = (
    # bridged from twitter (X). bird.makeup, kilogram.makeup, etc federate
    # tweets as followers-only, but they're public on twitter itself
    '.makeup',
)

DONT_STORE_AS1_TYPES = as1.CRUD_VERBS | set((
    'accept',
    'reject',
    'stop-following',
    'undo',
))
STORE_AS1_TYPES = (
    (as1.ACTOR_TYPES | as1.POST_TYPES | as1.VERBS_WITH_OBJECT | {'event'})
    - DONT_STORE_AS1_TYPES)

DONT_NOTIFY_TYPES = (
    'block',
)

logger = logging.getLogger(__name__)


def error(*args, status=299, **kwargs):
    """Default HTTP status code to 299 to prevent retrying task."""
    return common.error(*args, status=status, **kwargs)


def activity_id_memcache_key(id):
    return memcache.key(f'receive-{id}')


class Protocol:
    """Base protocol class. Not to be instantiated; classmethods only."""
    ABBREV = None
    'str: lower case abbreviation, used in URL paths'
    PHRASE = None
    'str: human-readable name or phrase. Used in phrases like ``Follow this person on {PHRASE}``'
    OTHER_LABELS = ()
    'sequence of str: label aliases'
    LOGO_EMOJI = ''
    'str: logo emoji, if any'
    LOGO_HTML = ''
    'markupsafe.Markup: logo ``<img>`` tag, if any'
    CONTENT_TYPE = None
    "str: MIME type of this protocol's native data format, appropriate for the ``Content-Type`` HTTP header."
    URI_PREFIXES = ()
    'sequence of str: prefixes of URIs that identify this protocol in proxy links, eg `FEP-fffd <https://codeberg.org/fediverse/fep/src/branch/main/fep/fffd/fep-fffd.md>`_. Empty if no URI prefix is unique to this protocol.'
    MIME_TYPES = ()
    'sequence of str: MIME types, without ``charset``, that identify this protocol in proxy links, eg `FEP-fffd <https://codeberg.org/fediverse/fep/src/branch/main/fep/fffd/fep-fffd.md>`_. Empty if no MIME type is unique to this protocol.'
    HAS_COPIES = False
    'bool: whether this protocol is push and needs us to proactively create "copy" users and objects, as opposed to pulling converted objects on demand'
    DEFAULT_TARGET = None
    'str: optional, the default target URI to send this protocol\'s activities to. May be used as the "shared" target. Often only set if ``HAS_COPIES`` is true.'
    REQUIRES_AVATAR = False
    "bool: whether accounts on this protocol are required to have a profile picture. If they don't, their ``User.status`` will be ``blocked``."
    REQUIRES_NAME = False
    "bool: whether accounts on this protocol are required to have a profile name that's different than their handle or id. If they don't, their ``User.status`` will be ``blocked``."
    REQUIRES_OLD_ACCOUNT = False
    "bool: whether accounts on this protocol are required to be at least :const:`common.OLD_ACCOUNT_AGE` old. If their profile includes creation date and it's not old enough, their ``User.status`` will be ``blocked``."
    DEFAULT_ENABLED_PROTOCOLS = ()
    'sequence of str: labels of other protocols that are automatically enabled for this protocol to bridge into'
    SUPPORTED_AS1_TYPES = ()
    'sequence of str: AS1 objectTypes and verbs that this protocol supports receiving and sending'
    SUPPORTS_DMS = False
    'bool: whether this protocol can receive DMs (chat messages)'
    USES_OBJECT_FEED = False
    'bool: whether to store followers on this protocol in :attr:`Object.feed`.'
    HTML_PROFILES = False
    'bool: whether this protocol supports HTML in profile descriptions. If False, profile descriptions should be plain text.'
    MAX_BIO_LENGTH = None
    'int: maximum profile description length, in characters. Only used if ``HTML_PROFILES`` is False. None for no limit.'
    MAX_BIO_LENGTH_BYTES = None
    'int: maximum profile description length, in UTF-8 encoded bytes. Only used if ``HTML_PROFILES`` is False. None for no limit.'
    SEND_REPLIES_TO_ORIG_POSTS_MENTIONS = False
    "bool: whether replies to this protocol should include the original post's mentions as delivery targets"
    BOTS_FOLLOW_BACK = False
    'bool: when a user on this protocol follows a bot user to enable bridging, does the bot follow them back?'
    CHECK_FETCHED_IDS = True
    "bool: whether :meth:`load` should check that fetched objects' :meth:`native_id` matches the id we fetched, or is at least on the same domain. If True, :meth:`native_id` must be implemented. Protocols that set this to False should explain why."
    HANDLES_PER_PAY_LEVEL_DOMAIN = None
    'int: how many users to allow with handles on the same pay-level domain. None for no limit.'
    RECEIVE_FILTERS = ()
    'tuple of callable: filter functions from filters.py to apply to incoming activities. Applied in order, so put the cheapest filters first.'
    RATE_LIMIT_TYPE = memcache.RateLimitType.LINEAR
    'Whether receive and send task rate limiting increases linearly or exponential.'

    @classproperty
    def LABEL(cls):
        """str: human-readable lower case name of this protocol, eg ``'activitypub``"""
        return cls.__name__.lower()

    @staticmethod
    def for_request(fed=None):
        """Returns the protocol for the current request.

        ...based on the request's hostname.

        Args:
          fed (str or protocol.Protocol): protocol to return if the current
            request is on ``fed.brid.gy``

        Returns:
          Protocol: protocol, or None if the provided domain or request hostname
          domain is not a subdomain of ``brid.gy`` or isn't a known protocol
        """
        return Protocol.for_bridgy_subdomain(request.host, fed=fed)

    @staticmethod
    def for_bridgy_subdomain(domain_or_url, fed=None):
        """Returns the protocol for a brid.gy subdomain.

        Args:
          domain_or_url (str)
          fed (str or protocol.Protocol): protocol to return if the current
            request is on ``fed.brid.gy``

        Returns:
          class: :class:`Protocol` subclass, or None if the provided domain or request
          hostname domain is not a subdomain of ``brid.gy`` or isn't a known
          protocol
        """
        if not (domain := domain_from_link(domain_or_url, minimize=False)):
            return

        if domain == PRIMARY_DOMAIN or domain in LOCAL_DOMAINS:
            return PROTOCOLS[fed] if isinstance(fed, str) else fed
        elif domain.endswith(SUPERDOMAIN):
            label = domain.removesuffix(SUPERDOMAIN)
            return PROTOCOLS.get(label)

    @classmethod
    def owns_id(cls, id):
        """Returns whether this protocol owns the id, or None if it's unclear.

        To be implemented by subclasses.

        IDs are string identities that uniquely identify users or objects, and
        are intended primarily to be machine readable and usable. Compare to
        handles, which are human-chosen, human-meaningful, and often but not
        always unique.

        Some protocols' ids are more or less deterministic based on the id
        format, eg AT Protocol owns ``at://`` URIs and DIDs. Others, like
        http(s) URLs, could be owned by eg Web or ActivityPub.

        This should be a quick guess without expensive side effects, eg no
        external HTTP fetches to fetch the id itself or otherwise perform
        discovery.

        Returns False if the id's domain is in :const:`domains.DOMAIN_BLOCKLIST`.

        Callers that know the id is ours, and want to know whether it's a user
        id or an object id, should use :meth:`id_type` instead.

        Args:
          id (str): user id or object id

        Returns:
          bool or None:
        """
        return False

    @classmethod
    def id_type(cls, id):
        """Returns whether ``id`` identifies a user or an object.

        To be implemented by subclasses.

        Assumes that ``id`` is this protocol's. Returns None if we can't tell from
        the id alone, eg :class:`activitypub.ActivityPub` actor ids and object ids
        are both http(s) URLs, and :class:`nostr.Nostr` uses hex ids for both pubkeys
        and events. Callers should fall back to eg looking the id up as a user.

        Accepts any recognized format, not just the canonical format, eg
        :class:`atproto.ATProto` accepts ``https://bsky.app/profile/...`` URLs as
        well as DIDs.

        Args:
          id (str)

        Returns:
          ids.IdType or None:
        """
        return None

    @classmethod
    def owns_handle(cls, handle, allow_internal=False):
        """Returns whether this protocol owns the handle, or None if it's unclear.

        To be implemented by subclasses.

        Handles are string identities that are human-chosen, human-meaningful,
        and often but not always unique. Compare to IDs, which uniquely identify
        users, and are intended primarily to be machine readable and usable.

        Some protocols' handles are more or less deterministic based on the id
        format, eg ActivityPub (technically WebFinger) handles are
        ``@user@instance.com``. Others, like domains, could be owned by eg Web,
        ActivityPub, AT Protocol, or others.

        This should be a quick guess without expensive side effects, eg no
        external HTTP fetches to fetch the id itself or otherwise perform
        discovery.

        Args:
          handle (str)
          allow_internal (bool): whether to return False for internal domains
            like ``fed.brid.gy``, ``bsky.brid.gy``, etc

        Returns:
          bool or None
        """
        return False

    @classmethod
    def handle_to_id(cls, handle):
        """Converts a handle to an id.

        To be implemented by subclasses.

        May incur network requests, eg DNS queries or HTTP requests. Avoids
        blocked or opted out users.

        Args:
          handle (str)

        Returns:
          str: corresponding id, or None if the handle can't be found
        """
        raise NotImplementedError()

    @classmethod
    def resolve_user_id(cls, id):
        """Resolves and normalizes a user id to its canonical form.

        For example, resolves an :class:`ActivityPub` profile URL like
        ``https://mastodon.example/@alice`` to an actor id like
        ``https://mastodon.example/users/123``.

        May incur network requests, and may store the objects it fetches.

        Subclasses should override this, resolve ``id``, normalize it
        with :func:`ids.normalize_user_id`, and then return the result.

        Args:
          id (str)

        Returns:
          str: the canonical id, or ``id``, normalized, if it can't be resolved,
          or None if normalizing fails, eg a handle URL whose handle can't be
          resolved
        """
        return ids.normalize_user_id(id=id, proto=cls)

    @classmethod
    def resolve_object_id(cls, id):
        """Resolves and normalizes an object id to its canonical form.

        For example, resolves an :class:`ActivityPub` user-facing URL like
        ``https://mastodon.example/@alice/123`` to an object id like
        ``https://mastodon.example/users/alice/statuses/123``.

        May incur network requests, and may store the objects it fetches.

        Subclasses should override this, resolve ``id``, normalize it
        with :func:`ids.normalize_object_id`, and then return the result.

        Args:
          id (str)

        Returns:
          str: the canonical id, or ``id``, normalized, if it can't be resolved
        """
        return ids.normalize_object_id(id=id, proto=cls)

    @classmethod
    def authed_user_for_request(cls):
        """Returns the authenticated user id for the current request.


        Checks authentication on the current request, eg HTTP Signature for
        ActivityPub. To be implemented by subclasses.

        Returns:
          str: authenticated user id, or None if there is no authentication

        Raises:
          RuntimeError: if the request's authentication (eg signature) is
          invalid or otherwise can't be verified
        """
        return None

    @classmethod
    def key_for(cls, id, allow_opt_out=False):
        """Returns the :class:`google.cloud.ndb.Key` for a given id's :class:`models.User`.

        If called via `Protocol.key_for`, infers the appropriate protocol with
        :meth:`for_id`. If called with a concrete subclass, uses that subclass
        as is.

        Args:
          id (str):
          allow_opt_out (bool): whether to allow users who are currently opted out

        Returns:
          google.cloud.ndb.Key: matching key, or None if the given id is not a
          valid :class:`User` id for this protocol.
        """
        if cls == Protocol:
            proto = Protocol.for_id(id)
            return proto.key_for(id, allow_opt_out=allow_opt_out) if proto else None

        if ids.normalize_user_id(id=id, proto=cls) != id:
            logger.info(f'{id} is not a normalized {cls.LABEL} user id')
            return None

        # load user so that we follow use_instead
        existing = cls.get_by_id(id, allow_opt_out=True)
        if existing:
            if existing.status and not allow_opt_out:
                return None
            return existing.key

        return cls(id=id).key

    @staticmethod
    def _for_id_memcache_key(id, remote=None):
        """If id is a URL, uses its domain, otherwise returns None.

        Args:
          id (str)

        Returns:
          (str domain, bool remote) or None
        """
        domain = domain_from_link(id)
        if domain in PROTOCOL_DOMAINS:
            return id
        elif remote and is_web(id):
            return domain

    # normalize so that for_id(id) and for_id(id, remote=True) share a cache key
    @cached(LRUCache(20000), lock=Lock(), key=lambda id, remote=True: (id, remote))
    # the memcache key is the whole domain, so don't cache None, since that may just
    # mean that we failed to fetch this one id
    @memcache.memoize(key=_for_id_memcache_key, write=lambda id, remote=True: remote,
                      version=3, cache_none=False)
    @staticmethod
    def for_id(id, remote=True):
        """Returns the protocol for a given id.

        Args:
          id (str)
          remote (bool): whether to perform expensive side effects like fetching
            the id itself over the network, or other discovery.

        Returns:
          Protocol subclass: matching protocol, or None if no single known
          protocol definitively owns this id
        """
        logger.debug(f'Determining protocol for id {id}')
        if not id:
            return None

        # remove our synthetic id fragment, if any
        #
        # will this eventually cause false positives for other services that
        # include our full ids inside their own ids, non-URL-encoded? guess
        # we'll figure that out if/when it happens.
        id = id.partition('#bridgy-fed-')[0]
        if not id:
            return None

        if is_web(id):
            # step 1: check for our per-protocol subdomains
            try:
                parsed = urlparse(id)
            except ValueError as e:
                logger.info(f'urlparse ValueError: {e}')
                return None

            is_internal = parsed.path.startswith(ids.INTERNAL_PATH_PREFIX)
            by_subdomain = Protocol.for_bridgy_subdomain(id)
            if by_subdomain and not (util.is_homepage(id) or is_internal
                                     or id in ids.BOT_ACTOR_AP_IDS):
                logger.debug(f'  {by_subdomain.LABEL} owns id {id}')
                return by_subdomain

        # step 2: check if any Protocols say conclusively that they own it
        # sort to be deterministic
        protocols = sorted(set(p for p in PROTOCOLS.values() if p),
                           key=lambda p: p.LABEL)
        candidates = []
        for protocol in protocols:
            owns = protocol.owns_id(id)
            if owns:
                logger.debug(f'  {protocol.LABEL} owns id {id}')
                return protocol
            elif owns is not False:
                candidates.append(protocol)

        if len(candidates) == 1:
            logger.debug(f'  {candidates[0].LABEL} owns id {id}')
            return candidates[0]

        # step 3: look for existing Objects in the datastore
        #
        # note that we don't currently see if this is a copy id because I have FUD
        # over which Protocol for_id should return in that case...and also because a
        # protocol may already say definitively above that it owns the id, eg ATProto
        # with DIDs and at:// URIs.
        obj = Protocol.load(id, remote=False)
        if obj and obj.source_protocol:
            logger.debug(f'  {obj.key.id()} owned by source_protocol {obj.source_protocol}')
            return PROTOCOLS[obj.source_protocol]

        # step 4: fetch over the network, if necessary
        if not remote:
            return None

        for protocol in candidates:
            logger.debug(f'Trying {protocol.LABEL}')
            try:
                obj = protocol.load(id, local=False, remote=True)

                if protocol.ABBREV == 'web':
                    # for web, if we fetch and get HTML without microformats,
                    # load returns False but the object will be stored in the
                    # datastore with source_protocol web, and in cache. load it
                    # again manually to check for that.
                    obj = Object.get_by_id(id)
                    if obj and obj.source_protocol != 'web':
                        obj = None

                if obj:
                    logger.debug(f'  {protocol.LABEL} owns id {id}')
                    return protocol
            except BadGateway:
                # we tried and failed fetching the id over the network.
                # this depends on ActivityPub.fetch raising this!
                return None
            except HTTPException as e:
                # internal error we generated ourselves; try next protocol
                pass
            except Exception as e:
                code, _ = util.interpret_http_exception(e)
                if code:
                    # we tried and failed fetching the id over the network
                    return None
                raise

        logger.info(f'No matching protocol found for {id} !')
        return None

    @cached(LRUCache(20000), lock=Lock())
    @staticmethod
    def for_handle(handle):
        """Returns the protocol for a given handle.

        May incur expensive side effects like resolving the handle itself over
        the network or other discovery.

        Args:
          handle (str)

        Returns:
          (Protocol subclass, str) tuple: matching protocol and optional id (if
          resolved), or ``(None, None)`` if no known protocol owns this handle
        """
        # TODO: normalize, eg convert domains to lower case
        logger.debug(f'Determining protocol for handle {handle}')
        if not handle:
            return (None, None)

        # step 1: check if any Protocols say conclusively that they own it.
        # sort to be deterministic.
        protocols = sorted(set(p for p in PROTOCOLS.values() if p),
                           key=lambda p: p.LABEL)
        candidates = []
        for proto in protocols:
            owns = proto.owns_handle(handle)
            if owns:
                logger.debug(f'  {proto.LABEL} owns handle {handle}')
                return (proto, None)
            elif owns is not False:
                candidates.append(proto)

        if len(candidates) == 1:
            logger.debug(f'  {candidates[0].LABEL} owns handle {handle}')
            return (candidates[0], None)

        # step 2: look for matching User in the datastore
        for proto in candidates:
            user = proto.query(proto.handle == handle).get()
            if user:
                if user.status:
                    return (None, None)
                logger.debug(f'  user {user.key} handle {handle}')
                return (proto, user.key.id())

        # step 3: resolve handle to id
        for proto in candidates:
            id = proto.handle_to_id(handle)
            if id:
                logger.debug(f'  {proto.LABEL} resolved handle {handle} to id {id}')
                return (proto, id)

        logger.info(f'No matching protocol found for handle {handle} !')
        return (None, None)

    @classmethod
    def is_user_at_domain(cls, handle, allow_internal=False):
        """Returns True if handle is formatted ``user@domain.tld``, False otherwise.

        Example: ``@user@instance.com``

        Args:
          handle (str)
          allow_internal (bool): whether the domain can be a Bridgy Fed domain
        """
        parts = handle.split('@')
        if len(parts) != 2:
            return False

        user, domain = parts
        return bool(user and domain
                    and not cls.is_blocklisted(domain, allow_internal=allow_internal))

    @classmethod
    def bridged_web_url_for(cls, user, fallback=False):
        """Returns the web URL for a user's bridged profile in this protocol.

        For example, for Web user ``alice.com``, :meth:`ATProto.bridged_web_url_for`
        returns ``https://bsky.app/profile/alice.com.web.brid.gy``

        Args:
          user (models.User)
          fallback (bool): if True, and bridged users have no canonical user
            profile URL in this protocol, return the native protocol's profile URL

        Returns:
          str, or None if there isn't a canonical URL
        """
        if fallback:
            return user.web_url()

    @classmethod
    def actor_key(cls, obj, allow_opt_out=False):
        """Returns the :class:`User`: key for a given object's author or actor.

        Args:
          obj (models.Object)
          allow_opt_out (bool): whether to return a user key if they're opted out

        Returns:
          google.cloud.ndb.key.Key or None:
        """
        owner = as1.get_owner(obj.as1)
        if owner:
            return cls.key_for(owner, allow_opt_out=allow_opt_out)

    @classmethod
    def bot_user_id(cls):
        """Returns the Web user id for the bot user for this protocol.

        For example, ``'bsky.brid.gy'`` for ATProto.

        Returns:
          str:
        """
        return f'{cls.ABBREV}{SUPERDOMAIN}'

    @classmethod
    def bot_user(cls):
        """Returns the :class:`web.Web` user for this protocol's bot user.

        Returns:
          web.Web: or None if this protocol has no bot user, or it doesn't exist
        """
        from web import Web

        if bot_id := cls.bot_user_id():
            return Web.get_by_id(bot_id)

    @classmethod
    def create_for(cls, user):
        """Creates or re-activate a copy user in this protocol.

        Should add the copy user to :attr:`copies`.

        If the copy user already exists and active, should do nothing.

        Args:
          user (models.User): original source user. Shouldn't already have a
            copy user for this protocol in :attr:`copies`.

        Raises:
          ValueError: if we can't create a copy of the given user in this protocol
        """
        raise NotImplementedError()

    @classmethod
    def send(to_cls, obj, target, from_user=None, orig_obj_id=None):
        """Sends an outgoing activity.

        To be implemented by subclasses. Should call
        ``to_cls.translate_ids(obj.as1)`` before converting it to this Protocol's
        format.

        NOTE: if this protocol's ``HAS_COPIES`` is True, and this method creates a
        copy and sends it, it *must* add that copy to the *object*'s (not activity's)
        :attr:`copies`, and store it back in the datastore, *in a transaction*!

        Args:
          obj (models.Object): with activity to send
          target (str): destination URL to send to
          from_user (models.User): user (actor) this activity is from
          orig_obj_id (str): :class:`models.Object` key id of the "original object"
            that this object refers to, eg replies to or reposts or likes

        Returns:
          bool: True if the activity is sent successfully, False if it is
          ignored or otherwise unsent due to protocol logic, eg no webmention
          endpoint, protocol doesn't support the activity type. (Failures are
          raised as exceptions.)

        Raises:
          werkzeug.HTTPException if the request fails
        """
        raise NotImplementedError()

    @classmethod
    def fetch(cls, obj, **kwargs):
        """Fetches a protocol-specific object and populates it in an :class:`Object`.

        Errors are raised as exceptions. If this method returns False, the fetch
        didn't fail but didn't succeed either, eg the id isn't valid for this
        protocol, or the fetch didn't return valid data for this protocol.

        To be implemented by subclasses.

        Args:
          obj (models.Object): with the id to fetch. Data is filled into one of
            the protocol-specific properties, eg ``as2``, ``mf2``, ``bsky``.
          kwargs: subclass-specific

        Returns:
          bool: True if the object was fetched and populated successfully,
          False otherwise

        Raises:
          requests.RequestException, werkzeug.HTTPException,
          websockets.WebSocketException, etc: if the fetch fails
        """
        raise NotImplementedError()

    @classmethod
    def native_id(cls, obj):
        """Returns an object's native id, from its native data property.

        If :attr:`CHECK_FETCHED_IDS` is True, :meth:`load` uses this to check that
        :meth:`fetch` returned the object we asked for.

        To be implemented by subclasses, unless they set :attr:`CHECK_FETCHED_IDS`
        to False.

        Args:
          obj (models.Object)

        Returns:
          str or None: None skips the check for this object
        """
        raise NotImplementedError()

    @classmethod
    def convert(cls, obj, from_user=None, **kwargs):
        """Converts an :class:`Object` to this protocol's data format.

        For example, an HTML string for :class:`Web`, or a dict with AS2 JSON
        and ``application/activity+json`` for :class:`ActivityPub`.

        Just passes through to :meth:`_convert`, then does minor
        protocol-independent postprocessing.

        Args:
          obj (models.Object):
          from_user (models.User): user (actor) this activity/object is from
          kwargs: protocol-specific, passed through to :meth:`_convert`

        Returns:
          converted object in the protocol's native format, often a dict, or None
        """
        if not obj or not obj.as1:
            return None

        id = obj.key.id() if obj.key else obj.as1.get('id')
        is_crud = obj.as1.get('verb') in as1.CRUD_VERBS
        base_obj = as1.get_object(obj.as1) if is_crud else obj.as1
        orig_our_as1 = obj.our_as1

        # FEP-fffd canonical proxy link to the original object in its source
        # protocol. each protocol's granary from_as1 renders it.
        # https://codeberg.org/fediverse/fep/src/branch/main/fep/fffd/fep-fffd.md
        # https://github.com/snarfed/bridgy-fed/issues/543
        #
        # TODO: Nostr object links use our internal nostr:[hex] ids, which aren't
        # valid NIP-21; they should be nostr:note1... or nostr:nevent1... WIP fix
        # is in git stash 4d7c0db0, "WIP Object.id_uri: NIP-21 nostr: URIs...". it
        # adds Object.id_uri, but inner objects of create/update activities are
        # stored without the raw nostr event, so we don't know their kind. see the
        # TODO in Object.id_uri there.
        from_proto = PROTOCOLS.get(obj.source_protocol)
        if is_crud:
            orig_id = base_obj.get('id')
        else:
            orig_id = obj.key.id() if obj.key else None
        if from_user and (orig_id in (from_user.key.id(), from_user.profile_id())
                          or (not is_crud and from_user.is_profile(obj))):
            orig_id = from_user.id_uri()
        if (from_proto and from_proto != cls and orig_id
                and set(base_obj) != {'id'}
                and as1.object_type(base_obj) not in as1.CRUD_VERBS
                and not as1.get_rel_links(base_obj, rels=('canonical',))
                and not PROTOCOLS['ui'].owns_id(orig_id)
                and not cls.is_blocklisted(orig_id)):
            obj.our_as1 = obj.as1
            base_obj = as1.get_object(obj.our_as1) if is_crud else obj.our_as1
            base_obj['urls'] = (util.get_list(base_obj, 'urls')
                                or util.get_list(base_obj, 'url'))
            base_obj['urls'].append(util.trim_nulls({
                'value': orig_id,
                'rel': 'canonical',
                'mimeType': next(iter(from_proto.MIME_TYPES), None),
            }))

        # post-processing for user profiles
        if (from_user and from_user.is_profile(obj)
                and PROTOCOLS.get(obj.source_protocol) != cls
                and Protocol.for_bridgy_subdomain(id) not in DOMAINS):
            if obj.our_as1 is orig_our_as1:
                obj.our_as1 = obj.as1
            actor = as1.get_object(obj.our_as1) if is_crud else obj.our_as1

            # render profile bio to HTML. MUST be before add_source_links,
            # which appends HTML to summary.
            # https://github.com/snarfed/bridgy-fed/issues/2675
            if (cls.HTML_PROFILES
                   and actor.get('summary')
                   and not as1.is_html(actor, 'summary')):
                actor['summary'] = source.whitespace_to_html(actor['summary'])

            # TODO: more systematic way to get this that covers all protocols,
            # eg Nostr NIP-05
            handle = from_user.handle_as('atproto') or ''
            web_opted_in = (from_user.LABEL == 'web'
                            and (from_user.last_webmention_in
                                 or from_user.has_redirects
                                 or not handle.endswith(SUPERDOMAIN)))
            if not web_opted_in:
                # mark bridged actors as bots and add "bridged by Bridgy Fed" to
                # their bios. (web users are special cased, they don't get the label
                # if they've explicitly enabled Bridgy Fed with redirects or
                # webmentions.)
                cls.add_source_links(obj=obj, from_user=from_user)

                # web is currently opt out, so add [Unofficial] to their display name
                # to be explicit that they may not have enabled this themselves
                if from_user.LABEL == 'web':
                    if ((name := actor.get('displayName'))
                            and not name.endswith(' [Unofficial]')):
                        actor['displayName'] = f'{name} [Unofficial]'

        converted = cls._convert(obj, from_user=from_user, **kwargs)
        obj.our_as1 = orig_our_as1
        return converted

    @classmethod
    def _convert(cls, obj, from_user=None, **kwargs):
        """Converts an :class:`Object` to this protocol's data format.

        To be implemented by subclasses. Implementations should generally call
        :meth:`Protocol.translate_ids` (as their own class) before converting to
        their format.

        Args:
          obj (models.Object):
          from_user (models.User): user (actor) this activity/object is from
          kwargs: protocol-specific

        Returns:
          converted object in the protocol's native format, often a dict. May
            return the ``{}`` empty dict if the object can't be converted.
        """
        raise NotImplementedError()

    @classmethod
    def add_source_links(cls, obj, from_user):
        """Adds "bridged from ... by Bridgy Fed" to the user's actor's ``summary``.

        Uses HTML for protocols that support it, plain text otherwise. For plain
        text, truncates the original summary, but not the source links, to fit in
        :attr:`MAX_BIO_LENGTH` and :attr:`MAX_BIO_LENGTH_BYTES`.

        Args:
          cls (Protocol subclass): protocol that the user is bridging into
          obj (models.Object): user's actor/profile object
          from_user (models.User): user (actor) this activity/object is from
        """
        assert obj and obj.as1
        assert from_user

        if not obj.our_as1:
            obj.our_as1 = obj.as1

        actor = (as1.get_object(obj.our_as1) if obj.type in as1.CRUD_VERBS
                 else obj.our_as1)
        actor.setdefault('objectType', 'person')

        orig_summary = actor.setdefault('summary', '')
        summary_text = html_to_text(orig_summary, ignore_links=True)

        # Check if we've already added source links
        if '🌉 bridged' in summary_text:
            return

        actor_id = actor.get('id')

        url = (as1.get_url(actor)
               or (from_user.web_url() if from_user.profile_id() == actor_id
                   else actor_id))

        bot_user = from_user.bot_user()

        if cls.HTML_PROFILES:
            if bot_user and from_user.LABEL not in cls.DEFAULT_ENABLED_PROTOCOLS:
                mention = bot_user.html_link(proto=cls, name=False, handle='short')
                suffix = f', follow {mention} to interact'
            else:
                suffix = f' by <a href="https://{PRIMARY_DOMAIN}/">Bridgy Fed</a>'

            separator = '<br><br>'

            is_user = from_user.key and actor_id in (from_user.key.id(),
                                                     from_user.profile_id())
            if is_user:
                bridged = f'🌉 <a href="https://{PRIMARY_DOMAIN}{from_user.user_page_path()}">bridged</a>'
                from_ = f'<a href="{from_user.web_url()}">{from_user.handle}</a>'
            else:
                bridged = '🌉 bridged'
                from_ = util.pretty_link(url) if url else '?'

        else:  # plain text
            # TODO: unify with above. which is right?
            id = obj.key.id() if obj.key else obj.our_as1.get('id')
            is_user = from_user.key and id in (from_user.key.id(),
                                               from_user.profile_id())
            from_ = (from_user.web_url() if is_user else url) or '?'

            bridged = '🌉 bridged'
            suffix = (
                f': https://{PRIMARY_DOMAIN}{from_user.user_page_path()}'
                # link web users to their user pages
                if from_user.LABEL == 'web'
                else f', follow @{bot_user.handle_as(cls)} to interact'
                if bot_user and from_user.LABEL not in cls.DEFAULT_ENABLED_PROTOCOLS
                else f' by https://{PRIMARY_DOMAIN}/')
            separator = '\n\n'
            orig_summary = summary_text

        logo = f'{from_user.LOGO_EMOJI} ' if from_user.LOGO_EMOJI else ''
        source_links = f'{separator if orig_summary else ""}{bridged} from {logo}{from_}{suffix}'

        if cls.HTML_PROFILES:
            actor['summary'] = orig_summary + source_links
        else:
            actor['summary'] = brevity.shorten(
                orig_summary, permalink=source_links, permashortlink=source_links,
                punctuation=('', ''), weights=False, link_length=None,
                target_length=cls.MAX_BIO_LENGTH,
                target_length_bytes=cls.MAX_BIO_LENGTH_BYTES)

    @classmethod
    def set_username(to_cls, user, username):
        """Sets a custom username for a user's bridged account in this protocol.

        Args:
          user (models.User)
          username (str)

        Raises:
          ValueError: if the username is invalid
          RuntimeError: if the username could not be set
        """
        raise NotImplementedError()

    @classmethod
    def migrate_out(cls, user, to_user_id):
        """Migrates a bridged account out to be a native account.

        Args:
          user (models.User)
          to_user_id (str)

        Raises:
          ValueError: eg if this protocol doesn't own ``to_user_id``, or if
            ``user`` is on this protocol or not bridged to this protocol
        """
        raise NotImplementedError()

    @classmethod
    def check_can_migrate_out(cls, user, to_user_id):
        """Raises an exception if a user can't yet migrate to a native account.

        For example, if ``to_user_id`` isn't on this protocol, or if ``user`` is on
        this protocol, or isn't bridged to this protocol.

        If the user is ready to migrate, returns ``None``.

        Subclasses may override this to add more criteria, but they should call this
        implementation first.

        Args:
          user (models.User)
          to_user_id (str)

        Raises:
          ValueError: if ``user`` isn't ready to migrate to this protocol yet
        """
        def _error(msg):
            logger.warning(msg)
            raise ValueError(msg)

        if cls.owns_id(to_user_id) is False:
            _error(f"{to_user_id} doesn't look like an {cls.LABEL} id")
        elif isinstance(user, cls):
            _error(f"{user.handle_or_id()} is on {cls.PHRASE}")
        elif not user.is_enabled(cls):
            _error(f"{user.handle_or_id()} isn't currently bridged to {cls.PHRASE}")

    @classmethod
    def migrate_in(cls, user, from_user_id, **kwargs):
        """Migrates a native account in to be a bridged account.

        The protocol independent parts are done here; protocol-specific parts are
        done in :meth:`_migrate_in`, which this wraps.

        Reloads the user's profile before calling :meth:`_migrate_in`.

        Args:
          user (models.User): native user on another protocol to attach the
            newly imported bridged account to
          from_user_id (str)
          kwargs: additional protocol-specific parameters

        Raises:
          ValueError: eg if this protocol doesn't own ``from_user_id``, or if
            ``user`` is on this protocol or already bridged to this protocol
        """
        def _error(msg):
            logger.warning(msg)
            raise ValueError(msg)

        logger.info(f"Migrating in {from_user_id} for {user.key.id()}")

        # check req'ts
        if cls.owns_id(from_user_id) is False:
            _error(f"{from_user_id} doesn't look like an {cls.LABEL} id")
        elif isinstance(user, cls):
            _error(f"{user.handle_or_id()} is on {cls.PHRASE}")
        elif cls.HAS_COPIES and cls.LABEL in user.enabled_protocols:
            _error(f"{user.handle_or_id()} is already bridged to {cls.PHRASE}")

        # reload profile
        try:
            user.reload_profile()
        except (RequestException, HTTPException) as e:
            _, msg = util.interpret_http_exception(e)

        # migrate!
        cls._migrate_in(user, from_user_id, **kwargs)
        user.update(lambda u: u.add('enabled_protocols', cls.LABEL))

        # attach profile object
        if user.obj:
            if cls.HAS_COPIES:
                profile_id = ids.profile_id(id=from_user_id, proto=cls)
                user.obj.update(lambda obj: obj.set_copy(cls, profile_id))

            common.create_task(queue='receive', obj_id=user.obj_key.id(),
                               authed_as=user.key.id())

    @classmethod
    def _migrate_in(cls, user, from_user_id, **kwargs):
        """Protocol-specific parts of migrating in external account.

        Called by :meth:`migrate_in`, which does most of the work, including calling
        :meth:`reload_profile` before this.

        Args:
          user (models.User): native user on another protocol to attach the
            newly imported account to. Unused.
          from_user_id (str): DID of the account to be migrated in
          kwargs: protocol dependent
        """
        raise NotImplementedError()

    @classmethod
    def target_for(cls, obj, shared=False):
        """Returns an :class:`Object`'s delivery target (endpoint).

        To be implemented by subclasses.

        Examples:

        * If obj has ``source_protocol`` ``web``, returns its URL, as a
          webmention target.
        * If obj is an ``activitypub`` actor, returns its inbox.
        * If obj is an ``activitypub`` object, returns it's author's or actor's
          inbox.

        TODO: materialize this onto a new ``User.target`` computed property? could
        drastically speed up :meth:`targets` and lower its memory footprint.

        Args:
          obj (models.Object):
          shared (bool): optional. If True, returns a common/shared
            endpoint, eg ActivityPub's ``sharedInbox``, that can be reused for
            multiple recipients for efficiency

        Returns:
          str: target endpoint, or None if not available.
        """
        raise NotImplementedError()

    @classmethod
    def is_blocklisted(cls, url, allow_internal=False):
        """Returns True if we block the given URL and shouldn't deliver to it.

        Default implementation here, subclasses may override.

        Args:
          url (str):
          allow_internal (bool): whether to return False for internal domains
            like ``fed.brid.gy``, ``bsky.brid.gy``, etc
        """
        blocklist = DOMAIN_BLOCKLIST
        if not DEBUG:
            blocklist += tuple(util.RESERVED_TLDS | util.LOCAL_TLDS)
        if not allow_internal:
            blocklist += DOMAINS
        return util.domain_or_parent_in(url, blocklist)

    @classmethod
    def translate_ids(to_cls, obj, remote=True):
        """Translates all ids in an AS1 object to a specific protocol.

        Infers source protocol for each id value separately.

        For example, if ``proto`` is :class:`ActivityPub`, the ATProto URI
        ``at://did:plc:abc/coll/123`` will be converted to
        ``https://bsky.brid.gy/ap/at://did:plc:abc/coll/123``.

        Wraps these AS1 fields:

        * ``id``
        * ``actor``
        * ``author``
        * ``bcc``
        * ``bto``
        * ``cc``
        * ``featured[].items``, ``featured[].orderedItems``
        * ``object``
        * ``object.actor``
        * ``object.author``
        * ``object.id``
        * ``object.inReplyTo``
        * ``object.object``
        * ``attachments[].id``
        * ``tags[objectType=mention].url``
        * ``to``

        Some ids can't be translated, eg if we haven't bridged an object to this
        protocol. These ids are required, so if we can't translate them, we raise
        :class:`ValueError`:

        * ``inReplyTo``, in ``obj`` itself or in a post or update's ``object``
        * ``object.id``, if ``obj`` is any activity besides post or update, eg like,
          share, flag, block, delete, undo. The exception is users in activities
          other than blocks, eg follows. Those are optional.

        If a required field has multiple values, we only need to be able to
        translate one. We drop the others.

        ``obj``'s own ``id``, and ``object.id`` in posts and updates, are left
        unchanged if they're objects, not users. So are mention tags' ``url``\\ s.
        All other ids are optional, and dropped. Attachments without ``url`` get
        their original id as ``url``.

        This is the inverse of :meth:`models.Object.resolve_ids`. Much of the
        same logic is duplicated there!

        TODO: unify with :meth:`Object.resolve_ids`,
        :meth:`models.Object.normalize_ids`.

        Args:
          to_proto (Protocol subclass)
          obj (dict): AS1 object or activity (not :class:`models.Object`!)
          remote (bool): passed through to :meth:`Protocol.for_id`

        Returns:
          dict: translated AS1 version of ``obj``

        Raises:
          ValueError: if a required id can't be translated
        """
        from ui import UIProtocol

        assert to_cls != Protocol
        if not obj:
            return obj

        outer_obj = to_cls.translate_mention_handles(copy.deepcopy(obj))
        inner_objs = outer_obj['object'] = as1.get_objects(outer_obj)
        type = as1.object_type(outer_obj)

        # the object(s) that we're converting right now. often not bridged yet, so
        # they have no copy ids to translate to. that's expected, so we keep their
        # original ids, which converters use to link back to the original post.
        own_objs = [outer_obj]
        if type in ('post', 'update'):
            own_objs.extend(inner_objs)

        # external copies are only used for users and objects whose author we
        # don't bridge to to_cls, so this is safe for every field except our own
        # outer activity id
        def translate(elem, field, fn, uri=False, external=True, required=False):
            owner_id = as1.get_owner(elem)
            owner_proto = Protocol.for_id(owner_id, remote=remote)

            orig_ids = as1.get_ids(elem, field)
            elem[field] = as1.get_objects(elem, field)
            for obj in elem[field]:
                if id := obj.get('id'):
                    audience = field in ('to', 'cc', 'bcc', 'bto')
                    if audience and as1.is_audience(id):
                        continue

                    # don't fetch to identify recipients; the ones that need
                    # translating can all be done locally
                    from_cls = Protocol.for_id(id, remote=remote and not audience)
                    kwargs = {'external': external}

                    if field == 'id' and from_cls == UIProtocol and owner_proto:
                        if not UIProtocol.owns_id(id):
                            # eg follow.py's ids, which are in their author's id
                            # space even though their source_protocol is ui
                            from_cls = owner_proto
                        elif fn is ids.translate_object_id:
                            # for activity wrappers, which we don't store, the
                            # activity's actor is the author
                            kwargs['owner'] = owner_proto

                    # TODO: what if from_cls is None? relax translate_object_id,
                    # make it a noop if we don't know enough about from/to?
                    if from_cls and from_cls != to_cls:
                        obj['id'] = fn(id=id, from_=from_cls, to=to_cls, **kwargs)
                        if (not obj['id'] and field == 'id' and elem in own_objs
                                and fn is ids.translate_object_id):
                            obj['id'] = id
                    if uri:
                        obj['id'] = to_cls(id=obj['id']).id_uri() if obj['id'] else id

            if required and elem[field]:
                elem[field] = [o for o in elem[field] if o.get('id') or 'id' not in o]
                if not elem[field]:
                    raise ValueError(f"Can't translate {field} {orig_ids} to {to_cls.LABEL}")

            elem[field] = [o['id'] if o.keys() == {'id'} else o
                           for o in elem[field]]

            if len(elem[field]) == 1 and field not in ('items', 'orderedItems'):
                elem[field] = elem[field][0]

        translate(outer_obj, 'id',
                  ids.translate_user_id if type in as1.ACTOR_TYPES
                  else ids.translate_object_id, external=False)

        orig_inner_ids = as1.get_ids(outer_obj, 'object')
        untranslated = []
        for o in inner_objs:
            if (as1.object_type(o) in as1.ACTOR_TYPES
                    or as1.get_owner(outer_obj) == o.get('id')
                    or type in ('follow', 'stop-following')):
                fn = ids.translate_user_id
            elif type == 'block':
                # a block's object may be a user or an object, eg a blocklist
                fn = ids.translate_id
            else:
                fn = ids.translate_object_id
            orig_id = o.get('id')
            translate(o, 'id', fn)
            if orig_id and not o.get('id') and fn is not ids.translate_user_id:
                untranslated.append(o)

            verb = o.get('verb')
            if verb == 'block':
                fn = ids.translate_id
            elif verb in as1.VERBS_WITH_ACTOR_OBJECT:
                fn = ids.translate_user_id
            else:
                fn = ids.translate_object_id
            translate(o, 'object', fn)

        if untranslated:
            inner_objs = [o for o in inner_objs if o not in untranslated]
            if not inner_objs:
                raise ValueError(f"Can't translate {type} object {orig_inner_ids} to {to_cls.LABEL}")
            outer_obj['object'] = inner_objs

        for o in [outer_obj] + inner_objs:
            translate(o, 'inReplyTo', ids.translate_object_id,
                      required=o in own_objs)
            for field in 'actor', 'author', 'to', 'cc', 'bto', 'bcc':
                translate(o, field, ids.translate_user_id)
            for tag in as1.get_objects(o, 'tags'):
                if tag.get('objectType') == 'mention':
                    translate(tag, 'url', ids.translate_user_id, uri=True)
            for att in as1.get_objects(o, 'attachments'):
                if att_id := att.get('id'):
                    translate(att, 'id', ids.translate_object_id)
                    if not att.get('id') and not as1.get_url(att):
                        # let converters fall back to linking to the original
                        att['url'] = att_id
                elif (url := att.get('url')) and att.get('objectType') != 'link':
                    # links are eg link previews, they're never bridged objects
                    if from_cls := Protocol.for_id(url, remote=remote):
                        att['id'] = ids.translate_object_id(from_=from_cls, to=to_cls,
                                                            id=url, external=True)
            if feat := as1.get_object(o, 'featured'):
                translate(feat, 'orderedItems', ids.translate_object_id)
                translate(feat, 'items', ids.translate_object_id)

        outer_obj = as1.trim_nulls(outer_obj)

        if objs := util.get_list(outer_obj ,'object'):
            outer_obj['object'] = [o['id'] if o.keys() == {'id'} else o for o in objs]
            if len(outer_obj['object']) == 1:
                outer_obj['object'] = outer_obj['object'][0]

        return outer_obj

    @classmethod
    def translate_mention_handles(cls, obj):
        """Translates @-mentions in ``obj.content`` to this protocol's handles.

        Specifically, for each ``mention`` tag in the object's tags that has
        ``startIndex`` and ``length``, replaces it in ``obj.content`` with that
        user's translated handle in this protocol and updates the tag's location.
        If the user isn't bridged to this protocol, leaves the text unchanged and
        converts the tag to a link to their native profile.

        Called by :meth:`Protocol.translate_ids`.

        If ``obj.content`` is HTML, does nothing.

        Args:
          obj (dict): AS1 object

        Returns:
          dict: modified AS1 object
        """
        if not obj:
            return None

        obj = copy.deepcopy(obj)
        obj['object'] = [cls.translate_mention_handles(o)
                                for o in as1.get_objects(obj)]
        if len(obj['object']) == 1:
            obj['object'] = obj['object'][0]

        content = obj.get('content')
        tags = obj.get('tags')
        if not content or not tags or as1.is_html(obj, 'content'):
            return as1.trim_nulls(obj)

        indexed = [tag for tag in tags
                   if tag.get('startIndex') is not None and tag.get('length')]

        offset = 0
        last_orig_end = 0
        for tag in sorted(indexed, key=lambda t: t['startIndex']):
            orig_start = tag['startIndex']
            if orig_start < last_orig_end:
                logger.warning(f'tags overlap! removing indices from {tag.get("url")}')
                del tag['startIndex']
                del tag['length']
                continue

            orig_end = orig_start + tag['length']
            last_orig_end = orig_end
            tag['startIndex'] += offset
            if tag.get('objectType') == 'mention' and (id := tag['url']):
                if proto := Protocol.for_id(id):
                    id = ids.normalize_user_id(id=id, proto=proto)
                    if key := get_original_user_key(id):
                        user = key.get()
                    else:
                        user = proto.get_or_create(id, allow_opt_out=True)

                    if user and not user.is_enabled(cls):
                        # not bridged to this network; link to their native profile
                        if not user.get_external_id(cls):
                            tag.update({
                                'objectType': 'article',
                                'url': user.web_url(),
                            })
                    elif user:
                        start = tag['startIndex']
                        end = start + tag['length']
                        try:
                            handle = user.handle_as(cls)
                        except ValueError as e:
                            logger.info(f"Couldn't translate mention of {id} : {e}")
                            handle = None
                        if handle:
                            content = content[:start] + handle + content[end:]
                            offset += len(handle) - tag['length']
                            tag.update({
                                'displayName': handle,
                                'length': len(handle),
                            })

        obj['tags'] = tags
        as2.set_content(obj, content)  # sets content *and* contentMap; obj is still AS1 here
        return as1.trim_nulls(obj)

    @classmethod
    def receive(from_cls, obj, authed_as=None, internal=False, received_at=None):
        """Handles an incoming activity.

        If ``obj``'s key is unset, ``obj.as1``'s id field is used. If both are
        unset, returns HTTP 299.

        Args:
          obj (models.Object)
          authed_as (str): authenticated actor id who sent this activity
          internal (bool): whether to allow activity ids on internal domains,
            from opted out/blocked users, etc.
          received_at (datetime): when we first saw (received) this activity.
            Right now only used for monitoring.

        Returns:
          (str, int) tuple: (response body, HTTP status code) Flask response

        Raises:
          werkzeug.HTTPException: if the request is invalid
        """
        from ui import UIProtocol

        # check some invariants
        assert from_cls != Protocol
        assert isinstance(obj, Object), obj

        if not obj.as1:
            error('No object data provided')

        orig_obj = obj
        id = None
        if obj.key and obj.key.id():
            id = obj.key.id()

        if not id:
            id = obj.as1.get('id')
            obj.key = ndb.Key(Object, id)

        if not id:
            error('No id provided')
        elif from_cls.owns_id(id) is False:
            error(f'Protocol {from_cls.LABEL} does not own id {id}')
        elif from_cls.is_blocklisted(id, allow_internal=internal):
            error(f'{id} is blocklisted')

        # does this protocol support this activity/object type?
        from_cls.check_supported(obj, 'receive')

        # lease this object, atomically
        memcache_key = activity_id_memcache_key(id)
        leased = memcache.memcache.add(
            memcache_key, 'leased', noreply=False,
            expire=int(MEMCACHE_LEASE_EXPIRATION.total_seconds()))

        # short circuit if we've already seen this activity id
        #
        # * 'leased' (25s): if add failed and the value is 'leased', another task is
        #   processing this same id right now, so skip.
        #
        # * 'done' (1w): set at the end of receive below. if it's 'done' here, or
        #   we just have the obj in the datastore, skip unless content has changed
        #   (changed is True). changed is often None here, eg a duplicate inbox
        #   delivery, so we deliberately check `is not True`, not `is False`.
        if 'force' not in request.values:
            prior = None
            if not leased and (prior := memcache.memcache.get(memcache_key)):
                prior = prior.decode()
                if prior == 'leased':
                    error('Already in progress', status=204)

            if (prior == 'done' or obj.new is False) and obj.changed is not True:
                error('Already seen', status=204)

        # DMs may contain secrets, eg migrate-to password, so don't log or store them
        pruned = {k: v for k, v in obj.as1.items()
                  if k not in ('contentMap', 'replies', 'signature')}
        delay = ''
        retry = request.headers.get('X-AppEngine-TaskRetryCount')
        if (received_at and retry in (None, '0')
                and obj.type not in ('delete', 'undo')):  # we delay deletes/undos
            delay_s = int((util.now().replace(tzinfo=None)
                           - received_at.replace(tzinfo=None)
                           ).total_seconds())
            delay = f'({delay_s} s behind)'

        is_dm = as1.is_dm(obj.as1)
        pruned_str = '<redacted>' if is_dm else json_dumps(pruned, indent=2)
        logger.info(f"Receiving {from_cls.LABEL} {obj.type} {id} {delay} AS1: {pruned_str}")

        # check authorization
        # https://www.w3.org/wiki/ActivityPub/Primer/Authentication_Authorization
        actor = as1.get_owner(obj.as1)
        if not actor:
            error('Activity missing actor or author')

        if not (from_user_cls := obj.owner_protocol()):
            error(f"couldn't determine owner protocol for {obj.key.id()} source_protocol {obj.source_protocol}", status=204)
        elif from_user_cls.owns_id(actor) is False:
            error(f"{from_user_cls.LABEL} doesn't own actor {actor}, this is probably a bridged activity. Skipping.", status=204)

        assert authed_as
        assert isinstance(authed_as, str)
        authed_as = ids.normalize_user_id(id=authed_as, proto=from_user_cls)
        actor = ids.normalize_user_id(id=actor, proto=from_user_cls)
        if actor != authed_as and not internal:
            report_error("Auth: receive: authed_as doesn't match owner",
                         user=f'{id} authed_as {authed_as} owner {actor}')
            error(f"actor {actor} isn't authed user {authed_as}")

        # update copy ids to originals
        obj.normalize_ids()
        obj.resolve_ids(remote=True)

        if (obj.type == 'follow'
                and Protocol.for_bridgy_subdomain(as1.get_object(obj.as1).get('id'))):
            # follows of bot user; refresh user profile first
            logger.info(f'Follow of bot user, reloading {actor}')
            from_user = from_user_cls.get_or_create(id=actor, allow_opt_out=True)
            from_user.reload_profile()
        else:
            # load actor user
            from_user = from_user_cls.get_or_create(id=actor, allow_opt_out=True)

        if not internal and (not from_user or from_user.manual_opt_out):
            error(f"Couldn't load actor {actor}", status=204)

        # apply protocol-specific filters
        if 'force' not in request.values:
            for filter in from_cls.RECEIVE_FILTERS:
                if filter(obj, from_user):
                    error(f'Activity {id} blocked by filter {filter.__name__}')

        # check if this is a profile object coming in via a user with use_instead
        # set. if so, override the object's id to be the final user id (from_user's),
        # after following use_instead.
        if obj.type in as1.ACTOR_TYPES and from_user.key.id() != actor:
            as1_id = obj.as1.get('id')
            if ids.normalize_user_id(id=as1_id, proto=from_user) == actor:
                logger.info(f'Overriding AS1 object id {as1_id} with Object id {from_user.profile_id()}')
                obj.our_as1 = {**obj.as1, 'id': from_user.profile_id()}

        # if this is an object, ie not an activity, wrap it in a create or update
        obj = from_cls.handle_bare_object(obj, authed_as=authed_as,
                                          from_user=from_user)
        obj.add('users', from_user.key)

        inner_obj_as1 = as1.get_object(obj.as1)
        inner_obj_id = inner_obj_as1.get('id')
        if obj.type in as1.CRUD_VERBS | as1.VERBS_WITH_OBJECT:
            if not inner_obj_id:
                error(f'{obj.type} object has no id!')

        # check age. we support backdated posts, but if they're over 2w old, we
        # don't deliver them
        if obj.type == 'post':
            if published := inner_obj_as1.get('published'):
                try:
                    published_dt = util.parse_iso8601(published)
                    if not published_dt.tzinfo:
                        published_dt = published_dt.replace(tzinfo=timezone.utc)
                    age = util.now() - published_dt
                    if (age > CREATE_MAX_AGE
                            and 'force' not in request.values
                            and not util.domain_or_parent_in(
                                from_user.key.id(), CREATE_MAX_AGE_EXEMPT_DOMAINS)):
                        error(f'Ignoring, too old, {age} is over {CREATE_MAX_AGE}',
                              status=204)
                except ValueError:  # from parse_iso8601
                    logger.debug(f"Couldn't parse published {published}")

        # write Object to datastore
        if obj.type in STORE_AS1_TYPES:
            obj.put_keep_copies()

        # store inner object
        # TODO: unify with big obj.type conditional below. would have to merge
        # this with the DM handling block lower down.
        crud_obj = None
        if (obj.type in ('post', 'update') and inner_obj_as1.keys() > set(['id'])
                and not is_dm):
            # normalize_ids may have converted the inner object id to a user id
            # (eg Web profile URL to domain), so normalize back to the profile
            # object id to find the right existing Object in the datastore
            crud_obj_id = (ids.normalize_object_id(id=inner_obj_id, proto=from_cls)
                           or inner_obj_id)
            inner_type = as1.object_type(inner_obj_as1)
            if (crud_obj_id == from_user.profile_id()
                    and inner_type and inner_type not in as1.ACTOR_TYPES):
                # eg a web feed item that links to the site's home page
                error(f"Ignoring, {inner_type} {crud_obj_id} has the same id as its author's profile", status=204)

            crud_obj = Object.get_or_create(crud_obj_id, our_as1=inner_obj_as1,
                                            source_protocol=obj.source_protocol,
                                            authed_as=actor, users=[from_user.key],
                                            deleted=False)
            # include the stored object's extra_as1 etc. post and update
            # activities aren't stored, so this only changes the in-memory copy.
            obj.our_as1 = {**obj.as1, 'object': crud_obj.as1}

        actor = as1.get_object(obj.as1, 'actor')
        actor_id = actor.get('id')

        # handle activity!
        if obj.type == 'stop-following':
            # TODO: unify with handle_follow?
            # TODO: handle multiple followees
            if not actor_id or not inner_obj_id:
                error(f'stop-following requires actor id and object id. Got: {actor_id} {inner_obj_id} {obj.as1}')

            # deactivate Follower
            from_ = from_user.key
            if not (to_cls := Protocol.for_id(inner_obj_id)):
                error(f"Can't determine protocol for {inner_obj_id} , giving up")
            to = to_cls.key_for(inner_obj_id)
            follower = Follower.query(Follower.to == to,
                                      Follower.from_ == from_,
                                      Follower.status == 'active').get()
            if follower:
                follow_id = obj.as1.get('followId')
                if (follow_id and follower.follow
                        and follower.follow.id() != follow_id):
                    logger.info(f"Ignoring stop-following: its follow id {follow_id} doesn't match current {follower.follow.id()}")
                    return 'OK', 204
                logger.info(f'Marking {follower} inactive')
                follower.status = 'inactive'
                follower.put()
            else:
                logger.warning(f'No Follower found for {from_} => {to}')

            # fall through to deliver to followee
            # TODO: do we convert stop-following to webmention 410 of original
            # follow?

            # fall through to deliver to followers

        elif obj.type in ('delete', 'undo'):
            delete_obj_id = (from_user.profile_id()
                            if inner_obj_id == from_user.key.id()
                            else inner_obj_id)

            delete_obj = Object.get_by_id(delete_obj_id, authed_as=authed_as)
            if not delete_obj:
                logger.info(f"Ignoring, we don't have {delete_obj_id} stored")
                return 'OK', 204

            # TODO: just delete altogether!
            logger.info(f'Marking Object {delete_obj_id} deleted')
            delete_obj.deleted = True
            delete_obj.put()

            # if this is an actor, handle deleting it later so that
            # in case it's from_user, user.enabled_protocols is still populated
            #
            # fall through to deliver to followers and delete copy if necessary.
            # should happen via protocol-specific copy target and send of
            # delete activity.
            # https://github.com/snarfed/bridgy-fed/issues/63

        elif obj.type == 'block':
            if proto := Protocol.for_bridgy_subdomain(inner_obj_id):
                # blocking protocol bot user disables that protocol
                from_user.delete(proto)
                from_user.disable_protocol(proto)
                return 'OK', 200

        elif obj.type == 'move':
            from_cls.handle_move(obj, from_user=from_user)
            # fall through to deliver the Move activity to remaining followers

        elif obj.type == 'post':
            # handle DMs to bot users
            if is_dm:
                ret = dms.receive(from_user=from_user, obj=obj)
                memcache.memcache.set(memcache_key, 'done', expire=7 * 24 * 60 * 60)
                return ret

        # fetch actor if necessary
        is_user = from_user.is_profile(orig_obj)
        if (actor and actor.keys() == set(['id'])
                and not is_user and obj.type not in ('delete', 'undo')):
            logger.debug('Fetching actor so we have name, profile photo, etc')
            if not from_user.obj and from_user.existing:
                # (if from_user is new, get_or_create just tried to load their
                # profile, so don't retry)
                from_user.reload_profile()

            if from_user.obj and from_user.obj.as1:
                obj.our_as1 = {
                    **obj.as1,
                    'actor': {
                        **from_user.obj.as1,
                        # override profile id with actor id
                        # https://github.com/snarfed/bridgy-fed/issues/1720
                        'id': actor['id'],
                    }
                }

        # fetch object if necessary
        inner_cls = None
        if (obj.type in ('post', 'update', 'share')
                and inner_obj_as1.keys() == set(['id'])):
            # internal objects' inner objects are on their own protocol, not ui
            inner_cls = (Protocol.for_id(inner_obj_id) if from_cls == UIProtocol
                         else from_cls)

        if inner_cls and inner_cls.owns_id(inner_obj_id) is not False:
            logger.debug('Fetching inner object')
            inner_obj = inner_cls.load(inner_obj_id, raise_=False,
                                       remote=(obj.type in ('post', 'update')))

            # only the object's owner can create or update it
            if inner_obj and inner_obj.as1 and obj.type in ('post', 'update'):
                inner_obj.check_owner(authed_as)

            if obj.type in ('post', 'update'):
                crud_obj = inner_obj
            if inner_obj and inner_obj.as1:
                obj.our_as1 = {
                    **obj.as1,
                    'object': {
                        **inner_obj_as1,
                        **inner_obj.as1,
                    }
                }

        # creates and updates need their inner object, whether we fetched it above
        # or already had it
        if obj.type in ('post', 'update') and not (crud_obj and crud_obj.as1):
            error(f"Need object {inner_obj_id} but couldn't fetch, giving up")

        if obj.type == 'follow':
            if proto := Protocol.for_bridgy_subdomain(inner_obj_id):
                # follow of one of our protocol bot users; enable that protocol.
                # fall through so that we send an accept.
                try:
                    from_user.enable_protocol(proto)
                except ErrorButDoNotRetryTask:
                    bot = proto.bot_user()
                    from_cls.respond_to_follow('reject', follower=from_user,
                                               followee=bot, follow=obj)
                    raise
                proto.bot_maybe_follow_back(from_user)
                from_cls.handle_follow(obj, from_user=from_user)
                return 'OK', 202

            from_cls.handle_follow(obj, from_user=from_user)

        # on update of the user's own actor/profile, set user.obj and store user back
        # to datastore so that we recalculate computed properties like status etc
        if is_user:
            if obj.type == 'update' and crud_obj:
                logger.info(f"update of the user's profile, re-storing user with obj_key {crud_obj.key.id()}")
                from_user.update_profile(crud_obj)

        # deliver to targets
        resp = from_cls.deliver(obj, from_user=from_user, crud_obj=crud_obj)

        # load reposted and quoted posts' authors' profiles so that feeds etc can
        # render them with models.hydrate. deliver loaded the posts themselves.
        #
        # TODO: unify with the "fetch actor if necessary"/"fetch object if necessary"
        # sections. part of https://github.com/snarfed/bridgy-fed/issues/2793
        orig_ids = ([inner_obj_id] if obj.type == 'share'
                    else as1.quoted_posts(obj.as1))
        for orig_id in orig_ids:
            if not ((orig := Object.get_by_id(orig_id)) and orig.as1
                    and (author_id := as1.get_owner(orig.as1))
                    and (author_proto := Protocol.for_id(author_id, remote=False))):
                continue

            if profile_id := ids.profile_id(id=author_id, proto=author_proto):
                logger.info(f'Loading original author {author_id} profile {profile_id}')
                author_proto.load(profile_id, raise_=False, refresh=False)
            else:
                # eg Nostr, where we only know profile ids via users.
                # get_or_create loads new users' profiles.
                logger.info(f'Creating original author {author_id} to load profile')
                author_proto.get_or_create(author_id)

        # on user deleting themselves, deactivate their followers/followings.
        # https://github.com/snarfed/bridgy-fed/issues/1304
        #
        # do this *after* delivering because delivery finds targets based on
        # stored Followers
        if is_user and obj.type == 'delete':
            for proto in list(from_user.enabled_protocols):
                from_user.disable_protocol(PROTOCOLS[proto])

            logger.info(f'Deactivating Followers from or to {from_user.key.id()}')
            followers = Follower.query(
                OR(Follower.to == from_user.key, Follower.from_ == from_user.key)
            ).fetch()
            for f in followers:
                f.status = 'inactive'
            ndb.put_multi(followers)

        memcache.memcache.set(memcache_key, 'done', expire=7 * 24 * 60 * 60)  # 1w
        return resp

    @classmethod
    def handle_follow(from_cls, obj, from_user):
        """Handles an incoming follow activity.

        Sends an ``Accept`` back, but doesn't send the ``Follow`` itself. That
        happens in :meth:`deliver`.

        Args:
          obj (models.Object): follow activity
        """
        logger.debug('Got follow. storing Follow(s), sending accept(s)')
        from_id = from_user.key.id()
        # for follows we generated ourselves, from_cls is UIProtocol, but here we
        # want the follower's own protocol
        from_proto = from_user.__class__

        # Prepare followee (to) users' data
        to_as1s = as1.get_objects(obj.as1)
        if not to_as1s:
            error(f'Follow activity requires object(s). Got: {obj.as1}')

        # Store Followers
        for to_as1 in to_as1s:
            to_id = to_as1.get('id')
            if not to_id:
                error(f'Follow activity requires object(s). Got: {obj.as1}')

            logger.info(f'Follow {from_id} => {to_id}')

            to_cls = Protocol.for_id(to_id)
            if not to_cls:
                error(f"Couldn't determine protocol for {to_id}")
            elif from_proto == to_cls:
                logger.info(f'Skipping same-protocol Follower {from_id} => {to_id}')
                continue

            to_key = to_cls.key_for(to_id)
            if not to_key:
                logger.info(f'Skipping invalid {to_cls.LABEL} user key: {to_id}')
                continue

            to_user = to_cls.get_or_create(id=to_key.id())
            if not to_user:
                error(f'{to_id} not found')

            follower_obj = Follower.get_or_create(to=to_user, from_=from_user,
                                                  follow=obj.key, status='active')
            if (from_proto.USES_OBJECT_FEED
                    and from_proto.LABEL not in to_user.has_object_feed_followers_on):
                to_user.update(lambda user: user.add('has_object_feed_followers_on',
                                                     from_proto.LABEL))

            obj.add('notify', to_key)
            if to_user.is_enabled(from_proto):
                from_cls.respond_to_follow('accept', follower=from_user,
                                           followee=to_user, follow=obj)

    @classmethod
    def respond_to_follow(_, verb, follower, followee, follow):
        """Sends an accept or reject activity for a follow.

        ...if the follower's protocol supports accepts/rejects. Otherwise, does
        nothing.

        Args:
          verb (str): ``accept`` or  ``reject``
          follower (models.User)
          followee (models.User)
          follow (models.Object)
        """
        assert verb in ('accept', 'reject')
        if verb not in follower.SUPPORTED_AS1_TYPES:
            return

        if not follower.obj or not (target := follower.target_for(follower.obj)):
            error(f"Couldn't find delivery target for follower {follower.key.id()}")

        # send. note that this is one response for the whole follow, even if it
        # has multiple followees!
        id = f'{followee.key.id()}/followers#{verb}-{follow.key.id()}'
        accept = {
            'id': id,
            'objectType': 'activity',
            'verb': verb,
            'actor': followee.key.id(),
            'object': follow.as1,
        }
        common.create_task(queue='send', id=id, our_as1=accept, url=target,
                           protocol=follower.LABEL, user=followee.key.urlsafe())

    @classmethod
    def bot_maybe_follow_back(bot_cls, user):
        """Follow a user from a protocol bot user, if their protocol needs that.

        ...so that the protocol starts sending us their activities, if it needs
        a follow for that (eg ActivityPub).

        Args:
          user (User)
        """
        if not user.BOTS_FOLLOW_BACK:
            return

        if not (bot := bot_cls.bot_user()):
            logger.info(f"Can't follow {user.key.id()}, {bot_cls.LABEL} has no bot user")
            return

        now = util.now().isoformat()
        logger.info(f'Following {user.key.id()} back from bot user {bot.key.id()}')

        if not user.obj:
            logger.info("  can't follow, user has no profile obj")
            return

        target = user.target_for(user.obj)
        follow_back_id = f'https://{bot.key.id()}/#follow-back-{user.key.id()}-{now}'
        follow_back_as1 = {
            'objectType': 'activity',
            'verb': 'follow',
            'id': follow_back_id,
            'actor': bot.key.id(),
            'object': user.key.id(),
        }
        common.create_task(queue='send', id=follow_back_id,
                           our_as1=follow_back_as1, url=target,
                           source_protocol='web', protocol=user.LABEL,
                           user=bot.key.urlsafe())

    @classmethod
    def handle_move(from_cls, obj, from_user):
        """Handles an incoming move (account migration) activity.

        Updates all of the account's :class:`Follower`s to point to the new id.

        Args:
          obj (models.Object): follow activity
          from_user (models.User): user (actor) this activity/object is from
        """
        if not (target_id := as1.get_id(obj.as1, 'target')):
            error(f'Move activity requires target. Got: {obj.as1}')

        logger.info(f'Got move activity from {from_user.key.id()} to {target_id}')

        # check that object is the actor (the account being moved)
        actor_id = as1.get_id(obj.as1, 'actor')
        object_id = as1.get_id(obj.as1, 'object')
        if actor_id != object_id:
            error(f"Move activity object {object_id} isn't actor {actor_id}")

        # get the target protocol and key
        to_cls = Protocol.for_id(target_id)
        if not to_cls:
            error(f"Couldn't determine protocol for target {target_id}")

        # check that the target has an alias back to the source, so we know it
        # consented to the move. refetch it so that we use its current aliases.
        # https://docs.joinmastodon.org/spec/activitypub/#Move
        target = to_cls.load(target_id, remote=True, raise_=False)
        if not target or not target.as1:
            error(f"Couldn't load Move target {target_id}")

        aliases = util.get_list(target.as1, 'alsoKnownAs')
        if not {actor_id, from_user.key.id(), from_user.profile_id()} & set(aliases):
            error(f"Move target {target_id} doesn't have {actor_id} in alsoKnownAs: {aliases}")

        # enabled_protocols are set below
        to_user = to_cls.get_or_create(target_id, manual_opt_out=False,
                                       allow_opt_out=True)
        if not to_user:
            error(f"Couldn't create {to_cls.LABEL} user {target_id}", status=299)

        if from_user.enabled_protocols:
            # from user has bridged copy accounts; transfer them to the new user
            copies = []
            for label in from_user.enabled_protocols:
                if copy_id := from_user.get_copy(PROTOCOLS[label]):
                    logger.info(f'Transferring {label} copy id {copy_id} to {target_id}')
                    copies.append(Target(uri=copy_id, protocol=label))

            def add_copies(user):
                for copy in copies:
                    user.add('copies', copy)
                    user.add('enabled_protocols', copy.protocol)

            def remove_copies(user):
                for copy in copies:
                    user.remove_copies_on(PROTOCOLS[copy.protocol])
                user.enabled_protocols = []

            to_user.update(add_copies)
            # after transferring copies so that get_or_create doesn't think
            # they're external copies and reject them
            to_user = to_cls.get_or_create(
                target_id, allow_opt_out=True,
                enabled_protocols=from_user.enabled_protocols)
            from_user.update(remove_copies)

        for proto in set(p for p in PROTOCOLS.values() if p):
            if to_user.is_enabled(proto) and not isinstance(to_user, proto):
                # follow the new account from the protocol bots that need to
                proto.bot_maybe_follow_back(to_user)

                # update its bridged handle, but only if it's still the default
                # handle we generated for the old account, ie not custom
                old_default = ids.translate_handle(
                    from_=from_user.__class__, to=proto, handle=from_user.handle)
                new_default = ids.translate_handle(
                    from_=to_user.__class__, to=proto, handle=to_user.handle)
                if (old_default and new_default
                        and to_user.handle_as(proto) == old_default):
                    try:
                        proto.set_username(to_user, new_default)
                    except NotImplementedError:
                        pass
                    except Exception as e:
                        util.interpret_http_exception(e)
                        logger.warning(f"Couldn't update {to_user.key.id()}'s bridged {proto.LABEL} handle to {new_default}", exc_info=True)

        # query for all active followers of the source account
        followers = Follower.query(
            Follower.to == from_user.key,
            Follower.status == 'active'
        ).fetch()

        # update each follower to point to the new account
        # but skip if it would create a same-protocol follower
        logger.info(f'Updating {len(followers)} followers from {actor_id} to {target_id}')
        updated_followers = []
        for follower in followers:
            # check if this would create a same-protocol follower
            if follower.from_.kind() != to_user.key.kind():
                follower.to = to_user.key
                updated_followers.append(follower)
            else:
                logger.info(f'Skipping same-protocol follower {follower.from_.id()} => {to_user.key.id()}')

        if updated_followers:
            ndb.put_multi(updated_followers)

    @classmethod
    def handle_bare_object(from_cls, obj, *, authed_as, from_user):
        """If obj is a bare object, wraps it in a create or update activity.

        Checks if we've seen it before.

        Args:
          obj (models.Object)
          authed_as (str): authenticated actor id who sent this activity
          from_user (models.User): user (actor) this activity/object is from

        Returns:
          models.Object: ``obj`` if it's an activity, otherwise a new object
        """
        is_actor = obj.type in as1.ACTOR_TYPES
        if not is_actor and obj.type not in ('note', 'article', 'comment', 'event'):
            return obj

        obj_actor = ids.normalize_user_id(id=as1.get_owner(obj.as1), proto=from_cls)
        now = util.now().isoformat()

        # this is a raw post; wrap it in a create or update activity
        if obj.changed or is_actor:
            if obj.changed:
                logger.info(f'Content has changed from last time at {obj.updated}! Redelivering to all inboxes')
            else:
                logger.info(f'Got actor profile object, wrapping in update')
            id = obj.key.id()
            if '#bridgy-fed-' not in id:
                id = f'{id}#bridgy-fed-update-{now}'
            update_as1 = {
                'objectType': 'activity',
                'verb': 'update',
                'id': id,
                'actor': obj_actor,
                'object': {
                    # Mastodon requires the updated field for Updates, so
                    # add a default value.
                    # https://docs.joinmastodon.org/spec/activitypub/#supported-activities-for-statuses
                    # https://socialhub.activitypub.rocks/t/what-could-be-the-reason-that-my-update-activity-does-not-work/2893/4
                    # https://github.com/mastodon/documentation/pull/1150
                    'updated': now,
                    **obj.as1,
                },
            }
            logger.debug(f'  AS1: {json_dumps(update_as1, indent=2)}')
            return Object(id=id, our_as1=update_as1,
                          source_protocol=obj.source_protocol)

        if obj.new or 'force' in request.values:
            create_id = f'{obj.key.id()}#bridgy-fed-create-{now}'
            create_as1 = {
                'objectType': 'activity',
                'verb': 'post',
                'id': create_id,
                'actor': obj_actor,
                'object': obj.as1,
                'published': now,
            }
            logger.info(f'Wrapping in post')
            logger.debug(f'  AS1: {json_dumps(create_as1, indent=2)}')
            return Object(id=create_id, our_as1=create_as1,
                          source_protocol=obj.source_protocol)

        error(f'{obj.key.id()} is unchanged, nothing to do', status=204)

    @classmethod
    def deliver(from_cls, obj, from_user, crud_obj=None, to_proto=None):
        """Delivers an activity to its external recipients.

        Args:
          obj (models.Object): activity to deliver
          from_user (models.User): user (actor) this activity is from
          crud_obj (models.Object): if this is a create, update, or delete/undo
            activity, the inner object that's being written, otherwise None.
            (This object's ``notify`` and ``feed`` properties may be updated.)
          to_proto (protocol.Protocol): optional; if provided, only deliver to
            targets on this protocol

        Returns:
          (str, int) tuple: Flask response
        """
        if to_proto:
            logger.info(f'Only delivering to {to_proto.LABEL}')

        # find delivery targets. maps Target to Object or None
        #
        # ...then write the relevant object, since targets() has a side effect of
        # setting the notify and feed properties (and dirty attribute)
        targets = from_cls.targets(obj, from_user=from_user, crud_obj=crud_obj,
                                   to_proto=to_proto)
        if to_proto:
            targets = {t: obj for t, obj in targets.items()
                       if t.protocol == to_proto.LABEL}
        if not targets:
            # don't raise via error() because we call deliver in code paths where
            # we want to continue after
            msg = r'No targets, nothing to do ¯\_(ツ)_/¯'
            logger.info(msg)
            return msg, 204

        # store object that targets() updated
        if crud_obj and crud_obj.dirty:
            def set_notify_and_feed(o):
                for key in crud_obj.notify:
                    o.add('notify', key)
                o.feed = crud_obj.feed

            crud_obj.update(set_notify_and_feed)
        elif obj.type in STORE_AS1_TYPES and obj.dirty:
            obj.put_keep_copies()

        obj_params = ({'obj_id': obj.key.id()} if obj.type in STORE_AS1_TYPES
                      else obj.to_request())

        # sort targets so order is deterministic for tests, debugging, etc
        sorted_targets = sorted(targets.items(), key=lambda t: t[0].uri)

        # enqueue send task for each targets
        logger.info(f'Delivering to {" ".join(t.uri for t, _ in sorted_targets)}')
        user = from_user.key.urlsafe()
        # maps protocol label to whether we've sent to one of its targets yet
        first_per_protocol = {}
        for i, (target, orig_obj) in enumerate(sorted_targets):
            orig_obj_id = orig_obj.key.id() if orig_obj else None
            first = target.protocol not in first_per_protocol
            first_per_protocol[target.protocol] = True
            common.create_task(queue='send', url=target.uri, protocol=target.protocol,
                               orig_obj_id=orig_obj_id, user=user, first=first,
                               **obj_params)

        return 'OK', 202

    @classmethod
    def targets(from_cls, obj, from_user, crud_obj=None, internal=False,
                to_proto=None):
        """Collects the targets to send a :class:`models.Object` to.

        Targets are both objects - original posts, events, etc - and actors.

        Args:
          obj (models.Object)
          from_user (User)
          crud_obj (models.Object): if this is a create, update, or delete/undo
            activity, the inner object that's being written, otherwise None.
            (This object's ``notify`` and ``feed`` properties may be updated.)
          internal (bool): whether this is a recursive internal call
          to_proto (protocol.Protocol subclass): optional; if provided, only consider
            targets on this protocol

        Returns:
          dict: maps :class:`models.Target` to original (in response to)
          :class:`models.Object`
        """
        from ui import UIProtocol

        logger.debug('Finding recipients and their targets')

        # we should only have crud_obj iff this is a create or update
        assert (crud_obj is not None) == (obj.type in ('post', 'update')), obj.type
        write_obj = crud_obj or obj
        write_obj.dirty = False

        inner_obj_as1 = as1.get_object(obj.as1)
        inner_obj_id = inner_obj_as1.get('id')
        target_uris = as1.targets(obj.as1)

        if obj.type == 'delete' and set(inner_obj_as1.keys()) == {'id'}:
            deleted = from_cls.load(inner_obj_id, remote=False)
            if deleted and deleted.as1:
                logger.info(f'Object is a delete; adding targets for deleted {inner_obj_id}')
                inner_obj_as1 = deleted.as1
                target_uris.extend(as1.targets(inner_obj_as1))

        orig_obj = None
        targets = {}  # maps Target (with *normalized* uri) to Object or None
        owner = as1.get_owner(obj.as1)
        # allow opted out users deleting their own actor/profile
        allow_opt_out = (obj.type == 'delete' and from_user.is_profile(obj))
        in_reply_tos = as1.get_ids(inner_obj_as1, 'inReplyTo')
        if len(in_reply_tos) > 1:
            logger.warning(f'Multiple inReplyTos! Only the first will be delivered to ActivityPub: {in_reply_tos}')
        quoted_posts = as1.quoted_posts(inner_obj_as1)
        mentioned_urls = as1.mentions(inner_obj_as1)
        is_reply = obj.type == 'comment' or in_reply_tos
        is_self_reply = False

        original_ids = []
        if is_reply:
            original_ids = in_reply_tos
        elif inner_obj_id:
            if inner_obj_id == from_user.key.id():
                inner_obj_id = from_user.profile_id()
            original_ids = [inner_obj_id]

        # maps id to Object
        # TODO: for follows, inner_obj_id is a user id, which wastes a fetch on
        # Nostr, which queries relays for a pubkey as an event id. original_objs is
        # only used for replies and update/delete/share/undo, so skip otherwise?
        original_objs = {}
        for id in original_ids:
            if proto := Protocol.for_id(id):
                original_objs[id] = proto.load(id, raise_=False)

        # for AP, add in-reply-tos' mentions
        # https://github.com/snarfed/bridgy-fed/issues/1608
        # https://github.com/snarfed/bridgy-fed/issues/1218
        orig_post_mentions = {}  # maps mentioned id to original post Object
        for id in in_reply_tos:
            if ((in_reply_to_obj := original_objs.get(id))
                    and in_reply_to_obj.as1
                    and (proto := in_reply_to_obj.owner_protocol())
                    and proto.SEND_REPLIES_TO_ORIG_POSTS_MENTIONS
                    and (mentions := as1.mentions(in_reply_to_obj.as1))):
                logger.info(f"Adding in-reply-to {id} 's mentions to targets: {mentions}")
                target_uris.extend(mentions)
                for mention in mentions:
                    orig_post_mentions[mention] = in_reply_to_obj

        target_uris = sorted(set(target_uris))
        logger.info(f'Raw targets: {target_uris}')

        # which protocols should we allow delivering to?
        to_protocols = []  # elements are Protocol subclasses
        for label in (list(from_user.DEFAULT_ENABLED_PROTOCOLS)
                      + from_user.enabled_protocols):
            if not (proto := PROTOCOLS.get(label)):
                report_error(f'unknown enabled protocol {label} for {from_user.key.id()}')
                continue
            elif to_proto and proto != to_proto:
                continue

            if obj.type == 'post' and crud_obj.key and crud_obj.get_copy(proto):
                logger.info(f'Already created {crud_obj.key.id()} on {label}, cowardly refusing to create there again')
                continue

            if proto.HAS_COPIES and (obj.type in ('update', 'delete', 'share', 'undo')
                                     or is_reply):
                origs_could_bridge = None

                for id in original_ids:
                    if not (orig := original_objs.get(id)):
                        continue
                    elif orig.get_copy(proto):
                        logger.info(f'Allowing {label}, original {id} was bridged there')
                        break
                    elif from_user.is_profile(orig):
                        logger.info(f"Allowing {label}, this is the user's profile")
                        break

                    external_id = orig.get_external_id(proto)
                    orig_author = None
                    if ((external_id or origs_could_bridge is not False)
                            and (orig_author_id := as1.get_owner(orig.as1))
                            and (orig_proto := orig.owner_protocol())):
                        orig_author = orig_proto.get_by_id(orig_author_id)

                    if external_id and not (orig_author
                                            and orig_author.is_enabled(proto)):
                        logger.info(f'Allowing {label}, original {id} is already there as external id {external_id}')
                        break

                    if origs_could_bridge is not False and orig_author:
                        origs_could_bridge = orig_author.is_enabled(proto)

                else:
                    msg = f"original object(s) {original_ids} weren't bridged to {label}"
                    last_retry = False
                    if retries := request.headers.get(TASK_RETRIES_HEADER):
                        if (last_retry := int(retries) >= TASK_RETRIES_RECEIVE):
                            logger.info(f'last retry! skipping {proto.LABEL} and continuing')

                    cutoff = util.as_utc(util.now() - ORIGINAL_BRIDGING_MAX_AGE)
                    is_recent = any(orig and orig.created and orig.created > cutoff
                                    for orig in original_objs.values())
                    if (proto.LABEL not in from_user.DEFAULT_ENABLED_PROTOCOLS
                            and origs_could_bridge and is_recent and not last_retry):
                        # retry later; original obj may still be bridging
                        error(msg, status=304)

                    logger.info(msg)
                    continue

            util.add(to_protocols, proto)

        logger.info(f'allowed protocols {[p.LABEL for p in to_protocols]}')

        # process direct targets
        for target_id in target_uris:
            target_proto = Protocol.for_id(target_id)
            if not target_proto:
                logger.info(f"Can't determine protocol for {target_id}")
                continue
            elif target_proto.is_blocklisted(target_id):
                logger.debug(f'{target_id} is blocklisted')
                continue

            target_is_actor = (target_id in mentioned_urls
                               or obj.type in as1.VERBS_WITH_ACTOR_OBJECT)

            target_obj_id = (ids.profile_id(id=target_id, proto=target_proto)
                             if target_is_actor
                             # not ideal. this can sometimes be a non-user, eg
                             # blocking a blocklist. ok right now since profile_id()
                             # returns its input id unchanged if it doesn't look like
                             # a user id, but that's brittle.
                             else target_id)
            if not target_obj_id:
                logger.info(f"Couldn't determine profile id for {target_id}")
                continue

            # don't refresh the existing id since some profile ids aren't stable, eg
            # Nostr kind 0 events are replaceable, so relays drop old ones
            orig_obj = target_proto.load(target_obj_id, raise_=False, refresh=False)

            if not orig_obj or not orig_obj.as1:
                logger.info(f"Couldn't load {target_obj_id}")
                continue

            if target_proto == UIProtocol:
                if orig_proto := orig_obj.owner_protocol():
                    # objects we created in our own UI are owned by a user on another
                    # protocol https://github.com/snarfed/bridgy-fed/issues/2481
                    target_proto = orig_proto

            target_author_key = (target_proto(id=target_id).key if target_is_actor
                                 else target_proto.actor_key(orig_obj))
            if (target_author_key
                    and target_author_key != from_user.key
                    and obj.type not in DONT_NOTIFY_TYPES):
                if write_obj.add('notify', target_author_key):
                    write_obj.dirty = True

            if not from_user.is_enabled(target_proto):
                # if author isn't bridged and target user is, DM a prompt and
                # add a notif for the target user
                if (target_id in (in_reply_tos + quoted_posts + mentioned_urls)
                        and target_author_key):
                    if target_author := target_author_key.get():
                        if target_author.is_enabled(from_cls):
                            notifications.add_notification(target_author, write_obj)
                            verb, noun = (
                                ('replied to', 'replies') if target_id in in_reply_tos
                                else ('quoted', 'quotes') if target_id in quoted_posts
                                else ('mentioned', 'mentions'))
                            dms.maybe_send(from_=target_proto, to_user=from_user,
                                           type='replied_to_bridged_user', text=f"""\
Hi! You <a href="{inner_obj_as1.get('url') or inner_obj_id}">recently {verb}</a> {target_author.html_link()}, who's bridged here from {target_proto.PHRASE}. To make sure they see your {noun}, you can bridge your account into {target_proto.PHRASE} by following this account. <a href="https://fed.brid.gy/docs">See the docs</a> for more information.""")

                continue

            # deliver self-replies to followers
            # https://github.com/snarfed/bridgy-fed/issues/639
            if target_id in in_reply_tos and owner == as1.get_owner(orig_obj.as1):
                is_self_reply = True
                logger.info(f'self reply!')

            # also add copies' targets
            for copy in orig_obj.copies:
                proto = PROTOCOLS[copy.protocol]
                if proto in to_protocols:
                    # copies generally won't have their own Objects
                    if target := proto.target_for(Object(id=copy.uri)):
                        target = util.normalize_url(target, trailing_slash=False)
                        logger.debug(f'Adding target {target} for copy {copy.uri} of original {target_id}')
                        targets[Target(protocol=copy.protocol, uri=target)] = orig_obj

            # and external targets, eg proxy links, if we're not bridging their author
            for proto in to_protocols:
                if not (external_id := orig_obj.get_external_id(proto)):
                    continue
                target_author = target_author_key.get() if target_author_key else None
                if target_author and target_author.is_enabled(proto):
                    continue

                external_obj = proto.load(external_id, raise_=False)
                if external_obj and (target := proto.target_for(external_obj)):
                    target = util.normalize_url(target, trailing_slash=False)
                    logger.info(f'Adding target {target} for external id {external_id} of original {target_id}')
                    targets[Target(protocol=proto.LABEL, uri=target)] = orig_obj

            if target_proto == from_cls:
                logger.debug(f'Skipping same-protocol target {target_id}')
                continue

            target = target_proto.target_for(orig_obj)
            if not target:
                # TODO: surface errors like this somehow?
                logger.error(f"Can't find delivery target for {target_id}")
                continue

            target = util.normalize_url(target, trailing_slash=False)
            logger.debug(f'Target for {target_id} is {target} {target_author_key}')

            # only use orig_obj for inReplyTos, like/repost objects, reply's original
            # post's mentions, etc
            # https://github.com/snarfed/bridgy-fed/issues/1237
            target_obj = None
            if target_id in in_reply_tos + as1.get_ids(obj.as1, 'object'):
                target_obj = orig_obj
            elif target_id in orig_post_mentions:
                target_obj = orig_post_mentions[target_id]
            targets[Target(protocol=target_proto.LABEL, uri=target)] = target_obj

        # done processing direct targets

        if obj.type == 'undo':
            logger.info('Object is an undo; adding targets for inner object')
            if set(inner_obj_as1.keys()) == {'id'}:
                inner_obj = from_cls.load(inner_obj_id, raise_=False)
            else:
                inner_obj = Object(id=inner_obj_id, our_as1=inner_obj_as1)
            if inner_obj:
                for target, target_obj in from_cls.targets(
                        inner_obj, from_user=from_user, internal=True,
                        to_proto=to_proto).items():
                    targets[target] = target_obj
                    util.add(to_protocols, PROTOCOLS[target.protocol])

        if not to_protocols:
            return {}

        logger.info(f'Direct targets: {[t.uri for t in targets.keys()]}')

        # deliver to followers, if appropriate
        user_key = from_user.actor_key(obj, allow_opt_out=allow_opt_out)
        if not user_key:
            logger.info("Can't tell who this is from! Skipping followers.")
            return targets

        # we deliver to HAS_COPIES protocols separately, below. we assume they have
        # follower-independent targets.
        to_followers_protos = [
            p for p in to_protocols
            if not (p.HAS_COPIES and p.DEFAULT_TARGET)
            and not (p.USES_OBJECT_FEED and p.LABEL not in from_user.has_object_feed_followers_on)]
        num_followers = 0
        is_undo_block = obj.type == 'undo' and inner_obj_as1.get('verb') == 'block'
        if (obj.type in ('post', 'update', 'delete', 'move', 'share', 'undo')
                and (not is_reply or is_self_reply) and not is_undo_block
                and to_followers_protos):
            logger.info(f'Delivering to followers of {user_key.id()} on {[p.LABEL for p in to_followers_protos]}')

            target_obj = (original_objs.get(inner_obj_id)
                          if obj.type == 'share' else None)
            add_to_feed = (not internal and obj.type in ('post', 'update', 'share')
                           and write_obj.type not in as1.ACTOR_TYPES)
            feed = []

            # query each protocol individually
            for proto in to_followers_protos:
                kind = proto._get_kind()
                query = Follower.query(
                    Follower.to == user_key,
                    Follower.status == 'active',
                    Follower.from_ >= ndb.Key(kind, '\x00'),
                    Follower.from_ < ndb.Key(kind + '\x00', '\x00'))

                # load and collect targets in chunks so that we never hold all of
                # the followers' users and profile objects in memory at once.
                # accounts with tens of thousands of followers otherwise use >1GB
                # and can OOM.
                # https://github.com/snarfed/bridgy-fed/issues/2154
                #
                # TODO: switch to itertools.batched once Cloud Profiler supports
                # Python 3.12 and we don't have to maintain 3.11 compatibility
                followers_iter = iter(query)
                while followers := list(itertools.islice(followers_iter, TARGETS_CHUNK_SIZE)):
                    # skip protocol bot users
                    keys = [f.from_ for f in followers
                            if not Protocol.for_bridgy_subdomain(f.from_.id())]
                    num_followers += len(keys)

                    users = [u for u in ndb.get_multi(keys) if u]
                    User.load_multi(users)
                    logger.info(f'  loaded {num_followers} followers, {len(targets)} targets so far')

                    # add to followers' feeds, if any
                    if add_to_feed:
                        feed.extend(u.key for u in users
                                    if u.USES_OBJECT_FEED
                                    or u.key.id() in common.BETA_USER_IDS)

                    for user in users:
                        if user.is_blocking(from_user):
                            logger.info(f'  {user.key.id()} blocks {from_user.key.id()}')
                            continue

                        # TODO: should we pass remote=False through here to Protocol.load?
                        target = user.target_for(user.obj, shared=True) if user.obj else None
                        if not target:
                            continue

                        target = util.normalize_url(target, trailing_slash=False)
                        targets[Target(protocol=user.LABEL, uri=target)] = target_obj

            if (num_followers == 0
                and (util.domain_or_parent_in(from_user.key.id(), LIMITED_DOMAINS)
                     or util.domain_or_parent_in(obj.key.id(), LIMITED_DOMAINS))):
                logger.info(f'skipping, {from_user.key.id()} is on a limited domain and has no followers')
                return {}

            if add_to_feed:
                write_obj.feed = feed
                if feed:
                    write_obj.dirty = True

            logger.info(f'  collected {len(targets)} targets')

        # deliver to enabled HAS_COPIES protocols proactively
        if obj.type in ('post', 'update', 'delete', 'share'):
            for proto in to_protocols:
                if proto.HAS_COPIES and proto.DEFAULT_TARGET:
                    logger.info(f'user has {proto.LABEL} enabled, adding {proto.DEFAULT_TARGET}')
                    targets.setdefault(
                        Target(protocol=proto.LABEL, uri=proto.DEFAULT_TARGET), None)

        # maps string target URL to (Target, Object) tuple
        candidates = {t.uri: (t, obj) for t, obj in targets.items()}
        # maps Target to Object or None
        targets = {}
        source_domains = [
            domain_from_link(url) for url in
            (obj.as1.get('id'), obj.as1.get('url'), as1.get_owner(obj.as1))
            if is_web(url)
        ]
        for url in sorted(util.dedupe_urls(
                candidates.keys(),
                # preserve our PDS URL without trailing slash in path
                # https://atproto.com/specs/did#did-documents
                trailing_slash=False)):
            if is_web(url) and domain_from_link(url) in source_domains:
                logger.info(f'Skipping same-domain target {url}')
                continue
            elif from_user.is_blocking(url):
                logger.debug(f'{from_user.key.id()} blocks {url}')
                continue

            target, obj = candidates[url]
            targets[target] = obj

        return targets

    @classmethod
    def load(cls, id, remote=None, local=True, raise_=True, raw=False, csv=False,
             refresh=True, **kwargs):
        """Loads and returns an Object from datastore or HTTP fetch.

        Sets the :attr:`new` and :attr:`changed` attributes if we know either
        one for the loaded object, ie local is True and remote is True or None.

        Args:
          id (str)
          remote (bool): whether to fetch the object over the network. If True,
            fetches even if we already have the object stored, and updates our
            stored copy. If False and we don't have the object stored, returns
            None. Default (None) means to fetch over the network only if we
            don't already have it stored, or our stored copy is older than
            ``OBJECT_REFRESH_AGE`` and ``refresh`` is True.
          local (bool): whether to load from the datastore before
            fetching over the network. If False, still stores back to the
            datastore after a successful remote fetch.
          raise_ (bool): if False, catches any :class:`request.RequestException`
            or :class:`HTTPException` raised by :meth:`fetch()` and returns
            ``None`` instead
          raw (bool): whether to load this as a "raw" id, as is, without
            normalizing to an on-protocol object id. Exact meaning varies by subclass.
          csv (bool): whether to specifically load a CSV object
            TODO: merge this into raw, using returned Content-Type?
          refresh (bool): if ``remote`` is None, whether to refetch our stored
            copy if it's older than ``OBJECT_REFRESH_AGE``. Ignored otherwise.
          kwargs: passed through to :meth:`fetch()`

        Returns:
          models.Object: loaded object, or None if it isn't fetchable, eg a
          non-URL string for Web, or ``remote`` is False and it isn't in the
          datastore

        Raises:
          requests.HTTPError: anything that :meth:`fetch` raises, if ``raise_``
            is True
        """
        assert id
        assert local or remote is not False
        # logger.debug(f'Loading Object {id} local={local} remote={remote}')

        if not raw:
            id = ids.normalize_object_id(id=id, proto=cls)

        obj = orig_as1 = orig_our_as1 = None
        if local:
            if obj := Object.get_by_id(id):
                if csv and not obj.is_csv:
                    return None
                elif obj.as1 or obj.csv or obj.raw or obj.deleted:
                    # logger.debug(f'  {id} got from datastore')
                    obj.new = False

        if remote is False:
            return obj
        elif remote is None and obj:
            if (refresh
                    and obj.updated < util.as_utc(util.now() - OBJECT_REFRESH_AGE)):
                # logger.debug(f'  last updated {obj.updated}, refreshing')
                pass
            else:
                return obj

        if obj:
            orig_as1 = obj.as1
            orig_our_as1 = obj.our_as1
            obj.our_as1 = None
            obj.new = False
        else:
            if cls == Protocol:
                return None
            obj = Object(id=id)
            if local:
                # logger.debug(f'  {id} not in datastore')
                obj.new = True
                obj.changed = False

        try:
            fetched = cls.fetch(obj, csv=csv, **kwargs)
        except (RequestException, HTTPException, InvalidStatus) as e:
            obj.our_as1 = orig_our_as1
            if raise_:
                raise
            util.interpret_http_exception(e)
            return None

        if not fetched:
            obj.our_as1 = orig_our_as1
            return None
        elif csv and not obj.is_csv:
            return None

        if cls.CHECK_FETCHED_IDS:
            # the fetched data has to be the object we asked for, or at least on the
            # same domain. otherwise one server could serve objects with another
            # server's ids.
            key_id = obj.key.id()
            native_id = cls.native_id(obj)
            if native_id and native_id != key_id:
                if not (is_web(native_id) and is_web(key_id)
                        and domain_from_link(native_id) == domain_from_link(key_id)):
                    logger.warning(f"Rejecting {key_id} : its fetched data's id is {native_id}")
                    obj.our_as1 = orig_our_as1
                    return None

        # https://stackoverflow.com/a/3042250/186123
        size = len(_entity_to_protobuf(obj)._pb.SerializeToString())
        if size > MAX_ENTITY_SIZE:
            logger.warning(f'Object is too big! {size} bytes is over {MAX_ENTITY_SIZE}')
            return None

        obj.resolve_ids()
        obj.normalize_ids()

        if obj.new is False:
            obj.changed = obj.activity_changed(orig_as1)

        if obj.source_protocol not in (cls.LABEL, cls.ABBREV):
            if obj.source_protocol:
                logger.warning(f'Object {obj.key.id()} changed protocol from {obj.source_protocol} to {cls.LABEL} ?!')
            obj.source_protocol = cls.LABEL

        # Object.check_owner can't authorize changes to objects without owners
        if (obj_as1 := obj.as1) and not as1.get_owner(obj_as1):
            logger.info(f'Not storing {obj.key.id()} , {obj.type} has no owner')
            return obj

        # only write the properties that fetches populate
        obj.update(**{prop: getattr(obj, prop) for prop in (
            'as2', 'bsky', 'csv', 'farcaster', 'is_csv', 'mf2', 'nostr', 'our_as1',
            'raw', 'source_protocol')})
        return obj

    @classmethod
    def check_supported(cls, obj, direction):
        """If this protocol doesn't support this activity, raises HTTP 204.

        Also reports an error.

        (This logic is duplicated in some protocols, eg ActivityPub, so that
        they can short circuit out early. It generally uses their native formats
        instead of AS1, before an :class:`models.Object` is created.)

        Args:
          obj (Object)
          direction (str): ``'receive'`` or  ``'send'``

        Raises:
          werkzeug.HTTPException: if this protocol doesn't support this object
        """
        assert direction in ('receive', 'send')
        if not obj.type:
            return

        inner = as1.get_object(obj.as1)
        inner_type = as1.object_type(inner) or ''
        if (obj.type not in cls.SUPPORTED_AS1_TYPES
            or (obj.type in as1.CRUD_VERBS
                and inner_type
                and inner_type not in cls.SUPPORTED_AS1_TYPES)):
            error(f"Bridgy Fed for {cls.LABEL} doesn't support {obj.type} {inner_type} yet", status=204)

        # don't allow posts with blank content and no image/video/audio/link
        crud_obj = (as1.get_object(obj.as1) if obj.type in ('post', 'update')
                    else obj.as1)
        links = [att for att in as1.get_objects(crud_obj, 'attachments')
                 if att.get('objectType') == 'link']
        if (crud_obj.get('objectType') in as1.POST_TYPES
                and not util.get_url(crud_obj, key='image')
                and not util.get_urls(crud_obj, 'attachments', inner_key='stream')
                # link attachments get moved into content, eg in
                # activitypub.postprocess_as2
                # https://github.com/snarfed/bridgy-fed/issues/2658
                and not any(util.get_url(l) for l in links)
                # eg site.standard.documents without textContent
                and not (crud_obj.get('objectType') == 'article'
                         and crud_obj.get('displayName', '').strip())
                and not source.html_to_text(crud_obj.get('content')).strip()):
            error('Blank content and no image or video or audio or link', status=204)

        # receiving DMs is only allowed to protocol bot accounts
        if direction == 'receive':
            if recip := as1.recipient_if_dm(obj.as1):
                owner = as1.get_owner(obj.as1)
                if (not cls.SUPPORTS_DMS or (recip not in common.bot_user_ids()
                                             and owner not in common.bot_user_ids())):
                    # reply and say DMs aren't supported
                    from_proto = obj.owner_protocol()
                    to_proto = Protocol.for_id(recip)
                    if owner and from_proto and to_proto:
                        if ((from_user := from_proto.get_or_create(id=owner))
                                and (to_user := to_proto.get_or_create(id=recip))):
                            in_reply_to = (inner.get('id') if obj.type == 'post'
                                           else obj.as1.get('id'))
                            text = f"Hi! Sorry, this account is bridged from {to_user.PHRASE}, so it doesn't support DMs. Try getting in touch another way!"
                            type = f'dms_not_supported-{to_user.key.id()}'
                            dms.maybe_send(from_=to_user, to_user=from_user,
                                           text=text, type=type,
                                           in_reply_to=in_reply_to)

                    error("Bridgy Fed doesn't support DMs", status=204)

            # check that this activity is public. only do this for some activities,
            # not eg likes or follows, since Mastodon doesn't currently mark those
            # as explicitly public, or actors, since Bluesky's "only show to logged
            # in users" converts as non-public, but we still want those profile
            # updates for opted in users.
            elif (obj.type in set(('post', 'update')) | as1.POST_TYPES
                  and crud_obj.get('objectType') not in as1.ACTOR_TYPES
                  and not util.domain_or_parent_in(crud_obj.get('id'), NON_PUBLIC_DOMAINS)
                  and not as1.is_public(obj.as1, unlisted=False)):
                error('Bridgy Fed only supports public activities', status=204)

    @classmethod
    def block(cls, from_user, arg):
        """Blocks a user or list.

        Args:
          from_user (models.User): user doing the blocking
          arg (str): handle or id of user/list to block

        Returns:
          models.User or models.Object: user or list that was blocked

        Raises:
          ValueError: if arg doesn't look like a user or list on this protocol
        """
        logger.info(f'user {from_user.key.id()} trying to block {arg}')

        def fail(msg):
            logger.warning(msg)
            raise ValueError(msg)

        blockee = None
        try:
            # first, try interpreting as a user handle or id
            blockee = load_user(arg, proto=cls, create=True, allow_opt_out=True,
                                resolve=True)
        except (AssertionError, AttributeError, BadRequest, RuntimeError, ValueError) as err:
            logger.info(err)

        if type(from_user) == type(blockee):
            fail(f'{blockee.html_link()} is on {from_user.PHRASE}! Try blocking them there.')

        # allow_opt_out above means load_user doesn't map bridged accounts to originals
        if blockee and blockee.key.id() == from_user.get_copy(type(blockee)):
            fail("You can't block yourself!")

        # may not be a user, see if it's a list
        if not blockee:
            if not cls or cls == Protocol:
                cls = Protocol.for_id(arg)

            if cls and (blockee := cls.load(arg)) and blockee.type == 'collection':
                if blockee.source_protocol == from_user.LABEL:
                    fail(f'{blockee.html_link()} is on {from_user.PHRASE}! Try blocking it there.')
            else:
                if blocklist := from_user.add_domain_blocklist(arg):
                    return blocklist
                fail(f"{arg} doesn't look like a user or list{' on ' + cls.PHRASE if cls else ''}, or we couldn't fetch it")

        logger.info(f'  blocking {blockee.key.id()}')
        id = f'{from_user.profile_id()}#bridgy-fed-block-{util.now().isoformat()}'
        obj = Object(id=id, source_protocol=from_user.LABEL, our_as1={
            'objectType': 'activity',
            'verb': 'block',
            'id': id,
            'actor': from_user.key.id(),
            'object': blockee.key.id(),
        })
        obj.put()
        from_user.deliver(obj, from_user=from_user)

        return blockee

    @classmethod
    def unblock(cls, from_user, arg):
        """Unblocks a user or list.

        Args:
          from_user (models.User): user doing the unblocking
          arg (str): handle or id of user/list to unblock

        Returns:
          models.User or models.Object: user or list that was unblocked

        Raises:
          ValueError: if arg doesn't look like a user or list on this protocol
        """
        logger.info(f'user {from_user.key.id()} trying to unblock {arg}')
        def fail(msg):
            logger.warning(msg)
            raise ValueError(msg)

        blockee = None
        try:
            # first, try interpreting as a user handle or id
            blockee = load_user(arg, cls, create=True, allow_opt_out=True,
                                resolve=True)
        except (AssertionError, AttributeError, BadRequest, RuntimeError, ValueError) as err:
            logger.info(err)

        if type(from_user) == type(blockee):
            fail(f'{blockee.html_link()} is on {from_user.PHRASE}! Try unblocking them there.')

        # may not be a user, see if it's a list
        if not blockee:
            if not cls or cls == Protocol:
                cls = Protocol.for_id(arg)

            if cls and (blockee := cls.load(arg)) and blockee.type == 'collection':
                if blockee.source_protocol == from_user.LABEL:
                    fail(f'{blockee.html_link()} is on {from_user.PHRASE}! Try blocking it there.')
            else:
                if blocklist := from_user.remove_domain_blocklist(arg):
                    return blocklist
                fail(f"{arg} doesn't look like a user or list{' on ' + cls.PHRASE if cls else ''}, or we couldn't fetch it")

        logger.info(f'  unblocking {blockee.key.id()}')
        id = f'{from_user.profile_id()}#bridgy-fed-unblock-{util.now().isoformat()}'
        obj = Object(id=id, source_protocol=from_user.LABEL, our_as1={
            'objectType': 'activity',
            'verb': 'undo',
            'id': id,
            'actor': from_user.key.id(),
            'object': {
                'objectType': 'activity',
                'verb': 'block',
                'actor': from_user.key.id(),
                'object': blockee.key.id(),
            },
        })
        obj.put()
        from_user.deliver(obj, from_user=from_user)

        return blockee


@cloud_tasks_only(log=None)
def receive_task():
    """Task handler for a newly received :class:`models.Object`.

    Calls :meth:`Protocol.receive` with the form parameters.

    Parameters:
      authed_as (str): passed to :meth:`Protocol.receive`
      obj_id (str): key id of :class:`models.Object` to handle
      received_at (str, ISO 8601 timestamp): when we first saw (received)
        this activity
      new (str, ``True`` or ``False``): optional, populated into
        :attr:`models.Object.new`. Defaults to ``True``.
      changed (str, ``True`` or ``False``): optional, populated into
        :attr:`models.Object.changed`. Defaults to ``None``.
      *: If ``obj_id`` is unset, all other parameters are properties for a new
        :class:`models.Object` to handle
    """
    form = request.form.to_dict()

    authed_as = form.pop('authed_as', None)
    internal = authed_as == PRIMARY_DOMAIN or authed_as in PROTOCOL_DOMAINS

    obj = Object.from_request()
    assert obj
    assert obj.source_protocol

    # DMs may contain secrets, eg migrate-to password, so don't log them
    if as1.is_dm(obj.as1):
        logger.info(f'Params: <redacted DM> {obj.key.id()} authed_as={authed_as}')
    else:
        common.log_request()

    obj.new = True
    if 'new' in request.values:
        obj.new = bool_param('new')
    if 'changed' in request.values:
        obj.changed = bool_param('changed')

    if received_at := form.pop('received_at', None):
        received_at = datetime.fromisoformat(received_at)

    try:
        return PROTOCOLS[obj.source_protocol].receive(
            obj=obj, authed_as=authed_as, internal=internal, received_at=received_at)
    except RequestException as e:
        util.interpret_http_exception(e)
        error(e, status=304)
    except (RuntimeError, ValueError) as e:
        logger.warning(e, exc_info=True)
        error(e, status=304)


@cloud_tasks_only(log=None)
def send_task():
    """Task handler for sending an activity to a single specific destination.

    Calls :meth:`Protocol.send` with the form parameters.

    Parameters:
      protocol (str): :class:`Protocol` to send to
      url (str): destination URL to send to
      obj_id (str): key id of :class:`models.Object` to send
      orig_obj_id (str): optional, :class:`models.Object` key id of the
        "original object" that this object refers to, eg replies to or reposts
        or likes. Usually identifies the specific delivery target of this send task.
        Lots of background on whether/why this is necessary (it is):
        https://github.com/snarfed/bridgy-fed/issues/1257
      user (url-safe google.cloud.ndb.key.Key): :class:`models.User` (actor)
        this activity is from
      *: If ``obj_id`` is unset, all other parameters are properties for a new
        :class:`models.Object` to handle
      first: ``true`` if this is the first task of this group (eg sends for
        a given receive) for this protocol, ``false`` otherwise
    """
    if request.values.get('first', '').lower() == 'true':
        common.log_request()

    # prepare
    form = request.form.to_dict()
    url = form.get('url')
    protocol = form.get('protocol')
    if not url or not protocol:
        logger.warning(f'Missing protocol or url; got {protocol} {url}')
        return '', 204

    target = Target(uri=url, protocol=protocol)
    obj = Object.from_request()
    assert obj and obj.key and obj.key.id()

    PROTOCOLS[protocol].check_supported(obj, 'send')

    user = None
    if user_key := form.get('user'):
        key = ndb.Key(urlsafe=user_key)
        # use get_by_id so that we follow use_instead
        user = PROTOCOLS_BY_KIND[key.kind()].get_by_id(key.id(), allow_opt_out=True)
        if (user and user.status
                # allow opted out users deleting their own actor/profile
                and not (obj.type == 'delete' and user.is_profile(obj))):
            logger.info(f'{user.key} is {user.status}')
            user = None

    # send
    delay = ''
    if request.headers.get('X-AppEngine-TaskRetryCount') == '0' and obj.created:
        delay_s = int((util.now().replace(tzinfo=None) - obj.created).total_seconds())
        delay = f'({delay_s} s behind)'
    logger.info(f'Sending {obj.source_protocol} {obj.type} {obj.key.id()} to {protocol} {url} {delay}')
    logger.debug(f'  AS1: {json_dumps(obj.as1, indent=2)}')
    sent = None
    try:
        sent = PROTOCOLS[protocol].send(obj, url, from_user=user,
                                        orig_obj_id=form.get('orig_obj_id'))
    except (MemcacheServerError, MemcacheUnexpectedCloseError,
            MemcacheUnknownError) as e:
        # our memorystore instance is probably undergoing maintenance. re-enqueue
        # task with a delay.
        # https://docs.cloud.google.com/memorystore/docs/memcached/about-maintenance
        report_error(f'memcache error on send task, re-enqueuing in {MEMCACHE_DOWN_TASK_DELAY}: {e}')
        common.create_task(queue='send', delay=MEMCACHE_DOWN_TASK_DELAY, **form)
        sent = False
    except BaseException as e:
        code, body = util.interpret_http_exception(e)
        if not code and not body:
            raise

    if sent is False:
        logger.info(f'Failed sending!')

    return '', 200 if sent else 204 if sent is False else 304


@cloud_tasks_only(log=None)
def user_enabled_task():
    r"""Task handler for when a user enables a protocol.

    DMs any dormant :class:`models.Follower`\s pointing at the user to let them
    know the user is now bridged, so they can follow them for real, and flips
    those ``Follower``\s from ``dormant`` to ``inactive``.

    Parameters:
      user (url-safe google.cloud.ndb.key.Key): the :class:`models.User` who
        enabled bridging
      protocol (str): ``LABEL`` of the protocol they enabled
    """
    common.log_request()

    proto = PROTOCOLS[request.form['protocol']]
    user = ndb.Key(urlsafe=request.form['user']).get()
    assert user
    logger.info(f'{user.key.id()} is {user.status or "ok"}')
    if user.status:
        raise ErrorButDoNotRetryTask()

    followers = Follower.query(Follower.to == user.key,
                               Follower.status == 'dormant').fetch()
    from_users = ndb.get_multi(
        f.from_ for f in followers if f.from_.kind() == proto._get_kind())

    for follower, from_user in zip(followers, from_users):
        if from_user and not from_user.status:
            logger.info(f'Updating and DMing Follower from {from_user.key.id()}')
            follower.status = 'inactive'
            follower.put()

            relationship = {
                'bounce': ', who you originally followed before you Bounced,',
                'requested': ', who you asked to bridge,',
            }.get(follower.reason, '')
            dms.maybe_send(from_=user.__class__, to_user=from_user, text=f'<p>Hi! {user.html_link(proto=proto, proto_fallback=True)}{relationship} has bridged their account into {proto.PHRASE}. You can follow them now if you want.')

    return '', 200


@cloud_tasks_only(log=None)
def migrate_out_task():
    """Task handler for finishing a migration out.

    Currently, for migrating out to ATProto, uploads the user's blobs to the new PDS.
    Otherwise, does nothing.

    Parameters:
      user (str, url-safe ndb.Key of a User): the bridged :class:`models.User`
        migrating out
      protocol (str): destination protocol
      auth (optional url-safe ndb.Key of an oauth-dropins auth entity): the user's
        new account. For ATProto, an :class:`oauth_dropins.bluesky.BlueskyAuth`.
    """
    from atproto import ATProto

    common.log_request()

    user = ndb.Key(urlsafe=request.form['user']).get()
    if not user:
        raise ErrorButDoNotRetryTask()

    if request.form['protocol'] == ATProto.LABEL:
        auth = ndb.Key(urlsafe=request.form['auth']).get()
        assert auth
        ATProto.migrate_out_blobs(user, auth)

    return '', 200
