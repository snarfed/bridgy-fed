"""Datastore model classes."""
import copy
from datetime import timedelta, timezone
from functools import cached_property
import itertools
import json
import logging
import marshal
import re
from threading import Lock
from urllib.parse import quote, urlparse
import csv
import html
import io

from arroba.util import parse_at_uri
import cachetools
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from flask import request
from google.cloud import ndb
from google.cloud.ndb.key import _MAX_KEYPART_BYTES
from google.protobuf import text_format
from granary import as1, as2, atom, bluesky, microformats2
from granary.bluesky import BSKY_APP_URL_RE
import granary.farcaster
from granary.generated.farcaster.message_pb2 import (
    Message,
    MESSAGE_TYPE_USER_DATA_ADD,
)
from granary.generated.farcaster.request_response_pb2 import MessagesResponse
import granary.nostr
from granary.source import html_to_text
import humanize
from lexrpc.base import AT_URI_RE
from markupsafe import escape, Markup
from requests import RequestException
import secp256k1
from webutil import util
from webutil.appengine_info import DEBUG
from webutil.flask_util import error
from webutil.models import (
    EncryptedProperty,
    JsonProperty,
    stored_value,
    StringIdModel,
)
from webutil.util import domain_from_link, ellipsize, json_dumps, json_loads

import common
from common import (
    OLD_ACCOUNT_AGE,
    report_error,
)
import domains
from domains import (
    BLOG_REDIRECT_DOMAINS,
    DOMAIN_BLOCKLIST_CANARIES,
    DOMAIN_RE,
    PRIMARY_DOMAIN,
    PROTOCOL_DOMAINS,
    SUPERDOMAIN,
    unwrap,
)
import ids
import memcache

# maps string label to Protocol subclass. values are populated by ProtocolUserMeta.
# (we used to wait for ProtocolUserMeta to populate the keys as well, but that was
# awkward to use in datastore model properties with choices, below; it required
# overriding them in reset_model_properties, which was always flaky.)
PROTOCOLS = {label: None for label in (
    'activitypub',
    'ap',
    'atproto',
    'bsky',
    'farcaster',
    'fc',
    'nostr',
    'ostatus',
    'web',
    'webmention',
    'ui',
)}
DEBUG_PROTOCOLS = (
    'fa',
    'fake',
    'efake',
    'other',
)
if DEBUG:
    PROTOCOLS.update({label: None for label in DEBUG_PROTOCOLS})

# maps string kind (eg 'MagicKey') to Protocol subclass.
# populated in ProtocolUserMeta
PROTOCOLS_BY_KIND = {}

# 2048 bits makes tests slow, so use 1024 for them
KEY_BITS = 1024 if DEBUG else 2048
PAGE_SIZE = 20

# max depth for hydrate, eg repost => original post => quoted post => author
HYDRATE_MAX_DEPTH = 3

# auto delete most old objects via the Object.expire property
# https://cloud.google.com/datastore/docs/ttl
#
# need to keep follows because we attach them to Followers and use them for
# unfollows
DONT_EXPIRE_OBJECT_TYPES = as1.ACTOR_TYPES
EXPIRE_LATE_OBJECT_TYPES = as1.POST_TYPES | set([
    'block', 'flag', 'follow', 'like', 'share'])
OBJECT_EARLY_EXPIRE_AGE = timedelta(days=2 * 30)
OBJECT_LATE_EXPIRE_AGE = timedelta(days=6 * 30)

GET_ORIGINAL_MEMCACHE_EXP = timedelta(days=1)
GET_ORIGINAL_CACHE_EXP = timedelta(seconds=5)
FOLLOWERS_CACHE_EXPIRATION = timedelta(hours=2)

# See https://www.cloudimage.io/
IMAGE_PROXY_URL_BASE = 'https://xaasg3w5.cloudimg.io/'
IMAGE_PROXY_DOMAINS = ('threads.net',)

# used by User.status_description. values are trusted HTML, formatted with
# Markup.format(user=...)
USER_STATUS_DESCRIPTIONS = {  # keep in sync with DM.type's docstring!
    'external-id': 'account is already on other networks via its server',
    'moved': 'account has migrated to another account',
    'no-feed-or-webmention': "web site doesn't have a feed (RSS, Atom, or h-feed) or webmention endpoint",
    'nobot': "profile has 'nobot' in it",
    'nobridge': "profile has 'nobridge' in it",
    'no-nip05': "account's NIP-05 identifier is missing or invalid",
    'no-profile': 'profile is missing or empty',
    'opt-out': 'account or instance has requested to be opted out',
    'over-handle-domain-limit': "handle's domain has too many users on it",
    'owns-webfinger': 'web site looks like a fediverse instance because it already serves Webfinger',
    'private': 'account is set as private or protected',
    'requires-avatar': "account doesn't have a profile picture",
    'requires-name': "account's name and username are the same",
    'requires-old-account': f"account is less than {humanize.naturaldelta(OLD_ACCOUNT_AGE)} old",
    'unsupported-handle-ap': f"<a href='https://fed.brid.gy/docs#fediverse-get-started'>username has characters that Bridgy Fed doesn't currently support</a>",
}
# used as the User.handle_pay_level_domain value when there are too many users on
# the pay-level domain
OVER_LIMIT = 'too-many'

logger = logging.getLogger(__name__)


class Target(ndb.Model):
    r""":class:`protocol.Protocol` + URI pairs for identifying objects.

    These are currently used for:

    * delivery destinations, eg ActivityPub inboxes, webmention targets, etc.
    * copies of :class:`Object`\s and :class:`User`\s elsewhere,
      eg ``at://`` URIs for ATProto records, nevent etc bech32-encoded Nostr ids,
      ATProto user DIDs, etc.

    Used in :class:`google.cloud.ndb.model.StructuredProperty`\s inside
    :class:`Object` and :class:`User`; not stored as top-level entities in the
    datastore.

    ndb implements this by hoisting each property here into a corresponding
    property on the parent entity, prefixed by the StructuredProperty name
    below, eg ``delivered.uri``, ``delivered.protocol``, etc.

    For repeated StructuredPropertys, the hoisted properties are all repeated on
    the parent entity, and reconstructed into StructuredPropertys based on their
    order.
    """
    uri = ndb.StringProperty(required=True)
    ''
    protocol = ndb.StringProperty(choices=list(PROTOCOLS.keys()), required=True)
    ''

    def __eq__(self, other):
        """Equality excludes :class:`Key`."""
        if isinstance(other, Target):
            return self.uri == other.uri and self.protocol == other.protocol

    def __hash__(self):
        """Allow hashing so these can be dict keys."""
        return hash((self.protocol, self.uri))


class DM(ndb.Model):
    """:class:`protocol.Protocol` + type pairs for identifying sent DMs.

    Used in :attr:`User.sent_dms`.

    https://googleapis.dev/python/python-ndb/latest/model.html#google.cloud.ndb.model.StructuredProperty
    """
    type = ndb.StringProperty(required=True)
    """Known values (keep in sync with USER_STATUS_DESCRIPTIONS, the subset for
    ineligible users):

      * canonical-external-id
      * dms_not_supported-[RECIPIENT-USER-ID]
      * external-id
      * moved
      * no-feed-or-webmention
      * no-nip05
      * no-profile
      * opt-out
      * over-handle-domain-limit
      * owns-webfinger
      * private
      * replied_to_bridged_user
      * request_bridging
      * requires-avatar
      * requires-name
      * requires-old-account
      * unsupported-handle-ap
      * welcome
    """
    protocol = ndb.StringProperty(choices=list(PROTOCOLS.keys()), required=True)
    ''

    def __eq__(self, other):
        """Equality excludes :class:`Key`."""
        return self.type == other.type and self.protocol == other.protocol


class KeyPair(ndb.Model):
    """A user's public/private key pair for a single protocol.

    Used in :attr:`User.keypairs` ; not stored as top-level entities in the
    datastore. The private key is encrypted at rest; the public key is not.

    Format per ``algorithm``:

    * ``rsa``: ``private_key_bytes`` is PKCS#1 PEM
      (``-----BEGIN RSA PRIVATE KEY-----``); ``public_key_bytes`` is SPKI PEM
      (``-----BEGIN PUBLIC KEY-----``).
    * ``secp256k1``: 32 raw bytes private, 32 raw bytes BIP-340 x-only public.
    * ``ed25519``: 32 raw bytes private, 32 raw bytes public.

    Details for each protocol:

    * ActivityPub: RSA
    * ATProto: secp256k1, with ECDSA signatures
      (keypair is stored in :class:`arroba.datastore_storage.AtpRepo`, *not* here)
      https://atproto.com/specs/cryptography
    * Farcaster: Ed25519, with EdDSA signatures
      https://docs.farcaster.xyz/reference/farcaster/intent-urls#resource-urls
    * Nostr: secp256k1, with Schnorr signatures
      https://github.com/nostr-protocol/nips/blob/master/01.md#events-and-signatures
    """
    protocol = ndb.StringProperty(choices=list(PROTOCOLS.keys()), required=True)
    ''
    algorithm = ndb.StringProperty(choices=('ed25519', 'rsa', 'secp256k1'),
                                   required=True)
    ''
    public_key_bytes = ndb.BlobProperty(required=True)
    ''
    private_key_bytes = EncryptedProperty(required=True)
    ''

    def __eq__(self, other):
        """Equality excludes :class:`Key`."""
        if isinstance(other, KeyPair):
            return (self.protocol == other.protocol
                    and self.algorithm == other.algorithm
                    and self.public_key_bytes == other.public_key_bytes
                    and self.private_key_bytes == other.private_key_bytes)


def generate_ap_keypair():
    """Generates a new ActivityPub RSA :class:`KeyPair`."""
    # public_exponent is required and has no default. "Unless you have a specific
    # reason to do otherwise, you should always use 65537."
    # https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/#generation
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    return KeyPair(
        protocol='activitypub', algorithm='rsa',
        public_key_bytes=key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
        private_key_bytes=key.private_bytes(
            Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()),
    )


def generate_nostr_keypair():
    """Generates a new Nostr secp256k1 :class:`KeyPair`."""
    priv = secp256k1.PrivateKey()
    pub_hex = granary.nostr.pubkey_from_privkey(priv.private_key.hex())
    return KeyPair(
        protocol='nostr', algorithm='secp256k1',
        public_key_bytes=bytes.fromhex(pub_hex),
        private_key_bytes=priv.private_key,
    )


def generate_farcaster_keypair():
    """Generates a new Farcaster Ed25519 :class:`KeyPair`."""
    priv = Ed25519PrivateKey.generate()
    return KeyPair(
        protocol='farcaster', algorithm='ed25519',
        public_key_bytes=priv.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw),
        private_key_bytes=priv.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
    )


class ProtocolUserMeta(type(ndb.Model)):
    """:class:`User` metaclass. Registers all subclasses in ``PROTOCOLS``."""
    def __new__(meta, name, bases, class_dict):
        cls = super().__new__(meta, name, bases, class_dict)

        label = getattr(cls, 'LABEL', None)
        if (label and label not in ('protocol', 'user')
                and (DEBUG or cls.LABEL not in DEBUG_PROTOCOLS)):
            for label in (label, cls.ABBREV) + cls.OTHER_LABELS:
                if label:
                    PROTOCOLS[label] = cls
            PROTOCOLS_BY_KIND[cls._get_kind()] = cls

        return cls


def reset_protocol_properties():
    """Recreates various protocol properties to include choices from ``PROTOCOLS``."""
    abbrevs = f'({"|".join(PROTOCOLS.keys())}|fed)'
    domains.SUBDOMAIN_BASE_URL_RE = re.compile(
        rf'^https?://({abbrevs}\.brid\.gy|localhost(:8080)?)/(?P<redirect>convert/|r/)?(?P<abbrev>{abbrevs}/)?(?P<path>.+)')
    ids.COPIES_PROTOCOLS = tuple(label for label, proto in PROTOCOLS.items()
                                 if proto and proto.HAS_COPIES)


@cachetools.cached(
    cachetools.TTLCache(100000, GET_ORIGINAL_CACHE_EXP.total_seconds()), lock=Lock())
@memcache.memoize(expire=GET_ORIGINAL_MEMCACHE_EXP)
def get_original_object_key(copy_id):
    """Finds the :class:`Object` with a given copy id, if any.

    Note that :meth:`Object.add` also updates this function's
    :func:`memcache.memoize` cache.

    Args:
      copy_id (str)

    Returns:
      google.cloud.ndb.Key or None
    """
    assert copy_id

    return Object.query(Object.copies.uri == copy_id).get(keys_only=True)


@cachetools.cached(
    cachetools.TTLCache(100000, GET_ORIGINAL_CACHE_EXP.total_seconds()),
    lock=Lock())
@memcache.memoize(expire=GET_ORIGINAL_MEMCACHE_EXP)
def get_original_user_key(copy_id):
    """Finds the user with a given copy id, if any.

    Note that :meth:`User.add` also updates this function's
    :func:`memcache.memoize` cache.

    Args:
      copy_id (str)

    Returns:
      google.cloud.ndb.Key or None
    """
    assert copy_id

    for proto in PROTOCOLS.values():
        if proto and proto.LABEL != 'ui' and not proto.owns_id(copy_id):
            if orig := proto.query(proto.copies.uri == copy_id).get(keys_only=True):
                return orig


class BaseModel:
    """Mixin class with common methods for :class:`User` and :class:`Object`.

    If a subclass of this mixin defines the ``GET_ORIGINAL_FN`` class-level
    attribute, its memoize cache will be cleared when :meth:`remove` is called with
    the ``copies`` property.
    """

    lock = None
    """Synchronizes :meth:`add`, :meth:`remove`, etc."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.lock = Lock()

    @ndb.transactional()
    def update(self, fn=None, **props):
        """Applies a change to this entity, both in memory and in the datastore.

        Stores the current datastore entity with the change applied, not this one, so
        that we don't overwrite other writers' changes. If there isn't one, stores
        this one.

        ``fn`` runs on this entity first, then on the stored one. It may also run
        again if the transaction retries, so it should be idempotent and shouldn't
        have side effects, eg network requests or tasks.

        Pass either ``fn`` or ``props``, not both. With neither, just re-stores the
        entity to recalculate computed properties.

        Args:
          fn (callable): takes a single entity arg, modifies it in place
          props: property values to set

        Returns:
          BaseModel: the stored entity. May have other writers' changes that this
          one doesn't.
        """
        assert not (fn and props)

        # read_consistency=ndb.STRONG shouldn't be necessary here, but oddly it is,
        # ndb seems to use cache inside txes even though it shouldn't
        # https://github.com/googleapis/python-ndb/issues/751
        # https://github.com/googleapis/python-ndb/issues/888 ?
        stored = self.key.get(read_consistency=ndb.STRONG)
        for entity in (self, stored) if stored else (self,):
            for prop, val in props.items():
                setattr(entity, prop, val)
            if fn:
                fn(entity)

        stored = stored or self
        stored.put()
        self.updated = stored.updated
        return stored

    def add(self, prop, val):
        """Adds a value to a multiply-valued property.

        Args:
          prop (str)
          val

        Returns:
          True if val was added, ie it wasn't already in prop, False otherwise
        """
        with self.lock:
            added = util.add(getattr(self, prop), val)

        if prop == 'copies' and added:
            if fn := getattr(self, 'GET_ORIGINAL_FN'):
                memcache.pickle_memcache.set(
                    memcache.memoize_key(fn, val.uri), self.key,
                    expire=int(GET_ORIGINAL_CACHE_EXP.total_seconds()))
                with fn.cache_lock:
                    fn.cache.pop(fn.cache_key(val.uri), None)

        return added

    def remove(self, prop, val):
        """Removes a value from a multiply-valued property.

        Args:
          prop (str)
          val
        """
        with self.lock:
            existing = getattr(self, prop)
            if val in existing:
                existing.remove(val)

        if prop == 'copies':
            self.clear_get_original_cache(val.uri)

    def remove_copies_on(self, proto):
        """Removes all copies on a given protocol.

        ``proto.HAS_COPIES`` must be True.

        Args:
          proto (protocol.Protocol subclass)
        """
        assert proto.HAS_COPIES

        # loop over a duplicate of self.copies since we modify it inside the loop
        for copy in list(self.copies):
            if copy.protocol in (proto.ABBREV, proto.LABEL):
                self.remove('copies', copy)

    def set_copy(self, proto, uri):
        """Sets the copy on a given protocol. Replaces any existing copies there.

        ``proto.HAS_COPIES`` must be True.

        Args:
          proto (protocol.Protocol subclass)
          uri (str): copy id
        """
        self.remove_copies_on(proto)
        self.add('copies', Target(uri=uri, protocol=proto.LABEL))

    @classmethod
    def clear_get_original_cache(cls, uri):
        if fn := getattr(cls, 'GET_ORIGINAL_FN'):
            memcache.evict_memoize(fn, uri)
            with fn.cache_lock:
                fn.cache.pop(fn.cache_key(uri), None)


# WARNING: BaseModel *must* be before StringIdModel here so that its __init__
# gets called! Due to an (arguable) ndb.Model bug:
# https://github.com/googleapis/python-ndb/issues/1025
class User(BaseModel, StringIdModel, metaclass=ProtocolUserMeta):
    """Abstract base class for a Bridgy Fed user."""
    GET_ORIGINAL_FN = get_original_user_key
    'used by BaseModel'

    obj_key = ndb.KeyProperty(kind='Object')  # user profile
    ''
    use_instead = ndb.KeyProperty()
    ''

    copies = ndb.StructuredProperty(Target, repeated=True)
    """Proxy copies of this user elsewhere, eg DIDs for ATProto records, bech32
    npub Nostr ids, etc. Similar to ``rel-me`` links in microformats2,
    ``alsoKnownAs`` in DID docs (and now AS2), etc.
    """

    keypairs = ndb.StructuredProperty(KeyPair, repeated=True)
    """Key pairs for this user, one per bridged protocol. Encrypted at rest."""

    manual_opt_out = ndb.BooleanProperty()
    """Set to True to manually disable this user. Set to False to override spam filters and forcibly enable this user."""

    enabled_protocols = ndb.StringProperty(repeated=True,
                                           choices=list(PROTOCOLS.keys()))
    """Protocols that this user has explicitly opted into.

    Protocols that don't require explicit opt in are omitted here.
    """

    has_object_feed_followers_on = ndb.StringProperty(repeated=True,
                                                      choices=list(PROTOCOLS.keys()))
    """Protocol labels of protocols that use :attr:`~Protocol.USES_OBJECT_FEED` and have ever had a follower of this user."""

    sent_dms = ndb.StructuredProperty(DM, repeated=True)
    """DMs that we've attempted to send to this user."""

    send_notifs = ndb.StringProperty(default='all', choices=('all', 'none'))
    """Which notifications we should send this user."""

    blocks = ndb.KeyProperty(kind='Object', repeated=True)
    ''

    verified_domain = ndb.StringProperty()
    """Domain that we've verified this user owns, eg web site top-level NIP-05, etc."""

    donor_key = ndb.KeyProperty(kind='PatreonAuth')
    """The Patreon account linked to this user, if any."""

    is_donor = ndb.BooleanProperty()
    """Whether this user's linked Patreon account is a paid member of our campaign
    at or above Bridgy Plus's minimum tier, :const:`patreon.MIN_DONOR_CENTS`.
    Patrons who pledge less than that are *not* donors here.

    Set when they link with Patreon, and updated by :func:`patreon.webhook` and
    :func:`patreon.sync`.
    """

    created = ndb.DateTimeProperty(auto_now_add=True)
    ''
    updated = ndb.DateTimeProperty(auto_now=True)
    ''

    # `existing` attr is set by get_or_create

    # OLD. some stored entities still have these; do not reuse.
    # direct = ndb.BooleanProperty(default=False)
    # actor_as2 = JsonProperty()
    # protocol-specific state
    # atproto_notifs_indexed_at = ndb.TextProperty()
    # atproto_feed_indexed_at = ndb.TextProperty()
    # mod = ndb.StringProperty()  # https://github.com/snarfed/bridgy-fed/issues/794
    # public_exponent = ndb.StringProperty()
    # private_exponent = ndb.StringProperty()
    # nostr_key_bytes = EncryptedProperty()

    def __init__(self, **kwargs):
        """Constructor.

        Sets :attr:`obj` explicitly because however
        :class:`google.cloud.ndb.model.Model` sets it doesn't work with
        ``@property`` and ``@obj.setter`` below.
        """
        obj = kwargs.pop('obj', None)
        super().__init__(**kwargs)

        if obj:
            self.obj = obj

    @classmethod
    def new(cls, **kwargs):
        """Try to prevent instantiation. Use subclasses instead."""
        raise NotImplementedError()

    def _pre_put_hook(self):
        assert self.LABEL not in self.enabled_protocols, f'{self.key} has its own protocol {self.LABEL} in enabled_protocols'

    def _post_put_hook(self, future):
        logger.debug(f'Wrote {self.key}')

    @classmethod
    def get_by_id(cls, id, allow_opt_out=False, **kwargs):
        """Override to follow ``use_instead`` property and ``status``.

        Returns None if the user is opted out.
        """
        user = cls._get_by_id(id, **kwargs)
        if user and user.use_instead:
            logger.debug(f'{user.key} use_instead => {user.use_instead}')
            user = user.use_instead.get()

        if not user:
            return None

        if user.status and not allow_opt_out:
            logger.info(f'{user.key} is {user.status}')
            return None

        return user

    @classmethod
    def get_or_create(cls, id, propagate=False, enabled_protocols=(),
                      allow_opt_out=False, reload=False, raise_=False, **kwargs):
        """Loads and returns a :class:`User`. Creates it if necessary.

        If ``allow_opt_out`` is False and ``id`` is the bridged id for a user in
        another protocol, returns that user instead. Note that they'll be a
        different type than ``cls``!

        Not transactional overall, since it makes network requests, but only writes
        its own changes, in :meth:`update`, so it doesn't overwrite other writers'.

        Args:
          propagate (bool): whether to create copies of this user in push-based
            protocols, eg ATProto and Nostr.
          enabled_protocols (tuple of str): labels of protocol to bridge this user to
          allow_opt_out (bool): whether to allow and create the user if they're
            currently opted out
          reload (bool): whether to reload profile always, vs only if necessary
          raise_ (bool): passed through to :meth:`User.reload_profile`. If False, and
            :meth:`User.reload_profile` returns None when fetching the user's profile,
            this method raises :class:`RuntimeError`
          kwargs: passed through to ``cls`` constructor

        Returns:
          User: existing or new user, or None if the user is opted out
        """
        assert cls != User

        if cls.owns_id(id) is False:
            logger.info(f"{cls.LABEL} doesn't own id {id}")
            return None

        # TODO?
        # id = ids.normalize_user_id(id=id, proto=cls)

        # TODO: propagate more fields?
        def set_fields(u):
            for field in ['obj', 'obj_key', 'manual_opt_out']:
                if getattr(u, field, None) is None and kwargs.get(field) is not None:
                    setattr(u, field, kwargs[field])

        user = cls.get_by_id(id, allow_opt_out=True)
        new_protocols = set(enabled_protocols)
        changed = False

        if user:  # existing
            if reload:
                user.reload_profile(gateway=True, raise_=raise_)

            if user.status and not allow_opt_out:
                return None
            user.existing = True

            orig = (user.obj_key, user.manual_opt_out)
            set_fields(user)
            changed = (user.obj_key, user.manual_opt_out) != orig

            new_protocols -= set(user.enabled_protocols)

        else:  # new, not existing
            if not allow_opt_out and (orig_key := get_original_user_key(id)):
                orig = orig_key.get()
                if orig.status:
                    return None
                orig.existing = False
                return orig

            user = cls(id=id, enabled_protocols=enabled_protocols, **kwargs)
            user.existing = False
            try:
                user.reload_profile(gateway=True, raise_=raise_)
            except AssertionError as e:
                logger.debug(e)
                error(f'Bad {cls.__name__} id {id} : {e}')

            if user.status and not allow_opt_out:
                return None

        canonical = new_protocols and user.get_canonical_external_id()
        for label in new_protocols:
            if canonical:
                logger.info(f'{id} has other canonical account {canonical}; not bridging to {label}')
                user.remove('enabled_protocols', label)
            elif external_id := user.get_external_id(PROTOCOLS[label]):
                logger.info(f'{id} has external id {external_id} , not enabling {label}')
                user.remove('enabled_protocols', label)
            else:
                user.add('enabled_protocols', label)
                changed = True

        # check status after adding enabled_protocols since they can override it
        if propagate and new_protocols and user.status not in (None, 'private'):
            logger.info(f'{id} is {user.status}, not enabling {new_protocols}')
            for label in new_protocols:
                user.remove('enabled_protocols', label)

        def store(u):
            set_fields(u)
            for label in new_protocols:
                if label in user.enabled_protocols:
                    u.add('enabled_protocols', label)
                else:
                    u.remove('enabled_protocols', label)

        if user.existing and not propagate:
            if changed:
                try:
                    user.update(store)
                except AssertionError as e:
                    logger.debug(e)
                    error(f'Bad {cls.__name__} id {id} : {e}')
            return user

        # create copy users in new protocols, if any
        if propagate and user.status in (None, 'private'):
            for label in user.enabled_protocols + list(user.DEFAULT_ENABLED_PROTOCOLS):
                proto = PROTOCOLS[label]
                if proto == cls:
                    continue
                elif proto.HAS_COPIES:
                    if not user.get_copy(proto) and user.is_enabled(proto):
                        try:
                            proto.create_for(user)
                        except (ValueError, AssertionError):
                            logger.info(f'failed creating {proto.LABEL} copy',
                                        exc_info=True)
                            user.remove('enabled_protocols', proto.LABEL)
                            new_protocols.add(proto.LABEL)
                    else:
                        logger.debug(f'{proto.LABEL} not enabled or user copy already exists, skipping propagate')

        try:
            user.update(store)
        except AssertionError as e:
            error(f'Bad {cls.__name__} id {id} : {e}')

        logger.debug(('Updated ' if user.existing else 'Created new ') + str(user))
        return user

    @property
    def obj(self):
        """Convenience accessor that loads :attr:`obj_key` from the datastore."""
        if self.obj_key:
            if not hasattr(self, '_obj'):
                self._obj = self.obj_key.get()
            return self._obj

    @obj.setter
    def obj(self, obj):
        if obj:
            assert isinstance(obj, Object)
            assert obj.key
            self._obj = obj
            self.obj_key = obj.key
        else:
            self._obj = self.obj_key = None

    def delete(self, proto=None):
        """Deletes a user's bridged actors in all protocols or a specific one.

        Args:
          proto (Protocol): optional
        """
        now = util.now().isoformat()
        proto_label = proto.LABEL if proto else 'all'
        delete_id = f'{self.profile_id()}#bridgy-fed-delete-user-{proto_label}-{now}'
        delete = Object(id=delete_id, source_protocol=self.LABEL, our_as1={
            'id': delete_id,
            'objectType': 'activity',
            'verb': 'delete',
            'actor': self.key.id(),
            'object': self.key.id(),
        })
        self.deliver(delete, from_user=self, to_proto=proto)

    @classmethod
    def load_multi(cls, users):
        """Loads :attr:`obj` for multiple users in parallel.

        Args:
          users (sequence of User)
        """
        keys = [u.obj_key for u in users if u.obj_key]
        # disable cache on big lists of users because ndb writes each missed entity
        # back to memcache, serially, which can take minutes with 10ks of users
        # https://github.com/snarfed/bridgy-fed/issues/2154
        objs = ndb.get_multi(keys, use_global_cache=(len(keys) < 1000))
        keys_to_objs = {o.key: o for o in objs if o}

        for u in users:
            u._obj = keys_to_objs.get(u.obj_key)

    @ndb.ComputedProperty
    def handle(self):
        """This user's unique, human-chosen handle, eg ``@me@snarfed.org``.

        To be implemented by subclasses.
        """
        raise NotImplementedError()

    @ndb.ComputedProperty
    def handle_as_domain(self):
        """This user's handle in domain-like format, via :func:`id.handle_as_domain`.

        Returns:
          str or None: if handle is None
        """
        if not hasattr(self, '_stored_handle_as_domain'):
            self._stored_handle_as_domain = stored_value(self, 'handle_as_domain')

        if self.verified_domain:
            return self.verified_domain

        return ids.handle_as_domain(self.handle)

    @ndb.ComputedProperty
    def handle_pay_level_domain(self):
        """This user's handle's pay-level domain.

        Pay-level domains are domains at the registrar level, usually (but not
        always) one level below a TLD. For example, bar.com is the pay-level domain
        for both foo.bar.com and baz.bar.com, and bbc.co.uk is the pay-level domain
        for www.bbc.co.uk.

        WARNING: this is only set for the first accounts created before hitting the
        :attr:`Protocol.HANDLES_PER_PAY_LEVEL_DOMAIN` limit for their pay-level
        domain. Accounts after that limit will have 'too-many' as their value.
        """
        last_pld = stored_value(self, 'handle_pay_level_domain')

        if self.handle_as_domain == self._stored_handle_as_domain:
            # handle is unchanged. use our existing stored value for
            # handle_pay_level_domain to avoid re-querying the datastore for other
            # users on the same domain
            return last_pld

        if self.handle_as_domain:
            if extract := domains.tldextract(self.handle_as_domain):
                if cur_pld := extract.top_domain_under_public_suffix:
                    if cur_pld == last_pld or not self.HANDLES_PER_PAY_LEVEL_DOMAIN:
                        return cur_pld
                    num_others = self.query(User.handle_pay_level_domain == cur_pld,
                                            User.status == None).count()
                    if num_others < self.HANDLES_PER_PAY_LEVEL_DOMAIN:
                        return cur_pld
                    else:
                        return OVER_LIMIT

    @ndb.ComputedProperty
    def status(self):
        """Whether this user is blocked or opted out.

        Optional. See :attr:`USER_STATUS_DESCRIPTIONS` for possible values.
        """
        # TODO
        # if not hasattr(self, '_stored_status'):
        #     self._stored_status = stored_value(self, 'status')

        if self.manual_opt_out:
            return 'opt-out'
        elif self.manual_opt_out is False:
            return None

        # TODO: require profile for more protocols? all?
        if not self.obj or not (obj_as1 := self.obj.as1):
            return None

        if obj_as1.get('bridgeable') is False:  # FEP-0036
            return 'opt-out'

        if self.REQUIRES_AVATAR and not obj_as1.get('image'):
            return 'requires-avatar'

        name = obj_as1.get('displayName')
        if self.REQUIRES_NAME and (not name or name in (self.handle, self.key.id())):
            return 'requires-name'

        if self.REQUIRES_OLD_ACCOUNT:
            if published := obj_as1.get('published'):
                try:
                    published_dt = util.parse_iso8601(published)
                    if not published_dt.tzinfo:
                        published_dt = published_dt.replace(tzinfo=timezone.utc)
                    if util.now() - published_dt < OLD_ACCOUNT_AGE:
                        return 'requires-old-account'
                except ValueError:  # from parse_iso8601
                    logger.debug(f"Couldn't parse published {published}")

        # https://swicg.github.io/miscellany/#movedTo
        # https://docs.joinmastodon.org/spec/activitypub/#as
        #
        # ignore movedTo in extra_as1. that comes from ActivityPub.migrate_out, and
        # means that their bridged account moved, not their native account
        if moved_to := obj_as1.get('movedTo'):
            if (not self.obj.extra_as1
                    or moved_to != self.obj.extra_as1.get('movedTo')):
                return 'moved'

        # html_to_text is expensive, so only run it if we might need it. check
        # without #s since eg Mastodon renders hashtags as #<span>nobridge</span>
        summary = obj_as1.get('summary') or ''
        name = obj_as1.get('displayName') or ''
        if ('nobridge' in summary or 'nobridge' in name
                or 'nobot' in summary or 'nobot' in name):
            summary = html_to_text(summary, ignore_links=True)
            name = html_to_text(name, ignore_links=True)

            # #nobridge overrides enabled_protocols
            if '#nobridge' in summary or '#nobridge' in name:
                return 'nobridge'

        if self.HANDLES_PER_PAY_LEVEL_DOMAIN:
            # TODO
            # if self._stored_status:
            #     self._values.pop('handle_pay_level_domain', None)
            if self.handle_pay_level_domain == OVER_LIMIT:
                return 'over-handle-domain-limit'

        # user has explicitly opted in, or had before ActivityPub.migrate_out. should
        # go after spam filter (REQUIRES_*) checks, but before is_public and #nobot
        #
        # !!! WARNING: keep in sync with User.enable_protocol!
        if (self.enabled_protocols
                or (self.obj.extra_as1 and self.obj.extra_as1.get('movedTo'))):
            return None

        if not as1.is_public(obj_as1, unlisted=False):
            return 'private'

        # enabled_protocols overrides #nobot
        if '#nobot' in summary or '#nobot' in name:
            return 'nobot'

    def status_description(self):
        """Returns a human-readable description of this user's status.

        ...or None if this user's status is None, or a description isn't available.

        Returns:
          markupsafe.Markup:
        """
        if desc := USER_STATUS_DESCRIPTIONS.get(self.status):
            return Markup(desc).format(user=self)

    def is_enabled(self, to_proto, explicit=False):
        """Returns True if this user is bridged to a given protocol.

        Reasons this might return False:
        * We haven't turned on bridging these two protocols yet.
        * The user is opted out or blocked.
        * The user is on a domain that's opted out or blocked.
        * The from protocol requires opt in, and the user hasn't opted in.
        * ``explicit`` is True, and this protocol supports ``to_proto`` by, but
          the user hasn't explicitly opted into it.

        Args:
          to_proto (Protocol subclass)
          explicit (bool)

        Returns:
          bool:
        """
        from protocol import Protocol
        assert isinstance(to_proto, Protocol) or issubclass(to_proto, Protocol)

        if self.__class__ == to_proto:
            return True

        from_label = self.LABEL
        to_label = to_proto.LABEL

        if bot_protocol := Protocol.for_bridgy_subdomain(self.key.id()):
            return to_proto != bot_protocol

        elif self.manual_opt_out:
            return False

        elif to_label in self.enabled_protocols:
            return True

        elif self.status:
            return False

        elif to_label in self.DEFAULT_ENABLED_PROTOCOLS and not explicit:
            return True

        return False

    def enable_protocol(self, to_proto):
        """Adds ``to_proto`` to :attr:`enabled_protocols`.

        Also sends a welcome DM to the user (via a send task) if their protocol
        supports DMs.

        Args:
          to_proto (:class:`protocol.Protocol` subclass)
        """
        import dms

        # explicit opt-in overrides some status
        # !!! WARNING: keep in sync with User.status!
        ineligible = """Hi! Your account isn't eligible for bridging yet because your {desc}. <a href="https://fed.brid.gy/docs#troubleshooting">More details here.</a> You can try again once that's fixed by unfollowing and re-following this account."""
        if self.status and self.status not in ('nobot', 'private'):
            if desc := self.status_description():
                dms.maybe_send(from_=to_proto, to_user=self, type=self.status,
                               text=ineligible.format(desc=desc))
            common.error(f'Nope, user {self.key.id()} is {self.status}', status=299)

        if external_id := self.get_external_id(to_proto):
            dms.maybe_send(from_=to_proto, to_user=self, type='external-id',
                           text=f"Hi! Your account can't be bridged to {to_proto.PHRASE} because it's already there as {html.escape(external_id)}.")
            common.error(f'Nope, user {self.key.id()} is already on {to_proto.LABEL} as external id {external_id}', status=299)

        if (to_proto.LABEL not in self.enabled_protocols
                and (canonical := self.get_canonical_external_id())):
            dms.maybe_send(from_=to_proto, to_user=self,
                           type='canonical-external-id',
                           text=f"Hi! Your account can't be bridged to {to_proto.PHRASE} because it's a copy of {html.escape(canonical)}. Bridge that account instead!")
            common.error(f'Nope, user {self.key.id()} is a copy of canonical external id {canonical}', status=299)

        # check that our handle is supported in this protocol
        err = handle = None
        try:
            handle = self.handle_as(to_proto)
        except ValueError as e:
            err = e

        if not handle:
            err_text = str(err) if err else 'handle is unset'
            dms.maybe_send(from_=to_proto, to_user=self,
                           type=f'unsupported-handle-{to_proto.ABBREV}',
                           text=ineligible.format(desc=err_text))
            common.error(err_text, status=299)

        # add to enabled_protocols in memory so that create_for (below) etc see it,
        # including its effects on status, but don't store to datastore until after
        # create_for in case it fails
        is_new = self.add('enabled_protocols', to_proto.LABEL)

        if to_proto.LABEL in ids.COPIES_PROTOCOLS:
            # do this even if there's an existing copy since we might need to
            # reactivate it, which create_for should do
            to_proto.create_for(self)

        dms.maybe_send(from_=to_proto, to_user=self, type='welcome', text=f"""Welcome to Bridgy Fed! Your account will soon be bridged to {to_proto.PHRASE} at {self.html_link(proto=to_proto, name=False)}. <a href="https://fed.brid.gy/docs">See the docs</a> and <a href="https://{PRIMARY_DOMAIN}{self.user_page_path()}">your user page</a> for more information. To disable this and delete your bridged profile, block this account.""")
        self.update(lambda user: user.add('enabled_protocols', to_proto.LABEL))

        # if they migrated their old bridged account out, this one hasn't moved
        if (is_new and to_proto.LABEL == 'activitypub' and self.obj
                and self.obj.extra_as1 and 'movedTo' in self.obj.extra_as1):
            self.obj.update(lambda obj: (obj.extra_as1 or {}).pop('movedTo', None))

        common.create_task(queue='user-enabled', user=self.key.urlsafe(),
                           protocol=to_proto.LABEL)
        logger.info(f'Enabled {to_proto.LABEL} for {self.key.id()}')

    def disable_protocol(self, to_proto):
        """Removes ``to_proto` from :attr:`enabled_protocols``.

        Args:
          to_proto (:class:`protocol.Protocol` subclass)
        """
        self.update(lambda user: user.remove('enabled_protocols', to_proto.LABEL))
        msg = f'Disabled {to_proto.LABEL} for {self.key.id()} : {self.user_page_path()}'
        logger.info(msg)

    def handle_as(self, to_proto, short=False):
        """Returns this user's handle in a different protocol.

        Args:
          to_proto (str or Protocol)
          short (bool): whether to return the full handle or a shortened form.
            Default False. Currently only affects ActivityPub; returns just
            ``@[user]`` instead of ``@[user]@[domain]``

        Returns:
          str:
        """
        if isinstance(to_proto, str):
            to_proto = PROTOCOLS[to_proto]

        return ids.translate_handle(from_=self, to=to_proto, short=short)

    def id_as(self, to_proto):
        """Returns this user's id in a different protocol.

        Args:
          to_proto (str or Protocol)

        Returns:
          str
        """
        if isinstance(to_proto, str):
            to_proto = PROTOCOLS[to_proto]

        return ids.translate_user_id(id=self.key.id(), from_=self.__class__,
                                     to=to_proto)

    def all_ids(self, default_protocols=False, except_=None):
        """Returns this user's ids in its native protocol and all bridged protocols.

        Args:
          default_protocols (bool): if False, only consider protocols in
            :attr:`enabled_protocols`. If True, also consider protocols that
            don't require explicit opt in, eg :attr:`DEFAULT_ENABLED_PROTOCOLS`.
          except_ (str or Protocol subclass): protocol to omit from the result,
            eg the protocol that's about to consume it

        Returns:
          list of str
        """
        found = []
        if self.__class__ != except_:
            found.append(self.id_uri())

        protos = (set(PROTOCOLS.values()) if default_protocols
                  else (PROTOCOLS[label] for label in self.enabled_protocols))

        for proto in protos:
            if (proto and proto != except_ and proto != self.__class__
                    and self.is_enabled(proto)
                    and (uri := self.id_as(proto))):
                found.append(uri)

        return found

    def handle_or_id(self):
        """Returns handle if we know it, otherwise id."""
        return self.handle or self.key.id()

    def _keypair(self, protocol):
        """Returns this user's :class:`KeyPair` for ``protocol``, or None."""
        for kp in self.keypairs:
            if kp.protocol == protocol:
                return kp

    def _get_or_generate_keypair(self, protocol, generate_fn):
        """Returns this user's :class:`KeyPair` for ``protocol``.

        Generates and stores a new one if necessary.

        Args:
          protocol (str)
          generate_fn (callable): takes no args, returns a new :class:`KeyPair`

        Returns:
          KeyPair:
        """
        if not self._keypair(protocol):
            logger.info(f'generating {protocol} keypair for {self.key.id()}')
            new = generate_fn()

            def add(user):
                if not user._keypair(protocol):
                    user.keypairs.append(new)

            # another request may have stored one first, so use the stored user's
            self.keypairs = self.update(add).keypairs

        return self._keypair(protocol)

    @memcache.memoize(key=lambda self: self.key.id())
    def public_pem(self):
        """Returns the user's PEM-encoded ActivityPub public RSA key.

        Returns:
          bytes:
        """
        return self._get_or_generate_keypair(
            'activitypub', generate_ap_keypair).public_key_bytes

    @memcache.memoize(key=lambda self: self.key.id())
    def private_pem(self):
        """Returns the user's PEM-encoded ActivityPub private RSA key.

        Returns:
          bytes:
        """
        return self._get_or_generate_keypair(
            'activitypub', generate_ap_keypair).private_key_bytes

    def nsec(self):
        """Returns the user's bech32-encoded Nostr private secp256k1 key.

        Returns:
          str:
        """
        keypair = self._get_or_generate_keypair('nostr', generate_nostr_keypair)
        privkey = secp256k1.PrivateKey(keypair.private_key_bytes, raw=True)
        return granary.nostr.bech32_encode('nsec', privkey.serialize())

    def hex_pubkey(self):
        """Returns the user's hex-encoded Nostr public secp256k1 key.

        Returns:
          str:
        """
        keypair = self._get_or_generate_keypair('nostr', generate_nostr_keypair)
        return keypair.public_key_bytes.hex()

    def npub(self):
        """Returns the user's bech32-encoded ActivityPub public secp256k1 key.

        Returns:
          str:
        """
        return granary.nostr.bech32_encode('npub', self.hex_pubkey())

    def farcaster_key(self):
        """Returns the user's Farcaster signing key.

        TODO: real per-user signer keys, registered on-chain via the
        KeyRegistry. Messages signed with these stub keys will be rejected by
        the hub.

        Returns:
          cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey:
        """
        keypair = self._get_or_generate_keypair('farcaster',
                                                generate_farcaster_keypair)
        return Ed25519PrivateKey.from_private_bytes(keypair.private_key_bytes)

    def name(self):
        """Returns this user's human-readable name, eg ``Ryan Barrett``."""
        if self.obj and self.obj.as1:
            if name := self.obj.as1.get('displayName'):
                return name

        return self.handle_or_id()

    def web_url(self):
        """Returns this user's user-facing profile page URL.

        ...eg ``https://bsky.app/profile/snarfed.org`` or ``https://foo.com/``.

        To be implemented by subclasses.

        Returns:
          str
        """
        raise NotImplementedError()

    def is_web_url(self, url, ignore_www=False):
        """Returns True if the given URL is this user's web URL (homepage).

        Args:
          url (str)
          ignore_www (bool): if True, ignores ``www.`` subdomains

        Returns:
          bool:
        """
        if not url:
            return False

        url = url.strip().rstrip('/')
        this = self.web_url().rstrip('/')
        if ignore_www:
            url = re.sub(r'^(https?://)www\.', r'\1', url)
            this = re.sub(r'^(https?://)www\.', r'\1', this)

        parsed_url = urlparse(url)
        if parsed_url.scheme not in ('http', 'https', ''):
            return False

        parsed_this = urlparse(this)

        return (url == this or url == parsed_this.netloc or
                parsed_url[1:] == parsed_this[1:])  # ignore http vs https

    def id_uri(self):
        """Returns the user id as a URI.

        Sometimes this is the user id itself, eg ActivityPub actor ids.
        Sometimes it's a bit different, eg at://did:plc:... for ATProto user,
        https://site.com for Web users.

        Returns:
          str
        """
        return self.key.id()

    def profile_id(self):
        """Returns the id of this user's profile object in its native protocol.

        Examples:

        * Web: home page URL, eg ``https://me.com/``
        * ActivityPub: actor URL, eg ``https://instance.com/users/me``
        * ATProto: profile AT URI, eg ``at://did:plc:123/app.bsky.actor.profile/self``

        Defaults to this user's key id.

        Returns:
          str or None:
        """
        return ids.profile_id(id=self.key.id(), proto=self)

    def is_profile(self, obj):
        """Returns True if ``obj`` is this user's profile/actor, False otherwise.

        Args:
          obj (Object)

        Returns:
          bool:
        """
        self_ids = [self.key.id(), self.profile_id()]
        if self.obj_key:
            self_ids.append(self.obj_key.id())

        if obj.key and obj.key.id() in self_ids:
            return True
        elif obj.as1:
            obj_as1 = (as1.get_object(obj.as1) if obj.as1.get('verb') in as1.CRUD_VERBS
                       else obj.as1)
            if obj_as1.get('id') in self_ids:
                return True

    def reload_profile(self, raise_=False, **kwargs):
        """Reloads this user's identity and profile from their native protocol.

        Populates the reloaded profile :class:`Object` in ``self.obj``.

        Args:
          raise_ (bool): passed through to :meth:`Protocol.load`. If False, and
            :meth:`Protocol.load` returns None when fetching the user's profile,
            this method raises :class:`RuntimeError`
          kwargs: passed through to :meth:`Protocol.load`

        Raises:
          RuntimeError: if the user's profile can't be loaded
        """
        id = self.profile_id()
        obj = self.load(id, remote=True, raise_=raise_, **kwargs)
        if obj:
            if obj.type:
                assert obj.type in as1.ACTOR_TYPES, obj.type
            self.update_profile(obj)
        elif raise_:
            raise RuntimeError(f"Couldn't load {id} on {self.PHRASE}")
        else:
            # write the user anyway to re-populate any computed properties
            self.update()

    def update_profile(self, obj, **props):
        """Sets and stores this user's profile object.

        Subclasses can override this to make network requests, eg to verify the
        profile's contents, before the transaction in :meth:`update`.

        Args:
          obj (Object)
          props: other properties to set, passed through to :meth:`update`
        """
        self.update(obj=obj, **props)

    def user_page_path(self, rest=None, prefer_id=False):
        """Returns the user's Bridgy Fed user page path.

        Args:
          rest (str): additional path and/or query to add to the end
          prefer_id (bool): whether to prefer to use the account's id in the path
            instead of handle. Defaults to ``False``.
        """
        path = f'/{self.ABBREV}/{self.key.id() if prefer_id else self.handle_or_id()}'

        if rest:
            if not (rest.startswith('?') or rest.startswith('/')):
                path += '/'
            path += rest

        return path

    def get_canonical_external_id(self):
        """Returns the canonical version of this user elsewhere, if any.

        For example, if this user is another bridge's proxy for an account on a
        different network. Unlike :meth:`get_external_id`, this is independent of
        any specific protocol, and may be on a protocol that we don't support.

        A canonical link to this user itself, one of its copies, or anything else
        on our domains doesn't count.

        Returns:
          str: URI of the canonical copy, or None
        """
        if not self.obj or not (obj_as1 := self.obj.as1):
            return None

        ours = self.copies + [Target(uri=self.key.id(), protocol=self.LABEL)]
        for link in as1.get_rel_links(obj_as1, rels=('canonical',)):
            uri = link['value']
            if util.domain_or_parent_in(uri, [SUPERDOMAIN]):
                continue
            if not any(ids.normalize_user_id(id=uri, proto=PROTOCOLS[t.protocol]) == t.uri
                       for t in ours):
                return uri

    def get_external_id(self, to_proto):
        """Returns this user's copy in a given protocol that we don't manage, if any.

        For example, if this user is bridged by another bridge, or they're on a
        multi-protocol server.

        ...or None if this user's profile doesn't link to one. Copies may come from
        another bridge or a multi-protocol server, eg
        `FEP-fffd proxy links <https://codeberg.org/fediverse/fep/src/branch/main/fep/fffd/fep-fffd.md>`_ .

        Args:
          to_proto (:class:`Protocol` subclass)

        Links on our domains don't count.

        Returns:
          str: id of the copy, normalized with :func:`ids.normalize_user_id`, or
            None if this user's profile doesn't show that they're on ``to_proto``,
            or if we're already bridging them there
        """
        # if we're bridging them, ie they've opted in and don't have a status
        ours = self.get_copy(to_proto)
        if (to_proto.LABEL in self.enabled_protocols and not self.status
                and (ours or not to_proto.HAS_COPIES)):
            return None

        if not self.obj or not (obj_as1 := self.obj.as1):
            return None

        for link in as1.get_rel_links(obj_as1,
                                      url_prefixes=to_proto.URI_PREFIXES,
                                      mime_types=to_proto.MIME_TYPES):
            uri = link['value']
            if util.domain_or_parent_in(uri, [SUPERDOMAIN]):
                continue
            normalized = ids.normalize_user_id(id=uri, proto=to_proto)
            if normalized and normalized != ours:
                return normalized

    def get_copy(self, proto):
        """Returns the id for the copy of this user in a given protocol.

        ...or None if no such copy exists. If ``proto`` is this user, returns
        this user's key id.

        Args:
          proto (str or :class:`Protocol` subclass)

        Returns:
          str:
        """
        if not isinstance(proto, str):
            proto = proto.LABEL

        # don't use isinstance because the testutil Fake protocol has subclasses
        if self.LABEL == proto:
            return self.key.id()

        for copy in self.copies:
            if copy.protocol == proto:
                return copy.uri

    def html_link(self, name=True, handle=True, pictures=False, logo=None,
                  proto=None, proto_fallback=False):
        """Returns a pretty HTML link to the user's profile.

        Can optionally include display name, handle, profile
        picture, and/or link to a different protocol that they've enabled.

        TODO: unify with :meth:`Object.actor_link`?

        Args:
          name (bool): include display name
          handle (bool): True to include handle, False to exclude it, ``'short'``
            to include a shortened version, if available
          pictures (bool): include profile picture and protocol logo
          logo (str): optional path to platform logo to show instead of the
            protocol's default
          proto (protocol.Protocol): link to this protocol instead of the user's
            native protocol
          proto_fallback (bool): if True, and ``proto`` is provided and has no
            no canonical profile URL for bridged users, uses the user's profile
            URL in their native protocol
        """
        img = name_str = full_handle = handle_str = dot = logo_html = name_html = ''

        if proto:
            assert self.is_enabled(proto), f"{proto.LABEL} isn't enabled"
            url = proto.bridged_web_url_for(self, fallback=proto_fallback)
        else:
            proto = self.__class__
            url = self.web_url()

        if pictures:
            if logo:
                logo_html = Markup('<img class="logo" title="{title}" src="{src}" /> ').format(
                    title=proto.__name__, src=logo)
            else:
                logo_html = Markup('<span class="logo" title="{title}">{logo}</span> ').format(
                    title=proto.__name__, logo=proto.LOGO_HTML or proto.LOGO_EMOJI)
            if (pic := self.profile_picture()) and util.is_web(pic):
                img = Markup('<img src="{}" class="profile"> ').format(pic)

        if handle:
            full_handle = self.handle_as(proto) or ''
            handle_str = self.handle_as(proto, short=(handle == 'short')) or ''

        if name and self.name() != full_handle:
            name_str = self.name() or ''
            handle_str = ellipsize(handle_str, chars=40)

        if handle_str and name_str:
            dot = Markup(' &middot; ')

        if name_str:
            name_html = Markup('<span style="unicode-bidi: isolate">{}</span>').format(
                ellipsize(name_str, chars=40))

        inner = Markup('{img}{name}{dot}{handle}').format(
            img=img, name=name_html, dot=dot, handle=handle_str)
        if not url:
            return logo_html + inner

        return Markup('{logo}<a class="h-card u-author mention" rel="me" href="{url}" title="{name}{dot}{handle}">{inner}</a>').format(
            logo=logo_html, url=url, name=name_str, dot=dot, handle=full_handle,
            inner=inner)

    def profile_picture(self):
        """Returns the user's profile picture image URL, if available, or None."""
        if self.obj and self.obj.as1:
            return util.get_url(self.obj.as1, 'image')

    # can't use functools.lru_cache here because we want the cache key to be
    # just the user id, not the whole entity
    @cachetools.cached(
        cachetools.TTLCache(50000, FOLLOWERS_CACHE_EXPIRATION.total_seconds()),
        key=lambda user: user.key.id(), lock=Lock())
    @memcache.memoize(key=lambda self: self.key.id(),
                      expire=FOLLOWERS_CACHE_EXPIRATION)
    def count_followers(self):
        """Counts this user's followers and followings.

        Returns:
          (int, int) tuple: (number of followers, number following)
        """
        if self.key.id() in PROTOCOL_DOMAINS:
            # we don't store Followers for protocol bot users any more, so
            # follower counts are inaccurate, so don't return them
            return (0, 0)

        num_followers = Follower.query(Follower.to == self.key,
                                       Follower.status == 'active')\
                                .count_async()
        num_following = Follower.query(Follower.from_ == self.key,
                                       Follower.status == 'active')\
                                .count_async()
        return num_followers.get_result(), num_following.get_result()

    def is_blocking(self, user_or_id):
        """Returns True if this user is is blocking ``user_or_id``, False otherwise.

        Looks at domain blocklists in :attr:`blocks`. Eventually we can add support
        for blocking individual users in that too.

        Args:
          user_or_id (User or str)

        Returns:
          bool:
        """
        if not user_or_id or not (isinstance(user_or_id, User)
                                  or util.is_url(user_or_id)
                                  or DOMAIN_RE.fullmatch(user_or_id)):
            return False

        blocklists = ndb.get_multi(key for key in self.blocks
                                   if key.kind() == 'Object')
        for list in blocklists:
            if list.domain_blocklist_matches(user_or_id):
                logger.info(f'{self.key.id()} is blocking {user_or_id}')
                return True

    def add_domain_blocklist(self, url):
        """Adds a domain blocklist to this user.

        Loads the CSV at the given URL adds it to :attr:`blocks` if it's
        not already there.

        Args:
          url (str): URL of CSV blocklist to add

        Returns:
          Object: CSV blocklist, or None if it couldn't be loaded
        """
        from web import Web

        key = Object(id=maybe_truncate_key_id(url)).key
        if key in self.blocks:
            return key.get()

        if obj := Web.load(url, csv=True):
            self.update(lambda user: user.add('blocks', obj.key))
            return obj

    def remove_domain_blocklist(self, url):
        """Removes a domain blocklist from this user.

        Args:
          url (str): URL of CSV blocklist to remove

        Returns:
          Object: CSV blocklist, or None if it couldn't be loaded
        """
        from web import Web

        key = Object(id=maybe_truncate_key_id(url)).key
        if key in self.blocks:
            self.update(lambda user: user.remove('blocks', key))
            return key.get()

        if obj := Web.load(url, csv=True):
            return obj


# WARNING: BaseModel *must* be before StringIdModel here so that its __init__
# gets called! Due to an (arguable) ndb.Model bug:
# https://github.com/googleapis/python-ndb/issues/1025
class Object(BaseModel, StringIdModel):
    """An activity or other object, eg actor.

    Key name is the id, generally a URI. We synthesize ids if necessary.
    """
    GET_ORIGINAL_FN = get_original_object_key
    'used by BaseModel'

    users = ndb.KeyProperty(repeated=True)
    'User(s) who created or otherwise own this object.'

    notify = ndb.KeyProperty(repeated=True)
    """User who should see this in their user page, eg in reply to, reaction to,
    share of, etc.
    """
    feed = ndb.KeyProperty(repeated=True)
    'User who should see this in their feeds, eg followers of its creator'

    source_protocol = ndb.StringProperty(choices=list(PROTOCOLS.keys()))
    """The protocol this object originally came from.

    TODO: nail down whether this is :attr:`ABBREV`` or :attr:`LABEL`
    """

    # TODO: switch back to ndb.JsonProperty if/when they fix it for the web console
    # https://github.com/googleapis/python-ndb/issues/874
    as2 = JsonProperty()
    'ActivityStreams 2, for ActivityPub'
    bsky = JsonProperty()
    'AT Protocol lexicon, for Bluesky'
    csv = ndb.TextProperty()
    'Other standalone CSV data, eg domain blocklist.'
    farcaster = ndb.BlobProperty(repeated=True)
    """List of binary serialized Farcaster :class:`Message` protobufs.

    Each blob is ``SerializeToString()`` and decodes via ``Message.FromString(blob)``.
    Repeated to support actors as multiple ``USER_DATA_ADD`` messages.
    """
    mf2 = JsonProperty()
    'HTML microformats2 item (*not* top level parse object with ``items`` field)'
    nostr = JsonProperty()
    'Nostr event'
    our_as1 = JsonProperty()
    'ActivityStreams 1, for activities that we generate or modify ourselves'
    raw = JsonProperty()
    'Other standalone data format, eg DID document'

    extra_as1 = JsonProperty()
    "Additional individual fields to merge into this object's AS1 representation"
    is_csv = ndb.BooleanProperty()
    "Whether this object is a CSV. Needed because :attr:`csv` isn't indexed."

    deleted = ndb.BooleanProperty()
    'True if this object has been deleted. Needed so that we can process deleted objects and send delete activities for them in send tasks, which load the object to get its targets, and may retry, etc.'

    copies = ndb.StructuredProperty(Target, repeated=True)
    """Copies of this object elsewhere, eg at:// URIs for ATProto records and
    nevent etc bech32-encoded Nostr ids, where this object is the original.
    Similar to u-syndication links in microformats2 and
    upstream/downstreamDuplicates in AS1.
    """

    created = ndb.DateTimeProperty(auto_now_add=True)
    ''
    updated = ndb.DateTimeProperty(auto_now=True)
    ''

    new = None
    """True if this object is new, ie this is the first time we've seen it,
    False otherwise, None if we don't know.
    """
    changed = None
    """True if this object's contents have changed from our existing copy in the
    datastore, False otherwise, None if we don't know. :class:`Object` is
    new/changed. See :meth:`activity_changed()` for more details.
    """

    # DEPRECATED
    # These were for full feeds with multiple items, not just this one, so they were
    # stored as audit records only, not used in to_as1. for Atom/RSS
    # based Objects, our_as1 was populated with an feed_index top-level
    # integer field that indexed into one of these.
    #
    # atom = ndb.TextProperty() # Atom XML
    # rss = ndb.TextProperty()  # RSS XML

    # DEPRECATED; these were for delivery tracking, but they were too expensive,
    # so we stopped: https://github.com/snarfed/bridgy-fed/issues/1501
    #
    # STATUSES = ('new', 'in progress', 'complete', 'failed', 'ignored')
    # status = ndb.StringProperty(choices=STATUSES)
    # delivered = ndb.StructuredProperty(Target, repeated=True)
    # undelivered = ndb.StructuredProperty(Target, repeated=True)
    # failed = ndb.StructuredProperty(Target, repeated=True)

    # DEPRECATED but still used read only to maintain backward compatibility
    # with old Objects in the datastore that we haven't bothered migrating.
    #
    # domains = ndb.StringProperty(repeated=True)

    # DEPRECATED; replaced by :attr:`users`, :attr:`notify`, :attr:`feed`
    #
    # labels = ndb.StringProperty(repeated=True,
    #                             choices=('activity', 'feed', 'notification', 'user'))

    _as1_cache = None
    'marshalled bytes of the cached :attr:`as1` result'
    _as1_cache_fingerprint = None
    'marshalled bytes of the data properties that :attr:`as1` was cached from'

    @property
    def as1(self):
        """This object's AS1, converted from whichever protocol data we have.

        This is called often, and it can be expensive. We cache the result in this
        instance, in :attr:`_as1_cache`, keyed on a snapshot of its data properties
        in :attr:`_as1_cache_fingerprint`, so the cache catches in-place
        modifications too.

        Returns:
          dict: AS1 object, or None if we have no data to convert. Always a new
          copy, not shared with this object's properties, so callers may modify it.
        """
        from protocol import Protocol

        # check cache first. these fields all contribute to the as1 conversion result
        fingerprint = marshal.dumps((
            self.as2,
            self.bsky,
            self.extra_as1,
            self.farcaster,
            self.key.id() if self.key else None,
            self.mf2,
            self.nostr,
            self.our_as1,
            self.source_protocol,
        ))
        if fingerprint == self._as1_cache_fingerprint:
            return marshal.loads(self._as1_cache)

        def use_urls_as_ids(obj):
            """If id field is missing or not a URL, use the url field."""
            id = obj.get('id')
            if not id or not (util.is_web(id) or DOMAIN_RE.fullmatch(id)):
                if url := util.get_url(obj):
                    obj['id'] = url

            for field in 'author', 'actor', 'object':
                if inner := as1.get_object(obj, field):
                    use_urls_as_ids(inner)

        if self.our_as1:
            obj = copy.deepcopy(self.our_as1)
            if self.source_protocol == 'web':
                use_urls_as_ids(obj)

        elif self.as2:
            obj = as2.to_as1(unwrap(self.as2))

        elif self.bsky:
            owner, _, _ = parse_at_uri(self.key.id())
            ATProto = PROTOCOLS['atproto']
            handle = ATProto(id=owner).handle

            try:
                obj = bluesky.to_as1(self.bsky, repo_did=owner, repo_handle=handle,
                                     uri=self.key.id(), pds=ATProto.pds_for(self),
                                     # WARNING: keep this None! Object.as1 is high
                                     # volume. passing a real DatastoreClient triggers
                                     # a ton of datastore lookups and remote fetches
                                     client=None)
            except (ValueError, RequestException):
                logger.info(f"Couldn't convert to AS1", exc_info=True)
                return None

            if not obj:
                return None

        elif self.mf2:
            obj = microformats2.json_to_object(self.mf2,
                                               rel_urls=self.mf2.get('rel-urls'))
            use_urls_as_ids(obj)

            # use fetched final URL as id, not u-url
            # https://github.com/snarfed/bridgy-fed/issues/829
            # ...but only if it's on the same domain. otherwise a page could
            # redirect to another site's URL and claim its id.
            if url := self.mf2.get('url'):
                obj['id'] = url
                if self.key:
                    key_id = self.key.id()
                    if ('#' in key_id
                            or domain_from_link(key_id) != domain_from_link(url)):
                        obj['id'] = key_id

            # bot user activities' actor/author and id/url
            if self.key and (proto := Protocol.for_bridgy_subdomain(self.key.id())):
                if util.domain_or_parent_in(as1.get_owner(obj), BLOG_REDIRECT_DOMAINS):
                    logger.debug(f'overriding actor/author with {proto.bot_user_id()}')
                    obj['actor'] = obj['author'] = proto.bot_user_id()

                if util.domain_or_parent_in(url or obj.get('id'),
                                            BLOG_REDIRECT_DOMAINS):
                    logger.debug(f'overriding id/url with {self.key.id()}')
                    obj['id'] = obj['url'] = self.key.id()

            # otherwise, if no owner, default it to the user's domain
            id = self.key.id() if self.key else obj.get('id')
            if not as1.get_owner(obj) and (domain := domain_from_link(id)):
                obj['author'] = domain

        elif self.nostr:
            obj = granary.nostr.to_as1(self.nostr)

        elif self.farcaster:
            msgs = [Message.FromString(b) for b in self.farcaster]
            client = PROTOCOLS['farcaster'].client()
            # a single USER_DATA_ADD message is still profile data, not a cast
            # or other object, so it needs the MessagesResponse wrapper too
            if (len(msgs) > 1
                or granary.farcaster.deserialize(msgs[0]).type
                    == MESSAGE_TYPE_USER_DATA_ADD):
                obj = granary.farcaster.to_as1(MessagesResponse(messages=msgs),
                                               client=client)
            else:
                # client fetches @-mentioned users' usernames
                obj = granary.farcaster.to_as1(msgs[0], client=client)

        else:
            return None

        # populate id if necessary
        if self.key:
            obj.setdefault('id', self.key.id())

        if util.domain_or_parent_in(obj.get('id'), IMAGE_PROXY_DOMAINS):
           as1.prefix_urls(obj, 'image', IMAGE_PROXY_URL_BASE)

        if self.extra_as1:
            extra = copy.deepcopy(self.extra_as1)
            for field, val in extra.items():
                if field in ('@context', 'alsoKnownAs'):
                    # merge
                    obj[field] = util.get_list(obj, field)
                    for elem in util.get_list(extra, field):
                        util.add(obj[field], elem)
                elif field == 'urls':
                    # normalize URLs and merge
                    urls = util.get_list(obj, 'urls') or util.get_list(obj, 'url')
                    obj['urls'] = as1.merge_urls(urls, util.get_list(extra, 'urls'))
                else:
                    # overwrite
                    obj[field] = val

        # marshal to bytes instead of storing the object dict directly
        # because unmarshalling is 2-3x as fast as deepcopy, and safer
        # since the stored dict can't accidentally be mutated
        self._as1_cache = marshal.dumps(obj)
        self._as1_cache_fingerprint = fingerprint

        return obj

    @ndb.ComputedProperty
    def type(self):  # AS1 objectType, or verb if it's an activity
        if self_as1 := self.as1:
            return as1.object_type(self_as1)

    def _in_reply_to(self):
        """Keys of the :class:`Object`\\s this object is in reply to.

        They may or may not exist in the datastore. Their ids should already be
        resolved to their original protocol and normalized; :meth:`resolve_ids`
        and :meth:`normalize_ids` do that, in place, before we're put.

        Only this object's own ``inReplyTo``, not any inner object's, eg a share
        of a reply isn't itself a reply.
        """
        if not (self_as1 := self.as1):
            return []

        return [ndb.Key(Object, id) for id in as1.get_ids(self.as1, 'inReplyTo')]

    in_reply_to = ndb.ComputedProperty(_in_reply_to, repeated=True)

    def _expire(self):
        """Automatically delete most Objects after a while using a TTL policy.

        https://cloud.google.com/datastore/docs/ttl

        They recommend not indexing TTL properties:
        https://cloud.google.com/datastore/docs/ttl#ttl_properties_and_indexes
        """
        now = self.updated or util.now()

        if self.deleted:
            return now + timedelta(days=1)
        elif (self.copies
              or self.raw or self.is_csv
              or self.type in DONT_EXPIRE_OBJECT_TYPES
              # we're the origin for these, so we can't re-fetch them
              or self.source_protocol == 'ui'
              or self.key.id().startswith('internal:')
              or self.key.id().startswith('ui:')):
            return None
        elif self.type in EXPIRE_LATE_OBJECT_TYPES:
            return now + OBJECT_LATE_EXPIRE_AGE

        return now + OBJECT_EARLY_EXPIRE_AGE

    expire = ndb.ComputedProperty(_expire, indexed=False)

    def _pre_put_hook(self):
        """
        * Validate that at:// URIs have DIDs
        * Validate that Nostr ids are nostr:[hex] ids
        * Validate that multi-element farcaster lists are all USER_DATA_ADD messages
        * Set/remove the activity label
        * Strip @context from as2 (we don't do LD) to save disk space
        * Block storing DMs, since they may contain secrets (eg passwords)
        * Require DIDs to have their DID docs in raw
        * Report objects without owners to Error Reporting, since :meth:`check_owner`
          can 't authorize them
        """
        self_as1 = self.as1
        id = self.key.id()
        assert not as1.is_dm(self_as1), f"shouldn't store DM {id}"

        if id.startswith('did:'):
            assert self.raw, f'DID {id} has no raw'

        if self_as1 and not as1.get_owner(self_as1):
            report_error('Storing ownerless object',
                         user=f'{as1.object_type(self_as1)} {id}')

        if len(self.farcaster) > 1:
            for msg in self.farcaster:
                data = Message.FromString(msg).data
                assert data.type == MESSAGE_TYPE_USER_DATA_ADD, f'multi-element farcaster lists must be all USER_DATA_ADD messages; got {data}'

        if self.as2:
           self.as2.pop('@context', None)
           for field in 'actor', 'attributedTo', 'author', 'object':
               for val in util.get_list(self.as2, field):
                   if isinstance(val, dict):
                       val.pop('@context', None)

        # internal objects are authored by a user on another protocol, so we need
        # their key to know which
        if self.source_protocol == 'ui':
            assert self.users, f'internal object {id} has no users'

        def check_id(id, proto):
            if proto in (None, 'ui'):
                return

            assert PROTOCOLS[proto].owns_id(id) is not False, \
                f'Protocol {PROTOCOLS[proto].LABEL} does not own id {id}'

            if proto == 'nostr':
                assert id.startswith('nostr:'), id
                assert granary.nostr.ID_RE.match(id.removeprefix('nostr:')), id

            elif proto == 'atproto':
                assert id.startswith('at://') or id.startswith('did:'), id
                if id.startswith('at://'):
                    repo, _, _ = parse_at_uri(id)
                    if not repo.startswith('did:'):
                        # TODO: if we hit this, that means the AppView gave us an AT
                        # URI with a handle repo/authority instead of DID. that's
                        # surprising! ...if so, and if we need to handle it, add a
                        # new arroba.did.canonicalize_at_uri() function, then use it
                        # here, or before.
                        raise ValueError(f'at:// URI ids must have DID repos; got {id}')

        check_id(id, self.source_protocol)
        for target in self.copies:
            check_id(target.uri, target.protocol)

    def _post_put_hook(self, future):
        # TODO: assert that as1 id is same as key id? in pre put hook?
        logger.debug(f'Wrote {self.key}')

    def html_link(self):
        """Returns an HTML link to this object's user-facing web URL, if any.

        Returns:
          str or None:
        """
        self_as1 = self.as1 or {}
        if self.extra_as1:
            self_as1.update(self.extra_as1)

        url = self_as1.get('url') or self.key.id()
        return util.pretty_link(url, text=self_as1.get('displayName'))

    def check_owner(self, authed_as):
        """Checks that a user is allowed to modify this object.

        Implements basic authorization for creates, updates, and deletes.
        ``authed_as`` must be one of this object's owners, from
        :func:`granary.as1.get_owners`. Actor objects are also owned by themselves.
        Objects with data but no owners can only be modified by Bridgy Fed itself.

        https://www.w3.org/wiki/ActivityPub/Primer/Authentication_Authorization

        Args:
          authed_as (str): authenticated user id

        Raises:
          :class:`werkzeug.exceptions.Forbidden` if ``authed_as`` isn't an owner
        """
        if not self.as1:
            return

        proto = self.owner_protocol()
        assert proto, self.source_protocol
        owners = [ids.normalize_user_id(id=owner, proto=proto)
                  for owner in as1.get_owners(self.as1)]
        if self.type in as1.ACTOR_TYPES:
            owners.append(self.key.id())

        user_id = ids.normalize_user_id(id=authed_as, proto=proto)
        profile_id = ids.profile_id(id=authed_as, proto=proto)
        if (user_id not in owners and profile_id not in owners
                and authed_as not in (PRIMARY_DOMAIN,) + PROTOCOL_DOMAINS):
            report_error("Auth: Object: authed_as doesn't match owner",
                         user=f'{self.type} {self.key.id()} {user_id} {profile_id} authed_as {authed_as} owners {owners}')
            error(f"authed user {authed_as} ({user_id} {profile_id}) isn't {self.type} {self.key.id()} owner {owners}",
                  status=403)

    @classmethod
    def get_by_id(cls, id, authed_as=None, **kwargs):
        """Fetches the :class:`Object` with the given id, if it exists.

        Args:
          id (str)
          authed_as (str): optional; if provided, and a matching :class:`Object`
            already exists, checks it with :meth:`check_owner`.

        Returns:
          Object:

        Raises:
          :class:`werkzeug.exceptions.Forbidden` if ``authed_as`` doesn't match
            the existing object
        """
        obj = super().get_by_id(maybe_truncate_key_id(id), **kwargs)

        if obj and authed_as:
            obj.check_owner(authed_as)

        # TODO
        # if obj and obj.deleted:
        #     return None

        return obj

    @classmethod
    @ndb.transactional()
    def get_or_create(cls, id, authed_as=None, **props):
        """Returns an :class:`Object` with the given property values.

        If a matching :class:`Object` doesn't exist in the datastore, creates it
        first. Only populates non-False/empty property values in props into the
        object. Also populates the :attr:`new` and :attr:`changed` properties.

        Transactional so that we don't overwrite other writers' changes, eg to
        :attr:`copies`. Always reads from the datastore, not ndb's caches.

        Args:
          authed_as (str): optional; if provided, and a matching :class:`Object`
            already exists, its ``author`` or ``actor`` must contain this actor
            id. Implements basic authorization for updates and deletes.

        Returns:
          Object:

        Raises:
          :class:`werkzeug.exceptions.Forbidden` if ``authed_as`` doesn't match
            the existing object
        """
        key_id = maybe_truncate_key_id(id)
        obj = cls.get_by_id(key_id, authed_as=authed_as)

        if not obj:
            obj = Object(id=key_id, **props)
            obj.new = True
            obj.changed = False
            obj.put()
            return obj

        if orig_as1 := obj.as1:
            # get_by_id() checks authorization if authed_as is set. make sure
            # it's always set for existing objects.
            assert authed_as

        dirty = False
        for prop, val in props.items():
            assert not isinstance(getattr(Object, prop), ndb.ComputedProperty)
            if prop in ('copies', 'feed', 'notify', 'users'):
                # merge repeated fields
                for elem in val:
                    if obj.add(prop, elem):
                        dirty = True
            elif val is not None and val != getattr(obj, prop):
                setattr(obj, prop, val)
                if (prop in ('as2', 'bsky', 'csv', 'mf2', 'nostr', 'raw')
                        and not props.get('our_as1')):
                    obj.our_as1 = None
                dirty = True

        obj.new = False
        obj.changed = obj.activity_changed(orig_as1)
        if dirty:
            obj.put()
        return obj

    @ndb.transactional()
    def put_keep_copies(self):
        """Stores this object without losing the stored object's :attr:`copies`.

        Other requests may have added copies since we loaded or created this object.
        Ignores the stored object's copies if it's deleted, since they are too.
        """
        stored = self.key.get()
        if stored and not stored.deleted:
            for copy in stored.copies:
                self.add('copies', copy)

        self.put()

    def id_as(self, to_proto):
        """Returns this object's id in a different protocol.

        Args:
          to_proto (str or Protocol)

        Returns:
          str or None: None if ``to_proto`` is a ``HAS_COPIES`` protocol and has no
            copy of this object
        """
        if isinstance(to_proto, str):
            to_proto = PROTOCOLS[to_proto]

        from_ = PROTOCOLS.get(self.source_protocol)
        assert from_, f'{self.key.id()} has no source_protocol'
        return ids.translate_object_id(id=self.key.id(), from_=from_, to=to_proto,
                                       owner=self.owner_protocol())

    @staticmethod
    def from_request():
        """Creates and returns an :class:`Object` from form-encoded JSON parameters.

        Note that this reads the `users` param, one or more URL-safe ndb keys of
        users to populate into :attr:`Object.users`, but :meth:`Object.to_request`
        *doesn't* populate `users`!

        Parameters:
          obj_id (str): id of :class:`models.Object` to handle
          *: If ``obj_id`` is unset, all other parameters are properties for a
            new :class:`models.Object` to handle
        """
        if obj_id := request.form.get('obj_id'):
            return Object.get_by_id(obj_id)

        props = {field: request.form.get(field)
                 for field in ('id', 'source_protocol')}

        for json_prop in 'as2', 'bsky', 'mf2', 'our_as1', 'nostr', 'raw':
            if val := request.form.get(json_prop):
                props[json_prop] = json_loads(val)

        if val := request.form.getlist('fc'):
            props['farcaster'] = [text_format.Parse(v, Message()).SerializeToString()
                                  for v in val]

        if val := request.form.getlist('users'):
            props['users'] = [ndb.Key(urlsafe=v) for v in val]

        obj = Object(**props)
        if not obj.key and obj.as1:
            if id := obj.as1.get('id'):
                obj.key = ndb.Key(Object, id)

        return obj

    def to_request(self):
        """Returns a query parameter dict representing this :class:`Object`.

        Note that this doesn't populate :attr:`Object.users` into a `users` param,
        but :meth:`Object.from_request` does read it.
        """
        form = {}

        for json_prop in 'as2', 'bsky', 'mf2', 'nostr', 'our_as1', 'raw':
            if val := getattr(self, json_prop, None):
                form[json_prop] = json_dumps(val, sort_keys=True)

        if self.farcaster:
            form['fc'] = [
                text_format.MessageToString(Message.FromString(val), as_one_line=True,
                                            use_short_repeated_primitives=True)
                for val in self.farcaster
            ]

        for prop in ['source_protocol']:
            if val := getattr(self, prop):
                form[prop] = val

        if self.key:
            form['id'] = self.key.id()

        return form

    def activity_changed(self, other_as1):
        """Returns True if this activity is meaningfully changed from ``other_as1``.

        ...otherwise False.

        Used to populate :attr:`changed`.

        Args:
          other_as1 (dict): AS1 object, or none
        """
        # ignore inReplyTo since we translate it between protocols
        return (as1.activity_changed(self.as1, other_as1, inReplyTo=False)
                if self.as1 and other_as1
                else bool(self.as1) != bool(other_as1))

    def actor_link(self, image=True, sized=False, user=None):
        """Returns a pretty HTML link with the actor's name and picture.

        TODO: unify with :meth:`User.html_link`?

        Args:
          image (bool): whether to include an ``img`` tag with the actor's picture
          sized (bool): whether to set an explicit (``width=32``) size on the
            profile picture ``img`` tag
          user (User): current user

        Returns:
          str:
        """
        attrs = {'class': 'h-card u-author'}

        if user and user.key in self.users:
            # outbound; show a nice link to the user
            return user.html_link(handle=False, pictures=True)

        proto = self.owner_protocol()
        actor = None
        if self.as1:
            actor = (as1.get_object(self.as1, 'actor')
                     or as1.get_object(self.as1, 'author'))
            # hydrate from datastore if available
            # TODO: optimize! this is called serially in loops, eg in home.html
            if set(actor.keys()) == {'id'} and proto:
                actor_obj = proto.load(actor['id'], remote=False)
                if actor_obj and actor_obj.as1:
                    actor = actor_obj.as1

        if not actor:
            return Markup('')
        elif set(actor.keys()) == {'id'}:
            if not util.is_web(actor['id']):
                return escape(actor['id'])
            return common.pretty_link(actor['id'], attrs=attrs, user=user)

        url = as1.get_url(actor)
        if not util.is_web(url):
            url = ''
        name = actor.get('displayName') or actor.get('username') or ''
        img_url = util.get_url(actor, 'image')
        if not image or not util.is_web(img_url):
            return common.pretty_link(url, text=name, attrs=attrs, user=user)

        logo = ''
        if proto:
            logo = Markup('<span class="logo" title="{title}">{logo}</span>').format(
                title=self.__class__.__name__, logo=proto.LOGO_HTML or proto.LOGO_EMOJI)

        return Markup("""\
        {logo}
        <a class="h-card u-author" href="{url}" title="{name}">
          <img class="profile" src="{img_url}" {width}/>
          <span style="unicode-bidi: isolate">{short_name}</span>
        </a>""").format(logo=logo, url=url, name=name, img_url=img_url,
                        width=Markup('width="32"') if sized else '',
                        short_name=util.ellipsize(name, chars=40))

    def get_external_id(self, to_proto, remote=None):
        """Returns this object's copy in a given protocol that we don't manage, if any.

        For example, if this object was bridged by another bridge, or published by a
        multi-protocol server, eg with
        `FEP-fffd proxy links <https://codeberg.org/fediverse/fep/src/branch/main/fep/fffd/fep-fffd.md>`_ .

        If ``to_proto`` doesn't use copies, eg ActivityPub or Web, this can't tell
        whether we've bridged this object there. Callers need to check that
        themselves, eg whether its owner is enabled for ``to_proto``.

        Links on our domains don't count, and neither do objects on our domains, eg
        blog redirects under :const:`ids.INTERNAL_PATH_PREFIX`. Proxy links are
        unverified, so we only trust them if the linked object's owner on
        ``to_proto`` is this object's author, from either side: this object's author
        links to the owner, or the owner links back to the author, both via
        :meth:`User.get_external_id`. If this object is its author's profile, the
        linked object must be that account itself. Web authors also own anything on
        their own domain, eg from the WordPress ActivityPub plugin.

        Args:
          to_proto (:class:`Protocol` subclass)
          remote (bool): passed through to :meth:`Protocol.load` when loading the
            linked object, and the author's and owner's profiles if they're not
            stored users

        Returns:
          str: id of the copy, normalized with :func:`ids.normalize_object_id`,
            or :func:`ids.normalize_user_id` for profiles, or
            None if this object doesn't link to one, or if it's native to
            ``to_proto`` or we have a copy of it there

        """
        if (self.get_copy(to_proto) or not (obj_as1 := self.as1)
                or util.domain_or_parent_in(self.key.id(), [SUPERDOMAIN])):
            return None

        def load_user(proto, id):
            # stored user, or unsaved user with their profile, just to check their
            # proxy links
            if user := proto.get_by_id(id, allow_opt_out=True):
                return user
            if profile_id := ids.profile_id(id=id, proto=proto):
                if profile := proto.load(profile_id, remote=remote, raise_=False):
                    return proto(id=id, obj=profile)
            return proto(id=id)

        author_id = author_proto = is_profile = None
        author_external_id = False  # not loaded yet

        for link in as1.get_rel_links(obj_as1, url_prefixes=to_proto.URI_PREFIXES,
                                      mime_types=to_proto.MIME_TYPES):
            uri = link['value']
            if util.domain_or_parent_in(uri, [SUPERDOMAIN]):
                continue

            if author_external_id is False:
                if not ((author_id := as1.get_owner(obj_as1))
                        and (author_proto := self.owner_protocol(remote=False))):
                    common.report_error(
                        'Ignoring external id, no author',
                        user=f'{self.key.id()} external id {uri} on {to_proto.LABEL}')
                    return None
                author = load_user(author_proto, author_id)
                author_external_id = author.get_external_id(to_proto)
                is_profile = author.is_profile(self)

            normalize = ids.normalize_user_id if is_profile else ids.normalize_object_id
            if not (normalized := normalize(id=uri, proto=to_proto)):
                continue

            # web users own their domain, so they own everything on it
            if (author_proto.LABEL == 'web'
                    and util.domain_from_link(normalized) == util.domain_from_link(author_id)):
                return normalized

            if is_profile:
                # the external object is the author's account itself
                owner = normalized
            else:
                owner = None
                external_obj = to_proto.load(normalized, remote=remote, raise_=False)
                if external_obj and (owner_id := as1.get_owner(external_obj.as1)):
                    owner = ids.normalize_user_id(id=owner_id, proto=to_proto)

            # check that the external object's owner is this object's author, from
            # either side: the author links to the owner, or the owner links back
            if owner:
                if owner == author_external_id:
                    return normalized

                user_id = load_user(to_proto, owner).get_external_id(author_proto)
                author_id = ids.normalize_user_id(id=author_id, proto=author_proto)
                if user_id == author_id:
                    return normalized

            common.report_error(
                'Ignoring external id, not owned by author',
                user=f'{self.key.id()} external id {normalized} on {to_proto.LABEL}, author {author_id} external id {author_external_id} owner {owner}')

    def get_copy(self, proto):
        """Returns the id for the copy of this object in a given protocol.

        ...or None if no such copy exists. If ``proto`` is ``source_protocol``,
        returns this object's key id.

        TODO: for some protocols, we should try harder to find the *right* copy id.
        Eg if if copies has some old garbage entries for this protocol, and we can
        tell that they don't belong to the user's copy account in this protocol, eg
        if the DID in the at:// URI doesn't match, we should skip those and look for
        the matching copy. We'd need the user here though.
        This would help with or fix:
        https://console.cloud.google.com/errors/detail/COK22a6w4O2JVg;locations=global;time=P30D?project=bridgy-federated

        ...or for articles, when we're processing eg a repost or quote post, we
        generally want the app.bsky.feed.post instead of the site.standard.document.

        TODO: for ATProto, let callers choose which lexicon family's copy they
        want, eg ``so.sprk.feed.post`` instead of ``app.bsky.feed.post`` for the
        subject of a Spark reply, like, or repost.

        Args:
          proto (str or :class:`Protocol` subclass)

        Returns:
          str:
        """
        if not isinstance(proto, str):
            proto = proto.LABEL

        copies = self.get_copies(proto)
        if not copies:
            return None

        # for ATProto, prefer app.bsky.feed.post, since callers generally use this
        # for replies, quotes, reposts, etc, then ids from types in
        # granary.bluesky.FROM_AS1_TYPES order, eg for actors,
        # app.bsky.actor.profile over site.standard.publication
        # https://github.com/snarfed/bridgy-fed/issues/2775
        if proto == 'atproto':
            for type in (('app.bsky.feed.post',)
                         + tuple(bluesky.FROM_AS1_TYPES.get(self.type, ()))):
                for copy in copies:
                    _, coll, _ = parse_at_uri(copy)
                    if type == coll:
                        return copy

        return copies[0]

    def get_copies(self, proto):
        """Returns all ids of copies of this object in a given protocol.

        If ``proto`` is ``source_protocol``, returns this object's key id.

        Args:
          proto (str or :class:`Protocol` subclass)

        Returns:
          list of str:
        """
        if not isinstance(proto, str):
            proto = proto.LABEL

        if self.source_protocol == proto:
            return [self.key.id()]

        return [copy.uri for copy in self.copies if copy.protocol == proto]

    def resolve_ids(self, remote=False):
        """Replaces "copy" ids, subdomain ids, etc with their originals.

        The end result is that all ids are original "source" ids, ie in the
        protocol that they first came from.

        Specifically, resolves:

        * ids in :class:`User.copies` and :class:`Object.copies`, eg ATProto
          records and Nostr events that we bridged, to the ids of their
          original objects in their source protocol, eg
          ``at://did:plc:abc/app.bsky.feed.post/123`` => ``https://mas.to/@user/456``.
        * Bridgy Fed subdomain URLs to the ids embedded inside them, eg
          ``https://bsky.brid.gy/ap/did:plc:xyz`` => ``did:plc:xyz``
        * ATProto bsky.app URLs to their DIDs or `at://` URIs, eg
          ``https://bsky.app/profile/a.com`` => ``did:plc:123``
        * if ``remote`` is True, user-facing URLs to the canonical ids of what
          they point at, with :meth:`protocol.Protocol.resolve_user_id` and
          :meth:`protocol.Protocol.resolve_object_id`, eg
          ``https://mas.to/@user/456`` =>
          ``https://mas.to/users/user/statuses/456``

        ...in these AS1 fields, in place, on both this object and its inner
        ``object``\\ s:

        * ``id``
        * ``actor``
        * ``author``
        * ``inReplyTo``
        * ``object``
        * ``attachments.[objectType=note].id``
        * ``tags.[objectType=mention].url``

        :meth:`protocol.Protocol.translate_ids` is partly the inverse of this.
        Much of the same logic is duplicated there!

        TODO: unify with :meth:`normalize_ids`, :meth:`Object.normalize_ids`.

        Args:
          remote (bool): whether to resolve ids over the network. Off by default
            since we're called from :meth:`protocol.Protocol.load`, which would
            otherwise recurse up the whole reply chain. Never resolves ``actor``
            or ``author``; :meth:`protocol.Protocol.receive` has already
            authenticated those by the time it calls us.
        """
        from protocol import Protocol

        if not self.as1:
            return

        logger.debug(f'Resolving ids for {self.key.id()}')

        # extract ids, strip Bridgy Fed subdomain URLs
        outer_obj = unwrap(self.as1)
        inner_objs = as1.get_objects(outer_obj)
        replaced = outer_obj != self.as1
        self_proto = PROTOCOLS.get(self.source_protocol)

        def original_id(id, kind):
            """Returns the original id for a copy id, or None if there isn't one."""
            if not self_proto or not self_proto.HAS_COPIES:
                return None

            if kind is ids.IdType.USER and (orig := get_original_user_key(id)):
                return orig.id()
            elif kind is ids.IdType.OBJECT and (orig := get_original_object_key(id)):
                return orig.id()

        def resolved_id(id, kind):
            """Returns the canonical id for a user-facing URL, or None."""
            if Object.get_by_id(id):
                # we already have this id, so it's canonical
                return None

            if proto := Protocol.for_id(id):
                fn = (proto.resolve_user_id if kind is ids.IdType.USER
                      else proto.resolve_object_id)
                if (resolved := fn(id)) != id:
                    return resolved

        def replace(val, kind, remote=False):
            """Replaces ``val``'s id with its original, if it has one.

            Args:
              val (str or dict): id or AS1 object
              kind (ids.IdType or None)
              remote (bool): whether to also resolve over the network
            """
            id = val.get('id') if isinstance(val, dict) else val
            if not id:
                return val

            # if we can't tell which kind of id this is, try both. copy lookups
            # are local, so trying both is cheap; resolving is a network fetch,
            # so only do that once, for the more likely kind.
            kinds = [kind] if kind else [ids.IdType.OBJECT, ids.IdType.USER]

            new_id = None
            for k in kinds:
                if new_id := original_id(id, k):
                    break
            if not new_id and remote:
                new_id = resolved_id(id, kinds[0])

            if not new_id:
                return val

            nonlocal replaced
            replaced = True
            logger.debug(f'Resolved id {id} to {new_id}')

            if isinstance(val, dict) and util.trim_nulls(val).keys() > {'id'}:
                val['id'] = new_id
                return val

            return new_id

        # actually replace ids
        for obj in [outer_obj] + inner_objs:
            for tag in as1.get_objects(obj, 'tags'):
                if tag.get('objectType') == 'mention':
                    tag['url'] = replace(tag.get('url'), ids.IdType.USER,
                                         remote=remote)
            for att in as1.get_objects(obj, 'attachments'):
                if att.get('objectType') == 'note':
                    att['id'] = replace(att.get('id'), ids.IdType.OBJECT,
                                        remote=remote)
            # we never resolve actor or author remotely; receive has already
            # authenticated them by the time it calls us
            for field, kind, field_remote in (('actor', ids.IdType.USER, False),
                                              ('author', ids.IdType.USER, False),
                                              ('inReplyTo', ids.IdType.OBJECT, remote)):
                obj[field] = [replace(val, kind, remote=field_remote)
                              for val in util.get_list(obj, field)]
                if len(obj[field]) == 1:
                    obj[field] = obj[field][0]

        # an object may be either an object (eg repost) or a user (eg follow).
        # ask the id itself which it is, and if it can't say, go by the verb.
        # a block's object may be either, eg a blocklist, so leave it unknown.
        #
        # a create/update/delete's object is our own content, not a reference to
        # someone else's, so never resolve it remotely.
        outer_type = as1.object_type(outer_obj)
        object_remote = remote and outer_type not in as1.CRUD_VERBS
        if outer_type == 'block':
            default_kind = None
        elif outer_type in as1.VERBS_WITH_ACTOR_OBJECT:
            default_kind = ids.IdType.USER
        else:
            default_kind = ids.IdType.OBJECT

        objects = []
        for inner_obj in inner_objs:
            kind = default_kind
            if inner_id := inner_obj.get('id'):
                if inner_proto := Protocol.for_id(inner_id, remote=False):
                    kind = inner_proto.id_type(inner_id) or default_kind
            objects.append(replace(inner_obj, kind, remote=object_remote))

        outer_obj['object'] = objects[0] if len(objects) == 1 else objects

        if replaced:
            self.our_as1 = as1.trim_nulls(outer_obj)

    def normalize_ids(self):
        """Normalizes ids to their protocol's canonical representation, if any.

        For example, normalizes ATProto ``https://bsky.app/...`` URLs to DIDs
        for profiles, ``at://`` URIs for posts.

        Modifies this object in place.

        TODO: unify with :meth:`resolve_ids`, :meth:`Protocol.translate_ids`.
        """
        from protocol import Protocol

        if not self.as1:
            return

        logger.debug(f'Normalizing ids for {self.key.id()}')
        outer_obj = self.as1
        inner_objs = as1.get_objects(outer_obj)
        replaced = False

        def replace(val, translate_fn):
            nonlocal replaced

            orig = val.get('id') if isinstance(val, dict) else val
            if not orig:
                return val

            proto = Protocol.for_id(orig, remote=False)
            if not proto:
                return val

            translated = translate_fn(id=orig, from_=proto, to=proto)
            if translated and translated != orig:
                # logger.debug(f'Normalized {proto.LABEL} id {orig} to {translated}')
                replaced = True
                if isinstance(val, dict):
                    val['id'] = translated
                    return val
                else:
                    return translated

            return val

        # actually replace ids
        for obj in [outer_obj] + inner_objs:
            for tag in as1.get_objects(obj, 'tags'):
                if tag.get('objectType') == 'mention':
                    tag['url'] = replace(tag.get('url'), ids.translate_user_id)
            for field in ['actor', 'author', 'inReplyTo']:
                fn = (ids.translate_object_id if field == 'inReplyTo'
                      else ids.translate_user_id)
                obj[field] = [replace(val, fn) for val in util.get_list(obj, field)]
                if len(obj[field]) == 1:
                    obj[field] = obj[field][0]

        outer_obj['object'] = []
        outer_type = as1.object_type(outer_obj)
        for inner_obj in inner_objs:
            if outer_type == 'block':
                # a block's object may be a user or an object, eg a blocklist
                translate_fn = ids.translate_id
            elif outer_type in as1.VERBS_WITH_ACTOR_OBJECT:
                translate_fn = ids.translate_user_id
            else:
                translate_fn = ids.translate_object_id
            got = replace(inner_obj, translate_fn)
            if isinstance(got, dict) and util.trim_nulls(got).keys() == {'id'}:
                got = got['id']

            outer_obj['object'].append(got)

        if len(outer_obj['object']) == 1:
            outer_obj['object'] = outer_obj['object'][0]

        if replaced:
            self.our_as1 = as1.trim_nulls(outer_obj)

    def owner_protocol(self, remote=True):
        """Wrapper around :attr:`source_protocol` that handles :class:`UIProtocol`.

        Args:
          remote (bool): passed through to :meth:`protocol.Protocol.for_id`

        Returns:
          Protocol subclass: :attr:`source_protocol` *unless* it's None or
            :class:`UIProtocol`, in which case returns the protocol of the first
            :attr:`users` key, or if there are none, infers and returns
            ``author``'s or ``actor``'s protocol instead.
        """
        from protocol import Protocol
        from ui import UIProtocol

        if self.source_protocol not in (None, 'ui'):
            proto = PROTOCOLS.get(self.source_protocol)
        elif self.users:
            proto = PROTOCOLS_BY_KIND[self.users[0].kind()]
        else:
            proto = Protocol.for_id(as1.get_owner(self.as1), remote=remote)

        # internal objects' authors are always on a real protocol
        assert proto != UIProtocol, self.key
        return proto

    @cached_property
    def domain_blocklist(self):
        """Returns the domains in the domain blocklist in :attr:`raw` or :attr:`csv`.

        If :attr:`raw` is a list, returns it directly. Otherwise extracts the
        'domain' or '#domain' column from :attr:`csv`.

        TODO: unify with :meth:`filters.blocklist_items`

        Returns:
          list of str: domain names, or empty list if neither :attr:`raw` nor
            :attr:`csv` is populated or parseable.
        """
        assert not (self.raw and self.csv)

        if self.raw:
            return [val.split('#')[0].strip().lower() for val in self.raw]

        if not self.csv:
            return []

        try:
            reader = csv.DictReader(io.StringIO(self.csv))
        except csv.Error:
            return []

        if 'domain' in reader.fieldnames:
            col = 'domain'
        elif '#domain' in reader.fieldnames:
            col = '#domain'
        else:
            return []

        return [row[col] for row in reader
                if row[col] and row[col] not in DOMAIN_BLOCKLIST_CANARIES]

    def domain_blocklist_matches(self, user_or_id):
        """Returns True if ``user_or_id`` is in this domain blocklist, False otherwise.

        For users, looks at id, handle, and delivery target.

        Args:
          user_or_id (User or str)

        Returns:
          bool:

        Raises:
          AssertionError: if this object is not a domain blocklist
        """
        assert self.is_csv or self.csv or isinstance(self.raw, list)

        if isinstance(user_or_id, User):
            user = user_or_id
            inputs = [user.key.id(), user.handle_as_domain]
            if user.obj:
                inputs.append(user.target_for(user.obj))
        else:
            inputs = [user_or_id]

        for input in inputs:
            if domain := util.domain_from_link(input):
                if (util.domain_or_parent_in(domain, self.domain_blocklist)
                        and not util.domain_or_parent_in(domain, domains.DOMAINS)):
                    logger.info(f'{input} matches domain blocklist {self.key.id()}')
                    return True


class Follower(ndb.Model):
    """A follower of a Bridgy Fed user."""
    STATUSES = ('active', 'inactive', 'dormant', 'server-down')
    REASONS = ('requested', 'bounce')

    from_ = ndb.KeyProperty(name='from', required=True)
    """The follower."""
    to = ndb.KeyProperty(required=True)
    """The followee, ie the user being followed."""

    follow = ndb.KeyProperty(Object)
    """The last follow activity."""
    status = ndb.StringProperty(choices=STATUSES, default='active')
    """Whether this follow is active or not.

    ``dormant`` means the followee isn't bridged (yet), so the follow can't be
    delivered. If they enable the bridge, we notify the follower.
    """
    reason = ndb.StringProperty(choices=REASONS)
    """Optional explanation for this follow's :attr:`status`, eg why it's
    dormant. One of :attr:`REASONS`."""

    created = ndb.DateTimeProperty(auto_now_add=True)
    updated = ndb.DateTimeProperty(auto_now=True)

    # OLD. some stored entities still have these; do not reuse.
    # src = ndb.StringProperty()
    # dest = ndb.StringProperty()
    # last_follow = JsonProperty()

    def _pre_put_hook(self):
        # we're a bridge! stick with bridging.
        assert self.from_.kind() != self.to.kind(), f'from {self.from_} to {self.to}'

    def _post_put_hook(self, future):
        logger.debug(f'Wrote {self.key}')

    @classmethod
    @ndb.transactional()
    def get_or_create(cls, *, from_, to, **kwargs):
        """Returns a Follower with the given ``from_`` and ``to`` users.

        Transactional so that concurrent calls don't create duplicates.

        If a matching :class:`Follower` doesn't exist in the datastore, creates
        it first.

        If ``status='dormant'`` is passed and the existing Follower is
        ``active``, the existing Follower is returned unchanged: we never
        downgrade an active Follower to dormant.

        Args:
          from_ (User or Key)
          to (User or Key)

        Returns:
          Follower:
        """
        from_key = from_ if isinstance(from_, ndb.Key) else from_.key
        to_key = to if isinstance(to, ndb.Key) else to.key

        assert from_key
        assert to_key

        follower = Follower.query(Follower.from_ == from_key,
                                  Follower.to == to_key,
                                  ).get()
        if not follower:
            follower = Follower(from_=from_key, to=to_key, **kwargs)
        elif kwargs:
            # update existing entity with new property values, eg to make an
            # inactive Follower active again
            for prop, val in kwargs.items():
                if (prop == 'status' and val == 'dormant'
                        and follower.status == 'active'):
                    # don't downgrade an active Follower to dormant
                    continue
                setattr(follower, prop, val)

        follower.put()
        return follower

    @staticmethod
    def fetch_page(collection, user):
        r"""Fetches a page of :class:`Follower`\s for a given user.

        Wraps :func:`fetch_page`. Paging uses the ``before`` and ``after`` query
        parameters, if available in the request.

        Args:
          collection (str): ``followers`` or ``following``
          user (User)

        Returns:
          (list of Follower, str, str) tuple: results, annotated with an extra
          ``user`` attribute that holds the follower or following :class:`User`,
          and new str query param values for ``before`` and ``after`` to fetch
          the previous and next pages, respectively
        """
        assert collection in ('followers', 'following'), collection

        filter_prop = Follower.to if collection == 'followers' else Follower.from_
        query = Follower.query(
            Follower.status == 'active',
            filter_prop == user.key,
        )

        followers, before, after = fetch_page(query, Follower, by=Follower.updated)
        users = ndb.get_multi(f.from_ if collection == 'followers' else f.to
                              for f in followers)
        User.load_multi(u for u in users if u)

        for f, u in zip(followers, users):
            f.user = u

        followers = [f for f in followers if f.user]

        # only show followers in protocols that this user is bridged into
        if collection == 'followers':
            followers = [f for f in followers if user.is_enabled(f.user)]

        return followers, before, after


class Cursor(StringIdModel):
    """The last cursor (eg sequence number) we've seen for an event stream.

    Examples:

    * https://atproto.com/specs/event-stream#sequence-numbers
    * https://snapchain.farcaster.xyz/reference/grpcapi/events
    * https://nips.nostr.com/1#from-client-to-relay-sending-events-and-creating-subscriptions

    Key id is generally ``[HOST][:PORT] [XRPC]``, where ``[METHOD]`` is the
    subscription/event stream method name. Specifically:

    * ATProto: host is the relay, no port; method name is NSID of the XRPC method for
      the event stream. For example, the cursor key id of the `subscribeRepos` on the
      production relay is ``bsky.network com.atproto.sync.subscribeRepos``.
    * Farcaster: host is the Snapchain hub, no port; method name is ``Subscribe``.
      For example. the current production cursor is
      ``crackle.farcaster.xyz Subscribe``.

    ``cursor`` is the latest event that we know we've seen, so when we re-subscribe,
    we should start at ``cursor + 1``.
    """
    cursor = ndb.IntegerProperty()
    ''
    created = ndb.DateTimeProperty(auto_now_add=True)
    ''
    updated = ndb.DateTimeProperty(auto_now=True)
    ''


def fetch_objects(query, by=None, user=None, max_age=None):
    """Fetches a page of :class:`Object` entities from a datastore query.

    Wraps :func:`fetch_page` and adds attributes to the returned
    :class:`Object` entities for rendering in ``objects.html``.

    Args:
      query (ndb.Query)
      by (ndb.model.Property): either :attr:`Object.updated` or
        :attr:`Object.created`
      user (User): current user
      max_age (datetime.timedelta): passed through to :func:`fetch_page`

    Returns:
      (list of Object, str, str) tuple:
      (results, new ``before`` query param, new ``after`` query param)
      to fetch the previous and next pages, respectively
    """
    assert by is Object.updated or by is Object.created
    objects, new_before, new_after = fetch_page(query, Object, by=by,
                                                max_age=max_age)
    objects = [o for o in objects if as1.is_public(o.as1) and not o.deleted]

    # synthesize human-friendly content for objects
    for i, obj in enumerate(objects):
        obj_as1 = obj.as1
        type = as1.object_type(obj_as1)

        # AS1 verb => human-readable phrase
        phrases = {
            'accept': 'accepted',
            'article': 'posted',
            'comment': 'replied',
            'delete': 'deleted',
            'follow': 'followed',
            'invite': 'is invited to',
            'issue': 'filed issue',
            'like': 'liked',
            'note': 'posted',
            'post': 'posted',
            'repost': 'reposted',
            'rsvp-interested': 'is interested in',
            'rsvp-maybe': 'might attend',
            'rsvp-no': 'is not attending',
            'rsvp-yes': 'is attending',
            'share': 'reposted',
            'stop-following': 'unfollowed',
            'undo': 'undid',
            'update': 'updated',
        }
        phrases.update({type: 'profile refreshed:' for type in as1.ACTOR_TYPES})

        obj.phrase = phrases.get(type, '')

        content = (obj_as1.get('content')
                   or obj_as1.get('displayName')
                   or obj_as1.get('summary'))
        if content:
            content = util.parse_html(content).get_text()

        urls = as1.object_urls(obj_as1)
        url = urls[0] if urls else None
        if url and not content:
            # heuristics for sniffing URLs and converting them to more friendly
            # phrases and user handles.
            # TODO: standardize this into granary.as2 somewhere?
            from activitypub import FEDI_URL_RE
            from atproto import COLLECTION_TO_TYPE, did_to_handle

            handle = suffix = ''
            if match := FEDI_URL_RE.match(url):
                handle = match.group('handle')
                if match.group('post_id'):
                    suffix = "'s post"
            elif match := BSKY_APP_URL_RE.match(url):
                handle = match.group('id')
                if match.group('tid'):
                    suffix = "'s post"
            elif match := AT_URI_RE.match(url):
                handle = match.group('repo')
                if coll := match.group('collection'):
                    suffix = f"'s {COLLECTION_TO_TYPE.get(coll) or 'post'}"
                url = bluesky.at_uri_to_web_url(url)
            elif url.startswith('did:'):
                handle = url
                url = bluesky.Bluesky.user_url(handle)

            if handle:
                if handle.startswith('did:'):
                    handle = did_to_handle(handle) or handle
                content = f'@{handle}{suffix}'

            if url:
                content = common.pretty_link(url, text=content, user=user)

        obj.content = (obj_as1.get('content')
                       or obj_as1.get('displayName')
                       or obj_as1.get('summary'))
        obj.url = as1.get_url(obj_as1)

        if type in ('like', 'follow', 'repost', 'share') or not obj.content:
            inner_as1 = as1.get_object(obj_as1)
            obj.inner_url = as1.get_url(inner_as1) or inner_as1.get('id')
            if obj.url:
                obj.phrase = common.pretty_link(
                    obj.url, text=obj.phrase, attrs={'class': 'u-url'}, user=user)
            if content:
                obj.content = content
                obj.url = url
            elif obj.inner_url:
                obj.content = common.pretty_link(obj.inner_url, max_length=50)

    return objects, new_before, new_after


@ndb.tasklet
def hydrate(obj, depth=HYDRATE_MAX_DEPTH):
    """Hydrates an AS1 object's actors, objects, and quoted posts, in place.

    Loads ``actor``, ``author``, ``object``, and quoted post attachments that are
    just ids from stored :class:`Object` s, if available, then recurses into
    them, eg a repost's original post's author, up to ``depth`` levels deep.
    Doesn't fetch anything remotely.

    Args:
      obj (dict): AS1 activity or object
      depth (int)

    Returns:
      google.cloud.ndb.tasklets.Future: wait on this before using ``obj``
    """
    def should_hydrate(val):
        return isinstance(val, str) or (
            isinstance(val, dict) and val.keys() <= {'id', 'objectType', 'author'})

    @ndb.tasklet
    def hydrate_field(parent, key):
        val = parent[key]
        id = val if isinstance(val, str) else val.get('id')
        if should_hydrate(val) and id:
            if key in ('actor', 'author'):
                # similar to Protocol.for_id, but doesn't hit the datastore.
                proto = next((p for p in set(PROTOCOLS.values())
                              if p and p.owns_id(id)), None)
                if proto:
                    # note that this does a blocking datastore get for Nostr ids.
                    # tolerable because Nostr isn't publicly launched.
                    id = ids.profile_id(id=id, proto=proto) or id

            loaded = yield Object.get_by_id_async(id)
            if loaded and loaded.as1:
                parent[key] = val = loaded.as1

        if isinstance(val, dict):
            yield hydrate(val, depth=depth - 1)

    if depth <= 0:
        return

    fields = [(obj, field) for field in ('actor', 'author', 'object')
              if obj.get(field)]
    if isinstance(atts := obj.get('attachments'), list):
        fields.extend((atts, i) for i, att in enumerate(atts)
                      if isinstance(att, dict)
                      and as1.object_type(att) in as1.POST_TYPES)

    yield [hydrate_field(parent, key) for parent, key in fields]


def filter_for_proto(objs, to_proto, raise_=False):
    """Filters out objects that shouldn't be visible in a given protocol.

    An object may be visible if it's public, not deleted, its owner has ``to_proto``
    enabled, and if ``to_proto`` uses copies, it has a copy.

    Also, reposts and replies are only visible in a given protocol if the original
    post they're reposting or replying to is also visible there.

    Args:
      objs (sequence of Object)
      to_proto (Protocol subclass)
      raise_ (bool): if True, raise on the first object that isn't bridged
        instead of filtering it out

    Returns:
      list of Object: the elements of ``objs`` that are bridged to ``to_proto``

    Raises:
      werkzeug.exceptions.HTTPException: if ``raise_`` is True and one of ``objs``
        isn't bridged
    """
    # load original objects for reposts, replies
    target_keys = [[ndb.Key(Object, id) for id in as1.get_ids(obj.as1, 'object')]
                   if obj.type == 'share' else obj.in_reply_to
                   for obj in objs]
    keys = list(set(itertools.chain(*target_keys)))
    # maps target Object key to Object
    targets = {t.key: t for t in ndb.get_multi(keys) if t and t.as1}

    # load owners
    owner_keys = {}  # maps Object key to owner User key
    for obj in itertools.chain(objs, targets.values()):
        if ((owner := as1.get_owner(obj.as1))
                and (proto := obj.owner_protocol(remote=False))):
            owner_keys[obj.key] = proto(id=owner).key

    keys = list(set(owner_keys.values()))
    # maps owner User key to User
    owners = dict(zip(keys, ndb.get_multi(keys)))
    for key, owner in list(owners.items()):
        if owner and owner.use_instead:
            owners[key] = owner.use_instead.get()

    # filter!
    visible = []
    for obj, keys in zip(objs, target_keys):
        for o in [obj] + [targets[key] for key in keys if key in targets]:
            if o is not obj and o.owner_protocol(remote=False) == to_proto:
                continue

            id = o.key.id()
            owner_key = owner_keys.get(o.key)
            owner = owners.get(owner_key)
            status = 404
            if o.deleted or o.type == 'delete':
                msg = 'Deleted'
                status = 410
            elif not as1.is_public(o.as1, unlisted=False):
                msg = 'Not found'
            elif to_proto.HAS_COPIES and not o.get_copy(to_proto):
                msg = f"{id} hasn't been bridged to {to_proto.LABEL}"
            elif owner_key and (not owner or owner.status
                                or not owner.is_enabled(to_proto)):
                msg = f"{id} owner {owner_key.id()} not found or isn't bridged to {to_proto.LABEL}"
            else:
                continue

            if raise_:
                error(msg, status=status)
            break
        else:
            visible.append(obj)

    return visible


def fetch_page(query, model_class, by=None, max_age=None):
    """Fetches a page of results from a datastore query.

    Uses the ``before`` and ``after`` query params (if provided; should be
    ISO8601 timestamps) and the ``by`` property to identify the page to fetch.

    Populates a ``log_url_path`` property on each result entity that points to a
    its most recent logged request.

    Args:
      query (google.cloud.ndb.query.Query)
      model_class (class)
      by (ndb.model.Property): paging property, eg :attr:`Object.updated`
        or :attr:`Object.created`
      max_age (datetime.timedelta): if provided, reject ``before``/``after``
        params older than this, and don't generate paging links past it

    Returns:
      (list of Object or Follower, str, str) tuple: (results, new_before,
      new_after), where new_before and new_after are query param values for
      ``before`` and ``after`` to fetch the previous and next pages,
      respectively
    """
    assert by

    now = util.now().replace(tzinfo=None)

    # if there's a paging param ('before' or 'after'), update query with it
    # TODO: unify this with Bridgy's user page
    def get_paging_param(param):
        val = request.values.get(param)
        if val:
            try:
                dt = util.parse_iso8601(val.replace(' ', '+'))
            except BaseException as e:
                error(f"Couldn't parse {param}, {val!r} as ISO8601: {e}")
            if dt.tzinfo:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            if max_age and now - dt > max_age:
                error(f'{param} is too old')
            return dt

    before = get_paging_param('before')
    after = get_paging_param('after')
    if before and after:
        error("can't handle both before and after")
    elif after:
        query = query.filter(by >= after).order(by)
    elif before:
        query = query.filter(by < before).order(-by)
    else:
        query = query.order(-by)

    query_iter = query.iter()
    results = sorted(itertools.islice(query_iter, 0, PAGE_SIZE),
                     key=lambda r: r.updated, reverse=True)

    # calculate new paging param(s)
    has_next = results and query_iter.probably_has_next()
    new_after = (
        before if before
        else results[0].updated if has_next and after
        else None)
    if new_after:
        new_after = new_after.isoformat()

    new_before = (
        after if after else
        results[-1].updated if has_next
        else None)
    if new_before and max_age and now - new_before > max_age:
        # don't link to pages older than the max paging age
        new_before = None
    if new_before:
        new_before = new_before.isoformat()

    return results, new_before, new_after


def load_user(handle_or_id, proto=None, create=False, allow_opt_out=False,
              raise_=False, resolve=False):
    """Loads a user by handle or id.

    Args:
      handle_or_id (str): user handle or id
      proto (Protocol subclass or None): protocol to use. If None, will try to
        determine protocol via Protocol.for_id and Protocol.for_handle
      create (bool): if True, use get_or_create; if False, use get_by_id
      allow_opt_out (bool): whether to return a user if they're currently opted out
      raise_ (bool): passed through to :meth:`User.reload_profile`. If False, and
        :meth:`User.reload_profile` returns None when fetching the user's profile,
        this method raises :class:`RuntimeError`
      resolve (bool): if True, and ``create`` is True, resolves ``handle_or_id`` with
        :meth:`Protocol.resolve_user_id` first, which may fetch over the network.

    Returns:
      User:

    Raises:
      RuntimeError: if no matching user was found
    """
    import protocol

    logger.debug(f'loading {handle_or_id}')

    guessed_proto = proto in (None, protocol.Protocol)
    if guessed_proto:
        if not (proto := protocol.Protocol.for_id(handle_or_id)):
            proto, id = protocol.Protocol.for_handle(handle_or_id)
            if id:
                handle_or_id = id

    if not proto:
        if handle_or_id.startswith('@'):
            return load_user(handle_or_id.removeprefix('@'), create=create,
                             allow_opt_out=allow_opt_out, resolve=resolve)
        raise RuntimeError(f"Couldn't determine network for {handle_or_id}")

    if proto.owns_id(handle_or_id) is not False:
        if proto.LABEL == 'web' and util.is_web(handle_or_id):
            if not util.is_homepage(handle_or_id):
                raise RuntimeError(f"{handle_or_id} isn't a web domain or homepage URL")

        # normalizing turns profile object ids into their user ids, eg an
        # at://.../app.bsky.actor.profile/self URI into its DID. if it's still an
        # object id afterward, it's not a user at all, so don't create one for it.
        id = ids.normalize_user_id(id=handle_or_id, proto=proto)
        if not id:
            raise RuntimeError(f"{handle_or_id} isn't a valid {proto.PHRASE} user id")

        if proto.id_type(id) is not ids.IdType.OBJECT:
            if create and resolve:
                if not (id := proto.resolve_user_id(id)):
                    raise RuntimeError(f"Couldn't resolve {handle_or_id} on {proto.PHRASE}")
            user = (proto.get_or_create(id, allow_opt_out=allow_opt_out, raise_=raise_)
                    if create else proto.get_by_id(id, allow_opt_out=allow_opt_out))
            if not user:
                raise RuntimeError(f"Couldn't load {handle_or_id} on {proto.PHRASE}")
            return user

    logger.debug(f"doesn't look like a {proto.LABEL} user ID, trying as a handle")

    if proto.owns_handle(handle_or_id) is False:
        if handle_or_id.startswith('@'):
            return load_user(handle_or_id.removeprefix('@'), create=create,
                             proto=proto, allow_opt_out=allow_opt_out,
                             resolve=resolve)
        raise RuntimeError(f"{handle_or_id} doesn't look like a user id or handle on {proto.PHRASE}")

    candidates = (handle_or_id, '@' + handle_or_id)
    for user in proto.query(ndb.OR(proto.handle.IN(candidates),
                                   proto.handle_as_domain == handle_or_id)):
        # some users may have an old handle stored and indexed, but they've changed
        # their handle since then, so check again in memory
        if user.handle in candidates or user.handle_as_domain == handle_or_id:
            if user.use_instead:
                logger.debug(f'{user.key} use_instead => {user.use_instead}')
                user = user.use_instead.get()
            if (not user.status and user.enabled_protocols) or allow_opt_out:
                return user

    if create:
        id = proto.handle_to_id(handle_or_id)
        if not id:
            raise RuntimeError(
                f"Couldn't find {handle_or_id}" if guessed_proto
                else f"{handle_or_id} doesn't look like a handle on {proto.PHRASE}")
        if resolve:
            id = proto.resolve_user_id(id)
        user = proto.get_or_create(id, allow_opt_out=allow_opt_out, raise_=raise_)
        if user and user.obj and user.obj.as1:
            return user

    raise RuntimeError(f"Couldn't find bridged {proto.LABEL} account {handle_or_id}")


def maybe_truncate_key_id(id):
    """Returns id, truncated to ``_MAX_KEYPART_BYTES`` bytes if it's longer."""
    encoded = id.encode('utf-8')
    if len(encoded) > _MAX_KEYPART_BYTES:
        truncated = encoded[:_MAX_KEYPART_BYTES].decode('utf-8', errors='ignore')
        logger.warning(f'Truncating id {id} to {_MAX_KEYPART_BYTES} bytes: {truncated}')
        return truncated

    return id
