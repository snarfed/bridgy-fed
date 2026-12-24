"""Farcaster protocol implementation.

https://farcaster.xyz/
https://github.com/farcasterxyz/protocol/blob/main/docs/SPECIFICATION.md
https://snapchain.farcaster.xyz/
"""
import logging
import os
import re

from google.cloud import ndb
from granary import as1
import granary.farcaster
from granary.farcaster import (
    BLAKE3_HASH_LENGTH_BYTES,
    FARCASTER_URI_RE,
    from_as1,
    hash_and_sign,
    MAX_BIO_LENGTH_BYTES,
    WEB_RESOURCE_URL_RE,
    WEB_URL_RE,
    web_url_to_farcaster_uri,
)
from granary.generated.farcaster.message_pb2 import (
    CastId,
    Message,
    MESSAGE_TYPE_CAST_ADD,
    MESSAGE_TYPE_USER_DATA_ADD,
)
from granary.generated.farcaster.request_response_pb2 import (
    FidRequest,
    SubmitBulkMessagesRequest,
)
from granary.source import PROTOCOL_URI_PREFIXES
import grpc
from markupsafe import Markup
from webutil import util

import ids
from ids import IdType
from models import Target, User
from protocol import Protocol, STORE_AS1_TYPES

logger = logging.getLogger(__name__)

SNAPCHAIN_HOST = os.getenv('SNAPCHAIN_HOST', granary.farcaster.DEFAULT_SNAPCHAIN_HOST)
SNAPCHAIN_PORT = int(os.getenv('SNAPCHAIN_PORT', granary.farcaster.DEFAULT_SNAPCHAIN_PORT))

_client = None


class Farcaster(User, Protocol):
    """Farcaster class.

    Key id is string ``farcaster://[fid]`` URI.
    """
    ABBREV = 'fc'
    PHRASE = 'Farcaster'
    LOGO_EMOJI = '🏛️'
    LOGO_HTML = Markup('<img src="/static/farcaster_logo.png">')
    CONTENT_TYPE = 'application/octet-stream'
    URI_PREFIXES = PROTOCOL_URI_PREFIXES['farcaster']
    'https://github.com/farcasterxyz/protocol/discussions/123'
    DEFAULT_TARGET = f'snapchain://{SNAPCHAIN_HOST}:{SNAPCHAIN_PORT}'
    DEFAULT_ENABLED_PROTOCOLS = ('web',)
    HAS_COPIES = True
    REQUIRES_AVATAR = True
    REQUIRES_NAME = True
    SUPPORTED_AS1_TYPES = frozenset(
        tuple(as1.ACTOR_TYPES)
        + tuple(as1.POST_TYPES)
        + tuple(as1.CRUD_VERBS)
        + ('block', 'follow', 'like', 'share', 'stop-following')
    )
    SUPPORTS_DMS = False
    HTML_PROFILES = False
    MAX_BIO_LENGTH_BYTES = MAX_BIO_LENGTH_BYTES

    @classmethod
    def client(cls):
        """Returns the cached :class:`granary.farcaster.Farcaster` client.

        Lazily constructs it on first use. gRPC channels (connections) are
        heavyweight, and designed for reuse, and the generated client stub is
        thread-safe, so we reuse it.

        https://grpc.github.io/grpc/python/grpc.html#grpc.Channel
        """
        global _client
        if _client is None:
            _client = granary.farcaster.Farcaster(
                host=SNAPCHAIN_HOST, port=SNAPCHAIN_PORT, log_requests_responses=True)
        return _client

    @ndb.ComputedProperty
    def handle(self):
        """Returns the Farcaster username from the user's profile."""
        # TODO: switch to self.obj.fc's USER_DATA_TYPE_USERNAME
        if self.obj and self.obj.as1:
            if username := self.obj.as1.get('username'):
                return username

        if self.key:
            return str(self.fid)

    @classmethod
    def owns_id(cls, id):
        return bool(id and (id.startswith(cls.URI_PREFIXES)
                            or id.startswith('https://farcaster.xyz/')
                            or re.fullmatch(r'farcaster:[0-9]+', id)))

    @classmethod
    def id_type(cls, id):
        """``farcaster://[fid or @username]``, plus a ``/0x[hash]`` for casts.

        Also ``https://farcaster.xyz/`` profile and cast URLs.
        """
        if not id:
            return None
        elif re.fullmatch(r'farcaster:[0-9]+', id):
            return IdType.USER
        elif match := WEB_RESOURCE_URL_RE.fullmatch(id):
            return IdType.USER if match['type'] == 'profiles' else IdType.OBJECT
        elif match := WEB_URL_RE.fullmatch(id):
            return IdType.OBJECT if match['hash'] else IdType.USER
        elif id.startswith('farcaster://'):
            match = FARCASTER_URI_RE.fullmatch(id)
            return IdType.OBJECT if not match or match['hash'] else IdType.USER

    @classmethod
    def owns_handle(cls, handle, allow_internal=False):
        if not handle:
            return False
        elif handle.endswith('.eth') or handle.endswith('.fcast.id'):
            return True
        elif granary.farcaster.HANDLE_RE.fullmatch(handle):
            return None

        return False

    @classmethod
    def resolve_object_id(cls, id):
        """Resolves ``farcaster.xyz`` cast URLs to ``farcaster://[fid]/0x[hash]``.

        Example input URL ids:
        * ``https://farcaster.xyz/[username]/0x[short hash]``
        * ``https://farcaster.xyz/[username]/0x[full hash]``
        * ``https://farcaster.xyz/~/conversations/0x[hash]``

        If the URL id only include a short hash (aka hash prefix), this fetches the
        full hash from farcaster.xyz's client API.
        """
        if not id.startswith('https://farcaster.xyz/'):
            return ids.normalize_object_id(id=id, proto=cls)

        try:
            uri = web_url_to_farcaster_uri(id, remote=True)
        except ValueError as e:
            logger.info(f"Couldn't convert {id} : {e}")
            uri = None

        if ((match := FARCASTER_URI_RE.fullmatch(uri or ''))
                and match['hash']
                and len(match['hash']) == BLAKE3_HASH_LENGTH_BYTES * 2):
            if match['fid']:
                id = uri
            elif user_id := cls.handle_to_id(match['username']):
                id = f'{user_id}/0x{match["hash"]}'

        return ids.normalize_object_id(id=id, proto=cls)

    @classmethod
    def handle_to_id(cls, handle):
        if cls.owns_handle(handle) is False:
            return None

        if fid := cls.client().get_fid(handle):
            return granary.farcaster.uri(fid)

    @property
    def fid(self):
        """Returns this user's Farcaster FID as an integer.

        Returns:
          int
        """
        return int(self.key.id().removeprefix(('farcaster://')))

    def web_url(self):
        if self.key:
            return granary.farcaster.Farcaster.user_url(self.fid)

    def id_uri(self):
        return self.key.id()

    def is_profile(self, obj):
        if super().is_profile(obj):
            return True

        # a list of USER_DATA_ADD messages is a profile
        if obj and obj.farcaster:
            return all(Message.FromString(b).data.type == MESSAGE_TYPE_USER_DATA_ADD
                       for b in obj.farcaster)

    @classmethod
    def bridged_web_url_for(cls, user, fallback=False):
        if not isinstance(user, cls):
            if uri := user.get_copy(cls):
                if match := FARCASTER_URI_RE.fullmatch(uri):
                    return granary.farcaster.Farcaster.user_url(int(match['fid']))

        return super().bridged_web_url_for(user, fallback=fallback)

    @classmethod
    def target_for(cls, obj, shared=False):
        """Returns the snapchain hub URL as the target for the given object.

        Like ATProto, Farcaster delivery is indirect: we submit messages to a
        hub and they propagate via gossip.
        """
        if cls.owns_id(obj.key.id()) is not False:
            return cls.DEFAULT_TARGET

    @classmethod
    def native_id(cls, obj):
        """Returns an object's native ``farcaster://`` id."""
        if obj.farcaster:
            msg = Message.FromString(obj.farcaster[0])
            hash = None if msg.data.type == MESSAGE_TYPE_USER_DATA_ADD else msg.hash
            return granary.farcaster.uri(msg.data.fid, hash=hash)

    @classmethod
    def fetch(cls, obj, **kwargs):
        """Fetches a Farcaster object from a snapchain hub.

        Supports ``farcaster://[fid]`` (user profile) and
        ``farcaster://[fid]/0x[hash]`` (cast) ids.

        Args:
          obj (models.Object): with the id to fetch. Populates ``obj.farcaster``.
          kwargs: ignored

        Returns:
          bool
        """
        id = obj.key.id() if obj.key else None
        if not id or cls.owns_id(id) is False:
            logger.info(f"Farcaster can't fetch {id}")
            return False

        if not (match := FARCASTER_URI_RE.fullmatch(id)):
            return False

        fid = int(match['fid'])

        if hash_hex := match['hash']:
            try:
                hash_bytes = bytes.fromhex(hash_hex)
            except ValueError as e:
                logger.info(f'invalid cast hash in {id} {hash_hex} : {e}')
                return False

        try:
            if hash_hex:
                msg = cls.client().hub.GetCast(CastId(fid=fid, hash=hash_bytes))
                obj.farcaster = [msg.SerializeToString()]
            else:
                resp = cls.client().hub.GetUserDataByFid(FidRequest(fid=fid))
                if not resp.messages:
                    return False
                obj.farcaster = [m.SerializeToString() for m in resp.messages]

        except grpc.RpcError as e:
            logger.info(f'hub fetch of {id} failed: {e}')
            return False

        return True

    @classmethod
    def _convert(to_cls, obj, from_user=None, **kwargs):
        """Converts an :class:`Object` to one or more Farcaster :class:`Message`s.

        Args:
          obj (models.Object)
          from_user (models.User): user this object is from
          kwargs: unused

        Returns:
          list of :class:`Message`: multiple messages for actors, otherwise just a
            list with a single message, or empty if the object can't be converted
        """
        if obj.farcaster:
            return [Message.FromString(msg) for msg in obj.farcaster]

        if not obj.as1:
            return []

        try:
            translated = to_cls.translate_ids(obj.as1)
        except ValueError:
            logger.info("Couldn't convert to Farcaster", exc_info=True)
            return []

        username = from_user.handle_as(Farcaster) if from_user else None
        # actors return a list of USER_DATA_ADD messages, other types a single Message
        msgs = from_as1(translated, username=username)
        if not isinstance(msgs, list):
            msgs = [msgs]

        if from_user:
            if fc_uri := from_user.id_as(to_cls):
                match = FARCASTER_URI_RE.fullmatch(fc_uri)
                assert match['fid'], (from_user.key.id(), fc_uri)
                for msg in msgs:
                    msg.data.fid = int(match['fid'])

            for msg in msgs:
                hash_and_sign(msg, from_user.farcaster_key())

        return msgs

    @classmethod
    def send(to_cls, obj, target, from_user=None, orig_obj_id=None):
        """Submits a Message to a snapchain hub.

        Converts ``obj`` to a Farcaster :class:`Message`, signs it, and submits
        it via the hub's ``SubmitMessage`` RPC. Adds the resulting
        ``farcaster://[fid]/0x[hash]`` URI to ``obj.copies``.

        Args:
          obj (models.Object): activity to send
          target (str): ignored; sends to the configured hub
          from_user (models.User): user (actor) this activity is from
          orig_obj_id (str): unused

        Returns:
          bool
        """
        assert obj
        assert from_user
        assert obj.source_protocol != 'farcaster'

        if obj.type in ('post', 'update'):
            if not (obj := to_cls.load(as1.get_id(obj.as1, 'object'))):
                return False

        if not (msgs := to_cls.convert(obj, from_user=from_user)):
            return False

        for msg in msgs:
            if not msg.signature:
                # convert() didn't sign (eg no from_user); sign now
                hash_and_sign(msg, from_user.farcaster_key())

        try:
            resp = to_cls.client().hub.SubmitBulkMessages(
                SubmitBulkMessagesRequest(messages=msgs))
        except grpc.RpcError as e:
            logger.warning(f'hub SubmitBulkMessages failed: {e}')
            return False

        if not resp.messages:
            logger.warning(f'no messages in response!')
            return False

        for msg in resp.messages:
            if msg.HasField('message_error'):
                logger.warning(f'hub SubmitBulkMessages error: {msg.message_error}')
                return False
            elif not msg.message.HasField('data'):
                logger.warning(f'response message missing data! {msg}')
                return False

        # add copy uri. for single-message types (cast/like/follow/...) we use
        # the hash; for multi-message profile updates we identify by fid only.
        if obj.type in STORE_AS1_TYPES:
            msg = resp.messages[0].message
            hash = msg.hash if len(msgs) == 1 else None
            copy_uri = granary.farcaster.uri(msg.data.fid, hash=hash)

            @ndb.transactional()
            def add_copy():
                o = obj.key.get(read_consistency=ndb.STRONG) or obj
                o.remove_copies_on(to_cls)
                o.add('copies', Target(uri=copy_uri, protocol=to_cls.LABEL))
                o.put()
            add_copy()

        return True
