"""Serves ATProto XRPC methods by passing through to users' native networks.

Users with accounts bridged into ATProto can log into ATProto clients with
:mod:`atproto_oauth`. Some XRPC methods, eg ``uploadBlob`` and the repo write
methods, need to write to the user's native account, so we implement them here.

https://github.com/snarfed/bridgy-fed/issues/1785
"""
import logging

from arroba.datastore_storage import AtpRemoteBlob, AtpRepo
import arroba.server
from arroba import permissions, xrpc_repo
from authlib.integrations.flask_oauth2 import current_token
from flask import request
from granary import bluesky
from lexrpc.base import XrpcError
from requests import RequestException
from webutil import util

from activitypub import ActivityPub
import oauth_server

logger = logging.getLogger(__name__)


@arroba.server.server.method('com.atproto.repo.uploadBlob', override=True)
def upload_blob(input):
    """Handler for ``com.atproto.repo.uploadBlob``.

    Uploads the blob to the user's native account, eg Mastodon or a web user's
    Micropub media endpoint, then stores an :class:`AtpRemoteBlob` for it. Mastodon
    deletes media that isn't attached to a status within a day or so, so
    :func:`create_native` attaches it to a self-DM.
    """
    mime_type = request.mimetype or 'application/octet-stream'
    did = arroba.server.authorize(None, [permissions.Blob((mime_type,))])
    user = current_token.user_key.get()
    source = oauth_server.granary_source_for(user.key)

    if not source:
        raise NotImplementedError(f'{user.LABEL} accounts not supported yet')

    try:
        media = source.upload_file(input, mime_type)
    except RequestException as e:
        code, body = util.interpret_http_exception(e)
        if code and code.startswith('4'):
            raise XrpcError(f"Couldn't upload media: {body}", name='InvalidRequest')
        raise XrpcError(f"Couldn't upload media: {body or e}",
                        name='UpstreamFailure', status=502)
    except ValueError as e:
        raise XrpcError(f"Couldn't upload media: {e}", name='UpstreamFailure',
                        status=502)

    # TODO: poll until it's ready
    if not media.get('url'):
        raise XrpcError('Uploaded media is still processing', name='UpstreamFailure',
                        status=502)

    # re-fetch the media instead of using input because eg Mastodon and Pixelfed
    # re-encode uploaded media, eg to strip metadata, and getBlob redirects to
    # their copy. its bytes have to match the blob's CID, otherwise the Bluesky
    # AppView's image proxy won't serve it.
    try:
        blob = AtpRemoteBlob.get_or_create(url=media['url'], repo=AtpRepo(id=did),
                                           get_fn=util.requests_get)
    except RequestException as e:
        raise XrpcError(f"Couldn't fetch uploaded media: {e}",
                        name='UpstreamFailure', status=502)

    blob.remote_id = media['id']
    blob.put()
    return {'blob': blob.as_object()}


@arroba.server.server.method('com.atproto.repo.createRecord', override=True)
def create_record(input):
    """Handler for ``com.atproto.repo.createRecord``.

    Passes through to :func:`arroba.xrpc_repo.create_record`, then stores the
    record on the user's native account with :func:`create_native`.
    """
    # xrpc_repo.create_record does authn/authz and raises XrpcError if they fail
    ret = xrpc_repo.create_record(input)
    create_native(input['record'], ret['uri'])
    return ret


@arroba.server.server.method('com.atproto.repo.putRecord', override=True)
def put_record(input):
    """Handler for ``com.atproto.repo.putRecord``.

    Passes through to :func:`arroba.xrpc_repo.put_record`, then stores the
    record on the user's native account with :func:`create_native`, whether it's new
    or an update.
    """
    # xrpc_repo.put_record does authn/authz and raises XrpcError if they fail
    ret = xrpc_repo.put_record(input)
    create_native(input['record'], ret['uri'])
    return ret


@arroba.server.server.method('com.atproto.repo.applyWrites', override=True)
def apply_writes(input):
    """Handler for ``com.atproto.repo.applyWrites``.

    Passes through to :func:`arroba.xrpc_repo.apply_writes`, then stores
    each created or updated record on the user's native account with
    :func:`create_native`. Deletes are ignored.
    """
    # xrpc_repo.apply_writes does authn/authz and raises XrpcError if they fail
    ret = xrpc_repo.apply_writes(input)

    # results are in the same order as writes
    for write, result in zip(input['writes'], ret['results']):
        if uri := result.get('uri'):
            create_native(write['value'], uri)

    return ret


def create_native(record, at_uri):
    """Stores a record privately on the current user's native account.

    For fediverse users, this is a self-DM, ie a ``direct`` status with no other
    recipients. For web users, it's a private Micropub post, if their site supports
    those. Either way, it has the record's ``at://`` URI and any media it uses that
    was uploaded with :func:`upload_blob`. Best effort; if it fails, we log it and
    move on.

    Must be called after the current request has been authenticated, eg by
    :func:`arroba.server.authorize`.

    Args:
      record (dict)
      at_uri (str)
    """
    if not (token := current_token):
        return

    if not (source := oauth_server.granary_source_for(token.user_key)):
        return

    # don't include any of the record's text! fediverse direct statuses get delivered
    # to everyone they @-mention
    note = {
        'objectType': 'note',
        'content': at_uri,
        'to': [{'objectType': 'group', 'alias': '@private'}],
    }

    # attach media so that the native server doesn't garbage collect it. we don't
    # store it ourselves, getBlob redirects to the native server's copy
    blobs = []
    if cids := bluesky.blob_cids(record):
        query = AtpRemoteBlob.query(AtpRemoteBlob.cid.IN(cids),
                                    AtpRemoteBlob.repos == AtpRepo(id=token.did).key)
        # blobs that we bridged, eg profile pictures, don't have remote_id
        blobs = [blob for blob in query if blob.remote_id]

    for blob in blobs:
        type = blob.mime_type.split('/')[0]
        if type == 'image':
            note.setdefault('image', []).append({'url': blob.url})
        elif type in ('audio', 'video'):
            note.setdefault('attachments', []).append({
                'objectType': type,
                'stream': {'url': blob.url},
            })

    try:
        source.create(note, media_ids={blob.url: blob.remote_id for blob in blobs})
    except NotImplementedError as e:
        logger.info(f"Can't store {at_uri} on {token.user_key.id()} : {e}")
    except RequestException as e:
        util.interpret_http_exception(e)
