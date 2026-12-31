"""Unit tests for activitypub.py."""
from base64 import b64encode, urlsafe_b64encode
import copy
from datetime import datetime, timedelta, UTC
from hashlib import sha256
import logging
import re
from unittest import skip
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    load_pem_private_key,
    PublicFormat,
)
from google.api_core.exceptions import PermissionDenied
from google.cloud import ndb
from granary import as1, as2, bluesky, microformats2
from http_message_signatures import (
    algorithms,
    HTTPMessageSigner,
    HTTPMessageVerifier,
    MappingKeyResolver,
)
from webutil import appengine_info
from webutil.flask_util import NoContent
from webutil.testutil import NOW, requests_response
from webutil import util
from webutil.util import domain_from_link, json_dumps, json_loads
import requests
from requests import TooManyRedirects
from requests.exceptions import InvalidURL
from requests_hardened import Config as RequestsHardenedConfig, HTTPSession
from requests_hardened.ip_filter_adapter import IPFilterAdapter
import requests_http_signature
import socket
from urllib3._collections import HTTPHeaderDict
from urllib3.exceptions import ReadTimeoutError
from werkzeug.exceptions import BadGateway, BadRequest

# import first so that Fake is defined before URL routes are registered
from . import testutil
from .testutil import ExplicitFake, Fake, global_user, OtherFake, TestCase

import activitypub
from activitypub import (
    ActivityPub,
    AKA_CONTEXT,
    instance_actor,
    INTERACTION_POLICY,
    INTERACTION_POLICY_CONTEXT,
    NeedsAlias,
    postprocess_as2,
    postprocess_as2_actor,
    FEP044F_QUOTE_AUTH_CONTEXT,
    FEP044F_QUOTE_POST_CONTEXT,
    FEP044F_QUOTE_REQUEST_CONTEXT,
    SECURITY_CONTEXT,
)
from atproto import ATProto
import common
import domains
from flask_app import app
import memcache
from models import Follower, KeyPair, Object, Target
import protocol
from protocol import DELETE_TASK_DELAY
from web import Web

# have to import module, not attrs, to avoid circular import
from . import test_atproto
from . import test_web
from . import test_webfinger

ACTOR = {
    '@context': as2.CONTEXT,
    'id': 'https://mas.to/users/foo',
    'type': 'Person',
    'inbox': 'http://mas.to/inbox',
    'name': 'Mrs. ☕ Foo',
    'icon': {'type': 'Image', 'url': 'https://user.com/me.jpg'},
    'image': {'type': 'Image', 'url': 'https://user.com/me.jpg'},
    'discoverable': True,
    'indexable': True,
}
ACTOR_AS1 = as2.to_as1(ACTOR)
ACTOR_BASE = {
    '@context': as2.CONTEXT + [SECURITY_CONTEXT, AKA_CONTEXT],
    'type': 'Person',
    'id': 'http://localhost/user.com',
    'url': 'http://localhost/r/https://user.com/',
    'preferredUsername': 'user.com',
    'inbox': 'http://localhost/user.com/inbox',
    'outbox': 'http://localhost/user.com/outbox',
    'following': 'http://localhost/user.com/following',
    'followers': 'http://localhost/user.com/followers',
    'endpoints': {
        'sharedInbox': 'http://localhost/ap/sharedInbox',
    },
    'alsoKnownAs': ['https://user.com/'],
    'manuallyApprovesFollowers': False,
}
ACTOR_BASE_FULL = {
    **ACTOR_BASE,
    'name': 'Ms. ☕ Baz',
    'attachment': [{
        'name': 'Web site',
        'type': 'PropertyValue',
        'value': '<a rel="me" href="https://user.com"><span class="invisible">https://</span>user.com</a>',
    }],
}
ACTOR_FULL = {
    **ACTOR_BASE_FULL,
    'type': 'Person',
    'name': 'Mrs. ☕ Foo',
    'summary': '',
    'icon': {'type': 'Image', 'url': 'https://user.com/me.jpg'},
    'image': {'type': 'Image', 'url': 'https://user.com/me.jpg'},
    'discoverable': True,
    'indexable': True,
}
ACTOR_FAKE = {
    '@context': as2.CONTEXT + [AKA_CONTEXT, SECURITY_CONTEXT],
    'type': 'Person',
    'id': 'https://fa.brid.gy/ap/fake:user',
    'url': 'https://fa.brid.gy/r/web:fake:user',
    'inbox': 'https://fa.brid.gy/ap/fake:user/inbox',
    'outbox': 'https://fa.brid.gy/ap/fake:user/outbox',
    'following': 'https://fa.brid.gy/ap/fake:user/following',
    'followers': 'https://fa.brid.gy/ap/fake:user/followers',
    'endpoints': {'sharedInbox': 'https://fa.brid.gy/ap/sharedInbox'},
    'preferredUsername': 'fake-handle-user',
    'summary': '',
    'alsoKnownAs': ['uri:fake:user'],
    'manuallyApprovesFollowers': False,
}
ACTOR_FAKE_USER = {
    **ACTOR_FAKE,
    '@context': as2.CONTEXT + [
        as2.DISCOVERABLE_INDEXABLE_CONTEXT,
        as2.PROPERTY_VALUE_CONTEXT,
        SECURITY_CONTEXT,
        AKA_CONTEXT,
    ],
    'name': 'fake-handle-user',
    'type': 'Person',
    'summary': '🌉 <a href="https://fed.brid.gy/fa/fake:handle:user">bridged</a> from 🤡 <a href="web:fake:user">fake:handle:user</a> by <a href="https://fed.brid.gy/">Bridgy Fed</a>',
    'discoverable': True,
    'indexable': True,
}

REPLY_OBJECT = {
    '@context': as2.CONTEXT,
    'type': 'Note',
    'content': 'A ☕ reply',
    'id': 'http://mas.to/reply/id',
    'url': 'http://mas.to/reply',
    'attributedTo': 'https://mas.to/users/foo',
    'inReplyTo': 'https://user.com/post',
    'to': [as2.PUBLIC_AUDIENCE],
}
REPLY_OBJECT_WRAPPED = copy.deepcopy(REPLY_OBJECT)
REPLY_OBJECT_WRAPPED['inReplyTo'] = 'http://localhost/r/https://user.com/post'
REPLY = {
    '@context': as2.CONTEXT,
    'type': 'Create',
    'id': 'http://mas.to/reply/as2',
    'object': REPLY_OBJECT,
}
NOTE_OBJECT = {
    '@context': as2.CONTEXT,
    'type': 'Note',
    'content': '☕ just a normal post',
    'id': 'http://mas.to/note/id',
    'url': 'http://mas.to/note',
    'to': [as2.PUBLIC_AUDIENCE],
    'cc': [
        'https://mas.to/author/followers',
        'https://masto.foo/@other',
        'http://localhost/r/https://tar.get/',  # redirect-wrapped
    ],
}
NOTE = {
    '@context': as2.CONTEXT,
    'type': 'Create',
    'id': 'http://mas.to/note/as2',
    'actor': 'https://mas.to/users/foo',
    'object': NOTE_OBJECT,
}
MENTION_OBJECT = copy.deepcopy(NOTE_OBJECT)
MENTION_OBJECT.update({
    'id': 'http://mas.to/mention/id',
    'url': 'http://mas.to/mention',
    'tag': [{
        'type': 'Mention',
        'href': 'https://masto.foo/@other',
        'name': '@other@masto.foo',
    }, {
        'type': 'Mention',
        'href': 'http://localhost/tar.get',  # redirect-wrapped
        'name': '@tar.get@tar.get',
    }],
})
MENTION = {
    '@context': as2.CONTEXT,
    'type': 'Create',
    'id': 'http://mas.to/mention/as2',
    'object': MENTION_OBJECT,
}
# based on example Mastodon like:
# https://github.com/snarfed/bridgy-fed/issues/4#issuecomment-334212362
# (reposts are very similar)
LIKE = {
    '@context': as2.CONTEXT,
    'id': 'http://mas.to/like#ok',
    'type': 'Like',
    'object': 'https://user.com/post',
    'actor': 'https://mas.to/me',
}
LIKE_WRAPPED = copy.deepcopy(LIKE)
LIKE_WRAPPED['object'] = 'http://localhost/r/https://user.com/post'
LIKE_ACTOR = {
    '@context': as2.CONTEXT,
    'id': 'https://mas.to/me',
    'type': 'Person',
    'name': 'Ms. Actor',
    'preferredUsername': 'msactor',
    'icon': {'type': 'Image', 'url': 'https://user.com/pic.jpg'},
    'image': [
        {'type': 'Image', 'url': 'https://user.com/thumb.jpg'},
        {'type': 'Image', 'url': 'https://user.com/pic.jpg'},
    ],
    'discoverable': True,
    'indexable': True,
}
LIKE_WITH_ACTOR = {
    **LIKE,
    'actor': LIKE_ACTOR,
}

# repost, should be delivered to followers if object is a fediverse post,
# translated to webmention if object is an indieweb post
REPOST = {
  '@context': as2.CONTEXT,
  'id': 'https://mas.to/users/alice/statuses/654/activity',
  'type': 'Announce',
  'actor': ACTOR['id'],
  'object': NOTE_OBJECT['id'],
  'published': '2023-02-08T17:44:16Z',
  'to': [as2.PUBLIC_AUDIENCE],
}
REPOST_FULL = {
    **REPOST,
    'actor': ACTOR,
    'object': NOTE_OBJECT,
}

FOLLOW = {
    '@context': as2.CONTEXT,
    'id': 'https://mas.to/follow',
    'type': 'Follow',
    'actor': ACTOR['id'],
    'object': 'https://user.com/',
}
FOLLOW_WRAPPED = copy.deepcopy(FOLLOW)
FOLLOW_WRAPPED['object'] = 'http://localhost/user.com'
FOLLOW_WITH_ACTOR = copy.deepcopy(FOLLOW)
FOLLOW_WITH_ACTOR['actor'] = ACTOR
FOLLOW_WRAPPED_WITH_ACTOR = copy.deepcopy(FOLLOW_WRAPPED)
FOLLOW_WRAPPED_WITH_ACTOR['actor'] = ACTOR
FOLLOW_WITH_OBJECT = copy.deepcopy(FOLLOW)
FOLLOW_WITH_OBJECT['object'] = ACTOR

ACCEPT_FOLLOW = copy.deepcopy(FOLLOW_WITH_ACTOR)
del ACCEPT_FOLLOW['@context']
del ACCEPT_FOLLOW['actor']['@context']
ACCEPT_FOLLOW['actor']['image'] = {'type': 'Image', 'url': 'https://user.com/me.jpg'}
ACCEPT_FOLLOW['object'] = 'http://localhost/user.com'
ACCEPT = {
    '@context': as2.CONTEXT,
    'type': 'Accept',
    'id': 'https://localhost/r/user.com/followers#accept-https://mas.to/follow',
    'actor': 'http://localhost/user.com',
    'object': {
        'type': 'Follow',
        'id': 'https://mas.to/follow',
        'object': 'http://localhost/user.com',
        'actor': 'https://mas.to/users/foo',
        'url': 'https://mas.to/users/foo#followed-user.com',
        'to': [as2.PUBLIC_AUDIENCE],
    },
   'to': [as2.PUBLIC_AUDIENCE],
}
QUOTE_REQUEST = {
    '@context': as2.CONTEXT,
    'type': 'QuoteRequest',
    'id': 'https://mas.to/users/foo/statuses/1/quote',
    'actor': 'https://mas.to/users/foo',
    'object': 'https://fa.brid.gy/convert/ap/fake:post',
    'instrument': {
        'type': 'Note',
        'id': 'https://mas.to/users/foo/statuses/1',
        'attributedTo': 'https://mas.to/users/foo',
        'quote': 'https://fa.brid.gy/convert/ap/fake:post',
    },
}
QUOTE_ACCEPT = {
    '@context': as2.CONTEXT,
    'type': 'Accept',
    'id': 'https://mas.to/accept/1',
    'actor': 'https://mas.to/users/foo',
    'to': ['https://fa.brid.gy/ap/fake:alice'],
    'object': {
        'type': 'QuoteRequest',
        'id': 'https://fa.brid.gy/convert/ap/fake:quote#quote-request',
        'actor': 'https://fa.brid.gy/ap/fake:alice',
        'object': 'https://mas.to/orig',
        'instrument': 'https://fa.brid.gy/convert/ap/fake:quote',
    },
    'result': 'https://mas.to/stamps/1',
}

UNDO_FOLLOW_WRAPPED = {
    '@context': as2.CONTEXT,
    'id': 'https://mas.to/6d1b',
    'type': 'Undo',
    'actor': 'https://mas.to/users/foo',
    'object': FOLLOW_WRAPPED,
}

DELETE = {
    '@context': as2.CONTEXT,
    'id': 'https://mas.to/users/foo#delete',
    'type': 'Delete',
    'actor': 'https://mas.to/users/foo',
    'object': 'https://mas.to/users/foo',
}

UPDATE_PERSON = {
    '@context': as2.CONTEXT,
    'id': 'https://mas.to/person#update',
    'type': 'Update',
    'actor': 'https://mas.to/users/foo',
    'object': {
        'type': 'Person',
        'id': 'https://mas.to/person',
    },
}
UPDATE_NOTE = {
    '@context': as2.CONTEXT,
    'id': 'https://mas.to/note#update',
    'type': 'Update',
    'actor': 'https://mas.to/users/foo',
    'object': {
        'type': 'Note',
        'id': 'https://mas.to/note',
        'content': 'foo',
    },
}
WEBMENTION_DISCOVERY = requests_response(
    '<html><head><link rel="webmention" href="/webmention"></html>',
    url='https://user.com/')

HTML = requests_response('<html></html>', headers={
    'Content-Type': common.CONTENT_TYPE_HTML,
})
HTML_WITH_AS2 = requests_response("""\
<html><meta>
<link href='http://as2' rel='alternate' type='application/activity+json'>
</meta></html>
""", headers={
    'Content-Type': common.CONTENT_TYPE_HTML,
})
AS2_OBJ = {'foo': ['bar']}
AS2 = requests_response(AS2_OBJ, headers={
    'Content-Type': as2.CONTENT_TYPE,
})
NOT_ACCEPTABLE = requests_response(status=406)

# test key from draft-cavage-12 Appendix C
# https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12#appendix-C
CAVAGE_TEST_PUBLIC_PEM = b'''-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDCFENGw33yGihy92pDjZQhl0C3
6rPJj+CvfSC8+q28hxA161QFNUd13wuCTUcq0Qd2qsBe/2hFyc2DCJJg0h1L78+6
Z4UMR7EOcpfdUE9Hf3m/hs+FUR45uBJeDK1HSFHD8bHKD6kv8FPGfJTotc+2xjJw
oYi+1hqp1fIekaxsyQIDAQAB
-----END PUBLIC KEY-----
'''
CAVAGE_TEST_PRIVATE_PEM = b'''-----BEGIN RSA PRIVATE KEY-----
MIICXgIBAAKBgQDCFENGw33yGihy92pDjZQhl0C36rPJj+CvfSC8+q28hxA161QF
NUd13wuCTUcq0Qd2qsBe/2hFyc2DCJJg0h1L78+6Z4UMR7EOcpfdUE9Hf3m/hs+F
UR45uBJeDK1HSFHD8bHKD6kv8FPGfJTotc+2xjJwoYi+1hqp1fIekaxsyQIDAQAB
AoGBAJR8ZkCUvx5kzv+utdl7T5MnordT1TvoXXJGXK7ZZ+UuvMNUCdN2QPc4sBiA
QWvLw1cSKt5DsKZ8UETpYPy8pPYnnDEz2dDYiaew9+xEpubyeW2oH4Zx71wqBtOK
kqwrXa/pzdpiucRRjk6vE6YY7EBBs/g7uanVpGibOVAEsqH1AkEA7DkjVH28WDUg
f1nqvfn2Kj6CT7nIcE3jGJsZZ7zlZmBmHFDONMLUrXR/Zm3pR5m0tCmBqa5RK95u
412jt1dPIwJBANJT3v8pnkth48bQo/fKel6uEYyboRtA5/uHuHkZ6FQF7OUkGogc
mSJluOdc5t6hI1VsLn0QZEjQZMEOWr+wKSMCQQCC4kXJEsHAve77oP6HtG/IiEn7
kpyUXRNvFsDE0czpJJBvL/aRFUJxuRK91jhjC68sA7NsKMGg5OXb5I5Jj36xAkEA
gIT7aFOYBFwGgQAQkWNKLvySgKbAZRTeLBacpHMuQdl1DfdntvAyqpAZ0lY0RKmW
G6aFKaqQfOXKCyWoUiVknQJAXrlgySFci/2ueKlIE1QqIiLSZ8V8OlpFLRnb1pzI
7U1yQXnTAEFYM560yJlzUpOb1V4cScGd365tiSMvxLOvTA==
-----END RSA PRIVATE KEY-----
'''
# generated by httpsig with CAVAGE_TEST_PRIVATE_PEM
CAVAGE_TEST_SIG = 'keyId="http://example.com/key",algorithm="rsa-sha256",signature="cOp52emgc6dBSSrb2kQJE17v/p7LIsfAPadIAy0bMyrExWhSjaBTWRKHTWLHsUuVWAOEnjGoLP/sUgBnYZ0tW2ylS/3iyeMo0+fbe7Bvxlz3v+/OKNPCsrhXpoy8sttrRKJxYBT3NXUqPJY0rfCafM+tmPhcdHRhQ+BV6pXFCg4=",headers="date host digest (request-target)"'
CAVAGE_TEST_HEADERS = {
    'Date': 'Sun, 02 Jan 2022 03:04:05 GMT',
    'Host': 'example.com',
    'Digest': 'SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=',
}


def add_key(obj):
    obj['publicKey'] = {
        'id': f'{obj["id"]}#key',
        'owner': obj['id'],
        'publicKeyPem': global_user.public_pem().decode(),
    }
    return obj


def sign(path, body, key_id, host='localhost', method='POST',
         date='Sun, 02 Jan 2022 03:04:05 GMT'):
    """Constructs HTTP Signature, returns headers."""
    digest = b64encode(sha256(body.encode()).digest()).decode()
    headers = {
        'Date': date,
        'Host': host,
        'Content-Type': as2.CONTENT_TYPE,
    }
    required_headers = ['Date', 'Host', '(request-target)']

    if method == 'POST':
        headers['Digest'] = f'SHA-256={digest}'
        required_headers.append('Digest')

    signed = '\n'.join(
        f'(request-target): {method.lower()} {path}' if name == '(request-target)'
        else f'{name.lower()}: {headers[name]}'
        for name in required_headers)
    key = load_pem_private_key(global_user.private_pem(), password=None)
    sig = b64encode(key.sign(signed.encode(), PKCS1v15(), SHA256())).decode()
    headers['Signature'] = f'keyId="{key_id}",algorithm="rsa-sha256",headers="{" ".join(required_headers).lower()}",signature="{sig}"'
    return headers


def sign_rfc9421(url, body, key_id, method='POST', created=None, digest=True,
                 algorithm=algorithms.RSA_V1_5_SHA256, include_alg=True,
                 private_key=None,
                 components=('@method', '@authority', '@target-uri')):
    """Constructs RFC 9421 HTTP Message Signature, returns headers."""
    req = requests.Request(method, url, data=body, headers={
        'Content-Type': as2.CONTENT_TYPE,
    }).prepare()
    signer = HTTPMessageSigner(
        signature_algorithm=algorithm,
        key_resolver=MappingKeyResolver(public_keys={}, private_keys={
            key_id: private_key or global_user.private_pem(),
        }))
    signer.sign(req, key_id=key_id, created=created, label='sig1',
                body=body.encode() if digest else None, include_alg=include_alg,
                covered_component_ids=components)
    return dict(req.headers)


@patch.object(util.session, 'post')
@patch.object(util.session, 'get')
@patch.object(util.session, 'head')
class ActivityPubTest(TestCase):

    def setUp(self):
        super().setUp()

        self.user = self.make_user('user.com', cls=Web, has_redirects=True,
                                   enabled_protocols=['activitypub'],
                                   obj_as1={**ACTOR_AS1, 'id': 'https://user.com/'})
        self.foo_key = ndb.Key(ActivityPub, 'https://mas.to/users/foo')
        self.masto_actor_key = ndb.Key(ActivityPub, 'https://mas.to/me')

        self.key_id_obj = Object(id='http://mas.to/key/id', as2={
            **ACTOR,
            'id': 'http://mas.to/key/id',
        })

        for obj in ACTOR, ACTOR_BASE, ACTOR_FAKE, LIKE_ACTOR, self.key_id_obj.as2:
            add_key(obj)

    def post(self, path, json=None, base_url=None, **kwargs):
        """Wrapper around self.client.post that adds signature."""
        body = json_dumps(json)
        host = domain_from_link(base_url) if base_url else None
        headers = sign(path, body, host=host, key_id=as1.get_owner(as2.to_as1(json)))
        return self.client.post(path, data=body, headers=headers,
                                base_url=base_url, **kwargs)

    @patch('ids.ATPROTO_HANDLE_DOMAINS', ('a.co', 'b.org'))
    @patch('activitypub.OLD_ACCOUNT_EXEMPT_DOMAINS', ('a.co', 'c.d.net'))
    def test_REQUIRES_OLD_ACCOUNT_and_REQUIRES_AVATAR(self, *_):
        for id in ('http://a.co/x', 'http://sub.subb.a.co/y', 'http://b.org/'):
            with self.subTest(id=id):
                self.assertFalse(ActivityPub(id=id).REQUIRES_AVATAR)
                self.assertFalse(ActivityPub(id=id).REQUIRES_OLD_ACCOUNT)

        cdnet = ActivityPub(id='https://c.d.net/e/f')
        self.assertTrue(cdnet.REQUIRES_AVATAR)
        self.assertFalse(cdnet.REQUIRES_OLD_ACCOUNT)

        zio = ActivityPub(id='https://z.io/y')
        self.assertTrue(zio.REQUIRES_AVATAR)
        self.assertTrue(zio.REQUIRES_OLD_ACCOUNT)

    def test_actor_fake(self, *_):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])
        got = self.client.get('/ap/fake:user', base_url='https://fa.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))
        self.assertEqual(as2.CONTENT_TYPE_LD_PROFILE, got.headers['Content-Type'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])
        self.assertEqual(ACTOR_FAKE, got.json)

    def test_actor_fake_protocol_subdomain(self, *_):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])
        got = self.client.get('/ap/fake:user', base_url='https://fa.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code)
        self.assertEqual(ACTOR_FAKE, got.json)
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_actor_fake_merge_alsoKnownAs(self, *_):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'],
                       obj_as1={'alsoKnownAs': ['first']})

        got = self.client.get('/ap/fake:user', base_url='https://fa.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))
        self.assertEqual(as2.CONTENT_TYPE_LD_PROFILE, got.headers['Content-Type'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

        self.assert_equals({
            **ACTOR_FAKE,
            'alsoKnownAs': ['first', 'uri:fake:user'],
            'discoverable': True,
            'indexable': True,
        }, got.json, ignore=['summary', 'to', 'type', 'url'])

    def test_actor_web(self, *_):
        """Web users are special cased to drop the /web/ prefix."""
        got = self.client.get('/user.com', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code)
        self.assertEqual(as2.CONTENT_TYPE, got.headers['Content-Type'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])
        self.assert_equals({
            **ACTOR_FULL,
            'url': ['http://localhost/r/https://user.com/', {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'https://user.com/',
                'mediaType': 'text/html',
            }],
        }, got.json, ignore=['@context', 'attachment', 'publicKey'])

    def test_actor_web_wrong_subdomain_not_cached(self, *_):
        for base_url, expected in (
                ('https://bsky.brid.gy/', 404),
                ('https://web.brid.gy/', 200),
        ):
            with self.subTest(base_url=base_url):
                got = self.client.get('/user.com', base_url=base_url,
                                      headers={'Accept': as2.CONTENT_TYPE_LD_PROFILE})
                self.assertEqual(expected, got.status_code)

    def test_actor_blocked_tld(self, _, __, ___):
        got = self.client.get('/foo.json')
        self.assertEqual(404, got.status_code)

    def test_actor_signed(self, *_):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        headers = sign(path='/user.com', body='', key_id=ACTOR['id'], method='GET')
        headers['Accept'] = as2.CONTENT_TYPE

        got = self.client.get('/user.com', headers=headers)
        self.assertEqual(200, got.status_code)
        self.assert_equals({
            **ACTOR_FULL,
            'url': ['http://localhost/r/https://user.com/', {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'https://user.com/',
                'mediaType': 'text/html',
            }],
        }, got.json, ignore=['@context', 'attachment', 'publicKey'])

    def test_actor_bad_signature(self, *_):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        headers = sign(path='/user.com', body='', key_id=ACTOR['id'], method='GET')
        headers['Signature'] += 'foo'
        headers['Accept'] = as2.CONTENT_TYPE
        got = self.client.get('/user.com', headers=headers)
        self.assertEqual(401, got.status_code)

    def test_actor_signed_rfc9421(self, *_):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        headers = sign_rfc9421('http://localhost/user.com', body='',
                               key_id=ACTOR['id'], method='GET', digest=False)
        got = self.client.get('/user.com', headers={
            **headers,
            'Accept': as2.CONTENT_TYPE,
        })
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))

    def test_actor_bad_signature_rfc9421(self, _, mock_get, __):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        headers = sign_rfc9421('http://localhost/other', body='',
                               key_id=ACTOR['id'], method='GET', digest=False)
        got = self.client.get('/user.com', headers={
            **headers,
            'Accept': as2.CONTENT_TYPE,
        })
        self.assertEqual(401, got.status_code)

        # key was just fetched, so we don't refetch it
        mock_get.assert_not_called()

    def test_actor_signature_key_id_fetch_fails(self, _, mock_get, __):
        mock_get.return_value = requests_response(status=429)

        headers = sign(path='/user.com', body='', key_id='http://inst/signer',
                       method='GET')
        headers['Accept'] = as2.CONTENT_TYPE
        got = self.client.get('/user.com', headers=headers)
        self.assertEqual(502, got.status_code)

        self.assertEqual(('http://inst/signer',), mock_get.call_args[0])

    def test_actor_no_conneg_redirect_to_profile(self, _, __, ___):
        got = self.client.get('/user.com')
        self.assertEqual(302, got.status_code)
        self.assertEqual('https://user.com/', got.headers['Location'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_actor_conneg_star_redirect_to_profile(self, _, __, ___):
        got = self.client.get('/user.com', headers={'Accept': '*/*'})
        self.assertEqual(302, got.status_code)
        self.assertEqual('https://user.com/', got.headers['Location'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_actor_conneg_html_redirect_to_profile(self, _, __, ___):
        got = self.client.get('/user.com', headers={'Accept': 'text/html'})
        self.assertEqual(302, got.status_code)
        self.assertEqual('https://user.com/', got.headers['Location'])
        self.assertEqual('Accept, Cookie', got.headers['Vary'])

    def test_actor_unknown_user_isnt_created(self, _, mock_get, __):
        """Fetching an actor must not bridge a web site that never opted in."""
        self.make_user(cls=Web, id='fa.brid.gy')
        self.user.obj_key.delete()
        self.user.key.delete()

        got = self.client.get('/user.com', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)
        self.assertIsNone(Web.get_by_id('user.com'))
        mock_get.assert_not_called()

    def test_actor_unknown_user_no_fetch(self, _, mock_get, ___):
        got = self.client.get('/nope.com', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)
        self.assertIsNone(Web.get_by_id('nope.com'))
        mock_get.assert_not_called()

    def test_actor_handle_existing_user(self, _, __, ___):
        self.make_user(cls=Web, id='fa.brid.gy')
        self.make_user('fake:user', cls=Fake, obj_as1=as2.to_as1({
            **ACTOR_FAKE,
            'id': 'fake:profile:user',
        }), enabled_protocols=['activitypub'])

        got = self.client.get('/ap/fake:user', base_url='https://fa.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code)
        self.assert_equals({
            **ACTOR_FAKE_USER,
            'url': ['https://fa.brid.gy/r/web:fake:user', {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'uri:fake:user',
            }],
        }, got.json, ignore=['attachment', 'publicKey'])

    @patch.object(Fake, 'DEFAULT_ENABLED_PROTOCOLS', new=['activitypub'])
    def test_actor_handle_unknown_user_isnt_created(self, _, __, ___):
        self.make_user(cls=Web, id='fa.brid.gy')
        Fake.fetchable['fake:profile:user'] = as2.to_as1({
            **ACTOR_FAKE,
            'id': 'fake:profile:user',
        })
        got = self.client.get('/ap/fake:user', base_url='https://fa.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)
        self.assertIsNone(Fake.get_by_id('fake:user'))

    def test_actor_activitypub_not_enabled(self, *_):
        obj = self.store_object(id='did:plc:user', raw={'foo': 'baz'})
        self.make_user('did:plc:user', cls=ATProto, obj_key=obj.key)

        # AS2 fetch 404s
        got = self.client.get('/ap/did:plc:user', base_url='https://bsky.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code, got.get_data(as_text=True))

        # non-AS2 fetch redirects to profile
        got = self.client.get('/ap/did:plc:user', base_url='https://bsky.brid.gy/')
        self.assertEqual(302, got.status_code, got.get_data(as_text=True))
        self.assertEqual('https://bsky.app/profile/did:plc:user',
                         got.headers['Location'])

    def test_actor_atproto_no_handle(self, *_):
        self.store_object(id='did:plc:user', raw={'foo': 'bar'})
        self.store_object(id='at://did:plc:user/app.bsky.actor.profile/self', bsky={
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
        })

        self.make_user('did:plc:user', cls=ATProto, enabled_protocols=['activitypub'])

        got = self.client.get('/ap/did:plc:user', base_url='https://bsky.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code)
        self.assertNotIn('preferredUsername', got.json)

    def test_actor_handle_user_fetch_fails(self, _, __, ___):
        got = self.client.get('/ap/fake/fake:nope',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)

    def test_actor_no_matching_protocol(self, *_):
        resp = self.client.get('/foo.json',
                               base_url='https://bridgy-federated.appspot.com/',
                               headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, resp.status_code)

    def test_actor_web_redirects(self, *_):
        resp = self.client.get('/ap/user.com', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(301, resp.status_code)
        self.assertEqual('https://fed.brid.gy/user.com', resp.headers['Location'])

        self.user.ap_subdomain = 'web'
        self.user.put()
        resp = self.client.get('/user.com', base_url='https://fed.brid.gy/',
                               headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(301, resp.status_code)
        self.assertEqual('https://web.brid.gy/user.com', resp.headers['Location'])

        self.user.ap_subdomain = 'fed'
        self.user.put()
        got = self.client.get('/user.com', base_url='https://web.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(301, got.status_code)
        self.assertEqual('https://fed.brid.gy/user.com', got.headers['Location'])

    def test_actor_migrated_out_then_opted_out(self, *_):
        self.user.obj.update(our_as1={'objectType': 'person', 'summary': '#nobridge'},
                             extra_as1={'movedTo': 'http://in.st/to'})
        self.user.update(enabled_protocols=[])

        got = self.client.get('/user.com', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)

    def test_actor_opted_out(self, *_):
        self.user.obj.our_as1['summary'] = '#nobridge'
        self.user.obj.put()
        self.user.put()

        got = self.client.get('/user.com', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)

        # non-AS2 fetch redirects to web site
        got = self.client.get('/user.com')
        self.assertEqual(302, got.status_code)
        self.assertEqual('https://user.com/', got.headers['Location'])

    def test_actor_bad_id(self, *_):
        # Web.get_or_create => urllib.parse.urlparse raises
        # ValueError: Invalid IPv6 URL
        got = self.client.get('/bsky]foo.bar', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)

    def test_actor_protocol_bot_user(self, *_):
        actor_as2 = json_loads(util.read('bsky.brid.gy.as2.json'))
        self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky',
                       obj_as2=copy.deepcopy(actor_as2),
                       obj_id='https://bsky.brid.gy/')

        got = self.client.get('/bsky.brid.gy', base_url='https://bsky.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code)
        self.assertEqual(as2.CONTENT_TYPE, got.headers['Content-Type'])

        # assertEqual instead of assert_equals so that we check that nothing in
        # @context is duplicated
        # https://github.com/snarfed/bridgy-fed/issues/1003
        got_json = copy.deepcopy(got.json)
        for field in ['inbox', 'outbox', 'endpoints', 'publicKey']:
            got_json.pop(field)
        self.assertEqual(actor_as2, got_json)

        # we no longer serve AP follower/following collections for the bot users
        self.assertNotIn('followers', got_json)
        self.assertNotIn('following', got_json)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_actor_protocol_bot_user_doesnt_exist(self, *_):
        got = self.client.get('/web.brid.gy', base_url='https://web.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code, got.get_data(as_text=True))

    @patch('webutil.appengine_info.DEBUG', False)
    def test_actor_protocol_bot_user_skip_sig_check(self, *_):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky')

        headers = sign(path='/user.com', body='', key_id=ACTOR['id'], method='GET',
                       host='bsky.brid.gy')
        headers['Signature'] += 'foo'

        got = self.client.get('/bsky.brid.gy', base_url='https://bsky.brid.gy/',
                              headers={**headers, 'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code, got.headers)

    def test_actor_not_web_no_ap_prefix(self, _, __, ___):
        got = self.client.get('/user.com', base_url='https://nostr.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(404, got.status_code)

    def get_stamp(self, base_url, id, target, interacting, type='quote'):
        target = urlsafe_b64encode(target.encode()).decode()
        interacting = urlsafe_b64encode(interacting.encode()).decode()
        return self.client.get(f'/ap/{id}/stamp/{type}/{target}/{interacting}',
                               base_url=base_url)

    def test_stamp_quote(self, *_):
        got = self.get_stamp('https://fa.brid.gy/', 'fake:user',
                             'https://fa.brid.gy/convert/ap/fake:post',
                             'https://inst/quote')
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))
        self.assertEqual(as2.CONTENT_TYPE_LD_PROFILE, got.headers['Content-Type'])
        self.assertEqual({
            '@context': as2.CONTEXT + [FEP044F_QUOTE_AUTH_CONTEXT],
            'type': 'QuoteAuthorization',
            'id': 'https://fa.brid.gy/ap/fake:user/stamp/quote/aHR0cHM6Ly9mYS5icmlkLmd5L2NvbnZlcnQvYXAvZmFrZTpwb3N0/aHR0cHM6Ly9pbnN0L3F1b3Rl',
            'attributedTo': 'https://fa.brid.gy/ap/fake:user',
            'interactingObject': 'https://inst/quote',
            'interactionTarget': 'https://fa.brid.gy/convert/ap/fake:post',
        }, got.json)

    def test_stamp_quote_web(self, *_):
        got = self.get_stamp('https://web.brid.gy/', 'user.com',
                             'https://web.brid.gy/r/https://user.com/post',
                             'https://inst/quote')
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))
        self.assertEqual({
            '@context': as2.CONTEXT + [FEP044F_QUOTE_AUTH_CONTEXT],
            'type': 'QuoteAuthorization',
            'id': 'https://web.brid.gy/ap/user.com/stamp/quote/aHR0cHM6Ly93ZWIuYnJpZC5neS9yL2h0dHBzOi8vdXNlci5jb20vcG9zdA==/aHR0cHM6Ly9pbnN0L3F1b3Rl',
            'attributedTo': 'https://web.brid.gy/user.com',
            'interactingObject': 'https://inst/quote',
            'interactionTarget': 'https://web.brid.gy/r/https://user.com/post',
        }, got.json)

    def test_stamp_quote_web_legacy_fed(self, *_):
        got = self.get_stamp('https://fed.brid.gy/', 'user.com',
                             'https://fed.brid.gy/r/https://user.com/post',
                             'https://inst/quote')
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))
        self.assertEqual({
            '@context': as2.CONTEXT + [FEP044F_QUOTE_AUTH_CONTEXT],
            'type': 'QuoteAuthorization',
            'id': 'https://fed.brid.gy/ap/user.com/stamp/quote/aHR0cHM6Ly9mZWQuYnJpZC5neS9yL2h0dHBzOi8vdXNlci5jb20vcG9zdA==/aHR0cHM6Ly9pbnN0L3F1b3Rl',
            'attributedTo': 'https://fed.brid.gy/user.com',
            'interactingObject': 'https://inst/quote',
            'interactionTarget': 'https://fed.brid.gy/r/https://user.com/post',
        }, got.json)

    def test_stamp_quote_not_url(self, *_):
        got = self.client.get('/ap/fake:user/stamp/quote/xyz/aHR0cHM6Ly9pbnN0L3F1b3Rl',
                              base_url='https://fa.brid.gy/')
        self.assertEqual(404, got.status_code)

    def test_stamp_quote_target_other_host(self, *_):
        got = self.get_stamp('https://fa.brid.gy/', 'fake:user',
                             'https://other.com/post', 'https://inst/quote')
        self.assertEqual(404, got.status_code)

    def test_stamp_unknown_type(self, *_):
        got = self.get_stamp('https://fa.brid.gy/', 'fake:user',
                             'https://fa.brid.gy/convert/ap/fake:post',
                             'https://inst/quote', type='reply')
        self.assertEqual(404, got.status_code)

    def test_instance_actor_fetch(self, *_):
        def reset_instance_actor():
            activitypub._INSTANCE_ACTOR = testutil.global_user
        self.addCleanup(reset_instance_actor)

        actor_as2 = json_loads(util.read('fed.brid.gy.as2.json'))
        self.make_user(domains.PRIMARY_DOMAIN, cls=Web, obj_as2=actor_as2,
                       obj_id='https://fed.brid.gy/', ap_subdomain='fed',
                       has_redirects=True, enabled_protocols=['activitypub'])

        activitypub._INSTANCE_ACTOR = None
        got = self.client.get('/fed.brid.gy', base_url='https://fed.brid.gy/',
                              headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, got.status_code)
        self.assert_equals(actor_as2, got.json,
                           ignore=['inbox', 'outbox', 'endpoints', 'followers',
                                   'following', 'publicKey', 'publicKeyPem'])

    def test_individual_inbox_no_user(self, mock_head, mock_get, mock_post):
        self.user.key.delete()

        mock_get.side_effect = [
            self.as2_resp(LIKE_ACTOR),
            self.as2_resp(LIKE_ACTOR),
            requests_response(status=404),
        ]

        reply = {
            **REPLY,
            'actor': LIKE_ACTOR,
        }
        self._test_inbox_reply(reply, mock_head, mock_get, mock_post)

        self.assert_user(ActivityPub, 'https://mas.to/me', obj_as2=LIKE_ACTOR)

    def test_inbox_transient_activity_generates_id(self, mock_head, mock_get,
                                                   mock_post):
        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        mock_get.return_value = self.as2_resp(ACTOR)

        note = copy.deepcopy(NOTE)
        del note['id']
        del note['object']['cc']

        resp = self.post('/ap/sharedInbox', json=note)
        self.assertEqual(204, resp.status_code)

        self.assert_object('http://mas.to/note/id',
                           source_protocol='activitypub',
                           users=[user.key],
                           deleted=False,
                           ignore=['our_as1'])

    def test_inbox_bad_id(self, *_):
        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        for id in 'x y', 'mas.to', 'https:///':
            with self.subTest(id=id):
                resp = self.post('/ap/sharedInbox', json={**NOTE, 'id': id})
                self.assertEqual(400, resp.status_code)
                self.assertIsNone(Object.get_by_id('mas.to'))

    def test_inbox_bad_actor_id(self, mock_head, mock_get, mock_post):
        for id in '', 'x y', 'mas.to', 'https:///':
            with self.subTest(id=id):
                got = self.post('/user.com/inbox', json={
                    'type': 'Move',
                    'actor': id,
                    'object': 'http://inst/obj',
                })
                self.assertEqual(400, got.status_code)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_create_receive_task(self, mock_create_task, *mocks):
        common.RUN_TASKS_INLINE = False

        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        resp = self.post('/ap/sharedInbox', json=NOTE)
        self.assert_task(mock_create_task, 'receive', id='http://mas.to/note/as2',
                         source_protocol='activitypub', as2=NOTE,
                         authed_as=ACTOR['id'],
                         received_at='2022-01-02T03:04:05+00:00')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_delete_receive_task(self, mock_create_task, *mocks):
        common.RUN_TASKS_INLINE = False

        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        resp = self.post('/ap/sharedInbox', json=DELETE)
        delayed_eta = util.to_utc_timestamp(NOW) + DELETE_TASK_DELAY.total_seconds()
        self.assert_task(mock_create_task, 'receive', id=DELETE['id'],
                         source_protocol='activitypub', as2=DELETE,
                         authed_as=ACTOR['id'],
                         eta_seconds=delayed_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_undo_follow_receive_task_no_delay(self, mock_create_task, *mocks):
        common.RUN_TASKS_INLINE = False

        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        resp = self.post('/ap/sharedInbox', json=UNDO_FOLLOW_WRAPPED)
        self.assert_task(mock_create_task, 'receive', id=UNDO_FOLLOW_WRAPPED['id'],
                         source_protocol='activitypub', as2=UNDO_FOLLOW_WRAPPED,
                         authed_as=ACTOR['id'],
                         received_at='2022-01-02T03:04:05+00:00')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_add_to_featured(self, mock_create_task, _, mock_get, __):
        self._test_inbox_modify_featured(mock_create_task, mock_get, 'Add', [
            'https://mas.to/users/foo/statuses/2',
        ], [
            'https://mas.to/users/foo/statuses/1',
            'https://mas.to/users/foo/statuses/2',
        ])

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_remove_from_featured(self, mock_create_task, _, mock_get, __):
        # https://github.com/snarfed/bridgy-fed/issues/2761
        self._test_inbox_modify_featured(mock_create_task, mock_get, 'Remove', [
            'https://mas.to/users/foo/statuses/1',
        ], [])

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_handle_pin_change_keeps_other_changes(self, *_):
        common.RUN_TASKS_INLINE = False
        featured = {
            'id': 'https://mas.to/users/foo/collections/featured',
            'type': 'OrderedCollection',
            'totalItems': 0,
            'orderedItems': [],
        }
        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2={
            **ACTOR,
            'featured': featured,
        })
        copies = [Target(uri='fake:foo', protocol='fake')]
        self.modify_elsewhere(user.obj, copies=copies)

        with self.request_context:
            activitypub.handle_pin_change({
                'type': 'Add',
                'actor': ACTOR['id'],
                'object': 'https://mas.to/users/foo/statuses/1',
                'target': featured['id'],
            }, authed_as=ACTOR['id'])

        stored = user.obj_key.get(use_cache=False, use_global_cache=False)
        self.assertEqual(copies, stored.copies)
        self.assertEqual({
            **featured,
            'totalItems': 1,
            'orderedItems': ['https://mas.to/users/foo/statuses/1'],
        }, stored.as2['featured'])

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_update_actor_hydrates_featured(self, mock_create_task, _,
                                                   mock_get, __):
        common.RUN_TASKS_INLINE = False
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        mock_get.return_value = self.as2_resp({
            'id': 'https://mas.to/users/foo/collections/featured',
            'type': 'OrderedCollection',
            'orderedItems': [{
                'id': 'https://mas.to/users/foo/statuses/1',
                'type': 'Note',
            }],
        })

        update = {
            **UPDATE_PERSON,
            'object': {
                **ACTOR,
                'featured': 'https://mas.to/users/foo/collections/featured',
            },
        }
        resp = self.post('/ap/sharedInbox', json=update)
        self.assertEqual(202, resp.status_code)

        mock_get.assert_has_calls([
            self.as2_req('https://mas.to/users/foo/collections/featured',
                         headers=as2.CONNEG_HEADERS),
        ])
        self.assert_task(mock_create_task, 'receive', id=UPDATE_PERSON['id'],
                         source_protocol='activitypub', authed_as=ACTOR['id'],
                         received_at='2022-01-02T03:04:05+00:00', as2={
            **update,
            'object': {
                **ACTOR,
                'featured': {
                    'id': 'https://mas.to/users/foo/collections/featured',
                    'type': 'OrderedCollection',
                    'orderedItems': ['https://mas.to/users/foo/statuses/1'],
                },
            },
        })

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_update_actor_featured_fetch_fails(self, mock_create_task, _,
                                                     mock_get, __):
        common.RUN_TASKS_INLINE = False
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        mock_get.return_value = requests_response(status=503)

        resp = self.post('/ap/sharedInbox', json={
            **UPDATE_PERSON,
            'object': {
                **ACTOR,
                'featured': 'https://mas.to/users/foo/collections/featured',
            },
        })
        self.assertEqual(502, resp.status_code)
        mock_create_task.assert_not_called()

    def _test_inbox_modify_featured(self, mock_create_task, mock_get, verb,
                                    orig_items, expected_items):
        common.RUN_TASKS_INLINE = False

        featured = {
            'id': 'https://mas.to/users/foo/collections/featured',
            'type': 'OrderedCollection',
            'totalItems': len(orig_items),
            'orderedItems': orig_items,
        }
        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2={
            **ACTOR,
            'featured': featured,
        })

        resp = self.post('/ap/sharedInbox', json={
            'type': verb,
            'actor': ACTOR['id'],
            'object': 'https://mas.to/users/foo/statuses/1',
            'target': 'https://mas.to/users/foo/collections/featured',
        })
        self.assertEqual(202, resp.status_code)
        mock_get.assert_not_called()

        self.assertEqual({
            **featured,
            'totalItems': len(expected_items),
            'orderedItems': expected_items,
        }, user.obj.key.get().as2['featured'])

        id = 'https://mas.to/users/foo#bridgy-fed-update-2022-01-02T03:04:05+00:00'
        self.assert_task(
            mock_create_task, 'receive', id=id, source_protocol='activitypub',
            authed_as=ACTOR['id'], our_as1={
                'actor': 'https://mas.to/users/foo',
                'objectType': 'activity',
                'verb': 'update',
                'id': id,
                'object': add_key({
                    **ACTOR_AS1,
                    'featured': util.trim_nulls({
                        'id': 'https://mas.to/users/foo/collections/featured',
                        'totalItems': len(expected_items),
                        'items': expected_items,
                    }),
                    'updated': '2022-01-02T03:04:05+00:00',
                }),
            })

    def test_inbox_quote_request(self, _, mock_get, mock_post):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
            'content': 'foo',
        })
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        mock_post.return_value = requests_response()

        got = self.post('/ap/sharedInbox', json=QUOTE_REQUEST)
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))

        stamp = 'https://fa.brid.gy/ap/fake:user/stamp/quote/aHR0cHM6Ly9mYS5icmlkLmd5L2NvbnZlcnQvYXAvZmFrZTpwb3N0/aHR0cHM6Ly9tYXMudG8vdXNlcnMvZm9vL3N0YXR1c2VzLzE='
        self.assertEqual(1, mock_post.call_count)
        args, kwargs = mock_post.call_args
        self.assertEqual(('http://mas.to/inbox',), args)
        self.assertEqual({
            '@context': as2.CONTEXT + [SECURITY_CONTEXT],
            'type': 'Accept',
            'id': f'{stamp}#accept',
            'actor': 'https://fa.brid.gy/ap/fake:user',
            'to': ['https://mas.to/users/foo'],
            'object': QUOTE_REQUEST,
            'result': stamp,
        }, json_loads(kwargs['data']))
        mock_get.assert_not_called()

        # the stamp should be servable
        resp = self.client.get(stamp.removeprefix('https://fa.brid.gy'),
                               base_url='https://fa.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assertEqual({
            '@context': as2.CONTEXT + [FEP044F_QUOTE_AUTH_CONTEXT],
            'type': 'QuoteAuthorization',
            'id': stamp,
            'attributedTo': 'https://fa.brid.gy/ap/fake:user',
            'interactingObject': 'https://mas.to/users/foo/statuses/1',
            'interactionTarget': 'https://fa.brid.gy/convert/ap/fake:post',
        }, resp.json)

    def test_inbox_quote_request_web_user(self, _, mock_get, mock_post):
        self.store_object(id='https://user.com/post', source_protocol='web',
                          our_as1={
                              'objectType': 'note',
                              'author': 'https://user.com/',
                              'content': 'foo',
                          })
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        mock_post.return_value = requests_response()

        quote_request = {
            **QUOTE_REQUEST,
            'object': 'https://web.brid.gy/r/https://user.com/post',
        }
        got = self.post('/ap/sharedInbox', json=quote_request)
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))

        stamp = 'https://web.brid.gy/ap/user.com/stamp/quote/aHR0cHM6Ly93ZWIuYnJpZC5neS9yL2h0dHBzOi8vdXNlci5jb20vcG9zdA==/aHR0cHM6Ly9tYXMudG8vdXNlcnMvZm9vL3N0YXR1c2VzLzE='
        self.assertEqual(1, mock_post.call_count)
        args, kwargs = mock_post.call_args
        self.assertEqual(('http://mas.to/inbox',), args)
        self.assertEqual({
            '@context': as2.CONTEXT + [SECURITY_CONTEXT],
            'type': 'Accept',
            'id': f'{stamp}#accept',
            'actor': 'https://web.brid.gy/user.com',
            'to': ['https://mas.to/users/foo'],
            'object': quote_request,
            'result': stamp,
        }, json_loads(kwargs['data']))

    def test_inbox_quote_request_unknown_target(self, _, mock_get, mock_post):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        got = self.post('/ap/sharedInbox', json=QUOTE_REQUEST)
        self.assertEqual(204, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()

    def test_inbox_quote_request_user_not_enabled(self, _, mock_get, mock_post):
        self.make_user('fake:user', cls=Fake)
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
        })
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        got = self.post('/ap/sharedInbox', json=QUOTE_REQUEST)
        self.assertEqual(204, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()

    def test_inbox_quote_request_actor_not_signer(self, _, mock_get, mock_post):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])
        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:user',
        })
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        self.make_user('https://mas.to/users/other', cls=ActivityPub,
                       obj_as2=add_key({**ACTOR, 'id': 'https://mas.to/users/other'}))

        body = json_dumps(QUOTE_REQUEST)
        headers = sign('/ap/sharedInbox', body,
                       key_id='https://mas.to/users/other')
        got = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(403, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()

    def test_inbox_quote_request_no_instrument(self, _, mock_get, mock_post):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        got = self.post('/ap/sharedInbox', json={
            **QUOTE_REQUEST,
            'instrument': None,
        })
        self.assertEqual(400, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()

    def _setup_quote_accept(self):
        self.alice = self.make_user('fake:alice', cls=Fake,
                                    enabled_protocols=['activitypub'])
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        bob = self.make_user('https://inst/bob', cls=ActivityPub, obj_as2={
            **ACTOR,
            'id': 'https://inst/bob',
            'inbox': 'https://inst/bob/inbox',
        })
        Follower.get_or_create(to=self.alice, from_=bob)

        self.store_object(id='https://mas.to/orig', source_protocol='activitypub',
                          as2={
                              'type': 'Note',
                              'id': 'https://mas.to/orig',
                              'attributedTo': ACTOR['id'],
                          })
        self.store_object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'content': 'foo',
            'attachments': [{
                'objectType': 'note',
                'id': 'https://mas.to/orig',
            }],
        })

    def test_inbox_quote_accept(self, _, mock_get, mock_post):
        self._setup_quote_accept()
        mock_post.return_value = requests_response()

        got = self.post('/ap/fake:alice/inbox', json=QUOTE_ACCEPT,
                        base_url='https://fa.brid.gy/')
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))

        self.assertEqual({
            '@context': [FEP044F_QUOTE_POST_CONTEXT],
            'quoteAuthorization': 'https://mas.to/stamps/1',
        }, Object.get_by_id('fake:quote').extra_as1)

        content = '<p>foo<span class="quote-inline"><br><br>RE: <a href="https://mas.to/orig">https://mas.to/orig</a></span></p>'
        update = {
            '@context': as2.CONTEXT + [INTERACTION_POLICY_CONTEXT],
            'type': 'Update',
            'id': 'https://fa.brid.gy/convert/ap/fake:quote#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'https://fa.brid.gy/ap/fake:alice',
            'object': {
                '@context': [
                    FEP044F_QUOTE_POST_CONTEXT,
                    as2.FEP044F_QUOTE_CONTEXT,
                    as2.MISSKEY_QUOTE_CONTEXT,
                ],
                'type': 'Note',
                'id': 'https://fa.brid.gy/convert/ap/fake:quote',
                'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
                'content': content,
                'contentMap': {'en': content},
                'quote': 'https://mas.to/orig',
                '_misskey_quote': 'https://mas.to/orig',
                'quoteUrl': 'https://mas.to/orig',
                'quoteAuthorization': 'https://mas.to/stamps/1',
                'tag': [{
                    'type': 'Link',
                    'mediaType': as2.CONTENT_TYPE_LD_PROFILE,
                    'href': 'https://mas.to/orig',
                    'name': 'RE: https://mas.to/orig',
                }],
                'to': [as2.PUBLIC_AUDIENCE],
                'updated': '2022-01-02T03:04:05+00:00',
                'interactionPolicy': INTERACTION_POLICY,
                'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpxdW90ZQ==',
                'url': {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'fake:quote',
                },
            },
            'to': [as2.PUBLIC_AUDIENCE],
        }
        self.assertEqual(
            [('http://mas.to/inbox',), ('https://inst/bob/inbox',)],
            [call.args for call in mock_post.call_args_list])
        for call in mock_post.call_args_list:
            self.assertEqual(update, json_loads(call.kwargs['data']))

        # duplicate accept shouldn't redeliver
        mock_post.reset_mock()
        got = self.post('/ap/fake:alice/inbox', json={
            **QUOTE_ACCEPT,
            'id': 'https://mas.to/accept/2',
        }, base_url='https://fa.brid.gy/')
        self.assertEqual(204, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()

    def _test_inbox_quote_accept_ignored(self, accept, mock_post, status=204):
        got = self.post('/ap/fake:alice/inbox', json=accept,
                        base_url='https://fa.brid.gy/')
        self.assertEqual(status, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()
        if quote := Object.get_by_id('fake:quote'):
            self.assertIsNone(quote.extra_as1)

    def test_inbox_quote_accept_not_quoted_author(self, _, mock_get, mock_post):
        self._setup_quote_accept()
        self.make_user('https://mas.to/eve', cls=ActivityPub,
                       obj_as2=add_key({**ACTOR, 'id': 'https://mas.to/eve'}))
        self._test_inbox_quote_accept_ignored({
            **QUOTE_ACCEPT,
            'actor': 'https://mas.to/eve',
        }, mock_post, status=400)

    def test_inbox_quote_accept_actor_not_signer(self, _, mock_get, mock_post):
        self._setup_quote_accept()
        self.make_user('https://mas.to/eve', cls=ActivityPub,
                       obj_as2=add_key({**ACTOR, 'id': 'https://mas.to/eve'}))

        body = json_dumps(QUOTE_ACCEPT)
        headers = sign('/ap/sharedInbox', body, key_id='https://mas.to/eve')
        got = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(403, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()
        self.assertIsNone(Object.get_by_id('fake:quote').extra_as1)

    def test_inbox_quote_accept_stamp_other_domain(self, _, mock_get, mock_post):
        self._setup_quote_accept()
        self._test_inbox_quote_accept_ignored({
            **QUOTE_ACCEPT,
            'result': 'https://other/stamp',
        }, mock_post, status=400)

    def test_inbox_quote_accept_unknown_quote_post(self, _, mock_get, mock_post):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        self._test_inbox_quote_accept_ignored(QUOTE_ACCEPT, mock_post)

    def test_inbox_quote_accept_not_our_quote_post(self, _, mock_get, mock_post):
        self._setup_quote_accept()
        self._test_inbox_quote_accept_ignored({
            **QUOTE_ACCEPT,
            'object': 'https://mas.to/users/foo/statuses/1#quote-request',
        }, mock_post)

    def test_inbox_add_to_featured_read_only(self, _, mock_get, __):
        appengine_info.READ_ONLY = True
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2={
            **ACTOR,
            'featured': {'id': 'https://orig/feat/ured'},
        })

        with patch.object(Object, 'put', side_effect=PermissionDenied('read only')):
            resp = self.post('/ap/sharedInbox', json={
                'type': 'Add',
                'actor': ACTOR['id'],
                'object': 'https://mas.to/users/foo/statuses/1',
                'target': 'https://orig/feat/ured',
            })
        self.assertEqual(503, resp.status_code)
        self.assertIn('planned maintenance', resp.get_data(as_text=True))

    def test_inbox_add_to_featured_actor_not_signer(self, _, mock_get, __):
        featured = {
            'id': 'https://mas.to/users/foo/collections/featured',
            'type': 'OrderedCollection',
            'totalItems': 0,
            'orderedItems': [],
        }
        user = self.make_user(ACTOR['id'], cls=ActivityPub,
                              obj_as2={**ACTOR, 'featured': featured})
        self.make_user('https://mas.to/users/other', cls=ActivityPub,
                       obj_as2=add_key({**ACTOR, 'id': 'https://mas.to/users/other'}))

        body = json_dumps({
            'type': 'Add',
            'id': 'https://mas.to/users/foo/add-1',
            'actor': ACTOR['id'],
            'object': 'https://mas.to/users/other/statuses/1',
            'target': 'https://mas.to/users/foo/collections/featured',
        })
        headers = sign('/ap/sharedInbox', body,
                       key_id='https://mas.to/users/other')
        got = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(403, got.status_code, got.get_data(as_text=True))
        self.assertEqual(featured, user.key.get().obj.as2['featured'])

    @patch('activitypub.PROTOCOLS', new={'fake': Fake, 'other': OtherFake})
    def test_inbox_server_actor_read_only(self, _, mock_get, __):
        appengine_info.READ_ONLY = True
        actor = add_key({'id': 'https://mas.to/actor', 'type': 'Person'})
        mock_get.side_effect = [
            self.as2_resp(actor),
            self.as2_resp(actor),
        ]

        with patch.object(ActivityPub, 'get_or_create',
                          side_effect=PermissionDenied('read only')):
            got = self.post('/user.com/inbox', json={
                '@context': as2.CONTEXT,
                'id': 'http://mas.to/like',
                'type': 'Like',
                'object': 'https://mas.to/note/as2',
                'actor': 'https://mas.to/actor',
            })
        self.assertEqual(503, got.status_code)
        self.assertIn('planned maintenance', got.get_data(as_text=True))

    def test_inbox_add_to_unknown_collection_is_ignored(self, _, mock_get, __):
        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        resp = self.post('/ap/sharedInbox', json={
            'type': 'Add',
            'actor': ACTOR['id'],
            'target': 'https://un/known',
        })
        self.assertEqual(204, resp.status_code)
        self.assert_equals(ACTOR, user.obj.key.get().as2, ignore=['@context'])
        mock_get.assert_not_called()

    def test_inbox_reply_object(self, mock_head, mock_get, mock_post):
        self._test_inbox_reply(REPLY_OBJECT, mock_head, mock_get, mock_post)

        self.assert_object('http://mas.to/reply/id',
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(REPLY_OBJECT),
                           type='comment',
                           users=[self.foo_key],
                           notify=[self.user.key],
                           deleted=False,
                           )

    def test_inbox_reply_object_wrapped(self, mock_head, mock_get, mock_post):
        self._test_inbox_reply(REPLY_OBJECT_WRAPPED, mock_head, mock_get, mock_post)

        self.assert_object('http://mas.to/reply/id',
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(REPLY_OBJECT),
                           type='comment',
                           notify=[self.user.key],
                           users=[self.foo_key],
                           deleted=False,
                           )

    def test_inbox_reply_create_activity(self, mock_head, mock_get, mock_post):
        create = {
            **REPLY,
            'actor': 'https://mas.to/users/foo',
        }
        self._test_inbox_reply(create, mock_head, mock_get, mock_post)

        self.assert_object('http://mas.to/reply/id',
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(REPLY_OBJECT),
                           type='comment',
                           notify=[self.user.key],
                           users=[self.foo_key],
                           deleted=False,
                           )

    def _test_inbox_reply(self, reply, mock_head, mock_get, mock_post):
        mock_head.return_value = requests_response(url='https://user.com/post')
        actor_resps = list(mock_get.side_effect) if mock_get.side_effect else [
            # source actor, webfinger
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            requests_response(status=404),
        ]
        # the first response authenticates the delivery; the rest load the actor,
        # which happens after we resolve inReplyTo
        mock_get.side_effect = actor_resps[:1] + [
            # inReplyTo, resolved when we receive: ActivityPub, then Web
            requests_response(test_web.NOTE_HTML),
            requests_response(test_web.NOTE_HTML),
        ] + actor_resps[1:] + [WEBMENTION_DISCOVERY]
        mock_post.return_value = requests_response()

        got = self.post('/ap/web/user.com/inbox', json=reply)
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))
        self.assert_req(mock_get, 'https://user.com/post')

        convert_id = reply['id']
        if reply['type'] != 'Create':
            convert_id += '%23bridgy-fed-create-2022-01-02T03:04:05+00:00'

        self.assert_req(
            mock_post,
            'https://user.com/webmention',
            headers={'Accept': '*/*'},
            allow_redirects=False,
            data={
                'source': f'https://ap.brid.gy/convert/web/{convert_id}',
                'target': 'https://user.com/post',
            },
        )

    def test_inbox_reply_protocol_subdomain(self, mock_head, mock_get, mock_post):
        mock_get.return_value = self.as2_resp(ACTOR)

        Fake.fetchable['fake:post'] = as2.to_as1({
            **NOTE_OBJECT,
            'id': 'fake:post',
        })
        reply = {
            **REPLY_OBJECT,
            'id': 'http://mas.to/reply',
            'inReplyTo': 'fake:post',
        }

        got = self.post('/ap/fake:user/inbox', json=reply,
                        base_url='https://fa.brid.gy/')
        self.assertEqual(202, got.status_code)
        self.assert_equals(
            [('fake:post:target', {
                'objectType': 'activity',
                'verb': 'post',
                'id': 'http://mas.to/reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
                'published': '2022-01-02T03:04:05+00:00',
                'object': as2.to_as1(reply),
                'actor': as2.to_as1(ACTOR),
            })], Fake.sent)

    def test_inbox_reply_to_self_domain(self, mock_head, mock_get, mock_post):
        mock_get.return_value = WEBMENTION_DISCOVERY

        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        got = self.post('/user.com/inbox', json={
            **REPLY_OBJECT,
            'inReplyTo': 'http://localhost/user.com',
        })
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))

        self.assert_req(
            mock_post,
            'https://user.com/webmention',
            headers={'Accept': '*/*'},
            allow_redirects=False,
            data={
                'source': f'https://ap.brid.gy/convert/web/{REPLY_OBJECT["id"]}%23bridgy-fed-create-2022-01-02T03:04:05+00:00',
                'target': 'https://user.com/',
            },
        )

    def test_inbox_reply_to_in_blocklist(self, mock_head, mock_get, mock_post):
        mock_get.return_value = HTML
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        got = self.post('/user.com/inbox', json={
            **REPLY_OBJECT,
            'inReplyTo': 'https://twitter.com/foo',
        })
        self.assertEqual(204, got.status_code, got.get_data(as_text=True))
        mock_post.assert_not_called()

    def test_individual_inbox_create_obj(self, *mocks):
        self._test_inbox_create_obj('/user.com/inbox', *mocks)

    def test_ap_sharedInbox_create_obj(self, *mocks):
        self._test_inbox_create_obj('/ap/sharedInbox', *mocks)

    def _test_inbox_create_obj(self, path, mock_head, mock_get, mock_post):
        author = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR,
                                has_object_feed_followers_on=['web'])
        Follower.get_or_create(to=author, from_=self.user)
        bar = self.make_user('fake:bar', cls=Fake, obj_id='fake:bar')
        Follower.get_or_create(to=self.make_user('https://other/person',
                                                 cls=ActivityPub),
                               from_=bar)
        baz = self.make_user('fake:baz', cls=Fake, obj_id='fake:baz')
        Follower.get_or_create(to=author, from_=baz)
        baj = self.make_user('fake:baj', cls=Fake, obj_id='fake:baj')
        Follower.get_or_create(to=author, from_=baj, status='inactive')

        mock_head.return_value = requests_response(url='http://target')
        mock_get.side_effect = [  # source actor, webfinger
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            requests_response(status=404),
        ]
        mock_post.return_value = requests_response()

        got = self.post(path, json=NOTE)
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))

        expected_obj = {
            **as2.to_as1(NOTE_OBJECT),
            'author': {'id': ACTOR['id']},
            'cc': [
                {'id': 'https://mas.to/author/followers'},
                {'id': 'https://masto.foo/@other'},
                {'id': 'https://tar.get/'},
            ],
        }
        self.assert_object(
            NOTE_OBJECT['id'],
            source_protocol='activitypub',
            our_as1=expected_obj,
            type='note',
            copies=[Target(protocol='fake', uri='fake:o:ap:http://mas.to/note/id')],
            users=[ndb.Key(ActivityPub, ACTOR['id'])],
            feed=[self.user.key],
            deleted=False,
        )

    def test_repost_of_indieweb(self, mock_head, mock_get, mock_post):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        mock_head.return_value = requests_response(url='https://user.com/orig')
        mock_get.return_value = WEBMENTION_DISCOVERY
        mock_post.return_value = requests_response()  # webmention

        orig_url = 'https://user.com/orig'
        note = {
            **NOTE_OBJECT,
            'id': 'https://user.com/orig',
        }
        del note['url']
        Object(id=orig_url, mf2=microformats2.object_to_json(as2.to_as1(note)),
               source_protocol='web').put()

        repost = copy.deepcopy(REPOST_FULL)
        repost['object'] = f'http://localhost/r/{orig_url}'
        got = self.post('/user.com/inbox', json=repost)
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))

        self.assert_req(
            mock_post,
            'https://user.com/webmention',
            headers={'Accept': '*/*'},
            allow_redirects=False,
            data={
                'source': f'https://ap.brid.gy/convert/web/{REPOST["id"]}',
                'target': orig_url,
            },
        )

        expected_as1 = as2.to_as1({
            **REPOST,
            'actor': ACTOR,
            'object': {
                'id': 'https://user.com/orig',
                'type': 'Note',
                'content': '☕ just a normal post',
            },
        })
        expected_as1['object']['author'] = 'user.com'
        self.assert_object(REPOST_FULL['id'],
                           source_protocol='activitypub',
                           our_as1=expected_as1,
                           users=[self.foo_key],
                           notify=[self.user.key],
                           type='share',
                           )
    def test_shared_inbox_repost_of_fediverse(self, mock_head, mock_get, mock_post):
        to = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR,
                            enabled_protocols=['fake'],
                            has_object_feed_followers_on=['web'])
        Follower.get_or_create(to=to, from_=self.user)
        baz = self.make_user('fake:baz', cls=Fake, obj_id='fake:baz',
                             enabled_protocols=['activitypub'])
        Follower.get_or_create(to=to, from_=baz)
        baj = self.make_user('fake:baj', cls=Fake, obj_id='fake:baj',
                             enabled_protocols=['activitypub'])
        Follower.get_or_create(to=to, from_=baj, status='inactive')

        obj = self.store_object(id=NOTE_OBJECT['id'], source_protocol='activitypub',
                                copies=[Target(protocol='fake', uri='fake:o:ap:note')])
        mock_get.return_value = self.as2_resp(NOTE_OBJECT)

        got = self.post('/ap/sharedInbox', json=REPOST)
        self.assertEqual(202, got.status_code, got.get_data(as_text=True))

        mock_post.assert_not_called()  # no webmention

        copy = Target(protocol='fake',
                      uri='fake:o:ap:https://mas.to/users/alice/statuses/654/activity')
        self.assert_object(REPOST['id'],
                           source_protocol='activitypub',
                           as2=REPOST,
                           copies=[copy],
                           users=[self.foo_key],
                           feed=[self.user.key],
                           type='share',
                           ignore=['our_as1'],
                           )

    def test_inbox_no_user(self, mock_head, mock_get, mock_post):
        mock_get.side_effect = [
            # source actor
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            # object, resolved when we receive: protocol inference
            requests_response(test_web.NOTE_HTML),
            requests_response(test_web.NOTE_HTML),
            # source actor, webfinger
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            requests_response(status=404),
            # target post webmention discovery
            HTML,
        ]

        got = self.post('/ap/sharedInbox', json={
            **LIKE,
            'object': 'http://nope.com/post',
        })
        self.assertEqual(202, got.status_code)

        self.assert_object('http://mas.to/like#ok',
                           # no nope.com Web user key since it didn't exist
                           source_protocol='activitypub',
                           our_as1=as2.to_as1({
                               **LIKE_WITH_ACTOR,
                               'object': 'http://nope.com/post',
                           }),
                           type='like',
                           notify=[self.user.key],
                           users=[self.masto_actor_key],
                           )

    def test_inbox_private(self, *mocks):
        self._test_inbox_with_to_ignored(['https://mas.to/author/followers'], *mocks)

    def test_inbox_unlisted(self, *mocks):
        self._test_inbox_with_to_ignored(['@unlisted'], *mocks)

    def test_inbox_dm(self, *mocks):
        self._test_inbox_with_to_ignored(['http://localhost/web/user.com'], *mocks)

    def _test_inbox_with_to_ignored(self, to, mock_head, mock_get, mock_post):
        author = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        Follower.get_or_create(to=author, from_=self.user)
        orig_obj_count = Object.query().count()

        mock_head.return_value = requests_response(url='http://target')

        not_public = copy.deepcopy(NOTE)
        not_public['object']['to'] = to

        got = self.post('/user.com/inbox', json=not_public)
        self.assertEqual(204, got.status_code, got.get_data(as_text=True))

        self.assertEqual(orig_obj_count, Object.query().count())

    def test_follow_bot_user_enables_protocol(self, _, mock_get, __):
        # bot user
        self.make_user('efake.brid.gy', cls=Web, ap_subdomain='efake')

        user = self.make_user('https://mas.to/users/foo', cls=ActivityPub,
                              obj_as2=ACTOR)
        self.assertFalse(user.is_enabled(ExplicitFake))

        # actor gets reloaded
        mock_get.return_value = self.as2_resp(ACTOR)

        id = 'https://inst/follow'
        _, code = ActivityPub.receive(Object(id=id, as2={
            'type': 'Follow',
            'id': id,
            'actor': 'https://mas.to/users/foo',
            'object': 'https://efake.brid.gy/efake.brid.gy',
        }), authed_as='https://mas.to/users/foo')
        self.assertEqual(202, code)

        self.assertEqual(['https://mas.to/users/foo'],
                         ExplicitFake.created_for)
        user = user.key.get()
        self.assertTrue(user.is_enabled(ExplicitFake))

    def test_inbox_dm_yes_to_bot_user_enables_protocol(self, _, mock_get, __):
        # bot user
        self.make_user('efake.brid.gy', cls=Web)

        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        self.assertFalse(user.is_enabled(ExplicitFake))

        # actor gets reloaded
        mock_get.return_value = self.as2_resp(ACTOR)

        got = self.post('/ap/sharedInbox', json={
            'type': 'Create',
            'id': 'https://mas.to/dm#create',
            'to': ['https://efake.brid.gy/efake.brid.gy'],
            'actor': ACTOR['id'],
            'object': {
                'type': 'Note',
                'id': 'https://mas.to/dm',
                'attributedTo': ACTOR['id'],
                'to': ['https://efake.brid.gy/efake.brid.gy'],
                'content': 'yes',
            },
        })
        self.assertEqual(200, got.status_code, got.get_data(as_text=True))
        user = user.key.get()
        self.assertTrue(user.is_enabled(ExplicitFake))

    def test_inbox_actor_blocklisted(self, mock_head, mock_get, mock_post):
        got = self.post('/ap/sharedInbox', json={
            'type': 'Delete',
            'id': 'http://inst/foo#delete',
            'actor': 'http://localhost:3000/foo',
            'object': 'http://inst/foo',
        })
        self.assertEqual(400, got.status_code, got.get_data(as_text=True))

        self.assertIsNone(Object.get_by_id('http://localhost:3000/foo'))
        self.assertIsNone(Object.get_by_id('http://inst/foo#delete'))
        self.assertIsNone(Object.get_by_id('http://inst/foo'))

    def test_inbox_like(self, mock_head, mock_get, mock_post):
        mock_head.return_value = requests_response(url='https://user.com/post')
        mock_get.side_effect = [
            # source actor
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            # object, resolved when we receive
            requests_response(test_web.NOTE_HTML),
            requests_response(test_web.NOTE_HTML),
            # source actor, webfinger
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            requests_response(status=404),
            WEBMENTION_DISCOVERY,
        ]
        mock_post.return_value = requests_response()

        got = self.post('/user.com/inbox', json=LIKE)
        self.assertEqual(202, got.status_code)

        self.assertIn(self.as2_req('https://mas.to/me'), mock_get.mock_calls)
        self.assertIn(self.req('https://user.com/post'), mock_get.mock_calls)

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://user.com/webmention',), args)
        self.assertEqual({
            'source': 'https://ap.brid.gy/convert/web/http://mas.to/like%23ok',
            'target': 'https://user.com/post',
        }, kwargs['data'])

        self.assert_object('http://mas.to/like#ok',
                           notify=[self.user.key],
                           users=[self.masto_actor_key],
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(LIKE_WITH_ACTOR),
                           type='like',
                           )

    def test_inbox_like_creates_user(self, mock_get, *_):
        mock_get.return_value = self.as2_resp(LIKE_ACTOR)
        self.test_inbox_like()
        self.assert_user(ActivityPub, 'https://mas.to/me', obj_as2=LIKE_ACTOR)

    def test_inbox_like_no_object_error(self, *_):
        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        got = self.post('/ap/sharedInbox', json={
            'id': 'https://mas.to/like',
            'type': 'Like',
            'actor': ACTOR['id'],
            'object': None,
        })
        self.assertEqual(299, got.status_code)

    def test_inbox_follow_accept_with_id(self, *mocks):
        self._test_inbox_follow_accept(FOLLOW_WRAPPED, ACCEPT, *mocks)

        follow = {
            **FOLLOW_WITH_ACTOR,
            'url': 'https://mas.to/users/foo#followed-user.com',
            'object': 'user.com'
        }
        self.assert_object('https://mas.to/follow',
                           users=[self.foo_key],
                           notify=[self.user.key],
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(follow),
                           type='follow',
                           )

    def test_inbox_follow_accept_with_object(self, *mocks):
        follow = {
            **FOLLOW,
            'object': {
                'id': FOLLOW['object'],
                'url': FOLLOW['object'],
            },
        }
        accept = copy.deepcopy(ACCEPT)
        accept['object']['url'] = 'https://mas.to/users/foo#followed-https://user.com/'
        self._test_inbox_follow_accept(follow, accept, *mocks)

        follow.update({
            'actor': ACTOR,
            'url': 'https://mas.to/users/foo#followed-https://user.com/',
        })
        follow['object']['id'] = 'user.com'
        self.assert_object('https://mas.to/follow',
                           users=[self.foo_key],
                           notify=[self.user.key],
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(follow),
                           type='follow',
                           )

    def test_inbox_follow_accept_inner_follow_to(self, *mocks):
        follow = {
            'type': 'Follow',
            'id': 'https://mas.to/follow',
            'actor': 'https://mas.to/users/foo',
            'object': 'http://localhost/user.com',
            'to': ['http://localhost/user.com'],
        }

        accept = {
            '@context': as2.CONTEXT,
            'type': 'Accept',
            'id': 'https://localhost/r/user.com/followers#accept-https://mas.to/follow',
            'actor': 'http://localhost/user.com',
            'object': {
                'type': 'Follow',
                'id': 'https://mas.to/follow',
                'actor': 'https://mas.to/users/foo',
                'object': 'http://localhost/user.com',
                'url': 'https://mas.to/users/foo#followed-user.com',
                'to': ['http://localhost/user.com']
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public']
        }
        self._test_inbox_follow_accept(follow, accept, *mocks)

    def test_inbox_follow_accept_shared_inbox(self, mock_head, mock_get, mock_post):
        self._test_inbox_follow_accept(FOLLOW_WRAPPED, ACCEPT,
                                       mock_head, mock_get, mock_post,
                                       inbox_path='/ap/sharedInbox')

        url = 'https://mas.to/users/foo#followed-user.com'
        follow = {
            **FOLLOW_WITH_ACTOR,
            'url': url,
            'object': 'user.com',
        }
        self.assert_object('https://mas.to/follow',
                           users=[self.foo_key],
                           notify=[self.user.key],
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(follow),
                           type='follow',
                           )

    def test_inbox_follow_accept_webmention_fails(self, mock_head, mock_get,
                                                  mock_post):
        mock_post.side_effect = [
            requests_response(),         # AP Accept
            requests.ConnectionError(),  # webmention
        ]
        self._test_inbox_follow_accept(FOLLOW_WRAPPED, ACCEPT,
                                       mock_head, mock_get, mock_post)

        url = 'https://mas.to/users/foo#followed-user.com'
        follow = {
            **FOLLOW_WITH_ACTOR,
            'url': url,
            'object': 'user.com',
        }
        self.assert_object('https://mas.to/follow',
                           users=[self.foo_key],
                           notify=[self.user.key],
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(follow),
                           type='follow',
                           )

    def _test_inbox_follow_accept(self, follow_as2, accept_as2, mock_head,
                                  mock_get, mock_post, inbox_path='/user.com/inbox'):
        mock_head.return_value = requests_response(url='https://user.com/')
        mock_get.side_effect = [
            # source actor, webfinger
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            requests_response(status=404),
            WEBMENTION_DISCOVERY,
        ]
        if not mock_post.return_value and not mock_post.side_effect:
            mock_post.return_value = requests_response()

        got = self.post(inbox_path, json=follow_as2)
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.as2_req(FOLLOW['actor']),
        ))

        # check AP Accept
        self.assertEqual(2, len(mock_post.call_args_list))
        args, kwargs = mock_post.call_args_list[0]
        self.assertEqual(('http://mas.to/inbox',), args)
        self.assertEqual(accept_as2, json_loads(kwargs['data']))

        # check webmention
        args, kwargs = mock_post.call_args_list[1]
        self.assertEqual(('https://user.com/webmention',), args)
        self.assertEqual({
            'source': 'https://ap.brid.gy/convert/web/https://mas.to/follow',
            'target': 'https://user.com/',
        }, kwargs['data'])

        # check that we stored Follower and ActivityPub user for the follower
        self.assert_entities_equal(
            Follower(to=self.user.key,
                     from_=ActivityPub(id=ACTOR['id']).key,
                     status='active',
                     follow=Object(id=FOLLOW['id']).key),
            Follower.query().fetch(),
            ignore=['created', 'updated'])

        self.assert_user(ActivityPub, 'https://mas.to/users/foo', obj_as2=ACTOR)
        self.assert_user(Web, 'user.com', last_webmention_in=NOW, has_redirects=True,
                         enabled_protocols=['activitypub'])

    def test_inbox_follow_use_instead_strip_www(self, mock_head, mock_get, mock_post):
        self.make_user('www.user.com', cls=Web, use_instead=self.user.key)

        mock_head.return_value = requests_response(url='https://www.user.com/')
        mock_get.side_effect = [
            # source actor, webfinger
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            requests_response(status=404),
            # target user
            test_web.ACTOR_HTML_RESP,
            # target post webmention discovery
            requests_response('<html></html>'),
        ]
        mock_post.return_value = requests_response()

        got = self.post('/user.com/inbox', json=FOLLOW_WRAPPED)
        self.assertEqual(202, got.status_code)

        follower = Follower.query().get()
        self.assert_entities_equal(
            Follower(to=self.user.key,
                     from_=ActivityPub(id=ACTOR['id']).key,
                     status='active',
                     follow=Object(id=FOLLOW['id']).key),
            follower,
            ignore=['created', 'updated'])

        # double check that Follower doesn't have www
        self.assertEqual('user.com', follower.to.id())

        # double check that follow Object doesn't have www
        self.assertEqual('active', follower.status)
        self.assertEqual('https://mas.to/users/foo#followed-user.com',
                         follower.follow.get().as2['url'])

    def test_inbox_follow_web_brid_gy_subdomain(self, mock_head, mock_get, mock_post):
        mock_head.return_value = requests_response(url='https://user.com/')
        mock_get.side_effect = [
            # source actor, webfinger
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            requests_response(status=404),
            # target user
            test_web.ACTOR_HTML_RESP,
            # target post webmention discovery
            requests_response('<html></html>'),
        ]
        mock_post.return_value = requests_response()

        got = self.post('/user.com/inbox', base_url='https://web.brid.gy/', json={
            **FOLLOW_WRAPPED,
            'object': 'https://web.brid.gy/user.com',
        })
        self.assertEqual(202, got.status_code)

        # check that AP Accept uses web.brid.gy, not fed.brid.gy
        args, kwargs = mock_post.call_args_list[0]
        self.assert_equals(('http://mas.to/inbox',), args)
        self.assert_equals({
            'type': 'Accept',
            'id': 'https://localhost/r/user.com/followers#accept-https://mas.to/follow',
            'actor': 'http://localhost/user.com',
            'object': {
                'type': 'Follow',
                'id': 'https://mas.to/follow',
                'object': 'http://localhost/user.com',
                'actor': 'https://mas.to/users/foo',
                'url': 'https://mas.to/users/foo#followed-user.com',
            },
        }, json_loads(kwargs['data']), ignore=['to', '@context'])

    def test_inbox_undo_follow(self, mock_head, mock_get, mock_post):
        follower = Follower(to=self.user.key,
                            from_=ActivityPub(id=ACTOR['id']).key,
                            status='active')
        follower.put()

        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            test_web.ACTOR_HTML_RESP,
            WEBMENTION_DISCOVERY,
        ]
        mock_post.return_value = requests_response()

        got = self.post('/user.com/inbox', json=UNDO_FOLLOW_WRAPPED)
        self.assertEqual(202, got.status_code)

        # check that the Follower is now inactive
        self.assertEqual('inactive', follower.key.get().status)

    def test_inbox_follow_inactive(self, mock_head, mock_get, mock_post):
        follower = Follower.get_or_create(
            to=self.user,
            from_=self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR),
            status='inactive')

        mock_head.return_value = requests_response(url='https://user.com/')
        mock_get.side_effect = [
            test_web.ACTOR_HTML_RESP,
            WEBMENTION_DISCOVERY,
        ]
        mock_post.return_value = requests_response()

        got = self.post('/user.com/inbox', json=FOLLOW_WRAPPED)
        self.assertEqual(202, got.status_code)

        # check that the Follower is now active
        self.assertEqual('active', follower.key.get().status)

    def test_inbox_undo_follow_doesnt_exist(self, mock_head, mock_get, mock_post):
        mock_head.return_value = requests_response(url='https://user.com/')
        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            test_web.ACTOR_HTML_RESP,
            WEBMENTION_DISCOVERY,
        ]
        mock_post.return_value = requests_response()

        got = self.post('/user.com/inbox', json=UNDO_FOLLOW_WRAPPED)
        self.assertEqual(202, got.status_code)

    def test_inbox_undo_follow_inactive(self, mock_head, mock_get, mock_post):
        mock_head.return_value = requests_response(url='https://user.com/')
        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            test_web.ACTOR_HTML_RESP,
            WEBMENTION_DISCOVERY,
        ]
        mock_post.return_value = requests_response()

        follower = Follower.get_or_create(to=self.user,
                                          from_=ActivityPub.get_or_create(ACTOR['id']),
                                          status='inactive')

        got = self.post('/user.com/inbox', json=UNDO_FOLLOW_WRAPPED)
        self.assertEqual(202, got.status_code)
        self.assertEqual('inactive', follower.key.get().status)

    def test_inbox_undo_follow_composite_object(self, mock_head, mock_get, mock_post):
        mock_head.return_value = requests_response(url='https://user.com/')
        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            test_web.ACTOR_HTML_RESP,
            WEBMENTION_DISCOVERY,
        ]
        mock_post.return_value = requests_response()

        follower_key = ActivityPub.get_or_create(ACTOR['id'])
        follower = Follower.get_or_create(to=self.user, from_=follower_key,
                                          status='inactive')

        undo_follow = copy.deepcopy(UNDO_FOLLOW_WRAPPED)
        undo_follow['object']['object'] = {'id': undo_follow['object']['object']}
        got = self.post('/user.com/inbox', json=undo_follow)
        self.assertEqual(202, got.status_code)
        self.assertEqual('inactive', follower.key.get().status)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_unsupported_type(self, mock_create_task, *_):
        got = self.post('/user.com/inbox', json={
            '@context': as2.CONTEXT,
            'id': 'https://xoxo.zone/users/aaronpk#follows/40',
            'type': 'Arrive',
            'actor': ACTOR['id'],
            'object': 'http://mas.to/place',
        })
        self.assertEqual(204, got.status_code)
        mock_create_task.assert_not_called()

    def test_inbox_bad_object_url(self, mock_head, mock_get, mock_post):
        # https://console.cloud.google.com/errors/detail/CMKn7tqbq-GIRA;time=P30D?project=bridgy-federated
        mock_get.side_effect = [
            # source actor, webfinger
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            requests_response(status=404),
            requests_response(status=404),
            requests_response(status=404),
        ]

        id = 'https://mas.to/users/tmichellemoore#likes/56486252'
        bad_url = 'http://localhost/r/Testing \u2013 Brid.gy \u2013 Post to Mastodon 3'
        bad = {
            '@context': as2.CONTEXT,
            'id': id,
            'type': 'Like',
            'actor': ACTOR['id'],
            'object': bad_url,
        }
        got = self.post('/user.com/inbox', json=bad)

        # bad object, should ignore activity
        self.assertEqual(204, got.status_code)
        mock_post.assert_not_called()

        expected = {
            **as2.to_as1(bad),
            'actor': as2.to_as1(ACTOR),
            'object': 'https://Testing – Brid.gy – Post to Mastodon 3/',
        }
        self.assert_object(id,
                           our_as1=expected,
                           users=[self.foo_key],
                           source_protocol='activitypub',
                           )
        self.assertIsNone(Object.get_by_id(bad_url))

    def test_inbox_verify_sig_fetch_key(self, _, mock_get, __):
        # actor with a public key
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)

        # valid signature
        note = {**NOTE, 'actor': 'http://mas.to/key/id'}
        body = json_dumps(note)
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))
        mock_get.assert_has_calls((
            self.as2_req('http://mas.to/key/id'),
        ))

    def test_inbox_verify_sig_no_algorithm(self, _, mock_get, __):
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)

        note = {**NOTE, 'actor': 'http://mas.to/key/id'}
        body = json_dumps(note)
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')
        headers['Signature'] = headers['Signature'].replace(
            'algorithm="rsa-sha256",', '')
        self.assertNotIn('algorithm', headers['Signature'])

        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_rejects_hmac(self, _, mock_get, __):
        # HMAC would use the signer's public key as the shared secret, so anyone
        # could forge it
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)

        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')
        headers['Signature'] = headers['Signature'].replace(
            'algorithm="rsa-sha256"', 'algorithm="hmac-sha256"')

        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(401, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual({'error': 'unsupported algorithm hmac-sha256'}, resp.json)

    def test_inbox_verify_sig_fetch_key_returns_partial_actor(self, _, mock_get, __):
        orig_actor_as2 = add_key({
            'id': 'https://mas.to/users/foo',
            'orig': 'actor',
        })
        self.make_user(cls=ActivityPub, id='https://mas.to/users/foo',
                       obj_as2=orig_actor_as2)

        # public key fetch returns partial actor object with key and actor's id
        # https://github.com/snarfed/bridgy-fed/issues/2266
        # self.assertEqual('https://mas.to/users/foo', self.key_id_obj.as2['id'])
        mock_get.return_value = self.as2_resp(add_key({
            'id': 'https://mas.to/users/foo',
            'partial': 'actor',
        }))

        # valid signature
        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))
        mock_get.assert_has_calls((
            self.as2_req('http://mas.to/key/id'),
        ))

        # actor object shouldn't have been overridden by key
        # https://github.com/snarfed/bridgy-fed/issues/2266
        self.assert_object('https://mas.to/users/foo', as2=orig_actor_as2,
                           source_protocol='activitypub')

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_public_key_list(self, _, mock_get, __):
        self.key_id_obj.as2['publicKey'] = [{
            'id': 'http://mas.to/key/id#other',
            'owner': 'http://mas.to/key/id',
            'publicKeyPem': 'not a key',
        }, {
            **self.key_id_obj.as2['publicKey'],
            'id': 'http://mas.to/key/id#main-key',
        }]
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})

        headers = sign('/ap/sharedInbox', body,
                       key_id='http://mas.to/key/id#main-key')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))

        body = json_dumps({**NOTE, 'id': 'http://mas.to/2', 'actor': 'http://mas.to/key/id'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id#x')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(401, resp.status_code)
        self.assertEqual({
            'error': 'No public key for http://mas.to/key/id#x',
        }, resp.json)

    def test_inbox_verify_sig_public_key_id(self, _, mock_get, __):
        self.key_id_obj.as2['publicKey'] = 'http://mas.to/keys/1'
        mock_get.side_effect = [
            self.as2_resp({
                '@context': 'https://w3id.org/security/v1',
                'type': 'Key',
                'id': 'http://mas.to/keys/1',
                'owner': 'http://mas.to/key/id',
                'publicKeyPem': global_user.public_pem().decode(),
            }),
            self.as2_resp(self.key_id_obj.as2),
            self.as2_resp(self.key_id_obj.as2),
        ]

        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/keys/1')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))

    # also see test_inbox_verify_sig_fetch_key_* in ActivityPubUtilsTest
    # those are there to avoid the class-level patches here

    def test_inbox_verify_sig_fetch_key_fails(self, _, mock_get, __):
        # https://console.cloud.google.com/errors/detail/COLzgISI47vpMg?project=bridgy-federated
        # bad keyId URL - signed_request aborts 400 before making any network request
        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body,
                       key_id='https://ÐºÑÑÑ ÑÐ¸Ñ.Ð¾Ð½Ð»Ð°Ð¹Ð½/oleg')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(400, resp.status_code, resp.get_data(as_text=True))

    @patch('webutil.appengine_info.DEBUG', False)
    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_inbox_verify_sig_stored_key(self, mock_create_task, _, mock_get, __):
        common.RUN_TASKS_INLINE = False

        # stored actor and key object with actor's id in AS2
        orig_actor_as2 = add_key({
            'id': 'https://mas.to/users/foo',
            'orig': 'profile',
        })
        self.make_user(cls=ActivityPub, id='https://mas.to/users/foo',
                       obj_as2=orig_actor_as2)
        Object(id='http://mas.to/key/id', as2={
            'id': 'https://mas.to/users/foo',
            'type': 'Person',
            'publicKey': {
                'id': 'http://mas.to/key/id',
                'owner': 'https://mas.to/users/foo',
                'publicKeyPem': self.user.public_pem().decode(),
            },
        }).put()

        # valid signature
        body = json_dumps({**NOTE, 'actor': 'https://mas.to/users/foo'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')

        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(202, resp.status_code, resp.get_data(as_text=True))
        mock_get.assert_not_called()

        # actor object shouldn't have been overridden by key
        # https://github.com/snarfed/bridgy-fed/issues/2266
        self.assert_object('https://mas.to/users/foo', as2=orig_actor_as2,
                           source_protocol='activitypub')

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_stored_key_missing_publicKey(self, *_):
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')

        # valid signature, stored Object has no key
        self.key_id_obj.as2 = {**ACTOR, 'publicKey': {}}
        self.key_id_obj.put()
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(401, resp.status_code)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_stored_key_our_as1(self, *_):
        # valid signature, key id's Object has our_as1 instead of as2
        self.make_user(id=ACTOR['id'], cls=ActivityPub, obj_as1=as2.to_as1(ACTOR))

        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body, key_id=ACTOR['id'])
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))

    @patch('common.logger.info', side_effect=logging.info)
    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_no_keyId(self, mock_common_log, *_):
        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body, key_id='PLACEHOLDER')

        resp = self.client.post('/ap/sharedInbox', data=body, headers={
            **headers,
            'Signature': headers['Signature'].replace('keyId="PLACEHOLDER",', ''),
        })
        self.assertEqual(401, resp.status_code)
        self.assertEqual({'error': 'sig missing keyId'}, resp.json)
        mock_common_log.assert_any_call('Returning 401: sig missing keyId',
                                        exc_info=None)

    @patch('common.logger.info', side_effect=logging.info)
    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_content_changed(self, mock_common_log, *_):
        self.key_id_obj.put()
        headers = sign('/ap/sharedInbox', json_dumps(NOTE),
                       key_id='http://mas.to/key/id')

        resp = self.client.post('/ap/sharedInbox', json={**NOTE, 'content': 'z'},
                                headers=headers)
        self.assertEqual(401, resp.status_code)
        self.assertEqual({'error': 'Invalid Digest'}, resp.json)
        mock_common_log.assert_any_call('Returning 401: Invalid Digest', exc_info=None)

    @patch('common.logger.info', side_effect=logging.info)
    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_header_changed(self, mock_common_log, _, mock_get, __):
        self.key_id_obj.put()
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')

        resp = self.client.post('/ap/sharedInbox', data=body,
                                headers={**headers, 'Date': 'Sun, 02 Jan 2022 03:04:06 GMT'})
        self.assertEqual(401, resp.status_code)
        self.assertEqual({'error': 'sig verification failed'}, resp.json)
        mock_common_log.assert_any_call('Returning 401: sig verification failed', exc_info=None)

        # key was just fetched, so we don't refetch it
        mock_get.assert_not_called()

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_bad_date(self, *_):
        self.key_id_obj.put()
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})

        for date, error in (
                ('Sat, 01 Jan 2022 01:04:05 GMT', 'Date is more than 1 day, 0:00:00 old'),
                ('Sun, 02 Jan 2022 05:04:05 GMT', 'Date is in the future'),
                ('X', 'Invalid Date X'),
        ):
            with self.subTest(date=date):
                headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id',
                               date=date)
                resp = self.client.post('/ap/sharedInbox', data=body,
                                        headers=headers)
                self.assertEqual(401, resp.status_code)
                self.assertEqual({'error': error}, resp.json)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_required_header_not_signed(self, *_):
        self.key_id_obj.put()
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})

        for header in 'date', '(request-target)':
            with self.subTest(header=header):
                headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')
                headers['Signature'] = headers['Signature'].replace(f'{header} ', '')

                resp = self.client.post('/ap/sharedInbox', data=body,
                                        headers=headers)
                self.assertEqual(401, resp.status_code)
                self.assertEqual({
                    'error': f'sig must cover {header}',
                }, resp.json)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_bad_signature_header(self, *_):
        self.key_id_obj.put()
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')
        sig = headers['Signature']

        for bad, error in (
            (re.sub(r',signature="[^"]+"', '', sig), 'sig missing signature'),
            (re.sub(r'signature="[^"]+"', 'signature="abc"', sig),
             'invalid signature: Incorrect padding'),
            (sig.replace('headers="', 'headers="accept '),
             'sig covers missing header accept'),
            # defaults to (created)
            (re.sub(r',headers="[^"]+"', '', sig), 'sig must cover date'),
        ):
            with self.subTest(error=error):
                resp = self.client.post('/ap/sharedInbox', data=body,
                                        headers={**headers, 'Signature': bad})
                self.assertEqual(401, resp.status_code)
                self.assertEqual({'error': error}, resp.json)

    @patch('common.logger.info', side_effect=logging.info)
    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_missing_sig(self, mock_common_log, _, __, ___):
        resp = self.client.post('/ap/sharedInbox', json=NOTE)
        self.assertEqual(401, resp.status_code)
        self.assertEqual({'error': 'No HTTP Signature'}, resp.json)
        mock_common_log.assert_any_call('Returning 401: No HTTP Signature',
                                        exc_info=None)

    def test_inbox_verify_sig_rfc9421(self, _, mock_get, __):
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)

        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign_rfc9421('http://localhost/ap/sharedInbox', body,
                               key_id='http://mas.to/key/id#main-key')
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))
        mock_get.assert_has_calls((
            self.as2_req('http://mas.to/key/id'),
        ))

    def test_inbox_verify_sig_rfc9421_rsa_pss_no_alg(self, _, mock_get, __):
        # our test keys are too small for RSA-PSS-SHA512's 64 byte salt
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.key_id_obj.as2['publicKey']['publicKeyPem'] = key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)

        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign_rfc9421('http://localhost/ap/sharedInbox', body,
                               key_id='http://mas.to/key/id#main-key',
                               algorithm=algorithms.RSA_PSS_SHA512,
                               include_alg=False, private_key=key)
        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))

    @patch('models.Object.updated._now',
           return_value=NOW.replace(tzinfo=None) - timedelta(hours=2))
    def test_inbox_verify_sig_refetches_rotated_key(self, _, __, mock_get, ___):
        # https://swicg.github.io/activitypub-http-signature/#key-rotation
        old_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        old_pem = old_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)

        for i, sign_fn in enumerate((
            lambda body: sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id'),
            lambda body: sign_rfc9421('http://localhost/ap/sharedInbox', body,
                                      key_id='http://mas.to/key/id'),
        )):
            with self.subTest(i=i):
                Object(id='http://mas.to/key/id', as2={
                    **self.key_id_obj.as2,
                    'publicKey': {
                        **self.key_id_obj.as2['publicKey'],
                        'publicKeyPem': old_pem,
                    },
                }).put()
                mock_get.reset_mock()

                body = json_dumps({**NOTE, 'id': f'http://mas.to/note/{i}',
                                   'actor': 'http://mas.to/key/id'})
                resp = self.client.post('/ap/sharedInbox', data=body,
                                        headers=sign_fn(body))
                self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))
                self.assertEqual(self.as2_req('http://mas.to/key/id'),
                                 mock_get.call_args_list[0])

    @patch('webutil.appengine_info.DEBUG', False)
    @patch('models.Object.updated._now',
           return_value=NOW.replace(tzinfo=None) - timedelta(minutes=30))
    def test_inbox_verify_sig_doesnt_refetch_recently_fetched_key(
            self, _, __, mock_get, ___):
        old_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        old_pem = old_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        Object(id='http://mas.to/key/id', as2={
            **self.key_id_obj.as2,
            'publicKey': {
                **self.key_id_obj.as2['publicKey'],
                'publicKeyPem': old_pem,
            },
        }).put()

        for i, sign_fn in enumerate((
            lambda body: sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id'),
            lambda body: sign_rfc9421('http://localhost/ap/sharedInbox', body,
                                      key_id='http://mas.to/key/id'),
        )):
            with self.subTest(i=i):
                body = json_dumps({**NOTE, 'id': f'http://mas.to/note/{i}',
                                   'actor': 'http://mas.to/key/id'})
                resp = self.client.post('/ap/sharedInbox', data=body,
                                        headers=sign_fn(body))
                self.assertEqual(401, resp.status_code, resp.get_data(as_text=True))
                mock_get.assert_not_called()

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_rfc9421_unsupported_alg(self, *_):
        self.key_id_obj.put()
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign_rfc9421('http://localhost/ap/sharedInbox', body,
                               key_id='http://mas.to/key/id',
                               algorithm=algorithms.HMAC_SHA256,
                               private_key=self.key_id_obj.as2['publicKey']['publicKeyPem'].encode())

        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(401, resp.status_code)
        self.assertEqual({
            'error': 'RFC 9421 sig failed: unsupported alg hmac-sha256',
        }, resp.json)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_rfc9421_content_changed(self, *_):
        self.key_id_obj.put()
        headers = sign_rfc9421('http://localhost/ap/sharedInbox', json_dumps(NOTE),
                               key_id='http://mas.to/key/id')

        resp = self.client.post('/ap/sharedInbox', json={**NOTE, 'content': 'z'},
                                headers=headers)
        self.assertEqual(401, resp.status_code)
        self.assertEqual({
            'error': 'RFC 9421 sig failed: Content-Digest does not match the message body',
        }, resp.json)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_rfc9421_missing_required_component(self, *_):
        self.key_id_obj.put()
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})

        for missing, components, digest in (
                ('@method', ('@authority', '@target-uri'), True),
                ('@target-uri', ('@method', '@authority'), True),
                ('content-digest', ('@method', '@authority', '@target-uri'), False),
        ):
            with self.subTest(missing=missing):
                headers = sign_rfc9421('http://localhost/ap/sharedInbox', body,
                                       key_id='http://mas.to/key/id',
                                       components=components, digest=digest)
                resp = self.client.post('/ap/sharedInbox', data=body,
                                        headers=headers)
                self.assertEqual(401, resp.status_code)
                self.assertEqual({
                    'error': f'RFC 9421 sig failed: Required component "{missing}" was not covered by the signature',
                }, resp.json)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_inbox_verify_sig_rfc9421_too_old(self, *_):
        self.key_id_obj.put()
        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign_rfc9421('http://localhost/ap/sharedInbox', body,
                               key_id='http://mas.to/key/id',
                               created=datetime.now(UTC) - timedelta(hours=26))

        resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(401, resp.status_code)
        self.assertEqual({
            'error': 'RFC 9421 sig failed: Signature age exceeds maximum allowable age 1 day, 0:00:00',
        }, resp.json)

    def test_inbox_verify_sig_rfc9421_fails_falls_back_to_cavage(self, _, mock_get, __):
        mock_get.return_value = self.as2_resp(self.key_id_obj.as2)

        body = json_dumps({**NOTE, 'actor': 'http://mas.to/key/id'})
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')

        resp = self.client.post('/ap/sharedInbox', data=body, headers={
            **headers,
            'Signature-Input': 'sig1=("@method");created=1;keyid="http://mas.to/key/id"',
        })
        self.assertEqual(204, resp.status_code, resp.get_data(as_text=True))

    def test_inbox_verify_http_signature_follow_owner(self, _, __, ___):
        self.user.obj.our_as1 = None
        self.user.obj.as2 = ACTOR_BASE
        self.user.obj.put()
        actor = self.user.obj.key.id()

        self.assertNotEqual(self.user.key.id(), self.key_id_obj.key.id())
        self.key_id_obj.as2['publicKey']['owner'] = actor
        self.key_id_obj.put()

        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body, key_id='http://mas.to/key/id')

        with app.test_request_context('/ap/sharedInbox', method='POST',
                                      data=body, headers=headers):
            self.assertEqual(actor, ActivityPub.authed_user_for_request())

    def test_inbox_ignore_forward_with_ld_sig(self, _, __, ___):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        got = self.client.post('/user.com/inbox', json={
            'type': 'Create',
            'id': 'http://mas.to/like',
            'actor': 'http://mas.to/other',
            'object': {'id': 'http://mas.to/post'},
            'signature': {
                'type': 'RsaSignature2017',
                'creator': 'http://mas.to/other#main-key',
                'created': '2024-05-20T01:52:09Z',
                'signatureValue': '...',
            },
        })

        self.assertEqual(202, got.status_code, got.text)
        self.assertIn('Ignoring LD Signature', got.text)
        self.assertIsNone(Object.get_by_id('http://inst/post'))
        self.assertIsNone(memcache.memcache.get('receive-http://inst/post'))


    def test_inbox_http_sig_is_not_actor_author(self, mock_head, mock_get, mock_post):
        mock_get.side_effect = [
            self.as2_resp(ACTOR),  # https://mas.to/users/foo
        ]

        body = json_dumps({
            **NOTE,
            'actor': 'https://mas.to/alice',
        })
        headers = sign('/ap/sharedInbox', body, key_id=ACTOR['id'])
        got = self.client.post('/ap/sharedInbox', data=body, headers=headers)
        self.assertEqual(403, got.status_code, got.get_data(as_text=True))

    @patch('activitypub.NO_AUTH_DOMAINS', ('no.auth',))
    def test_inbox_NO_AUTH_DOMAINS(self, *_):
        id = 'https://no.auth/a-group'
        self.store_object(id=id, as2={
            'publicKey': {
                'owner': id,
                'publicKeyPem': self.user.public_pem().decode(),
            }})

        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body, key_id=id)

        with self.assertLogs() as logs:
            got = self.client.post('/ap/sharedInbox', data=body, headers=headers)

        self.assertEqual(204, got.status_code)
        self.assertIn("we don't know how to authorize no.auth activities",
                      ' '.join(logs.output))

    def test_delete_actor(self, *mocks):
        actor = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        follower = Follower.get_or_create(to=self.user, from_=actor)
        followee = Follower.get_or_create(to=actor, from_=Fake(id='fake:user'))

        # other unrelated follower
        other = self.make_user('https://mas.to/users/other', cls=ActivityPub)
        other = Follower.get_or_create(to=self.user, from_=other)

        self.assertEqual(3, Follower.query().count())

        got = self.post('/ap/sharedInbox', json=DELETE)
        self.assertEqual(204, got.status_code)
        self.assertEqual('inactive', follower.key.get().status)
        self.assertEqual('inactive', followee.key.get().status)
        self.assertEqual('active', other.key.get().status)

    def test_delete_actor_not_stored(self, _, mock_get, ___):
        # some servers still serve the actor while they're sending its Delete
        mock_get.return_value = self.as2_resp(ACTOR)

        for obj in DELETE['object'], {'id': DELETE['object'], 'type': 'Tombstone'}:
            with self.subTest(obj=obj):
                got = self.post('/ap/sharedInbox', json={**DELETE, 'object': obj})
                self.assertEqual(202, got.status_code)
                self.assertIsNone(Object.get_by_id(DELETE['object']))

        mock_get.assert_not_called()

    def test_delete_actor_not_fetchable(self, _, mock_get, ___):
        ActivityPub(id=DELETE['actor']).put()
        mock_get.return_value = requests_response(status=410)

        got = self.post('/ap/sharedInbox', json=DELETE)
        self.assertEqual(202, got.status_code)
        self.assertTrue(Object.get_by_id(DELETE['object']).deleted)

    def test_delete_actor_fetch_fails_not_410(self, _, mock_get, ___):
        # https://swicg.github.io/activitypub-http-signature/#handling-deletes-of-actors
        ActivityPub(id=DELETE['actor']).put()
        for status in 404, 503:
            with self.subTest(status=status):
                mock_get.return_value = requests_response(status=status)
                got = self.post('/ap/sharedInbox', json=DELETE)
                self.assertEqual(502, got.status_code)
                self.assertIsNone(Object.get_by_id(DELETE['object']))

    def test_delete_actor_empty_deleted_object(self, _, mock_get, ___):
        actor = self.make_user(DELETE['actor'], cls=ActivityPub)
        actor.obj.deleted=True
        actor.obj.put()

        got = self.post('/ap/sharedInbox', json=DELETE)
        self.assertEqual(202, got.status_code)
        mock_get.assert_not_called()

    def test_delete_note(self, _, mock_get, ___):
        self.make_user('https://mas.to/users/foo', cls=ActivityPub, obj_as2=ACTOR)
        obj = Object(id='http://mas.to/obj', as2=NOTE, source_protocol='activitypub')
        obj.put()

        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
        ]

        delete = {
            **DELETE,
            'object': 'http://mas.to/obj',
        }
        resp = self.post('/ap/sharedInbox', json=delete)
        self.assertEqual(204, resp.status_code)
        self.assertTrue(obj.key.get().deleted)

    def test_update_note(self, *mocks):
        Object(id='https://mas.to/note', as2={}).put()
        self._test_update(*mocks)

    def test_update_unknown(self, *mocks):
        self._test_update(*mocks)

    def _test_update(self, _, mock_get, ___):
        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            requests_response(status=404),
        ]

        resp = self.post('/ap/sharedInbox', json=UPDATE_NOTE)
        self.assertEqual(204, resp.status_code)

        note_as1 = as2.to_as1({
            **UPDATE_NOTE['object'],
            'author': {'id': 'https://mas.to/users/foo'},
        })
        self.assert_object('https://mas.to/note',
                           type='note',
                           our_as1=note_as1,
                           users=[self.foo_key],
                           source_protocol='activitypub',
                           deleted=False,
                           )

    def test_inbox_webmention_discovery_connection_fails(self, mock_head,
                                                         mock_get, mock_post):
        mock_get.side_effect = [
            # source actor
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            # object, resolved when we receive: protocol inference
            requests_response(test_web.NOTE_HTML),
            requests_response(test_web.NOTE_HTML),
            # source actor, webfinger
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            requests_response(status=404),
            # target post webmention discovery
            ReadTimeoutError(None, None, None),
        ]

        got = self.post('/user.com/inbox', json=LIKE)
        self.assertEqual(202, got.status_code)

    def test_inbox_no_webmention_endpoint(self, mock_head, mock_get, mock_post):
        mock_get.side_effect = [
            # source actor
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            # object, resolved when we receive: protocol inference
            requests_response(test_web.NOTE_HTML),
            requests_response(test_web.NOTE_HTML),
            # source actor, webfinger
            self.as2_resp(LIKE_WITH_ACTOR['actor']),
            requests_response(status=404),
            # target post webmention discovery
            HTML,
        ]

        got = self.post('/user.com/inbox', json=LIKE)
        self.assertEqual(202, got.status_code)

        self.assert_object('http://mas.to/like#ok',
                           notify=[self.user.key],
                           users=[self.masto_actor_key],
                           source_protocol='activitypub',
                           our_as1=as2.to_as1(LIKE_WITH_ACTOR),
                           type='like',
                           )

    def test_inbox_id_already_seen(self, mock_head, mock_get, mock_post):
        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            HTML,
        ]

        obj_key = Object(id=FOLLOW_WRAPPED['id'], as2={}).put()

        got = self.post('/user.com/inbox', json=FOLLOW_WRAPPED)
        self.assertEqual(202, got.status_code)
        self.assertEqual(1, Follower.query().count())

        # second time should use in memory cache
        obj_key.delete()
        got = self.post('/user.com/inbox', json=FOLLOW_WRAPPED)
        self.assertEqual(204, got.status_code)
        self.assertEqual(1, Follower.query().count())

    @patch('activitypub.PROTOCOLS', new={'fake': Fake, 'other': OtherFake})
    def test_inbox_server_actor_create_with_propagate(
            self, mock_head, mock_get, mock_post):
        actor = self.as2_resp(add_key({
            'id': 'https://mas.to/actor',
            'type': 'Person',
        }))

        mock_get.side_effect = [
            actor,
            self.as2_resp(NOTE),
            self.as2_resp(NOTE),
            self.as2_resp(NOTE),
        ]

        got = self.post('/user.com/inbox', json={
            '@context': as2.CONTEXT,
            'id': 'http://mas.to/like',
            'type': 'Like',
            'object': 'https://mas.to/note/as2',
            'actor': 'https://mas.to/actor',
        })
        self.assertEqual(204, got.status_code)

        actor = ActivityPub.get_by_id('https://mas.to/actor')
        self.assertCountEqual(['fake'], actor.enabled_protocols)

    @patch('activitypub.PROTOCOLS', new={'fake': Fake, 'other': OtherFake})
    def test_inbox_existing_server_actor_adds_enabled_protocols(
            self, mock_head, mock_get, mock_post):
        server_actor = self.make_user('https://mas.to/actor', cls=ActivityPub,
                                      obj_as2=add_key({
                                          'id': 'https://mas.to/actor',
                                          'type': 'Person',
                                      }))

        mock_get.return_value = self.as2_resp(NOTE)
        got = self.post('/user.com/inbox', json={
            '@context': as2.CONTEXT,
            'id': 'http://mas.to/like',
            'type': 'Like',
            'object': 'https://mas.to/note/as2',
            'actor': 'https://mas.to/actor',
        })
        self.assertEqual(204, got.status_code)

        actor = ActivityPub.get_by_id('https://mas.to/actor')
        self.assertCountEqual(['fake'], actor.enabled_protocols)

    # https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-37r7-jqmr-3472
    def test_inbox_actor_auth_check_activity_id_different_domain(
            self, mock_head, mock_get, mock_post):
        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
            self.as2_resp(NOTE),
        ]

        with self.assertLogs() as logs:
            got = self.post('/user.com/inbox', json={
                'id': 'http://no.pe/like',
                'type': 'Like',
                'actor': 'https://mas.to/users/foo',
                'object': 'https://mas.to/note/as2',
            })

        self.assertEqual(403, got.status_code)
        self.assertIn('Auth: actor and activity on different domains',
                      ' '.join(logs.output))

    # https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-37r7-jqmr-3472
    def test_inbox_actor_auth_check_object_id_different_domain(
            self, mock_head, mock_get, mock_post):
        mock_get.side_effect = [
            self.as2_resp(ACTOR),
            self.as2_resp(ACTOR),
        ]

        with self.assertLogs() as logs:
            got = self.post('/user.com/inbox', json={
                'id': 'http://mas.to/create',
                'type': 'Create',
                'actor': 'https://mas.to/users/foo',
                'object': {
                    **NOTE_OBJECT,
                    'id': 'https://no.pe/note',
                },
            })

        self.assertEqual(403, got.status_code)
        self.assertIn('Auth: actor and object on different domains',
                      ' '.join(logs.output))

    def test_followers_collection_unknown_user(self, *_):
        resp = self.client.get('/nope.com/followers')
        self.assertEqual(404, resp.status_code)

    def test_followers_collection_empty(self, *_):
        resp = self.client.get('/user.com/followers')
        self.assertEqual(200, resp.status_code)
        self.assertEqual({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': 'http://localhost/user.com/followers',
            'type': 'Collection',
            'summary': "user.com's followers",
            'totalItems': 0,
            'first': {
                'type': 'CollectionPage',
                'partOf': 'http://localhost/user.com/followers',
                'items': [],
            },
        }, resp.json)

    def store_followers(self):
        follow = Object(id=FOLLOW_WITH_ACTOR['id'], as2=FOLLOW_WITH_ACTOR).put()

        Follower.get_or_create(
            to=self.user,
            from_=self.make_user('http://bar', cls=ActivityPub, obj_as2=ACTOR),
            follow=follow)
        Follower.get_or_create(
            to=self.make_user('https://other/person', cls=ActivityPub),
            from_=self.user)
        Follower.get_or_create(
            to=self.user,
            from_=self.make_user('http://baz', cls=ActivityPub, obj_as2=ACTOR),
            follow=follow)
        Follower.get_or_create(
            to=self.user,
            from_=self.make_user('fake:baj', cls=Fake,
                                 obj_as2={**ACTOR, 'id': 'fake:baj'}),
            status='inactive')

        self.user.enabled_protocols.append('efake')
        self.user.put()
        Follower.get_or_create(  # not enabled for activitypub
            to=self.user,
            from_=self.make_user('efake:biff', cls=ExplicitFake,
                                 obj_as2={**ACTOR, 'id': 'efake:biff'}))

    def test_followers_collection_fake(self, *_):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['activitypub'])

        resp = self.client.get('/ap/fake:foo/followers',
                               base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assertEqual({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': 'https://fa.brid.gy/ap/fake:foo/followers',
            'type': 'Collection',
            'summary': "fake:foo's followers",
            'totalItems': 0,
            'first': {
                'type': 'CollectionPage',
                'partOf': 'https://fa.brid.gy/ap/fake:foo/followers',
                'items': [],
            },
        }, resp.json)

    def test_followers_collection(self, *_):
        self.store_followers()

        resp = self.client.get('/user.com/followers')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': as2.CONTEXT,
            'id': 'http://localhost/user.com/followers',
            'type': 'Collection',
            'summary': "user.com's followers",
            'totalItems': 3,
            'first': {
                'type': 'CollectionPage',
                'partOf': 'http://localhost/user.com/followers',
                'items': [ACTOR, ACTOR],
            },
        }, resp.json)

    def test_followers_collection_protocol_bot_user(self, *_):
        self.user = self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky')
        self.store_followers()

        resp = self.client.get('/bsky.brid.gy/followers',
                               base_url='https://bsky.brid.gy')
        self.assertEqual(404, resp.status_code)

    @patch('models.PAGE_SIZE', 2)
    def test_followers_collection_page(self, *_):
        self.store_followers()
        before = (datetime.now(UTC) + timedelta(seconds=1)
                  ).replace(tzinfo=None).isoformat()
        next = Follower.query(Follower.from_ == ActivityPub(id='http://baz').key,
                              Follower.to == self.user.key,
                              ).get().updated.isoformat()

        resp = self.client.get(f'/user.com/followers?before={before}')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': as2.CONTEXT,
            'id': f'http://localhost/user.com/followers?before={before}',
            'type': 'CollectionPage',
            'partOf': 'http://localhost/user.com/followers',
            'next': f'http://localhost/user.com/followers?before={next}',
            'prev': f'http://localhost/user.com/followers?after={before}',
            'items': [ACTOR],
        }, resp.json)

    @patch('models.PAGE_SIZE', 2)
    def test_followers_collection_page_after_memoized_first_page(self, *_):
        self.store_followers()
        resp = self.client.get('/user.com/followers')
        self.assertEqual(200, resp.status_code)

        before = (datetime.now(UTC) + timedelta(seconds=1)
                  ).replace(tzinfo=None).isoformat()
        next = Follower.query(Follower.from_ == ActivityPub(id='http://baz').key,
                              Follower.to == self.user.key,
                              ).get().updated.isoformat()

        resp = self.client.get(f'/user.com/followers?before={before}')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': as2.CONTEXT,
            'id': f'http://localhost/user.com/followers?before={before}',
            'type': 'CollectionPage',
            'partOf': 'http://localhost/user.com/followers',
            'next': f'http://localhost/user.com/followers?before={next}',
            'prev': f'http://localhost/user.com/followers?after={before}',
            'items': [ACTOR],
        }, resp.json)

    def test_followers_collection_page_protocol_bot_user(self, *_):
        self.user = self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky')
        self.store_followers()

        before = (datetime.now(UTC) + timedelta(seconds=1)).isoformat()
        resp = self.client.get(f'/bsky.brid.gy/followers?before={before}',
                               base_url='https://bsky.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_following_collection_unknown_user(self, *_):
        resp = self.client.get('/nope.com/following')
        self.assertEqual(404, resp.status_code)

    def test_following_collection_empty(self, *_):
        resp = self.client.get('/user.com/following')
        self.assertEqual(200, resp.status_code)
        self.assertEqual({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': 'http://localhost/user.com/following',
            'summary': "user.com's following",
            'type': 'Collection',
            'totalItems': 0,
            'first': {
                'type': 'CollectionPage',
                'partOf': 'http://localhost/user.com/following',
                'items': [],
            },
        }, resp.json)

    def store_following(self):
        follow = Object(id=FOLLOW_WITH_ACTOR['id'], as2=FOLLOW_WITH_ACTOR).put()

        Follower.get_or_create(
            to=self.make_user('http://bar', cls=ActivityPub, obj_as2=ACTOR),
            from_=self.user,
            follow=follow)
        Follower.get_or_create(
            to=self.user,
            from_=self.make_user('https://other/person', cls=ActivityPub))
        Follower.get_or_create(
            to=self.make_user('http://baz', cls=ActivityPub, obj_as2=ACTOR),
            from_=self.user, follow=follow)
        Follower.get_or_create(
            to=self.make_user('http://ba/j', cls=ActivityPub),
            from_=self.user,
            status='inactive')

    def test_following_collection(self, *_):
        self.store_following()

        resp = self.client.get('/user.com/following')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': as2.CONTEXT,
            'id': 'http://localhost/user.com/following',
            'summary': "user.com's following",
            'type': 'Collection',
            'totalItems': 2,
            'first': {
                'type': 'CollectionPage',
                'partOf': 'http://localhost/user.com/following',
                'items': [ACTOR, ACTOR],
            },
        }, resp.json)

    def test_following_collection_protocol_bot_user(self, *_):
        self.user = self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky')
        self.store_following()

        resp = self.client.get('/bsky.brid.gy/following',
                               base_url='https://bsky.brid.gy')
        self.assertEqual(404, resp.status_code)

    @patch('models.PAGE_SIZE', 1)
    def test_following_collection_page(self, *_):
        self.store_following()
        after = datetime(1900, 1, 1).isoformat()
        prev = Follower.query(Follower.to == ActivityPub(id='http://bar').key,
                              Follower.from_ == self.user.key,
                              ).get().updated.isoformat()

        resp = self.client.get(f'/user.com/following?after={after}')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': as2.CONTEXT,
            'id': f'http://localhost/user.com/following?after={after}',
            'type': 'CollectionPage',
            'partOf': 'http://localhost/user.com/following',
            'prev': f'http://localhost/user.com/following?after={prev}',
            'next': f'http://localhost/user.com/following?before={after}',
            'items': [ACTOR],
        }, resp.json)

    def test_following_collection_head(self, *_):
        resp = self.client.head(f'/user.com/following')
        self.assertEqual(200, resp.status_code)
        self.assertEqual('', resp.get_data(as_text=True))

    def test_following_collection_opted_out(self, *_):
        self.user.obj.our_as1['summary'] = '#nobridge'
        self.user.obj.put()
        self.user.put()
        resp = self.client.get(f'/user.com/following', base_url='https://web.brid.gy')

    def test_following_collection_protocol_not_enabled(self, *_):
        resp = self.client.get(f'/ap/efake:alice/following',
                               base_url='https://efake.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_outbox_fake_empty(self, *_):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['activitypub'])
        resp = self.client.get(f'/ap/fake:foo/outbox',
                               base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            'id': 'https://fa.brid.gy/ap/fake:foo/outbox',
            'summary': "fake:foo's outbox",
            'type': 'OrderedCollection',
            'first': {
                'type': 'OrderedCollectionPage',
                'partOf': 'https://fa.brid.gy/ap/fake:foo/outbox',
                'orderedItems': [],
            },
        }, resp.json, ignore=['@context'])

    def test_outbox_protocol_bot_user(self, *_):
        self.make_user('bsky.brid.gy', cls=Web, ap_subdomain='bsky')

        resp = self.client.get(f'/bsky.brid.gy/outbox',
                               base_url='https://bsky.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            'id': 'https://bsky.brid.gy/bsky.brid.gy/outbox',
            'summary': "bsky.brid.gy's outbox",
            'type': 'OrderedCollection',
            'first': {
                'type': 'OrderedCollectionPage',
                'partOf': 'https://bsky.brid.gy/bsky.brid.gy/outbox',
                'orderedItems': [],
            },
        }, resp.json, ignore=['@context'])

    def store_outbox_objects(self, user):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['activitypub'])
        self.make_user('efake:eve', cls=ExplicitFake)
        self.store_object(id='fake:bob-post', source_protocol='fake',
                          our_as1={'objectType': 'note', 'author': 'fake:bob'})
        self.store_object(id='efake:eve-post', source_protocol='efake',
                          our_as1={'objectType': 'note', 'author': 'efake:eve'})

        for id, deleted, our_as1 in (
                ('fake:note', False, {'objectType': 'note', 'content': 'hello'}),
                ('fake:reply', False, {
                    'objectType': 'comment',
                    'content': 'a reply',
                    'inReplyTo': 'fake:bob-post',
                }),
                ('fake:share', False, {
                    'objectType': 'activity',
                    'verb': 'share',
                    'object': 'fake:bob-post',
                }),
                ('fake:like', False, {
                    'objectType': 'activity',
                    'verb': 'like',
                    'object': 'fake:bob-post',
                }),
                ('fake:follow', False, {
                    'objectType': 'activity',
                    'verb': 'follow',
                    'object': 'fake:bob',
                }),
                ('fake:flag', False, {
                    'objectType': 'activity',
                    'verb': 'flag',
                    'object': 'fake:bob',
                }),
                ('fake:deleted', True, {'objectType': 'note', 'content': 'gone'}),
                ('fake:reply-eve', False, {
                    'objectType': 'comment',
                    'content': 'hi eve',
                    'inReplyTo': 'efake:eve-post',
                }),
                ('fake:share-eve', False, {
                    'objectType': 'activity',
                    'verb': 'share',
                    'object': 'efake:eve-post',
                }),
        ):
            field = 'actor' if our_as1['objectType'] == 'activity' else 'author'
            self.store_object(id=id, users=[user.key], source_protocol='fake',
                              deleted=deleted,
                              our_as1={**our_as1, field: user.key.id()})

    def test_outbox_fake_objects(self, *_):
        user = self.make_user('fake:foo', cls=Fake,
                              enabled_protocols=['activitypub'])
        self.store_outbox_objects(user)

        resp = self.client.get(f'/ap/fake:foo/outbox',
                               base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': 'https://fa.brid.gy/ap/fake:foo/outbox',
            'summary': "fake:foo's outbox",
            'type': 'OrderedCollection',
            'first': {
                'type': 'OrderedCollectionPage',
                'partOf': 'https://fa.brid.gy/ap/fake:foo/outbox',
                'orderedItems': [{
                    'type': 'Announce',
                    'id': 'https://fa.brid.gy/convert/ap/fake:share',
                    'url': {
                        'type': 'Link',
                        'rel': 'canonical',
                        'href': 'fake:share',
                    },
                    'actor': 'https://fa.brid.gy/ap/fake:foo',
                    'object': 'https://fa.brid.gy/convert/ap/fake:bob-post',
                    'to': [as2.PUBLIC_AUDIENCE],
                }, {
                    'type': 'Create',
                    'id': 'https://fa.brid.gy/convert/ap/fake:reply#bridgy-fed-create',
                    'actor': 'https://fa.brid.gy/ap/fake:foo',
                    'object': {
                        'type': 'Note',
                        'id': 'https://fa.brid.gy/convert/ap/fake:reply',
                        'attributedTo': 'https://fa.brid.gy/ap/fake:foo',
                        'inReplyTo': 'https://fa.brid.gy/convert/ap/fake:bob-post',
                        'content': '<p>a reply</p>',
                        'contentMap': {'en': '<p>a reply</p>'},
                        'to': [as2.PUBLIC_AUDIENCE],
                        'interactionPolicy': INTERACTION_POLICY,
                        'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpyZXBseQ==',
                    },
                    'to': [as2.PUBLIC_AUDIENCE],
                }, {
                    'type': 'Create',
                    'id': 'https://fa.brid.gy/convert/ap/fake:note#bridgy-fed-create',
                    'actor': 'https://fa.brid.gy/ap/fake:foo',
                    'object': {
                        'type': 'Note',
                        'id': 'https://fa.brid.gy/convert/ap/fake:note',
                        'attributedTo': 'https://fa.brid.gy/ap/fake:foo',
                        'content': '<p>hello</p>',
                        'contentMap': {'en': '<p>hello</p>'},
                        'to': [as2.PUBLIC_AUDIENCE],
                        'interactionPolicy': INTERACTION_POLICY,
                        'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpub3Rl',
                    },
                    'to': [as2.PUBLIC_AUDIENCE],
                }],
            },
        }, resp.json)

    @patch('models.PAGE_SIZE', 1)
    def test_outbox_first_page_only(self, *_):
        user = self.make_user('fake:foo', cls=Fake,
                              enabled_protocols=['activitypub'])
        self.store_object(id='fake:old', users=[user.key], source_protocol='fake',
                          our_as1={'objectType': 'note', 'author': 'fake:foo'})
        self.store_object(id='fake:new', users=[user.key], source_protocol='fake',
                          our_as1={'objectType': 'note', 'author': 'fake:foo'})

        resp = self.client.get(f'/ap/fake:foo/outbox?before=2000-01-01T00:00:00',
                               base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': 'https://fa.brid.gy/ap/fake:foo/outbox',
            'summary': "fake:foo's outbox",
            'type': 'OrderedCollection',
            'first': {
                'type': 'OrderedCollectionPage',
                'partOf': 'https://fa.brid.gy/ap/fake:foo/outbox',
                'orderedItems': [{
                    'type': 'Create',
                    'id': 'https://fa.brid.gy/convert/ap/fake:new#bridgy-fed-create',
                    'actor': 'https://fa.brid.gy/ap/fake:foo',
                    'object': {
                        'type': 'Note',
                        'id': 'https://fa.brid.gy/convert/ap/fake:new',
                        'attributedTo': 'https://fa.brid.gy/ap/fake:foo',
                        'to': [as2.PUBLIC_AUDIENCE],
                        'interactionPolicy': INTERACTION_POLICY,
                        'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpuZXc=',
                    },
                    'to': [as2.PUBLIC_AUDIENCE],
                }],
            },
        }, resp.json)

    def test_outbox_doesnt_fetch(self, _, mock_get, __):
        user = self.make_user('fake:foo', cls=Fake,
                              enabled_protocols=['activitypub'])
        self.store_object(id='fake:reply', users=[user.key], source_protocol='fake',
                          our_as1={
                              'objectType': 'comment',
                              'author': 'fake:foo',
                              'content': 'hello',
                              'inReplyTo': 'https://inst/post',
                              'tags': [{
                                  'objectType': 'mention',
                                  'url': 'https://inst/bob',
                              }],
                              'attachments': [{
                                  'objectType': 'link',
                                  'url': 'https://example.com/article',
                              }],
                          })

        resp = self.client.get(f'/ap/fake:foo/outbox',
                               base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': as2.CONTEXT,
            'id': 'https://fa.brid.gy/ap/fake:foo/outbox',
            'summary': "fake:foo's outbox",
            'type': 'OrderedCollection',
            'first': {
                'type': 'OrderedCollectionPage',
                'partOf': 'https://fa.brid.gy/ap/fake:foo/outbox',
                'orderedItems': [{
                    'type': 'Create',
                    'id': 'https://fa.brid.gy/convert/ap/fake:reply#bridgy-fed-create',
                    'actor': 'https://fa.brid.gy/ap/fake:foo',
                    'object': {
                        'type': 'Note',
                        'id': 'https://fa.brid.gy/convert/ap/fake:reply',
                        'attributedTo': 'https://fa.brid.gy/ap/fake:foo',
                        'inReplyTo': 'https://inst/post',
                        'content': '<p>hello<br><br><a href="https://example.com/article">example.com/article</a></p>',
                        'contentMap': {'en': '<p>hello<br><br><a href="https://example.com/article">example.com/article</a></p>'},
                        'tag': [{'type': 'Mention', 'href': 'https://inst/bob'}],
                        'attachment': [{
                            'type': 'Link',
                            'href': 'https://example.com/article',
                        }],
                        'to': [as2.PUBLIC_AUDIENCE],
                        'cc': ['https://inst/bob'],
                        'interactionPolicy': INTERACTION_POLICY,
                        'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpyZXBseQ==',
                    },
                    'to': [as2.PUBLIC_AUDIENCE],
                    'cc': ['https://inst/bob'],
                }],
            },
        }, resp.json)
        mock_get.assert_not_called()

    # TODO once we serve more than just the first page
    # https://github.com/snarfed/bridgy-fed/issues/1248
    @skip
    @patch('models.PAGE_SIZE', 2)
    def test_outbox_fake_objects_page(self, *_):
        user = self.make_user('fake:foo', cls=Fake)
        self.store_outbox_objects(user)

        after = datetime(1900, 1, 1).isoformat()
        resp = self.client.get(f'/ap/fake:foo/outbox?after={after}',
                               base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)

        prev = Object.get_by_id(MENTION['id']).updated.isoformat()
        self.assert_equals({
            '@context': 'https://www.w3.org/ns/activitystreams',
            'id': f'https://fa.brid.gy/ap/fake:foo/outbox?after={after}',
            'type': 'CollectionPage',
            'partOf': 'https://fa.brid.gy/ap/fake:foo/outbox',
            'prev': f'https://fa.brid.gy/ap/fake:foo/outbox?after={prev}',
            'next': f'https://fa.brid.gy/ap/fake:foo/outbox?before={after}',
            'items': [MENTION, REPLY],
        }, resp.json)

    def test_outbox_web_empty(self, *_):
        resp = self.client.get(f'/user.com/outbox')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            'id': 'http://localhost/user.com/outbox',
            'summary': "user.com's outbox",
            'type': 'OrderedCollection',
            'first': {
                'type': 'OrderedCollectionPage',
                'partOf': 'http://localhost/user.com/outbox',
                'orderedItems': [],
            },
        }, resp.json, ignore=['@context'])

    def test_outbox_web_head(self, *_):
        resp = self.client.head(f'/user.com/outbox')
        self.assertEqual(200, resp.status_code)
        self.assertEqual('', resp.get_data(as_text=True))

    def test_outbox_opted_out(self, *_):
        self.user.obj.our_as1['summary'] = '#nobridge'
        self.user.obj.put()
        self.user.put()
        resp = self.client.get(f'/ap/user.com/outbox',
                               base_url='https://web.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_outbox_protocol_not_enabled(self, *_):
        resp = self.client.get(f'/ap/efake:alice/outbox',
                               base_url='https://efake.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_replies(self, *_):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['activitypub'])
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        self.make_user('efake:eve', cls=ExplicitFake)

        self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:foo',
        })
        self.store_object(id='fake:reply', source_protocol='fake', our_as1={
            'objectType': 'comment',
            'author': 'fake:foo',
            'inReplyTo': 'fake:post',
        })
        self.store_object(id='https://mas.to/reply', source_protocol='activitypub',
                          our_as1={
                              'objectType': 'comment',
                              'author': ACTOR['id'],
                              'inReplyTo': 'fake:post',
                          })
        # not bridged
        self.store_object(id='efake:reply', source_protocol='efake', our_as1={
            'objectType': 'comment',
            'author': 'efake:eve',
            'inReplyTo': 'fake:post',
        })
        # reply to a different post
        self.store_object(id='fake:other-reply', source_protocol='fake', our_as1={
            'objectType': 'comment',
            'author': 'fake:foo',
            'inReplyTo': 'fake:other',
        })

        id_b64 = urlsafe_b64encode(b'fake:post').decode()
        resp = self.client.get(f'/ap/replies/{id_b64}', base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual(as2.CONTENT_TYPE_LD_PROFILE, resp.headers['Content-Type'])
        self.assertEqual({
            '@context': as2.CONTEXT,
            'id': f'https://fa.brid.gy/ap/replies/{id_b64}',
            'type': 'Collection',
            'first': {
                'type': 'CollectionPage',
                'partOf': f'https://fa.brid.gy/ap/replies/{id_b64}',
                'items': [
                    'https://fa.brid.gy/convert/ap/fake:reply',
                    'https://mas.to/reply',
                ],
            },
        }, resp.json)

    def test_replies_empty(self, *_):
        id_b64 = urlsafe_b64encode(b'fake:post').decode()
        resp = self.client.get(f'/ap/replies/{id_b64}', base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual({
            '@context': as2.CONTEXT,
            'id': f'https://fa.brid.gy/ap/replies/{id_b64}',
            'type': 'Collection',
            'first': {
                'type': 'CollectionPage',
                'partOf': f'https://fa.brid.gy/ap/replies/{id_b64}',
                'items': [],
            },
        }, resp.json)

    def test_replies_invalid_base64(self, *_):
        resp = self.client.get('/ap/replies/xyz', base_url='https://fa.brid.gy')
        self.assertEqual(404, resp.status_code)

    def test_replies_bad_signature(self, *_):
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        path = f'/ap/replies/{urlsafe_b64encode(b"fake:post").decode()}'
        headers = sign(path=path, body='', key_id=ACTOR['id'], method='GET')
        headers['Signature'] += 'foo'
        resp = self.client.get(path, base_url='https://fa.brid.gy', headers=headers)
        self.assertEqual(401, resp.status_code)

    # TODO: bring back once we figure out how to get Mastodon to support this and
    # Pleroma and Akkoma not to DDoS us
    # https://github.com/snarfed/bridgy-fed/issues/1374#issuecomment-2891993190
    @skip
    def test_featured_empty(self, *_):
        self.make_user('fake:foo', cls=Fake, enabled_protocols=['activitypub'])
        resp = self.client.get(f'/ap/fake:foo/featured', base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assertEqual({
            '@context': as2.CONTEXT,
            'id': 'https://fa.brid.gy/ap/fake:foo/featured',
            'type': 'OrderedCollection',
            'totalItems': 0,
            'orderedItems': [],
        }, resp.json)

    # TODO: bring back once we figure out how to get Mastodon to support this and
    # Pleroma and Akkoma not to DDoS us
    # https://github.com/snarfed/bridgy-fed/issues/1374#issuecomment-2891993190
    @skip
    def test_featured_with_items(self, *_):
        Object(id='fake:a', our_as1={'objectType': 'note', 'foo': 'bar'}).put()
        Fake.fetchable = {'fake:b': {'objectType': 'article', 'baz': 'biff'}}

        actor_as1 = {
            'objectType': 'person',
            'featured': {
                'totalItems': 2,
                'items': ['fake:a', 'fake:b'],
            },
        }
        user = self.make_user('fake:foo', cls=Fake, enabled_protocols=['activitypub'],
                              obj_as1=actor_as1)

        resp = self.client.get(f'/ap/fake:foo/featured', base_url='https://fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            '@context': as2.CONTEXT,
            'id': 'https://fa.brid.gy/ap/fake:foo/featured',
            'type': 'OrderedCollection',
            'totalItems': 2,
            'orderedItems': [{
                'type': 'Note',
                'id': 'https://fa.brid.gy/convert/ap/fake:a',
                'foo': 'bar',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
            }, {
                'type': 'Article',
                'id': 'https://fa.brid.gy/convert/ap/fake:b',
                'baz': 'biff',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
            }],
        }, resp.json, ignore=['@context'])

    def test_featured_activitypub_not_enabled(self, *_):
        obj = self.store_object(id='did:plc:user', raw={'foo': 'baz'})
        self.make_user('did:plc:user', cls=ATProto, obj_key=obj.key)
        got = self.client.get('/ap/did:plc:user/featured',
                              base_url='https://bsky.brid.gy/')
        self.assertEqual(404, got.status_code)

    def test_migrate_out(self, _, mock_get, mock_post):
        mock_get.return_value = self.as2_resp({
            **ACTOR,
            'id': 'http://in.st/to',
            'alsoKnownAs': ['http://localhost/user.com'],
        })
        mock_post.return_value = requests_response()

        self.store_followers()
        orig_our_as1 = copy.deepcopy(self.user.obj.our_as1)
        ActivityPub.migrate_out(self.user, 'http://in.st/to')

        self.assertEqual(1, len(mock_post.call_args_list))
        args, kwargs = mock_post.call_args_list[0]
        self.assert_equals(('http://mas.to/inbox',), args)
        self.assert_equals({
            'type': 'Move',
            'id': 'http://localhost/user.com#move-http://in.st/to',
            'actor': 'http://localhost/user.com',
            'object': 'http://localhost/user.com',
            'target': 'http://in.st/to',
        }, json_loads(kwargs['data']), ignore=['to', '@context'])

        obj = self.user.obj_key.get()
        self.assertEqual(orig_our_as1, obj.our_as1)
        self.assertEqual({
            'movedTo': 'http://in.st/to',
            'alsoKnownAs': ['http://in.st/to'],
        }, obj.extra_as1)
        self.assertEqual('http://in.st/to', obj.as1['movedTo'])

        user = self.user.key.get()
        self.assertIsNone(user.status)
        self.assertFalse(user.is_enabled(ActivityPub))

        # we should still serve the old actor
        resp = self.client.get('/user.com', headers={'Accept': as2.CONTENT_TYPE})
        self.assertEqual(200, resp.status_code)
        self.assertEqual('http://in.st/to', resp.json['movedTo'])

    def test_migrate_out_keeps_other_changes_to_profile(self, _, mock_get, mock_post):
        mock_get.return_value = self.as2_resp({
            **ACTOR,
            'id': 'http://in.st/to',
            'alsoKnownAs': ['http://localhost/user.com'],
        })
        mock_post.return_value = requests_response()

        copies = [Target(uri='fake:foo', protocol='fake')]
        self.modify_elsewhere(self.user.obj, copies=copies)

        ActivityPub.migrate_out(self.user, 'http://in.st/to')

        stored = self.user.obj_key.get(use_cache=False, use_global_cache=False)
        self.assertEqual(copies, stored.copies)
        self.assertEqual('http://in.st/to', stored.as1['movedTo'])

    def test_migrate_out_bad_user_id(self, *_):
        with self.assertRaises(ValueError):
            ActivityPub.migrate_out(self.user, 'at://did:xyz')

    def test_migrate_out_user_not_enabled(self, *_):
        eve = self.make_user('efake:eve', cls=ExplicitFake)
        with self.assertRaises(ValueError):
            ActivityPub.migrate_out(eve, 'https://in.st/eve')

    def test_migrate_out_activitypub_user(self, *_):
        eve = self.make_user('http://ev/e', cls=ActivityPub)
        with self.assertRaises(ValueError):
            ActivityPub.migrate_out(eve, 'https://in.st/eve')

    def test_migrate_out_no_alias_in_to_actor(self, _, mock_get, __):
        mock_get.return_value = self.as2_resp({**ACTOR, 'id': 'http://in.st/to'})

        with self.assertRaises(NeedsAlias):
            ActivityPub.migrate_out(self.user, 'http://in.st/to')

        mock_get.return_value = self.as2_resp({
            **ACTOR,
            'id': 'http://in.st/to',
            'alsoKnownAs': ['oth', 'er'],
        })

        with self.assertRaises(NeedsAlias):
            ActivityPub.migrate_out(self.user, 'http://in.st/to')

    def test_check_can_migrate_out(self, _, mock_get, mock_post):
        mock_get.return_value = self.as2_resp({
            **ACTOR,
            'id': 'http://in.st/to',
            'alsoKnownAs': ['http://localhost/user.com'],
        })

        # shouldn't raise
        ActivityPub.check_can_migrate_out(self.user, 'http://in.st/to')

    def test_check_can_migrate_out_no_alias_in_to_actor(self, _, mock_get, __):
        mock_get.return_value = self.as2_resp({**ACTOR, 'id': 'http://in.st/to'})

        self.user.enabled_protocols = ['activitypub']
        with self.assertRaises(NeedsAlias):
            ActivityPub.check_can_migrate_out(self.user, 'http://in.st/to')

        mock_get.return_value = self.as2_resp({
            **ACTOR,
            'id': 'http://in.st/to',
            'alsoKnownAs': ['oth', 'er'],
        })

        with self.assertRaises(NeedsAlias):
            ActivityPub.check_can_migrate_out(self.user, 'http://in.st/to')

    def test_migrate_in(self, _, mock_get, mock_post):
        ActivityPub._migrate_in(self.user, 'http://in.st/alice')
        user = self.user.key.get()
        # this doesn't actually test that we called put(). it still passes if we
        # remove that in _migrate_in. not sure why.
        self.assertEqual(['http://in.st/alice'],
                         ActivityPub.convert(user.obj_key.get())['alsoKnownAs'])

    def test_migrate_in_removes_movedTo(self, *_):
        self.user.obj.update(extra_as1={'movedTo': 'http://in.st/to'})
        ActivityPub._migrate_in(self.user, 'http://in.st/alice')
        self.assertEqual({'alsoKnownAs': ['http://in.st/alice']},
                         self.user.obj_key.get().extra_as1)


class ActivityPubUtilsTest(TestCase):
    def setUp(self):
        super().setUp()
        self.user = self.make_user('user.com', cls=Web, obj_as2=ACTOR,
                                   enabled_protocols=['activitypub'])

    def test_put_validates_id(self, *_):
        for bad in (
            '',
            'not a url',
            'ftp://not.web/url',
            'https:///no/domain',
            'https://fed.brid.gy/foo',
            'https://ap.brid.gy/foo',
            'http://localhost/foo',
        ):
            with self.assertRaises(AssertionError):
                ActivityPub(id=bad).put()

    def test_id_uri(self):
        self.assertEqual('http://inst/me', ActivityPub(id='http://inst/me').id_uri())

    def test_owns_id(self):
        self.assertIsNone(ActivityPub.owns_id('http://foo'))
        self.assertIsNone(ActivityPub.owns_id('https://bar/baz'))

        for id in ('', 'xy', 'x y', 'https:///', 'at://did:plc:foo/bar/123',
                   'e45fab982', 'https://twitter.com/foo', 'https://fed.brid.gy/foo',
                   'https://ap.brid.gy/foo'):
            with self.subTest(id=id):
                self.assertFalse(ActivityPub.owns_id(id))

    def test_id_type(self):
        # AP actor ids and object ids are both http(s) URLs, indistinguishable
        for id in (
            'http://foo',
            'http://inst.com/',
            'https://inst.com/users/alice',
            'https://bar/baz',
            '',
            'at://did:plc:foo/bar/123',
            'e45fab982',
            'https://twitter.com/foo',
        ):
            with self.subTest(id=id):
                self.assertIsNone(ActivityPub.id_type(id))

    def test_owns_handle(self):
        for addr in ('user@instance', 'user@instance.com', 'user.com@instance.com',
                     'user@instance', 'user@sub.do.main'):
            with self.subTest(handle=addr):
                self.assertIsNone(ActivityPub.owns_handle(addr))

            handle = '@' + addr
            with self.subTest(handle=handle):
                self.assertTrue(ActivityPub.owns_handle(handle))

        for handle in ('instance', 'instance.com', '@user', '@user.com',
                       'http://user.com', '@user@web.brid.gy', '@user@localhost'):
            with self.subTest(handle=handle):
                self.assertEqual(False, ActivityPub.owns_handle(handle))

    def test_handle_to_id_stored(self):
        self.make_user(id='http://inst.com/@user', cls=ActivityPub)
        self.assertEqual('http://inst.com/@user',
                         ActivityPub.handle_to_id('@user@inst.com'))
        self.assertEqual('http://inst.com/@user',
                         ActivityPub.handle_to_id('user@inst.com'))

    @patch.object(util.session, 'get')
    def test_handle_to_id_fetch(self, mock_get):
        mock_get.return_value = requests_response(test_webfinger.WEBFINGER)
        self.assertEqual('http://localhost/user.com',
                         ActivityPub.handle_to_id('@user@inst.com'))
        self.assert_req(
            mock_get,
            'https://inst.com/.well-known/webfinger?resource=acct:user@inst.com')

    @patch.object(util.session, 'get', return_value=requests_response({}))
    def test_handle_to_id_not_found(self, mock_get):
        self.assertIsNone(ActivityPub.handle_to_id('@user@inst.com'))
        self.assert_req(
            mock_get,
            'https://inst.com/.well-known/webfinger?resource=acct:user@inst.com')

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp(ACTOR))
    def test_resolve_user_id(self, mock_get):
        self.assertEqual('https://mas.to/users/foo',
                         ActivityPub.resolve_user_id('https://mas.to/@foo'))
        mock_get.assert_has_calls((self.as2_req('https://mas.to/@foo'),))

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp(ACTOR))
    def test_resolve_user_id_already_actor_id(self, _):
        self.assertEqual('https://mas.to/users/foo',
                         ActivityPub.resolve_user_id('https://mas.to/users/foo'))

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({**ACTOR, 'id': 'https://evil/users/foo'}),
        TestCase.as2_resp({**ACTOR, 'id': 'https://other/users/foo'}),
    ])
    def test_resolve_user_id_different_origin(self, _):
        # we only take an id on a different origin if that origin serves it too
        self.assertEqual('https://mas.to/@foo',
                         ActivityPub.resolve_user_id('https://mas.to/@foo'))

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp({
        **ACTOR,
        'id': 'https://new/users/foo',
    }))
    def test_resolve_user_id_different_origin_refetch_matches(self, _):
        self.assertEqual('https://new/users/foo',
                         ActivityPub.resolve_user_id('https://mas.to/@foo'))

    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_resolve_user_id_fetch_fails(self, _):
        self.assertEqual('https://mas.to/@foo',
                         ActivityPub.resolve_user_id('https://mas.to/@foo'))

    def test_resolve_user_id_not_url(self):
        # doesn't try to fetch
        self.assertEqual('@foo@mas.to',
                         ActivityPub.resolve_user_id('@foo@mas.to'))

    @patch.object(util.session, 'get', return_value=TestCase.as2_resp(NOTE_OBJECT))
    def test_resolve_object_id(self, mock_get):
        self.assertEqual('http://mas.to/note/id',
                         ActivityPub.resolve_object_id('http://mas.to/note'))
        mock_get.assert_has_calls((self.as2_req('http://mas.to/note'),))

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({**NOTE_OBJECT, 'id': 'http://evil/note/id'}),
        TestCase.as2_resp({**NOTE_OBJECT, 'id': 'http://other/note/id'}),
    ])
    def test_resolve_object_id_different_origin(self, _):
        # we only take an id on a different origin if that origin serves it too
        self.assertEqual('http://mas.to/note',
                         ActivityPub.resolve_object_id('http://mas.to/note'))

    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    def test_resolve_object_id_fetch_fails(self, _):
        self.assertEqual('http://mas.to/note',
                         ActivityPub.resolve_object_id('http://mas.to/note'))

    def test_handle_as_domain(self):
        user = ActivityPub(webfinger_addr='@a@b.c')
        self.assertEqual('a.b.c', user.handle_as_domain)

        actor = Object(id='x', as2={
            'id': 'http://b.c/@a',
            'preferredUsername': 'z',
        })
        user = ActivityPub(obj_key=actor.put())
        self.assertEqual('z.b.c', user.handle_as_domain)

        user.verified_domain = 'foo.com'
        self.assertEqual('foo.com', user.handle_as_domain)

    def test_bridged_web_url_for(self):
        self.assertIsNone(ActivityPub.bridged_web_url_for(
            ActivityPub(id='http://inst/user')))

        self.assertEqual('http://localhost/user.com',
                         ActivityPub.bridged_web_url_for(self.user))

        self.assertEqual('https://bsky.brid.gy/ap/did:plc:user',
                         ActivityPub.bridged_web_url_for(ATProto(id='did:plc:user')))

    def test_user_page_path_ignore_prefers_id(self):
        user = self.make_user(id='http://inst.com/@user', cls=ActivityPub)
        self.assertEqual('/ap/@user@inst.com', user.user_page_path(prefer_id=True))

    def test_check_supported(self):
        self.make_user('http://inst/bob', cls=ActivityPub)

        # sending DMs should be allowed
        dm = Object(our_as1={
            'objectType': 'note',
            'id': 'fake:dm',
            'actor': 'fake:alice',
            'to': ['http://inst/bob'],
            'content': 'hi',
        })

        with self.assertRaises(NoContent):
            ActivityPub.check_supported(dm, 'receive')

        ActivityPub.check_supported(dm, 'send')

    def test_postprocess_as2_multiple_in_reply_tos(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'inReplyTo': 'foo',
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'inReplyTo': ['foo', 'bar'],
        }))

    def test_postprocess_as2_multiple_in_reply_tos_uses_orig_obj(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'inReplyTo': 'bar',
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'inReplyTo': ['foo', 'bar'],
        }, orig_obj={'id': 'bar'}))

    def test_postprocess_as2_single_element_in_reply_to_list(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'inReplyTo': 'foo',
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'inReplyTo': ['foo'],
        }))

    def test_postprocess_as2_composite_object_to_bare_id(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'type': 'Like',
            'object': 'http://inst/note',
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'type': 'Like',
            'object': {
                'id': 'http://inst/note',
                'type': 'Note',
            },
        }))

    def test_postprocess_as2_composite_object_url_to_bare_id(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'type': 'Like',
            'object': 'http://inst/note',
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'type': 'Like',
            'object': {
                'url': 'http://inst/note',
                'type': 'Note',
            },
        }))

    def test_postprocess_as2_multiple_url(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'url': ['http://localhost/r/foo', 'http://localhost/r/bar'],
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'url': ['foo', 'bar'],
        }))

    def test_postprocess_as2_multiple_image(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'attachment': [{'url': 'http://r/foo'}, {'url': 'http://r/bar'}],
            'image': [{'url': 'http://r/foo'}, {'url': 'http://r/bar'}],
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'image': [{'url': 'http://r/foo'}, {'url': 'http://r/bar'}],
        }))

    def test_postprocess_as2_object_image_bare_string_url(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'attachment': [{'url': 'http://r/foo'}],
            'image': 'http://r/foo',
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'id': 'xyz',
            'image': 'http://r/foo',
        }))

    def test_postprocess_as2_create_activity_image_bare_string_url(self):
        self.assert_equals({
            'type': 'Create',
            'object': {
                'id': 'http://localhost/r/xyz',
                'attachment': [{'url': 'http://r/foo'}],
                'image': ['http://r/foo'],
                'to': [as2.PUBLIC_AUDIENCE],
            },
            'to': [as2.PUBLIC_AUDIENCE],
        }, postprocess_as2({
            'type': 'Create',
            'object': {
                'id': 'xyz',
                'image': ['http://r/foo'],
            },
        }))

    def test_postprocess_as2_note(self):
        self.assert_equals({
            'id': 'http://localhost/r/xyz',
            'type': 'Note',
            'content': '<p>foo</p>',
            'contentMap': {'en': '<p>foo</p>'},
            'to': [as2.PUBLIC_AUDIENCE],
            'interactionPolicy': {
                'canQuote': {'automaticApproval': [as2.PUBLIC_AUDIENCE]},
            },
        }, postprocess_as2({
            'id': 'xyz',
            'type': 'Note',
            'content': 'foo',
            'content_is_html': True,  # should be removed
        }))

    def test_postprocess_as2_note_update_contentMap(self):
        self.assert_equals({
            'type': 'Note',
            'content': '<p>foo</p>',
            'contentMap': {'en': '<p>foo</p>'},
            'to': [as2.PUBLIC_AUDIENCE],
            'interactionPolicy': INTERACTION_POLICY,
        }, postprocess_as2({
            'type': 'Note',
            'content': 'foo',
            'contentMap': {'en': 'foo'},
        }))

    def test_postprocess_as2_quote_renders_re_link_once(self):
        # the Create-wrapping recursion calls render_content twice; the inline
        # RE: ... quote link should still only appear once
        # https://github.com/snarfed/bridgy-fed/issues/2521
        create = postprocess_as2({
            'type': 'Create',
            'id': 'http://inst/create',
            'object': {
                'type': 'Note',
                'id': 'http://inst/note',
                'content': 'Ok',
                'quoteUrl': 'https://bsky.brid.gy/convert/ap/at://x/post/y',
                'tag': [{
                    'type': 'Link',
                    'mediaType': as2.CONTENT_TYPE_LD_PROFILE,
                    'href': 'https://bsky.brid.gy/convert/ap/at://x/post/y',
                    'name': 'RE: https://bsky.app/profile/x/post/y',
                }],
            },
        })
        content = create['object']['content']
        self.assertEqual(1, content.count('quote-inline'), content)

    def test_postprocess_as2_hashtag(self):
        """https://github.com/snarfed/bridgy-fed/issues/45"""
        self.assert_equals({
            'tag': [
                {'type': 'Hashtag', 'name': '#bar', 'href': 'bar'},
                {'type': 'Hashtag', 'name': '#baz', 'href': '/hashtag/baz'},
                {'type': 'Hashtag', 'name': '#biff', 'href': 'http://foo/tag/biff'},
                {'type': 'Mention', 'href': 'foo'},
            ],
            'to': [as2.PUBLIC_AUDIENCE],
            'cc': ['foo'],
        }, postprocess_as2({
            'tag': [
                {'name': 'bar', 'href': 'bar'},
                {'type': 'Tag', 'name': '#baz'},
                # should leave href alone
                {'type': 'Tag', 'name': '#biff', 'href': 'http://foo/tag/biff'},
                # should leave alone entirely
                {'type': 'Mention', 'href': 'foo'},
            ],
        }))

    def test_postprocess_as2_plain_text_content_links_hashtags_mentions(self):
        expected = '<p>foo <a class="mention h-card" href="http://inst/bar">@bar</a> <a class="hashtag" rel="tag" href="http://inst/baz">#baz</a></p>'
        self.assert_equals({
            'content': expected,
            'contentMap': {'en': expected},
            'tag': [{
                'type': 'Mention',
                'href': 'http://inst/bar',
            }, {
                'type': 'Tag',
                'href': 'http://inst/baz',
            }],
            'to': [as2.PUBLIC_AUDIENCE],
            'cc': ['http://inst/bar'],
        }, postprocess_as2({
            'content': 'foo @bar #baz',
            'tag': [{
                'type': 'Mention',
                'href': 'http://inst/bar',
                'startIndex': 4,
                'length': 4,
            }, {
                'type': 'Tag',
                'href': 'http://inst/baz',
                'startIndex': 9,
                'length': 4,
            }],
        }))

    def test_postprocess_as2_copies_link_attachments_to_content(self):
        # https://github.com/snarfed/bridgy-fed/issues/958
        # https://github.com/snarfed/bridgy-fed/issues/2286
        atts = [{
            'type': 'Link',
            'href': 'http://a/link',
            'name': 'check it out',
        }, {
            'type': 'Link',
            'href': 'http://another/link',
        }]
        self.assert_equals({
            'type': 'Note',
            'content': '<p><a href="http://a/link">check it out</a><br><br><a href="http://another/link">another/link</a></p>',
            'contentMap': {
                'en': '<p><a href="http://a/link">check it out</a><br><br><a href="http://another/link">another/link</a></p>',
            },
            'attachment': atts,
        }, postprocess_as2({
            'type': 'Note',
            'attachment': copy.deepcopy(atts),
        }), ignore=['to', 'interactionPolicy'])

    def test_postprocess_as2_link_attachment_already_in_content(self):
        content = '<p>original <a href="http://a/link">a/link</a></p>'
        self.assert_equals({
            'type': 'Note',
            'content': content,
            'contentMap': {'en': content},
            'attachment': [{'type': 'Link', 'href': 'http://a/link'}],
        }, postprocess_as2({
            'type': 'Note',
            'content': content,
            'attachment': [{'type': 'Link', 'href': 'http://a/link'}],
        }), ignore=['to', 'interactionPolicy'])

    def test_postprocess_as2_appends_link_attachments_to_content(self):
        # https://github.com/snarfed/bridgy-fed/issues/958
        self.assert_equals({
            'type': 'Note',
            'content': '<p>original<br><br><a href="http://a/link">a/link</a></p>',
            'contentMap': {
                'en': '<p>original<br><br><a href="http://a/link">a/link</a></p>',
            },
            'attachment': [{
                'type': 'Link',
                'href': 'http://a/link',
            }],
        }, postprocess_as2({
            'type': 'Note',
            'content': 'original',
            'attachment': [{
                'type': 'Link',
                'href': 'http://a/link',
            }],
        }), ignore=['to', 'interactionPolicy'])

    def test_postprocess_as2_link_attachments_to_content_keeps_lang(self):
        expected = '<p><a href="http://a/link">check it out</a></p>'
        self.assert_equals({
            'type': 'Note',
            'content': expected,
            'contentMap': {'da': expected},
            'attachment': [{
                'type': 'Link',
                'href': 'http://a/link',
                'name': 'check it out',
            }],
        }, postprocess_as2({
            'type': 'Note',
            'contentMap': {'da': ''},
            'attachment': [{
                'type': 'Link',
                'href': 'http://a/link',
                'name': 'check it out',
            }],
        }), ignore=['to', 'interactionPolicy'])

    def test_postprocess_as2_keeps_empty_contentMap(self):
        self.assert_equals({
            'type': 'Note',
            'contentMap': {'da': ''},
        }, postprocess_as2({
            'type': 'Note',
            'contentMap': {'da': ''},
        }), ignore=['to', 'interactionPolicy'])

    def test_postprocess_as2_links_indexed_tags_with_link_attachment(self):
        # indexed facets must still be linked even when a Link attachment is
        # appended to content. regression: appending the link first made
        # render_content treat the content as already-HTML and skip linking.
        # https://github.com/snarfed/bridgy-fed/issues/2521
        expected = '<p>foo <a class="hashtag" rel="tag" href="http://inst/baz">#baz</a><br><br><a href="http://a/link">a/link</a></p>'
        self.assert_equals({
            'type': 'Note',
            'content': expected,
            'contentMap': {'en': expected},
            'attachment': [{'type': 'Link', 'href': 'http://a/link'}],
        }, postprocess_as2({
            'type': 'Note',
            'content': 'foo #baz',
            'tag': [{'type': 'Tag', 'href': 'http://inst/baz',
                     'startIndex': 4, 'length': 4}],
            'attachment': [{'type': 'Link', 'href': 'http://a/link'}],
        }), ignore=['to', 'tag', 'interactionPolicy'])

    def test_postprocess_as2_reply_includes_original_posts_mentions(self):
        note = {
            'type': 'Note',
            'id': 'http://inst/note',
            'content': 'foo @bar',
            'tag': [{
                'type': 'Mention',
                'href': 'http://inst/bar',
                'startIndex': 4,
                'length': 4,
            }, {
                'type': 'Mention',
                'href': 'http://inst/baz',
            }, {
                'type': 'Mention',
                'href': 'http://inst/foo',
            }],
        }
        reply = {
            'content': 'ok',
            'inReplyTo': 'http://inst/note',
            'tag': [{
                'type': 'Mention',
                'href': 'http://inst/foo',
            }],
        }

        self.assert_equals({
            'content': '<p>ok</p>',
            'inReplyTo': 'http://inst/note',
            'tag': [
                {'type': 'Mention', 'href': 'http://inst/foo'},
                {'type': 'Mention', 'href': 'http://inst/bar'},
                {'type': 'Mention', 'href': 'http://inst/baz'},
            ],
        }, postprocess_as2(reply, orig_obj=note), ignore=['contentMap', 'to', 'cc'])

    def test_postprocess_as2_actor_manuallyApprovesFollowers(self):
        got = postprocess_as2_actor(as2.from_as1({
            'objectType': 'person',
            'id': 'http://foo/bar',
        }), user=self.user)
        self.assertFalse(got['manuallyApprovesFollowers'])

    def test_postprocess_as2_actor_url_attachments(self):
        got = postprocess_as2_actor(as2.from_as1({
            'objectType': 'person',
            'urls': [
                {
                    'value': 'https://user.com/about-me',
                    'displayName': 'Mrs. \u2615 Foo',
                }, {
                    'value': 'https://user.com/',
                    'displayName': 'should be ignored',
                }, {
                    'value': 'http://one',
                    'displayName': 'one text',
                }, {
                    'value': 'https://two',
                    'displayName': 'two title',
                },
            ]
        }), user=self.user)

        self.assert_equals([{
            'type': 'PropertyValue',
            'name': 'Mrs. ☕ Foo',
            'value': '<a rel="me" href="https://user.com/about-me"><span class="invisible">https://</span>user.com/about-me</a>',

        }, {
            'type': 'PropertyValue',
            'name': 'Web site',
            'value': '<a rel="me" href="https://user.com"><span class="invisible">https://</span>user.com</a>',
        }, {
            'type': 'PropertyValue',
            'name': 'one text',
            'value': '<a rel="me" href="http://one"><span class="invisible">http://</span>one</a>',
        }, {
            'type': 'PropertyValue',
            'name': 'two title',
            'value': '<a rel="me" href="https://two"><span class="invisible">https://</span>two</a>',
        }], got['attachment'])

    def test_postprocess_as2_actor_property_value_link_no_href(self):
        got = postprocess_as2_actor({
            'type': 'Person',
            'attachment': [{
                'type': 'PropertyValue',
                'name': 'foo',
                'value': '<a>no href here</a>',
            }],
        }, user=self.user)

        self.assertEqual('foo', got['attachment'][0]['name'])

    def test_postprocess_as2_actor_keeps_proxy_links(self):
        self.assert_equals([
            'http://localhost/r/https://user.com/',
            {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'at://did:plc:user',
            },
        ], postprocess_as2_actor({
            'type': 'Person',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'at://did:plc:user',
            },
        }, user=self.user)['url'])

    def test_postprocess_as2_actor_strips_acct_url(self):
        self.assert_equals('http://localhost/r/http://user.com/',
                           postprocess_as2_actor({
            'type': 'Person',
            'url': [
                'http://user.com/',
                'acct:foo@bar',
                {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'acct:baz',
                },
            ],
        }, user=self.user)['url'])

    def test_postprocess_as2_actor_url_dict_with_href(self):
        got = postprocess_as2_actor({
            'type': 'Person',
            'url': {
                'type': 'Link',
                'href': 'http://user.com/',
            },
        }, user=self.user)
        self.assertEqual('http://localhost/r/http://user.com/', got['url'])

        got = postprocess_as2_actor({
            'type': 'Person',
            'url': [
                {
                    'type': 'Link',
                    'href': 'http://user.com/',
                },
                'http://other.com/',
            ],
        }, user=self.user)
        self.assertEqual(['http://localhost/r/http://user.com/', 'http://other.com/'],
                         got['url'])

    def test_postprocess_as2_actor_doesnt_duplicate_security_context(self):
        self.assert_equals([SECURITY_CONTEXT, AKA_CONTEXT], postprocess_as2_actor({
            '@context': [SECURITY_CONTEXT],
        }, user=self.user)['@context'])

    def test_postprocess_as2_actor_alsoKnownAs_other_protocols(self):
        user = self.make_user(
            'other.com', cls=Web, enabled_protocols=['atproto'],
            copies=[Target(protocol='atproto', uri='did:plc:abc')])

        got = postprocess_as2_actor(as2.from_as1({
            'objectType': 'person',
            'id': 'http://other.com/',
        }), user=user)

        self.assertEqual(['https://other.com/', 'did:plc:abc'], got['alsoKnownAs'])

    def test_postprocess_as2_actor_preserves_preferredUsername(self):
        # preferredUsername stays y.z despite user's username. since Mastodon
        # queries Webfinger for preferredUsername@fed.brid.gy
        # https://github.com/snarfed/bridgy-fed/issues/77#issuecomment-949955109
        self.assertEqual('user.com', postprocess_as2_actor({
            'type': 'Person',
            'url': 'https://user.com/about-me',
            'preferredUsername': 'nick',
            'attachment': [{
                'type': 'PropertyValue',
                'name': 'nick',
                'value': '<a rel="me" href="https://user.com/about-me"><span class="invisible">https://</span>user.com/about-me</a>',
            }],
        }, user=self.user)['preferredUsername'])

    def test_postprocess_as2_actor_preferredUsername_is_domain(self):
        self.user.has_redirects = True
        self.user.put()

        self.user.obj.our_as1 = None
        self.user.obj.as2 = {
            'type': 'Person',
            'url': ['acct:eve@user.com'],
        }
        self.user.obj.put()

        # preferredUsername stays y.z despite user's username
        self.assertEqual('user.com', postprocess_as2_actor({
            'type': 'Person',
        }, user=self.user)['preferredUsername'])

    def test_postprocess_as2_user_wrapped_id(self):
        for id in 'http://fed.brid.gy/user.com', 'http://fed.brid.gy/www.user.com':
            got = postprocess_as2_actor(as2.from_as1({
                'objectType': 'person',
                'id': id,
            }), user=self.user)
            self.assert_equals('http://localhost/user.com', got['id'])

    # TODO: bring back once we figure out how to get Mastodon to support this and
    # Pleroma and Akkoma not to DDoS us
    # https://github.com/snarfed/bridgy-fed/issues/1374#issuecomment-2891993190
    @skip
    def test_postprocess_as2_featured_id(self):
        got = postprocess_as2_actor(as2.from_as1({
            'objectType': 'person',
            'id': 'http://foo/bar',
            'featured': {'baz': 'biff'},
        }), user=self.user)
        self.assert_equals({
            'type': 'OrderedCollection',
            'id': 'http://foo/bar/featured',
            'baz': 'biff',
        }, got['featured'])

    def test_postprocess_as2_mentions_into_cc(self):
        obj = copy.deepcopy(MENTION_OBJECT)
        del obj['cc']
        self.assertEqual(['https://masto.foo/@other'],
                         postprocess_as2(obj)['cc'])

    def test_postprocess_as2_object_to_cc_into_activity(self):
        got = postprocess_as2({
            '@context': as2.CONTEXT,
            'type': 'Create',
            'object': {
                'to': ['abc'],
                'cc': ['def', 'xyz'],
            },
        })
        self.assertEqual(['abc', 'https://www.w3.org/ns/activitystreams#Public'],
                         got['to'])
        self.assertEqual(['def', 'xyz'], got['cc'])

    def test_postprocess_as2_dm_note(self):
        dm = {
            'objectType': 'note',
            'author': 'web.brid.gy',
            'content': '<p>hello world</p>',
            'contentMap': {'en': '<p>hello world</p>'},
            'to': ['http://inst/user'],
        }
        self.assertEqual(dm, postprocess_as2(copy.deepcopy(dm)))

    def test_postprocess_as2_dm_note_with_mention_tag(self):
        dm = {
            'objectType': 'note',
            'author': 'web.brid.gy',
            'content': '<p>hello world</p>',
            'contentMap': {'en': '<p>hello world</p>'},
            'tags': [{
                'objectType': 'mention',
                'url': 'https://inst/user',
            }],
            'to': ['http://inst/user'],
        }
        self.assertEqual(dm, postprocess_as2(copy.deepcopy(dm)))

    def test_postprocess_as2_dm_create(self):
        dm = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://inst/dm#create',
            'actor': 'web.brid.gy',
            'object': {
                'objectType': 'note',
                'id': 'https://inst/dm',
                'author': 'web.brid.gy',
                'content': '<p>hello world</p>',
                'contentMap': {'en': '<p>hello world</p>'},
                'to': ['http://inst/user'],
            },
            'to': ['http://inst/user'],
        }
        self.assertEqual({
            **dm,
            'id': 'https://web.brid.gy/r/https://inst/dm#create',
        }, postprocess_as2(copy.deepcopy(dm)))

    @patch.object(util.session, 'get')
    def test_signed_get_redirects_manually_with_new_sig_headers(self, mock_get):
        mock_get.side_effect = [
            requests_response(status=302, redirected_url='http://second',
                              allow_redirects=False),
            requests_response(status=200, allow_redirects=False),
        ]
        activitypub.signed_get('https://first')

        first = mock_get.call_args_list[0][1]
        second = mock_get.call_args_list[1][1]
        self.assertNotEqual(first['headers'], second['headers'])

    @patch.object(util.session, 'get')
    def test_signed_get_redirects_to_relative_url(self, mock_get):
        mock_get.side_effect = [
            # redirected URL is relative, we have to resolve it
            requests_response(status=302, redirected_url='/second',
                              allow_redirects=False),
            requests_response(status=200, allow_redirects=False),
        ]
        activitypub.signed_get('https://first')

        self.assertEqual(('https://first/second',), mock_get.call_args_list[1][0])

        first = mock_get.call_args_list[0][1]
        second = mock_get.call_args_list[1][1]

        # headers are equal because host is the same
        self.assertEqual(first['headers'], second['headers'])
        self.assertEqual(
            requests.Request('GET', 'https://first', headers=first['headers'],
                             auth=first['auth']).prepare().headers['Signature'],
            requests.Request('GET', 'https://first', headers=second['headers'],
                             auth=second['auth']).prepare().headers['Signature'])

    @patch.object(util.session, 'get', return_value=requests_response(
        status=302, redirected_url='abc: 123', allow_redirects=False))
    def test_signed_get_redirect_invalid_url(self, mock_get):
        with self.assertRaises(BadRequest):
            activitypub.signed_get('https://tinyurl.com/c42ztkn7')

    @patch.object(util.session, 'get')
    def test_signed_get_invalid_domain(self, mock_get):
        with self.assertRaises(BadRequest):
            activitypub.signed_get('https://foo,example/bar')

        mock_get.assert_not_called()

    @patch.object(util.session, 'get')
    def test_signed_get_too_many_redirects(self, mock_get):
        mock_get.return_value = requests_response(
            status=302, redirected_url='http://second', allow_redirects=False)

        with self.assertRaises(requests.TooManyRedirects):
            activitypub.signed_get('https://first')

    @patch.object(util.session, 'post', return_value=requests_response(status=200))
    def test_signed_post_from_user_is_activitypub_use_instance_actor(self, mock_post):
        activitypub.signed_post('https://url', from_user=ActivityPub(id='http://fed'))

        self.assertEqual(1, len(mock_post.call_args_list))
        args, kwargs = mock_post.call_args_list[0]
        self.assertEqual(('https://url',), args)
        self.assert_cavage_signed_by(instance_actor(), 'POST', 'https://url', kwargs)

    @patch.object(util.session, 'post')
    def test_signed_post_ignores_redirect(self, mock_post):
        mock_post.side_effect = [
            requests_response(status=302, redirected_url='http://second',
                              allow_redirects=False),
        ]

        resp = activitypub.signed_post('https://first', from_user=self.user)
        mock_post.assert_called_once()
        self.assertEqual(302, resp.status_code)

    def test_cavage_auth_known_signature(self):
        user = Fake(id='fake:cavage', keypairs=[KeyPair(
            protocol='activitypub', algorithm='rsa',
            public_key_bytes=CAVAGE_TEST_PUBLIC_PEM,
            private_key_bytes=CAVAGE_TEST_PRIVATE_PEM)])
        auth = activitypub.cavage_auth(user, 'http://example.com/key')

        req = requests.Request('POST', 'http://example.com/foo?param=value&pet=dog',
                               data='{"hello": "world"}', headers=CAVAGE_TEST_HEADERS,
                               auth=auth).prepare()
        self.assertEqual(CAVAGE_TEST_SIG, req.headers['Signature'])

    def test_verify_cavage_sig_known_signature(self):
        self.store_object(id='http://example.com/key', as2={
            'id': 'http://example.com/key',
            'type': 'Person',
            'publicKey': {
                'id': 'http://example.com/key',
                'owner': 'http://example.com/key',
                'publicKeyPem': CAVAGE_TEST_PUBLIC_PEM.decode(),
            },
        })

        with app.test_request_context(
                '/foo?param=value&pet=dog', base_url='http://example.com',
                method='POST', data='{"hello": "world"}',
                headers={**CAVAGE_TEST_HEADERS, 'Signature': CAVAGE_TEST_SIG}):
            self.assertEqual('http://example.com/key',
                             activitypub.verify_cavage_sig())

    @patch.object(util.session, 'post')
    def test_signed_post_falls_back_to_rfc9421(self, mock_post):
        key_id = f'{self.user.id_as(ActivityPub)}#key'

        for status in 400, 401:
            with self.subTest(status=status):
                memcache.memcache.clear()
                mock_post.reset_mock()
                mock_post.side_effect = [
                    requests_response(status=status),
                    requests_response(status=202),
                ]
                resp = activitypub.signed_post('https://inst/inbox', data=NOTE,
                                               from_user=self.user)
                self.assertEqual(202, resp.status_code)
                self.assertEqual(2, mock_post.call_count)

                first = mock_post.call_args_list[0].kwargs
                self.assertIn('Digest', first['headers'])

                second = mock_post.call_args_list[1].kwargs
                # extra, unused, harmless
                self.assertIn('Digest', second['headers'])
                req = requests.Request(
                    'POST', 'https://inst/inbox', data=second['data'],
                    headers=second['headers'], auth=second['auth']).prepare()
                self.assertIn(';alg="rsa-v1_5-sha256"', req.headers['Signature-Input'])
                HTTPMessageVerifier(
                    signature_algorithm=algorithms.RSA_V1_5_SHA256,
                    key_resolver=MappingKeyResolver(public_keys={
                        key_id: self.user.public_pem(),
                    }, private_keys={}),
                ).verify(req, require_components=[
                    '@method', '@target-uri', 'content-digest',
                ], body=req.body)

    @patch.object(util.session, 'post', side_effect=[
        requests_response(status=401),
        requests_response(status=202),
        requests_response(status=202),
        requests_response(status=202),
    ])
    def test_signed_post_caches_rfc9421_first(self, mock_post):
        activitypub.signed_post('https://inst/inbox', from_user=self.user)
        self.assertEqual(2, mock_post.call_count)
        self.assertEqual(b'rfc9421_auth', memcache.memcache.get('http-sig-fn-inst'))

        activitypub.signed_post('https://inst/other', from_user=self.user)
        self.assertEqual(3, mock_post.call_count)
        self.assertIsInstance(mock_post.call_args.kwargs['auth'],
                              requests_http_signature.HTTPSignatureAuth)

        # other hosts still get cavage first
        activitypub.signed_post('https://other/inbox', from_user=self.user)
        self.assertEqual(4, mock_post.call_count)
        self.assertNotIsInstance(mock_post.call_args.kwargs['auth'],
                              requests_http_signature.HTTPSignatureAuth)

    @patch.object(util.session, 'post', side_effect=[
        requests_response(status=401),
        requests_response(status=202),
        requests_response(status=202),
    ])
    def test_signed_post_stale_rfc9421_first_reverts_to_cavage(self, mock_post):
        memcache.memcache.set('http-sig-fn-inst', 'rfc9421_auth')

        activitypub.signed_post('https://inst/inbox', from_user=self.user)
        self.assertEqual(2, mock_post.call_count)
        self.assertIsInstance(mock_post.call_args_list[0].kwargs['auth'],
                              requests_http_signature.HTTPSignatureAuth)
        self.assertNotIsInstance(mock_post.call_args_list[1].kwargs['auth'],
                              requests_http_signature.HTTPSignatureAuth)
        self.assertEqual(b'cavage_auth', memcache.memcache.get('http-sig-fn-inst'))

        activitypub.signed_post('https://inst/inbox', from_user=self.user)
        self.assertEqual(3, mock_post.call_count)
        self.assertNotIsInstance(mock_post.call_args.kwargs['auth'],
                              requests_http_signature.HTTPSignatureAuth)

    @patch.object(util.session, 'post')
    def test_signed_post_rfc9421_fallback_also_fails(self, mock_post):
        mock_post.side_effect = [
            requests_response('first', status=401),
            requests_response('second', status=401),
        ] * 2

        resp = activitypub.signed_post('https://inst/inbox', from_user=self.user)
        self.assertEqual('first', resp.text)

        with self.assertRaises(BadGateway) as e:
            activitypub.signed_post('https://inst/inbox', from_user=self.user,
                                    gateway=True)
        self.assertEqual('first', e.exception.requests_response.text)

    @patch.object(util.session, 'post', return_value=requests_response(status=403))
    def test_signed_post_doesnt_fall_back_on_403(self, mock_post):
        resp = activitypub.signed_post('https://inst/inbox', from_user=self.user)
        self.assertEqual(403, resp.status_code)
        mock_post.assert_called_once()

    @patch.object(util.session, 'get', side_effect=[
        requests_response(status=401),
        requests_response(status=200),
    ])
    def test_signed_get_falls_back_to_rfc9421_not_cached(self, mock_get):
        # signed_get caches responses within a request, including the 401
        resp = activitypub.signed_get('https://inst/obj')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(2, mock_get.call_count)
        self.assertIn('Signature-Input', requests.Request(
            'GET', 'https://inst/obj',
            headers=mock_get.call_args_list[1].kwargs['headers'],
            auth=mock_get.call_args_list[1].kwargs['auth']).prepare().headers)

    @patch.object(util.session, 'get', return_value=AS2)
    def test_fetch_direct(self, mock_get):
        obj = Object(id='http://orig')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual(AS2_OBJ, obj.as2)

        mock_get.assert_has_calls((
            self.as2_req('http://orig'),
        ))

    @patch.object(util.session, 'get', return_value=AS2)
    def test_fetch_caches_within_request(self, mock_get):
        for _ in range(2):
            obj = Object(id='http://orig')
            self.assertTrue(ActivityPub.fetch(obj))
            self.assertEqual(AS2_OBJ, obj.as2)

        mock_get.assert_called_once()

    @patch.object(util.session, 'get')
    def test_fetch_direct_list(self, mock_get):
        mock_get.return_value = self.as2_resp([AS2_OBJ])
        obj = Object(id='http://orig')
        self.assertFalse(ActivityPub.fetch(obj))
        self.assertIsNone(obj.as2)

        mock_get.assert_has_calls((
            self.as2_req('http://orig'),
        ))

    @patch.object(util.session, 'get')
    def test_fetch_direct_ld_content_type(self, mock_get):
        mock_get.return_value = requests_response(AS2_OBJ, headers={
            'Content-Type': 'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
        })
        obj = Object(id='http://orig')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual(AS2_OBJ, obj.as2)

        mock_get.assert_has_calls((
            self.as2_req('http://orig'),
        ))

    @patch.object(util.session, 'get')
    def test_fetch_via_html(self, mock_get):
        mock_get.side_effect = [HTML_WITH_AS2, AS2]
        obj = Object(id='http://orig')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual(AS2_OBJ, obj.as2)

        mock_get.assert_has_calls((
            self.as2_req('http://orig'),
            self.as2_req('http://as2', headers=as2.CONNEG_HEADERS),
        ))

    @patch.object(util.session, 'get')
    def test_fetch_returns_different_id_on_same_domain(self, mock_get):
        mock_get.return_value = self.as2_resp({'id': 'http://orig/456'})

        obj = Object(id='http://orig/123')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({'id': 'http://orig/456'}, obj.as2)
        self.assertEqual('http://orig/456', obj.key.id())

        mock_get.assert_has_calls((
            self.as2_req('http://orig/123'),
        ))

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'id': 'http://new/123'}, content_type=as2.CONTENT_TYPE),
        requests_response({'id': 'http://new/123', 'content': 'foo'},
                          content_type=as2.CONTENT_TYPE),
    ])
    def test_fetch_returns_different_id_on_different_domain(self, mock_get):
        obj = Object(id='http://orig/123')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({'id': 'http://new/123', 'content': 'foo'}, obj.as2)
        self.assertEqual('http://new/123', obj.key.id())

        mock_get.assert_has_calls((
            self.as2_req('http://orig/123'),
            self.as2_req('http://new/123', headers=as2.CONNEG_HEADERS),
        ))

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'id': 'http://new/123'}, content_type=as2.CONTENT_TYPE),
        requests_response({'id': 'http://other/456'}, content_type=as2.CONTENT_TYPE),
    ])
    def test_load_different_domain_refetch_returns_different_id(self, mock_get):
        self.assertIsNone(ActivityPub.load('http://orig/123'))
        self.assertIsNone(Object.get_by_id('http://orig/123'))
        self.assertIsNone(Object.get_by_id('http://new/123'))

    @patch.object(util.session, 'get', return_value=requests_response({
        'type': 'Image',
        'id': 'http://orig/123',
        'url': 'http://orig/123.jpg',
    }, content_type=as2.CONTENT_TYPE))
    def test_load_ownerless_not_stored(self, _):
        obj = ActivityPub.load('http://orig/123')
        self.assertEqual({
            'objectType': 'image',
            'id': 'http://orig/123',
            'url': 'http://orig/123.jpg',
        }, obj.as1)
        self.assertIsNone(Object.get_by_id('http://orig/123'))

    @patch.object(util.session, 'get', return_value=requests_response({
        'type': 'Note',
        'id': 'http://orig/123',
        'attributedTo': 'http://orig/alice',
    }, content_type=as2.CONTENT_TYPE))
    def test_load_owned_stored(self, _):
        ActivityPub.load('http://orig/123')
        self.assertEqual({
            'objectType': 'note',
            'id': 'http://orig/123',
            'author': {'id': 'http://orig/alice'},
        }, Object.get_by_id('http://orig/123').as1)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'id': 'at://did:plc:eve/app.bsky.feed.post/123'},
                          content_type=as2.CONTENT_TYPE),
    ])
    def test_load_returns_non_url_id(self, mock_get):
        self.assertIsNone(ActivityPub.load('http://orig/123'))
        self.assertIsNone(Object.get_by_id('http://orig/123'))

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'id': 'http://new/123'}, content_type=as2.CONTENT_TYPE),
    ])
    def test_load_different_domain_use_fetched_id_false(self, mock_get):
        self.assertIsNone(ActivityPub.load('http://orig/123', use_fetched_id=False))
        self.assertIsNone(Object.get_by_id('http://orig/123'))
        self.assertEqual(1, mock_get.call_count)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(status=302, redirected_url='http://new/123',
                          headers={'Location': 'http://new/123'}),
        requests_response({'id': 'http://new/123'},
                          content_type=as2.CONTENT_TYPE),
        requests_response({'id': 'http://new/123'},
                          content_type=as2.CONTENT_TYPE),
    ])
    def test_fetch_redirects_to_different_domain(self, mock_get):
        obj = Object(id='http://orig/123')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({'id': 'http://new/123'}, obj.as2)
        self.assertEqual('http://new/123', obj.key.id())

    @patch.object(util.session, 'get', side_effect=[
        HTML_WITH_AS2,
        requests_response({'id': 'http://new/123'},
                          content_type=as2.CONTENT_TYPE),
        requests_response({'id': 'http://new/123'},
                          content_type=as2.CONTENT_TYPE),
    ])
    def test_fetch_via_html_returns_id_on_different_domain(self, mock_get):
        obj = Object(id='http://orig')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({'id': 'http://new/123'}, obj.as2)
        self.assertEqual('http://new/123', obj.key.id())

    @patch.object(util.session, 'get')
    def test_fetch_only_html(self, mock_get):
        mock_get.return_value = HTML

        obj = Object(id='http://orig')
        self.assertFalse(ActivityPub.fetch(obj))
        self.assertIsNone(obj.as1)

    @patch.object(util.session, 'get')
    def test_fetch_not_acceptable(self, mock_get):
        mock_get.return_value = NOT_ACCEPTABLE

        obj = Object(id='http://orig')
        self.assertFalse(ActivityPub.fetch(obj))
        self.assertIsNone(obj.as1)

    @patch.object(util.session, 'get')
    def test_fetch_ssl_error(self, mock_get):
        mock_get.side_effect = requests.exceptions.SSLError
        with self.assertRaises(BadGateway):
            ActivityPub.fetch(Object(id='http://orig'))

    @patch.object(util.session, 'get')
    def test_fetch_no_content(self, mock_get):
        mock_get.return_value = self.as2_resp('')

        with self.assertRaises(BadGateway):
            ActivityPub.fetch(Object(id='http://the/id'))

        mock_get.assert_has_calls([self.as2_req('http://the/id')])

    @patch.object(util.session, 'get')
    def test_fetch_not_json(self, mock_get):
        mock_get.return_value = self.as2_resp('XYZ not JSON')

        with self.assertRaises(BadGateway):
            ActivityPub.fetch(Object(id='http://the/id'))

        mock_get.assert_has_calls([self.as2_req('http://the/id')])

    def test_fetch_non_url(self):
        obj = Object(id='x y z')
        self.assertFalse(ActivityPub.fetch(obj))
        self.assertIsNone(obj.as1)

    def test_fetch_id_with_fragment(self):
        obj = Object(id='http://inst/obj#frag')
        self.assertFalse(ActivityPub.fetch(obj))
        self.assertIsNone(obj.as1)

    @patch.object(util.session, 'get')
    def test_fetch_multiply_valued_type(self, mock_get):
        # BandWagon sends this, eg https://bandwagon.fm/683df9a103137839d85d1579
        # https://console.cloud.google.com/errors/detail/COLtjYq7gMveSA?project=bridgy-federated
        event_article = {
            'type': ['Event', 'Article'],
            'id': 'http://foo/bar',
        }
        mock_get.return_value = self.as2_resp(event_article)

        obj = Object(id='http://foo/bar')
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual(event_article, obj.as2)

    @patch.object(util.session, 'get')
    def test_fetch_hydrate_actor_featured(self, mock_get):
        actor = {
            **ACTOR,
            'featured': 'http://feat/ured',
        }
        featured = {'items': ['bar']}
        mock_get.side_effect = [self.as2_resp(actor), self.as2_resp(featured)]

        obj = Object(id=ACTOR['id'])
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({**actor, 'featured': featured}, obj.as2)

        mock_get.assert_has_calls((
            self.as2_req(ACTOR['id']),
            self.as2_req('http://feat/ured', headers=as2.CONNEG_HEADERS),
        ))

    @patch.object(util.session, 'get')
    def test_fetch_hydrate_actor_featured_strips_inlined_items(self, mock_get):
        actor = {
            **ACTOR,
            'featured': 'http://feat/ured',
        }
        mock_get.side_effect = [
            self.as2_resp(actor),
            self.as2_resp({
                'type': 'OrderedCollection',
                'orderedItems': [
                    {'id': 'http://foo', 'type': 'Note', 'content': 'foo'},
                    {'id': 'http://bar', 'type': 'Note', 'content': 'bar'},
                ],
            }),
        ]

        obj = Object(id=ACTOR['id'])
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({
            **actor,
            'featured': {
                'type': 'OrderedCollection',
                'orderedItems': ['http://foo', 'http://bar'],
            },
        }, obj.as2)

    @patch.object(util.session, 'get')
    def test_fetch_hydrate_actor_featured_first_page(self, mock_get):
        actor = {
            **ACTOR,
            'featured': {
                'type': 'OrderedCollection',
                'first': 'http://feat/ured?page=1',
            },
        }
        mock_get.side_effect = [
            self.as2_resp(actor),
            self.as2_resp({
                'type': 'OrderedCollectionPage',
                'orderedItems': ['http://foo'],
            }),
        ]

        obj = Object(id=ACTOR['id'])
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({
            **actor,
            'featured': {
                'type': 'OrderedCollection',
                'first': 'http://feat/ured?page=1',
                'orderedItems': ['http://foo'],
            },
        }, obj.as2)

        mock_get.assert_has_calls((
            self.as2_req(ACTOR['id']),
            self.as2_req('http://feat/ured?page=1', headers=as2.CONNEG_HEADERS),
        ))

    @patch.object(util.session, 'get')
    def test_fetch_hydrate_actor_featured_id_then_first_page(self, mock_get):
        actor = {
            **ACTOR,
            'featured': 'http://feat/ured',
        }
        mock_get.side_effect = [
            self.as2_resp(actor),
            self.as2_resp({
                'type': 'OrderedCollection',
                'totalItems': 1,
                'first': 'http://feat/ured?page=1',
            }),
            self.as2_resp({
                'type': 'OrderedCollectionPage',
                'orderedItems': ['http://foo'],
            }),
        ]

        obj = Object(id=ACTOR['id'])
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual({
            **actor,
            'featured': {
                'type': 'OrderedCollection',
                'totalItems': 1,
                'first': 'http://feat/ured?page=1',
                'orderedItems': ['http://foo'],
            },
        }, obj.as2)

        mock_get.assert_has_calls((
            self.as2_req(ACTOR['id']),
            self.as2_req('http://feat/ured', headers=as2.CONNEG_HEADERS),
            self.as2_req('http://feat/ured?page=1', headers=as2.CONNEG_HEADERS),
        ))

    @patch.object(util.session, 'get')
    def test_fetch_hydrate_actor_featured_first_page_fetch_fails(self, mock_get):
        actor = {
            **ACTOR,
            'featured': {
                'type': 'OrderedCollection',
                'first': 'http://feat/ured?page=1',
            },
        }
        mock_get.side_effect = [
            self.as2_resp(actor),
            requests_response(status=404),
        ]

        obj = Object(id=ACTOR['id'])
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual(actor, obj.as2)

    @patch.object(util.session, 'get')
    def test_fetch_actor_featured_already_hydrated(self, mock_get):
        actor = {
            **ACTOR,
            'featured': {'foo': 'bar'},
        }
        mock_get.return_value = self.as2_resp(actor)

        obj = Object(id=ACTOR['id'])
        self.assertTrue(ActivityPub.fetch(obj))
        self.assertEqual(actor, obj.as2)

        mock_get.assert_called_once()
        mock_get.assert_has_calls((
            self.as2_req(ACTOR['id']),
        ))

    def test_convert(self):
        obj = Object()
        self.assertIsNone(ActivityPub.convert(obj))

        obj.our_as1 = {}
        self.assertIsNone(ActivityPub.convert(obj))

        obj.as2 = {'baz': 'biff'}
        self.assert_equals({'baz': 'biff'}, ActivityPub.convert(obj))

        # prevent HTTP fetch to infer protocol
        self.store_object(id='https://mas.to/thing', source_protocol='activitypub')
        obj.as2 = None
        obj.our_as1 = {
            'id': 'fake:like',
            'objectType': 'activity',
            'verb': 'like',
            'actor': 'fake:user',
            'object': 'https://mas.to/thing',
        }
        self.assertEqual({
            '@context': as2.CONTEXT,
            'id': 'https://fa.brid.gy/convert/ap/fake:like',
            'type': 'Like',
            'actor': 'https://fa.brid.gy/ap/fake:user',
            'object': 'https://mas.to/thing',
            'to': [as2.PUBLIC_AUDIENCE],
        }, ActivityPub.convert(obj))

    def test_convert_actor_as2(self):
        self.assert_equals(ACTOR, ActivityPub.convert(Object(as2=ACTOR)))

    @patch.object(util.session, 'get')
    def test_convert_actor_as1_from_web_user(self, mock_get):
        mock_get.return_value = test_web.ACTOR_HTML_RESP

        obj = Object(our_as1={
            'objectType': 'person',
            'id': 'https://user.com/',
        })
        self.assert_equals(
            {
                **ACTOR_BASE,
                'type': 'Person',
                'discoverable': True,
                'indexable': True,
            }, ActivityPub.convert(obj, from_user=self.user),
            ignore=['@context', 'endpoints', 'followers', 'following',
                    'publicKey', 'summary', 'alsoKnownAs', 'attachment'])

    def test_convert_actor_as1_from_atproto_user_type_service(self):
        self.store_object(id='did:plc:user', raw={'foo': 'baz'})
        user = self.make_user(cls=ATProto, id='did:plc:user', obj_bsky={
            '$type': 'app.bsky.actor.profile',
            'displayName': 'Alice',
            'description': 'hi there',
            'labels': {
                '$type': 'com.atproto.label.defs#selfLabels',
                'values': [{'val': bluesky.BOT_LABEL}],
            },
        })

        self.assert_equals({
            'type': 'Service',
            'id': 'https://bsky.brid.gy/ap/did:plc:user',
            'url': [
                'http://localhost/r/https://bsky.app/profile/did:plc:user',
                {'type': 'Link', 'rel': 'canonical', 'href': 'did:plc:user'},
            ],
            'alsoKnownAs': ['did:plc:user'],
            'name': 'Alice',
 'summary': 'hi there<br><br>🌉 <a href="https://fed.brid.gy/bsky/did:plc:user">bridged</a> from 🦋 <a href="https://bsky.app/profile/did:plc:user">None</a> by <a href="https://fed.brid.gy/">Bridgy Fed</a>',
            'inbox': 'https://bsky.brid.gy/ap/did:plc:user/inbox',
        }, ActivityPub.convert(user.obj, from_user=user),
            ignore=['@context', 'discoverable', 'endpoints', 'followers', 'following',
                    'indexable', 'manuallyApprovesFollowers', 'outbox', 'publicKey',
                    'summary', 'alsoKnownAs', 'attachment'])

    def test_convert_actor_as1_no_from_user(self):
        obj = Object(our_as1=ACTOR_AS1)
        self.assert_equals(ACTOR, domains.unwrap(ActivityPub.convert(obj)),
                           ignore=['to', 'attachment', 'publicKey'])

    def test_convert_actor_as1_proxy_link(self):
        obj = Object(id='fake:id', our_as1=ACTOR_AS1, source_protocol='fake')
        converted = ActivityPub.convert(obj)
        self.assert_equals({
            'type': 'Link',
            'rel': 'canonical',
            'href': 'fake:id',
        }, converted['url'])

    def test_convert_actor_as1_skip_proxy_link_for_brid_gy_ids(self):
        obj = Object(id='https://web.brid.gy/foo', our_as1=ACTOR_AS1,
                     source_protocol='web')
        self.assertNotIn('url', ActivityPub.convert(obj))

    def test_convert_follow_as1_no_from_user(self):
        # prevent HTTP fetches to infer protocol
        self.store_object(id='https://mas.to/follow', source_protocol='activitypub')
        self.store_object(id='https://user.com/', source_protocol='web')

        obj = Object(our_as1=as2.to_as1(FOLLOW))
        self.assert_equals(FOLLOW, domains.unwrap(ActivityPub.convert(obj)),
                           ignore=['to', 'publicKey'])

    def test_convert_profile_update_as1_no_from_user(self):
        obj = Object(our_as1={
            'objectType': 'activity',
            'verb': 'update',
            'object': ACTOR_AS1,
        })
        self.assert_equals({
            'type': 'Update',
            'object': ACTOR,
        }, domains.unwrap(ActivityPub.convert(obj)),
            ignore=['to', 'attachment', 'publicKey'])

    def test_convert_compact_actor_attributedTo_author(self):
        obj = Object(our_as1={
            'actor': {'id': 'baj'},
            'author': [{'id': 'bar'}],
            'object': {'author': {'id': 'biff'}},
        })
        self.assert_equals({
            'actor': 'baj',
            'attributedTo': 'bar',
            'object': {'attributedTo': 'biff'},
        }, ActivityPub.convert(obj), ignore=['to'])

    def test_convert_actor_as1_source_links(self):
        self.make_user('efake.brid.gy', cls=Web, ap_subdomain='efake')
        user = self.make_user(cls=ExplicitFake, id='efake:user',
                              obj_as1={'objectType': 'person'})

        self.assert_equals(
            '🌉 <a href="https://fed.brid.gy/efake/efake:handle:user">bridged</a> from 📣 <a href="web:efake:user">efake:handle:user</a>, follow <a class="h-card u-author mention" rel="me" href="https://efake.brid.gy/efake.brid.gy" title="@efake.brid.gy@efake.brid.gy">@efake.brid.gy</a> to interact',
            ActivityPub.convert(user.obj, from_user=user)['summary'])

    def test_convert_adds_context_to_as2(self):
        obj = Object(as2={
            'type': 'Update',
            'object': ACTOR,
        })
        # use assertEquals so that we don't ignore @context
        self.assertEqual({
            '@context': as2.CONTEXT + [SECURITY_CONTEXT],
            'type': 'Update',
            'object': ACTOR,
        }, ActivityPub.convert(obj))

    def test_convert_create_note_interaction_policy(self):
        # use assertEquals so that we don't ignore @context
        self.assertEqual({
            '@context': as2.CONTEXT + [INTERACTION_POLICY_CONTEXT],
            'type': 'Create',
            'to': [as2.PUBLIC_AUDIENCE],
            'object': {
                'type': 'Note',
                'content': '<p>foo</p>',
                'contentMap': {'en': '<p>foo</p>'},
                'to': [as2.PUBLIC_AUDIENCE],
                'interactionPolicy': INTERACTION_POLICY,
            },
        }, ActivityPub.convert(Object(our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'objectType': 'note',
                'content': 'foo',
            },
        })))

    def test_convert_note_adds_replies(self):
        self.assert_equals({
            'type': 'Note',
            'id': 'https://fa.brid.gy/convert/ap/fake:post',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:post',
            },
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpwb3N0',
            'to': [as2.PUBLIC_AUDIENCE],
            'interactionPolicy': INTERACTION_POLICY,
        }, ActivityPub.convert(Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'author': 'fake:alice',
        })), ignore=['@context'])

    def test_convert_create_note_adds_replies(self):
        self.assert_equals({
            'type': 'Create',
            'id': 'https://fa.brid.gy/convert/ap/fake:create',
            'actor': 'https://fa.brid.gy/ap/fake:alice',
            'to': [as2.PUBLIC_AUDIENCE],
            'object': {
                'type': 'Note',
                'id': 'https://fa.brid.gy/convert/ap/fake:post',
                'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
                'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpwb3N0',
                'to': [as2.PUBLIC_AUDIENCE],
                'interactionPolicy': INTERACTION_POLICY,
                'url': {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'fake:post',
                },
            },
        }, ActivityPub.convert(Object(id='fake:create', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:create',
            'actor': 'fake:alice',
            'object': {
                'objectType': 'note',
                'id': 'fake:post',
                'author': 'fake:alice',
            },
        })), ignore=['@context'])

    def test_convert_dm_no_replies(self):
        self.assert_equals({
            'type': 'Note',
            'id': 'https://fa.brid.gy/convert/ap/fake:dm',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:dm',
            },
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'to': ['https://fa.brid.gy/ap/fake:bob'],
        }, ActivityPub.convert(Object(id='fake:dm', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:dm',
            'author': 'fake:alice',
            'to': ['fake:bob'],
        })), ignore=['@context'])

    def test_convert_like_no_replies(self):
        self.assert_equals({
            'type': 'Like',
            'id': 'https://fa.brid.gy/convert/ap/fake:like',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:like',
            },
            'actor': 'https://fa.brid.gy/ap/fake:alice',
            'object': 'https://fa.brid.gy/convert/ap/fake:post',
            'to': [as2.PUBLIC_AUDIENCE],
        }, ActivityPub.convert(Object(id='fake:like', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'like',
            'id': 'fake:like',
            'actor': 'fake:alice',
            'object': 'fake:post',
        })), ignore=['@context'])

    def test_convert_to_cc(self):
        self.assert_equals({
            '@context': as2.CONTEXT,
            'to': ['http://localhost/alice.com',
                   'https://www.w3.org/ns/activitystreams#Public'],
            'cc': ['http://localhost/bob.com'],
        }, ActivityPub.convert(Object(our_as1={
            'to': ['alice.com'],
            'cc': ['bob.com'],
        })))

    @patch.object(util.session, 'get')
    def test_convert_quote_post(self, mock_get):
        mock_get.return_value = requests_response(test_atproto.DID_DOC)

        self.store_object(id='did:plc:bob', raw={
            **test_atproto.DID_DOC,
            'id': 'did:plc:bob',
        })
        self.make_user('did:plc:bob', cls=ATProto, enabled_protocols=['activitypub'])
        self.store_object(id='at://did:plc:bob/app.bsky.feed.post/456',
                          source_protocol='atproto', bsky={
            '$type': 'app.bsky.feed.post',
            'text': 'quoted',
        })

        obj = Object(id='at://did:plc:alice/app.bsky.feed.post/123', bsky={
            '$type': 'app.bsky.feed.post',
            'text': 'foo bar',
            'embed': {
                '$type': 'app.bsky.embed.record',
                'record': {
                    'cid': 'bafyreih...',
                    'uri': 'at://did:plc:bob/app.bsky.feed.post/456'
                }
            },
        })

        self.assert_equals({
            'type': 'Note',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:alice/app.bsky.feed.post/123',
            'url': 'http://localhost/r/https://bsky.app/profile/did:plc:alice/post/123',
            'content': '<p>foo bar<span class="quote-inline"><br><br>RE: <a href="https://bsky.app/profile/did:plc:bob/post/456">https://bsky.app/profile/did:plc:bob/post/456</a></span></p>',
            'attributedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
            'quote': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/456',
            '_misskey_quote': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/456',
            'quoteUrl': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/456',
            'tag': [{
                'type': 'Link',
                'mediaType': as2.CONTENT_TYPE_LD_PROFILE,
                'href': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/456',
                'name': 'RE: https://bsky.app/profile/did:plc:bob/post/456',
            }],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmFsaWNlL2FwcC5ic2t5LmZlZWQucG9zdC8xMjM=',
        }, ActivityPub.convert(obj), ignore=['contentMap', 'quoteAuthorization', 'to'])

    def test_convert_quote_post_of_bridged_post_adds_quoteAuthorization(self):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['activitypub'])
        self.store_object(id='fake:orig', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:bob',
        })

        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'content': 'foo',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:orig',
            }],
        })

        orig = 'https://fa.brid.gy/convert/ap/fake:orig'
        quote = 'https://fa.brid.gy/convert/ap/fake:quote'
        orig_b64 = urlsafe_b64encode(orig.encode()).decode()
        quote_b64 = urlsafe_b64encode(quote.encode()).decode()
        # use assertEquals so that we don't ignore @context
        self.assertEqual({
            '@context': as2.CONTEXT + [
                as2.FEP044F_QUOTE_CONTEXT,
                as2.MISSKEY_QUOTE_CONTEXT,
                INTERACTION_POLICY_CONTEXT,
                FEP044F_QUOTE_POST_CONTEXT,
            ],
            'type': 'Note',
            'id': quote,
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'content': '<p>foo<span class="quote-inline"><br><br>RE: <a href="https://fa.brid.gy/convert/ap/fake:orig">https://fa.brid.gy/convert/ap/fake:orig</a></span></p>',
            'contentMap': {'en': '<p>foo<span class="quote-inline"><br><br>RE: <a href="https://fa.brid.gy/convert/ap/fake:orig">https://fa.brid.gy/convert/ap/fake:orig</a></span></p>'},
            'quote': orig,
            '_misskey_quote': orig,
            'quoteUrl': orig,
            'quoteAuthorization': f'https://fa.brid.gy/ap/fake:bob/stamp/quote/{orig_b64}/{quote_b64}',
            'tag': [{
                'type': 'Link',
                'mediaType': as2.CONTENT_TYPE_LD_PROFILE,
                'href': orig,
                'name': 'RE: https://fa.brid.gy/convert/ap/fake:orig',
            }],
            'to': [as2.PUBLIC_AUDIENCE],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpxdW90ZQ==',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:quote',
            },
        }, ActivityPub.convert(obj))

    def test_convert_quote_post_of_activitypub_post_no_quoteAuthorization(self):
        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'attachments': [{
                'objectType': 'note',
                'id': 'https://inst/orig',
            }],
        })

        got = ActivityPub.convert(obj)
        self.assertEqual('https://inst/orig', got['quote'])
        self.assertNotIn('quoteAuthorization', got)

    def test_convert_quote_post_quoteAuthorization_in_extra_as1(self):
        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'attachments': [{
                'objectType': 'note',
                'id': 'https://inst/orig',
            }],
        }, extra_as1={
            '@context': [FEP044F_QUOTE_POST_CONTEXT],
            'quoteAuthorization': 'https://inst/stamp',
        })

        got = ActivityPub.convert(obj)
        self.assertEqual('https://inst/stamp', got['quoteAuthorization'])
        self.assertEqual(as2.CONTEXT + [
            FEP044F_QUOTE_POST_CONTEXT,
            as2.FEP044F_QUOTE_CONTEXT,
            as2.MISSKEY_QUOTE_CONTEXT,
            INTERACTION_POLICY_CONTEXT,
        ], got['@context'])

    def test_convert_quote_post_of_non_bridged_post_omits_quote_fields(self):
        # fake:bob isn't bridged to ActivityPub
        self.make_user('fake:bob', cls=Fake)
        self.store_object(id='fake:orig', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:bob',
        })

        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'content': 'foo',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:orig',
                'url': 'http://fake/orig',
            }],
        })

        content = '<p>foo<span class="quote-inline"><br><br>RE: <a href="http://fake/orig">http://fake/orig</a></span></p>'
        self.assert_equals({
            'type': 'Note',
            'id': 'https://fa.brid.gy/convert/ap/fake:quote',
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'content': content,
            'contentMap': {'en': content},
            'to': [as2.PUBLIC_AUDIENCE],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpxdW90ZQ==',
            'tag': [{
                'type': 'Link',
                'href': 'http://fake/orig',
                'name': 'RE: http://fake/orig',
            }],
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:quote',
            },
        }, ActivityPub.convert(obj))

        create = Object(id='fake:create', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'id': 'fake:create',
            'actor': 'fake:alice',
            'object': obj.as1,
        })
        self.assert_equals({
            'type': 'Note',
            'id': 'https://fa.brid.gy/convert/ap/fake:quote',
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'content': content,
            'contentMap': {'en': content},
            'to': [as2.PUBLIC_AUDIENCE],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpxdW90ZQ==',
            'tag': [{
                'type': 'Link',
                'href': 'http://fake/orig',
                'name': 'RE: http://fake/orig',
            }],
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:quote',
            },
        }, ActivityPub.convert(create)['object'])

    def test_convert_quote_post_of_non_bridged_post_no_url_keeps_tag_href(self):
        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:orig',
            }],
        })

        got = ActivityPub.convert(obj, remote=False)
        self.assertNotIn('quote', got)
        self.assertEqual([{
            'type': 'Link',
            'href': 'https://fa.brid.gy/convert/ap/fake:orig',
            'name': 'RE: https://fa.brid.gy/convert/ap/fake:orig',
        }], got['tag'])

    def test_convert_quote_post_of_bridged_post_not_stored_fetches(self):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['activitypub'])
        Fake.fetchable['fake:orig'] = {
            'objectType': 'note',
            'author': 'fake:bob',
        }

        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:orig',
            }],
        })

        got = ActivityPub.convert(obj)
        self.assertEqual(['fake:orig'], Fake.fetched)
        orig_b64 = urlsafe_b64encode(b'https://fa.brid.gy/convert/ap/fake:orig').decode()
        quote_b64 = urlsafe_b64encode(b'https://fa.brid.gy/convert/ap/fake:quote').decode()
        self.assertEqual(
            f'https://fa.brid.gy/ap/fake:bob/stamp/quote/{orig_b64}/{quote_b64}',
            got['quoteAuthorization'])

    def test_convert_quote_post_of_bridged_post_not_stored_remote_false(self):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['activitypub'])
        Fake.fetchable['fake:orig'] = {
            'objectType': 'note',
            'author': 'fake:bob',
        }

        obj = Object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'attachments': [{
                'objectType': 'note',
                'id': 'fake:orig',
            }],
        })

        got = ActivityPub.convert(obj, remote=False)
        self.assertEqual([], Fake.fetched)
        self.assertNotIn('quoteAuthorization', got)

    @patch.object(util.session, 'get', return_value=requests_response())
    def test_convert_bluesky_external_embed_to_link_in_content(self, _):
        # https://github.com/snarfed/bridgy-fed/issues/1637
        self.assert_equals({
            'type': 'Note',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/456',
            'url': 'http://localhost/r/https://bsky.app/profile/did:plc:bob/post/456',
            'attributedTo': 'https://bsky.brid.gy/ap/did:plc:bob',
            'content': '<p>foo bar<br><br><a href="http://a.li/nc">a linc</a></p>',
            'attachment': [{
                'type': 'Link',
                'href': 'http://a.li/nc',
                'name': 'a linc',
                'preview': {
                    'type': 'Article',
                    'name': 'a linc',
                    'summary': 'baz biff',
                },
            }],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmJvYi9hcHAuYnNreS5mZWVkLnBvc3QvNDU2',
        }, ActivityPub.convert(Object(id='at://did:plc:bob/app.bsky.feed.post/456', bsky={
            "$type": "app.bsky.feed.post",
            "text": "foo bar",
            "embed": {
                "$type": "app.bsky.embed.external",
                "external": {
                    "description": "baz biff",
                    "title": "a linc",
                    "uri": "http://a.li/nc",
                },
            },
        })), ignore=['@context', 'contentMap', 'to'])

    @patch.object(util.session, 'get', return_value=requests_response())
    def test_convert_bluesky_external_embed_no_text_keeps_lang(self, _):
        content = '<p><a href="http://a.li/nc">a linc</a></p>'
        self.assert_equals({
            'type': 'Note',
            'id': 'https://bsky.brid.gy/convert/ap/at://did:plc:bob/app.bsky.feed.post/456',
            'url': 'http://localhost/r/https://bsky.app/profile/did:plc:bob/post/456',
            'attributedTo': 'https://bsky.brid.gy/ap/did:plc:bob',
            'content': content,
            'contentMap': {'da': content},
            'attachment': [{
                'type': 'Link',
                'href': 'http://a.li/nc',
                'name': 'a linc',
                'preview': {
                    'type': 'Article',
                    'name': 'a linc',
                    'summary': 'baz biff',
                },
            }],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://bsky.brid.gy/ap/replies/YXQ6Ly9kaWQ6cGxjOmJvYi9hcHAuYnNreS5mZWVkLnBvc3QvNDU2',
        }, ActivityPub.convert(Object(id='at://did:plc:bob/app.bsky.feed.post/456', bsky={
            '$type': 'app.bsky.feed.post',
            'text': '',
            'langs': ['da'],
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    'description': 'baz biff',
                    'title': 'a linc',
                    'uri': 'http://a.li/nc',
                },
            },
        })), ignore=['@context', 'to'])

    def test_convert_mention_non_bridged_id_uses_profile_url(self):
        self.store_object(id='did:plc:5zspv27pk4iqtrl2ql2nykjh', raw={'foo': 'bar'})
        self.make_user(id='did:plc:5zspv27pk4iqtrl2ql2nykjh', cls=ATProto)
        obj = Object(our_as1={
            'objectType': 'note',
            'content': 'hello @snarfed2.bsky.social',
            'tags': [{
                'objectType': 'mention',
                'url': 'did:plc:5zspv27pk4iqtrl2ql2nykjh',
                'displayName': '@snarfed2.bsky.social',
                'startIndex': 6,
                'length': 21,
            }],
        })
        self.assertEqual({
            '@context': as2.CONTEXT + [INTERACTION_POLICY_CONTEXT],
            'type': 'Note',
            'content': '<p>hello <a href="https://bsky.app/profile/did:plc:5zspv27pk4iqtrl2ql2nykjh">@snarfed2.bsky.social</a></p>',
            'contentMap': {'en': '<p>hello <a href="https://bsky.app/profile/did:plc:5zspv27pk4iqtrl2ql2nykjh">@snarfed2.bsky.social</a></p>'},
            'tag': [{
                'type': 'Article',
                'name': '@snarfed2.bsky.social',
                'url': 'https://bsky.app/profile/did:plc:5zspv27pk4iqtrl2ql2nykjh',
            }],
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
            'interactionPolicy': INTERACTION_POLICY,
        }, ActivityPub.convert(obj))

    def test_convert_pinned_post_featured_collection_ids(self):
        obj = Object(our_as1={
            'objectType': 'person',
            'featured': {
                'items': [
                    'at://did:fo:o/app.bsky.feed.post/bar',
                    'fake:post',
                ],
            },
        })
        self.assert_equals({
            'type': 'Person',
            'featured': {
                'type': 'OrderedCollection',
                'orderedItems': [
                    'https://bsky.brid.gy/convert/ap/at://did:fo:o/app.bsky.feed.post/bar',
                    'https://fa.brid.gy/convert/ap/fake:post',
                ],
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, ActivityPub.convert(obj), ignore=['@context', 'discoverable', 'indexable'])

    def test_convert_adds_fep_fffd_canonical_link(self):
        obj = Object(id='fake:post:123', source_protocol='fake', our_as1={
            'objectType': 'note',
            'content': 'Hello world',
        })
        converted = ActivityPub.convert(obj)
        self.assertEqual({
            'type': 'Link',
            'rel': 'canonical',
            'href': 'fake:post:123'
        }, converted['url'])

    def test_convert_fep_fffd_preserves_existing_url_string(self):
        obj = Object(id='fake:post:456', source_protocol='web', our_as1={
            'objectType': 'note',
            'content': 'Hello',
            'url': 'fake:url:456',
        })
        converted = ActivityPub.convert(obj)
        self.assertEqual([
            'http://localhost/r/fake:url:456',
            {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:post:456',
                'mediaType': 'text/html',
            },
        ], converted['url'])

    def test_convert_fep_fffd_preserves_existing_url_list(self):
        obj = Object(id='fake:post:789', source_protocol='web', our_as1={
            'objectType': 'note',
            'content': 'Multiple URLs',
            'url': ['fake:1', 'fake:2'],
        })
        converted = ActivityPub.convert(obj)
        self.assertEqual([
            'http://localhost/r/fake:1',
            'http://localhost/r/fake:2',
            {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:post:789',
                'mediaType': 'text/html',
            },
        ], converted['url'])

    def test_convert_fep_fffd_existing_canonical_link(self):
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'content': 'Hello',
            'url': [{
                'value': 'at://did:plc:alice/app.bsky.feed.post/123',
                'rel': 'canonical',
            }],
        })
        converted = ActivityPub.convert(obj)
        self.assertEqual({
            'type': 'Link',
            'rel': 'canonical',
            'href': 'at://did:plc:alice/app.bsky.feed.post/123',
        }, converted['url'])

    def test_convert_fep_fffd_existing_alternate_link(self):
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'content': 'Hello',
            'url': [{
                'value': 'at://did:plc:alice/app.bsky.feed.post/123',
                'rel': 'alternate',
            }],
        })
        converted = ActivityPub.convert(obj)
        self.assertEqual([{
            'type': 'Link',
            'rel': 'alternate',
            'href': 'at://did:plc:alice/app.bsky.feed.post/123',
        }, {
            'type': 'Link',
            'rel': 'canonical',
            'href': 'fake:post',
        }], converted['url'])

    def test_convert_fep_fffd_skips_ap_objects(self):
        obj = Object(id='https://mastodon.social/id',
                     source_protocol='activitypub',
                     our_as1={
                         'objectType': 'note',
                         'content': 'From ActivityPub',
                         'url': 'https://mastodon.social/url',
                     })
        obj.put()
        converted = ActivityPub.convert(obj)
        self.assertEqual('https://mastodon.social/url', converted['url'])

    def test_convert_fep_fffd_skips_crud_activities(self):
        obj = Object(id='fake:update', source_protocol='fake',
                     our_as1={
                         'objectType': 'update',
                         'content': 'an update',
                     })
        converted = ActivityPub.convert(obj)
        self.assertNotIn('url', converted)

    def test_convert_fep_fffd_no_object_id(self):
        obj = Object(source_protocol='web', our_as1={
            'objectType': 'note',
            'content': 'No ID',
        })
        converted = ActivityPub.convert(obj)
        self.assertNotIn('url', converted)

    def test_convert_fep_fffd_atproto_no_media_type(self):
        obj = Object(id='at://did:plc:alice/app.bsky.feed.post/123',
                     source_protocol='atproto', our_as1={
                         'objectType': 'note',
                         'content': 'hello',
                     })
        converted = ActivityPub.convert(obj)
        self.assertEqual({
            'type': 'Link',
            'rel': 'canonical',
            'href': 'at://did:plc:alice/app.bsky.feed.post/123',
        }, converted['url'])

    def test_postprocess_as2_idempotent(self):
        for obj in (ACTOR, REPLY_OBJECT, REPLY_OBJECT_WRAPPED, REPLY,
                    NOTE_OBJECT, NOTE, MENTION_OBJECT, MENTION, LIKE,
                    LIKE_WRAPPED, REPOST, FOLLOW, FOLLOW_WRAPPED, ACCEPT,
                    UNDO_FOLLOW_WRAPPED, DELETE, UPDATE_NOTE,
                    LIKE_WITH_ACTOR, REPOST_FULL, FOLLOW_WITH_ACTOR,
                    FOLLOW_WRAPPED_WITH_ACTOR, FOLLOW_WITH_OBJECT, UPDATE_PERSON,
                    ):
            with self.subTest(obj=obj):
                obj = copy.deepcopy(obj)
                self.assert_equals(postprocess_as2(obj),
                                   postprocess_as2(postprocess_as2(obj)),
                                   ignore=['to'])

    def test_handle_as(self):
        user = ActivityPub(obj=Object(id='a', as2={
            **ACTOR,
            'preferredUsername': 'me',
        }))
        self.assertEqual('@me@mas.to', user.handle_as(ActivityPub))
        self.assertEqual('@me@mas.to', user.handle)

        user.obj.as2 = ACTOR
        self.assertEqual('@foo@mas.to', user.handle_as(ActivityPub))
        self.assertEqual('@foo@mas.to', user.handle)

        user = ActivityPub(id='https://mas.to/users/alice')
        self.assertEqual('@alice@mas.to', user.handle_as(ActivityPub))
        self.assertEqual('@alice@mas.to', user.handle)

        user = self.make_user('http://a', cls=ActivityPub, obj_as2={
            'id': 'https://mas.to/users/foo',
            'preferredUsername': 'me',
        })
        self.assertEqual('me.mas.to.ap.brid.gy', user.handle_as('atproto'))

    def test_web_url_composite_url_object(self):
        actor_as2 = {
            'type': 'Person',
            'url': 'https://techhub.social/@foo',
            'attachment': [{
                'type': 'PropertyValue',
                'name': 'Twitter',
                'value': '<span class="h-card"><a href="https://techhub.social/@foo" class="u-url mention">@<span>foo</span></a></span>',
            }],
        }
        user = self.make_user('http://foo/person', cls=ActivityPub, obj_as2=actor_as2)
        self.assertEqual('https://techhub.social/@foo', user.web_url())

    def test_web_url(self):
        user = self.make_user('http://foo/person', cls=ActivityPub)
        self.assertEqual('http://foo/person', user.web_url())

        user.obj = Object(id='a', as2=copy.deepcopy(ACTOR))  # no url
        self.assertEqual('http://foo/person', user.web_url())

        user.obj.as2['url'] = ['http://my/url']
        self.assertEqual('http://my/url', user.web_url())

        user.obj.as2['url'] = 'javascript:alert(1)'
        self.assertEqual('http://foo/person', user.web_url())

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/user',
            'preferredUsername': 'alice',
        }),
        requests_response({'subject': 'acct:ms-alice@bar.com'}),
        requests_response({
            'subject': 'acct:ms-alice@bar.com',
            'links': [{
                'rel': 'self',
                'type': 'application/activity+json',
                'href': 'http://foo.com/user',
            }],
        }),
    ])
    def test_reload_profile_resolve_webfinger_subject(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub)
        user.reload_profile()

        self.assertEqual('@ms-alice@bar.com', user.handle)
        mock_get.assert_has_calls((
            self.as2_req('http://foo.com/user'),
            self.req('https://foo.com/.well-known/webfinger?resource=acct:alice@foo.com'),
            self.req('https://bar.com/.well-known/webfinger?resource=acct:ms-alice@bar.com'),
        ))

    @patch.object(util.session, 'get', return_value= TestCase.as2_resp({
        'type': 'Person',
        'id': 'http://foo.com/user',
    }))
    def test_reload_profile_no_preferred_username(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub)
        user.reload_profile()

        self.assertIsNone(user.handle)
        mock_get.assert_called_once()
        mock_get.assert_has_calls((
            self.as2_req('http://foo.com/user'),
        ))

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/user',
            'preferredUsername': 'alice',
        }),
        requests_response(status=500),
    ])
    def test_reload_profile_first_webfinger_fails(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub)
        user.reload_profile()

        self.assertEqual('@alice@foo.com', user.handle)
        mock_get.assert_has_calls((
            self.as2_req('http://foo.com/user'),
            self.req('https://foo.com/.well-known/webfinger?resource=acct:alice@foo.com'),
        ))

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/user',
            'preferredUsername': 'alice',
        }),
        requests_response({'subject': 'acct:ms-alice@bar.com'}),
        requests_response({
            'subject': 'acct:different-subject@baz.com',
            'links': [{
                'rel': 'self',
                'type': 'application/activity+json',
                'href': 'http://foo.com/user',
            }],
        }),
    ])
    def test_reload_profile_second_webfinger_subject_mismatch(self, mock_get):
        """If the second webfinger call returns a different subject, we should abort."""
        user = self.make_user('http://foo.com/user', cls=ActivityPub)
        user.reload_profile()

        # Should fall back to original handle, not set webfinger_subject
        self.assertEqual('@alice@foo.com', user.handle)
        self.assertIsNone(user.webfinger_addr)
        mock_get.assert_has_calls((
            self.as2_req('http://foo.com/user'),
            self.req('https://foo.com/.well-known/webfinger?resource=acct:alice@foo.com'),
            self.req('https://bar.com/.well-known/webfinger?resource=acct:ms-alice@bar.com'),
        ))

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/user',
            'url': ['https://foo.com/not-homepage', 'https://foo.com/'],
        }),
        # homepage returns actor with same ID
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/user',
        }),
    ])
    def test_reload_profile_verified_domain(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub)
        user.reload_profile()

        self.assertEqual('foo.com', user.verified_domain)
        self.assertEqual('foo.com', user.key.get().verified_domain)
        mock_get.assert_has_calls((
            self.as2_req('http://foo.com/user'),
            self.as2_req('https://foo.com/'),
        ))

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/user',
            'url': 'https://foo.com/',
        }),
        # homepage returns actor with different ID
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/eve',
        }),
    ])
    def test_reload_profile_verified_id_mismatch(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub,
                              verified_domain='foo.com')
        user.reload_profile()
        self.assertIsNone(user.verified_domain)
        self.assertIsNone(user.key.get().verified_domain)

    @patch.object(util.session, 'get', side_effect=[
        TestCase.as2_resp({
            'type': 'Person',
            'id': 'http://foo.com/user',
            'url': 'https://foo.com/',
        }),
        # homepage fetch fails
        requests_response(status=404),
    ])
    def test_reload_profile_verified_domain_fetch_fails(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub,
                              verified_domain='foo.com')
        user.reload_profile()
        self.assertIsNone(user.verified_domain)
        self.assertIsNone(user.key.get().verified_domain)

    @patch.object(util.session, 'get', side_effect=[
        requests_response({'subject': 'acct:alice@bar.com'}),
        requests_response({
            'subject': 'acct:alice@bar.com',
            'links': [{
                'rel': 'self',
                'type': 'application/activity+json',
                'href': 'http://foo.com/user',
            }],
        }),
    ])
    def test_update_profile(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub,
                              webfinger_addr='@old@foo.com', verified_domain='foo.com')
        obj = self.store_object(id='http://foo.com/user', source_protocol='activitypub',
                                as2={
                                    'type': 'Person',
                                    'id': 'http://foo.com/user',
                                    'preferredUsername': 'alice',
                                    'url': 'https://foo.com/not-homepage',
                                })
        user.update_profile(obj)

        user = user.key.get()
        self.assertEqual(obj.key, user.obj_key)
        self.assertEqual('@alice@bar.com', user.webfinger_addr)
        self.assertEqual('@alice@bar.com', user.handle)
        self.assertIsNone(user.verified_domain)
        self.assertEqual(2, mock_get.call_count)
        mock_get.assert_has_calls((
            self.req('https://foo.com/.well-known/webfinger?resource=acct:alice@foo.com'),
            self.req('https://bar.com/.well-known/webfinger?resource=acct:alice@bar.com'),
        ))

    @patch.object(util.session, 'get')
    def test_update_profile_webfinger_doesnt_link_back(self, mock_get):
        user = self.make_user('http://foo.com/eve', cls=ActivityPub)
        obj = self.store_object(id='http://foo.com/eve', source_protocol='activitypub',
                                as2={
                                    'type': 'Person',
                                    'id': 'http://foo.com/eve',
                                    'preferredUsername': 'eve',
                                })

        for links in (
                None,
                [],
                [{'rel': 'self', 'href': 'http://bar.com/alice'}],
                [{'rel': 'other', 'href': 'http://foo.com/eve'}],
        ):
            with self.subTest(links=links):
                mock_get.side_effect = [
                    requests_response({'subject': 'acct:alice@bar.com'}),
                    requests_response({'subject': 'acct:alice@bar.com', 'links': links}),
                ]
                user.update_profile(obj)
                self.assertIsNone(user.key.get().webfinger_addr)
                self.assertEqual('@eve@foo.com', user.key.get().handle)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(['not', 'a', 'dict']),  # webfinger
        requests.exceptions.InvalidURL('foo'),    # home page
    ])
    def test_update_profile_unexpected_errors(self, mock_get):
        user = self.make_user('http://foo.com/user', cls=ActivityPub)
        obj = self.store_object(id='http://foo.com/user', source_protocol='activitypub',
                                as2={
                                    'type': 'Person',
                                    'id': 'http://foo.com/user',
                                    'preferredUsername': 'alice',
                                    'url': 'https://foo.com/',
                                })
        user.update_profile(obj)

        user = user.key.get()
        self.assertEqual(obj.key, user.obj_key)
        self.assertEqual('@alice@foo.com', user.handle)
        self.assertIsNone(user.verified_domain)
        self.assertEqual(2, mock_get.call_count)

    @patch.object(util.session, 'get')
    def test_update_profile_webfinger_failure(self, mock_get):
        subject = requests_response({'subject': 'acct:alice@custom.com'})

        for i, (expected, resps) in enumerate((
            # temporary, keep existing address
            ('@alice@custom.com', [requests.ConnectionError('nope')]),
            ('@alice@custom.com', [requests_response(status=503)]),
            ('@alice@custom.com', [subject, requests_response(status=429)]),
            # permanent, clear it
            (None, [requests_response(status=404)]),
            (None, [subject, requests_response(status=410)]),
            (None, [requests_response('not json')]),
        )):
            with self.subTest(i=i):
                id = f'http://foo{i}.com/user'
                user = self.make_user(id, cls=ActivityPub,
                                      webfinger_addr='@alice@custom.com')
                obj = self.store_object(id=id, source_protocol='activitypub', as2={
                    'type': 'Person',
                    'id': id,
                    'preferredUsername': 'alice',
                })
                mock_get.side_effect = resps
                # separate request, since we cache responses
                with app.test_request_context('/'):
                    user.update_profile(obj)

                for got in user, user.key.get(use_cache=False):
                    self.assertEqual(expected, got.webfinger_addr)
                    self.assertEqual(expected or f'@alice@foo{i}.com', got.handle)

    @patch.object(util.session, 'get')
    def test_update_profile_home_page_failure(self, mock_get):
        for i, (expected, url, resp) in enumerate((
            # temporary, keep existing domain
            ('old.com', 'https://old.com/', requests.ConnectionError('nope')),
            ('old.com', 'https://old.com/', requests_response(status=503)),
            # temporary, but not the existing domain
            (None, 'https://other.com/', requests_response(status=503)),
            # permanent, clear it
            (None, 'https://old.com/', requests_response(status=404)),
        )):
            with self.subTest(i=i):
                id = f'http://foo{i}.com/user'
                user = self.make_user(id, cls=ActivityPub, verified_domain='old.com')
                obj = self.store_object(id=id, source_protocol='activitypub', as2={
                    'type': 'Person',
                    'id': id,
                    'url': url,
                })
                mock_get.side_effect = [resp]
                # separate request, since we cache responses
                with app.test_request_context('/'):
                    user.update_profile(obj)

                self.assertEqual(expected, user.verified_domain)
                self.assertEqual(expected, user.key.get(use_cache=False).verified_domain)

    def test_server_actor_override_status(self):
        actor = self.make_user('http://inst/person', cls=ActivityPub,
                               obj_as2={'id': 'http://inst/actor'})
        self.assertIsNone(actor.status)

    def test_target_for_actor(self):
        self.assertEqual(ACTOR['inbox'], ActivityPub.target_for(
            Object(source_protocol='ap', as2=ACTOR)))

        actor = copy.deepcopy(ACTOR)
        del actor['inbox']
        self.assertIsNone(ActivityPub.target_for(
            Object(source_protocol='ap', as2=actor)))

        actor['publicInbox'] = 'so-public'
        self.assertEqual('so-public', ActivityPub.target_for(
            Object(source_protocol='ap', as2=actor)))

        # sharedInbox
        self.assertEqual('so-public', ActivityPub.target_for(
            Object(source_protocol='ap', as2=actor), shared=True))
        actor['endpoints'] = {
            'sharedInbox': 'so-shared',
        }
        self.assertEqual('so-public', ActivityPub.target_for(
            Object(source_protocol='ap', as2=actor)))
        self.assertEqual('so-shared', ActivityPub.target_for(
            Object(source_protocol='ap', as2=actor), shared=True))

    def test_target_for_object(self):
        obj = Object(as2=NOTE_OBJECT, source_protocol='ap')
        self.assertIsNone(ActivityPub.target_for(obj))

        Object(id=ACTOR['id'], as2=ACTOR).put()
        obj.as2 = {
            **NOTE_OBJECT,
            'attributedTo': ACTOR['id'],
        }
        self.assertEqual('http://mas.to/inbox', ActivityPub.target_for(obj))

        del obj.as2['attributedTo']
        obj.as2['actor'] = copy.deepcopy(ACTOR)
        obj.as2['actor']['url'] = [obj.as2['actor'].pop('id')]
        self.assertEqual('http://mas.to/inbox', ActivityPub.target_for(obj))

    @patch.object(util.session, 'get')
    def test_target_for_object_fetch(self, mock_get):
        mock_get.return_value = self.as2_resp({**ACTOR, 'id': 'http://the/author'})

        obj = Object(as2={
            **NOTE_OBJECT,
            'attributedTo': 'http://the/author',
        }, source_protocol='ap')
        self.assertEqual('http://mas.to/inbox', ActivityPub.target_for(obj))
        mock_get.assert_has_calls([self.as2_req('http://the/author')])

    @patch.object(util.session, 'get')
    def test_target_for_author_is_object_id(self, mock_get):
        mock_get.return_value = HTML

        obj = self.store_object(id='http://the/author', our_as1={
            'author': 'http://the/author',
        })
        # test is that we short circuit out instead of infinite recursion
        self.assertIsNone(ActivityPub.target_for(obj))
        self.assertIsNone(ActivityPub.target_for(obj, shared=True))

    def test_target_for_actor_endpoints_null(self):
        obj = Object(as2={
            'type': 'Person',
            'endpoints': None,
        })
        self.assertIsNone(ActivityPub.target_for(obj))
        self.assertIsNone(ActivityPub.target_for(obj, shared=True))

    @patch('socket.getaddrinfo',
           return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 80))])
    @patch('urllib3.connectionpool.HTTPConnectionPool.urlopen')
    def test_send_no_host_header(self, mock_urlopen, _):
        # Verify exactly one Host header reaches urllib3. Previously, signed_request
        # set Host and IPFilterAdapter also set it (different case), causing a
        # duplicate that nginx rejected with HTTP 400.
        # https://github.com/saleor/requests-hardened/issues/59
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = HTTPHeaderDict()
        mock_resp.reason = 'OK'
        mock_urlopen.return_value = mock_resp

        # requests_fn captures hardened_session at import time, so patching
        # util.session doesn't affect it. Patch requests_post directly so that
        # signed_request routes through an SSRF-enabled session, causing
        # IPFilterAdapter.build_connection_pool_key_attributes to run.
        ssrf_session = HTTPSession(RequestsHardenedConfig(
            ip_filter_enable=True,
            ip_filter_allow_loopback_ips=True,
            never_redirect=False,
            default_timeout=None,
        ))
        ssrf_session.cookies = util.NoCookieJar()

        def fake_post(url, *args, **kwargs):
            kwargs.pop('gateway', None)
            kwargs.pop('log_data', None)
            return ssrf_session.post(url, *args, **kwargs)

        with patch.object(util, 'requests_post', fake_post):
            ActivityPub.send(Object(as2=NOTE), ACTOR['inbox'], from_user=self.user)

        _, kwargs = mock_urlopen.call_args
        self.assertEqual(1, len([k for k in kwargs['headers'] if k.lower() == 'host']))

    @patch.object(util.session, 'post')
    def test_send_blocklisted(self, mock_post):
        self.assertFalse(ActivityPub.send(Object(as2=NOTE),
                                          'https://fed.brid.gy/ap/sharedInbox',
                                          from_user=self.user))
        mock_post.assert_not_called()

    @patch.object(util.session, 'post')
    def test_send_no_from_user(self, mock_post):
        self.assertFalse(ActivityPub.send(Object(as2=NOTE),
                                          ACTOR['inbox'],
                                          from_user=None))
        mock_post.assert_not_called()

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_convert_ids(self, mock_post):
        like = Object(our_as1={
            'id': 'fake:like',
            'objectType': 'activity',
            'verb': 'like',
            'object': 'fake:post',
            'actor': 'fake:user',
        })
        self.assertTrue(ActivityPub.send(like, 'https://inbox', from_user=self.user))

        self.assertEqual(1, len(mock_post.call_args_list))
        args, kwargs = mock_post.call_args_list[0]
        self.assertEqual(('https://inbox',), args)
        self.assertEqual({
            '@context': as2.CONTEXT,
            'id': 'https://fa.brid.gy/convert/ap/fake:like',
            'type': 'Like',
            'object': 'https://fa.brid.gy/convert/ap/fake:post',
            'actor': 'https://fa.brid.gy/ap/fake:user',
            'to': [as2.PUBLIC_AUDIENCE],
        }, json_loads(kwargs['data']))

    def _send_quote_create(self, quoted_id='https://mas.to/orig', verb='post',
                           **params):
        alice = self.make_user('fake:alice', cls=Fake,
                               enabled_protocols=['activitypub'])
        self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)
        self.store_object(id='https://mas.to/orig', source_protocol='activitypub',
                          as2={
                              'type': 'Note',
                              'id': 'https://mas.to/orig',
                              'attributedTo': ACTOR['id'],
                          })

        create = Object(id='fake:quote#bridgy-fed-create', source_protocol='fake',
                        our_as1={
                            'objectType': 'activity',
                            'verb': verb,
                            'id': 'fake:quote#bridgy-fed-create',
                            'actor': 'fake:alice',
                            'object': {
                                'objectType': 'note',
                                'id': 'fake:quote',
                                'author': 'fake:alice',
                                'content': 'foo',
                                'attachments': [{
                                    'objectType': 'note',
                                    'id': quoted_id,
                                }],
                            },
                        })
        resp = self.post('/queue/send', data={
            'protocol': 'activitypub',
            'url': 'https://inst/inbox',
            'user': alice.key.urlsafe(),
            **create.to_request(),
            **params,
        })
        self.assertEqual(200, resp.status_code)

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_quote_post_sends_quote_request(self, mock_post):
        self._send_quote_create(first='true')

        quote_id = 'https://fa.brid.gy/convert/ap/fake:quote'
        content = '<p>foo<span class="quote-inline"><br><br>RE: <a href="https://mas.to/orig">https://mas.to/orig</a></span></p>'
        note = {
            '@context': [as2.FEP044F_QUOTE_CONTEXT, as2.MISSKEY_QUOTE_CONTEXT],
            'type': 'Note',
            'id': quote_id,
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'content': content,
            'contentMap': {'en': content},
            'quote': 'https://mas.to/orig',
            '_misskey_quote': 'https://mas.to/orig',
            'quoteUrl': 'https://mas.to/orig',
            'tag': [{
                'type': 'Link',
                'mediaType': as2.CONTENT_TYPE_LD_PROFILE,
                'href': 'https://mas.to/orig',
                'name': 'RE: https://mas.to/orig',
            }],
            'to': [as2.PUBLIC_AUDIENCE],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpxdW90ZQ==',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'fake:quote',
            },
        }

        self.assertEqual(2, mock_post.call_count)
        (request_args, request_kwargs), (create_args, create_kwargs) = \
            mock_post.call_args_list

        self.assertEqual((ACTOR['inbox'],), request_args)
        self.assertEqual({
            '@context': as2.CONTEXT + [FEP044F_QUOTE_REQUEST_CONTEXT],
            'type': 'QuoteRequest',
            'id': f'{quote_id}#quote-request',
            'actor': 'https://fa.brid.gy/ap/fake:alice',
            'object': 'https://mas.to/orig',
            'instrument': note,
        }, json_loads(request_kwargs['data']))

        self.assertEqual(('https://inst/inbox',), create_args)
        self.assert_equals({
            'type': 'Create',
            'id': 'https://fa.brid.gy/convert/ap/fake:quote#bridgy-fed-create',
            'actor': 'https://fa.brid.gy/ap/fake:alice',
            'object': note,
            'to': [as2.PUBLIC_AUDIENCE],
        }, json_loads(create_kwargs['data']))

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_quote_post_not_first_no_quote_request(self, mock_post):
        self._send_quote_create()
        self.assertEqual([('https://inst/inbox',)],
                         [call.args for call in mock_post.call_args_list])

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_quote_post_update_no_quote_request(self, mock_post):
        self._send_quote_create(first='true', verb='update')
        self.assertEqual([('https://inst/inbox',)],
                         [call.args for call in mock_post.call_args_list])

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_quote_post_of_bridged_post_no_quote_request(self, mock_post):
        self.make_user('fake:bob', cls=Fake, enabled_protocols=['activitypub'])
        self.store_object(id='fake:orig', source_protocol='fake', our_as1={
            'objectType': 'note',
            'author': 'fake:bob',
        })
        self._send_quote_create(first='true', quoted_id='fake:orig')
        self.assertEqual([('https://inst/inbox',)],
                         [call.args for call in mock_post.call_args_list])

    @patch.object(util.session, 'get', return_value=requests_response(status=404))
    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_quote_post_cant_load_quoted_no_quote_request(self, mock_post, _):
        self._send_quote_create(first='true', quoted_id='https://mas.to/other')
        self.assertEqual([('https://inst/inbox',)],
                         [call.args for call in mock_post.call_args_list])

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_quote_post_stored_stamp_refreshes_no_quote_request(self, mock_post):
        self.store_object(id='fake:quote', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:quote',
            'author': 'fake:alice',
            'content': 'foo',
            'attachments': [{
                'objectType': 'note',
                'id': 'https://mas.to/orig',
            }],
        }, extra_as1={
            '@context': [FEP044F_QUOTE_POST_CONTEXT],
            'quoteAuthorization': 'https://mas.to/stamp',
        })
        self._send_quote_create(first='true')

        self.assertEqual(1, mock_post.call_count)
        args, kwargs = mock_post.call_args
        self.assertEqual(('https://inst/inbox',), args)
        create = json_loads(kwargs['data'])
        self.assertEqual('https://mas.to/stamp',
                         create['object']['quoteAuthorization'])
        self.assertEqual([
            FEP044F_QUOTE_POST_CONTEXT,
            as2.FEP044F_QUOTE_CONTEXT,
            as2.MISSKEY_QUOTE_CONTEXT,
        ], create['object']['@context'])

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_send_dm(self, mock_post):
        bot = self.make_user('web.brid.gy', cls=Web)
        user = self.make_user(ACTOR['id'], cls=ActivityPub, obj_as2=ACTOR)

        dm = Object(id='https://web.brid.gy/#dm', source_protocol='web', our_as1={
            'objectType': 'note',
            'author': 'web.brid.gy',
            'content': 'hello world',
            'to': [ACTOR['id']],
        })
        self.assertTrue(ActivityPub.send(dm, ACTOR['inbox'], from_user=bot))

        self.assert_ap_deliveries(mock_post, (ACTOR['inbox'],), {
            'type': 'Note',
            'id': 'https://web.brid.gy/#dm',
            'attributedTo': 'https://web.brid.gy/web.brid.gy',
            'content': '<p>hello world</p>',
            'contentMap': {'en': '<p>hello world</p>'},
        }, ignore=['@context', 'to'])

    @patch.object(util.session, 'post')
    def test_send_delete_user_translates_actor_to_enabled_protocol(self, mock_post):
        alice = self.make_user('fake:alice', cls=Fake, obj_id='fake:profile:alice')

        delete = Object(id='fake:delete', our_as1={
            'id': 'fake:delete',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:alice',
            'object': 'fake:alice',
        })
        self.assertTrue(ActivityPub.send(delete, 'http://inst/inbox', from_user=alice))

        self.assert_ap_deliveries(mock_post, ('http://inst/inbox',), {
            'type': 'Delete',
            'id': 'https://fa.brid.gy/convert/ap/fake:delete',
            'actor': 'https://fa.brid.gy/ap/fake:alice',
            'object': 'https://fa.brid.gy/ap/fake:alice',
        }, ignore=['@context', 'to'])

    def test_nodeinfo(self):
        # just check that it doesn't crash
        self.client.get('/.well-known/nodeinfo')
        self.client.get('/nodeinfo.json')

    def test_instance_info(self):
        # just check that it doesn't crash
        self.client.get('/api/v1/instance')

    def test_as2_request_type(self):
        for accept, expected in (
                (as2.CONTENT_TYPE_LD_PROFILE, as2.CONTENT_TYPE_LD_PROFILE),
                (as2.CONTENT_TYPE_LD, as2.CONTENT_TYPE_LD_PROFILE),
                (as2.CONTENT_TYPE, as2.CONTENT_TYPE),
                (f'{as2.CONTENT_TYPE}, {as2.CONTENT_TYPE_LD}', as2.CONTENT_TYPE),
                (activitypub.CONNEG_HEADERS_AS2_HTML['Accept'],
                 as2.CONTENT_TYPE_LD_PROFILE),
                ('text/html; q=0.5, application/activity+json; q=0.9',
                 as2.CONTENT_TYPE),
                ('text/html; q=0.9, application/activity+json; q=0.5', None),
                ('application/ld+json; profile="https://example.com/other"', None),
                ('', None),
                ('*/*', None),
                ('text/html', None),
                ('text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                 None),
                ('application/json', None),
                ('garbage;;;q=x', None),
        ):
            with (self.subTest(accept=accept),
                  app.test_request_context('/', headers={'Accept': accept})):
                self.assertEqual(expected, activitypub.as2_request_type())

    @patch.multiple('webutil.util', DEBUG=False, TESTING=False, LOCAL_SERVER=False)
    def test_inbox_verify_sig_fetch_key_blocked_ip(self):
        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body, key_id='https://169.254.169.254/key')

        with patch('webutil.util.session', util.make_session()):
            assert util.session._config.ip_filter_enable
            resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)

        self.assertEqual(400, resp.status_code, resp.get_data(as_text=True))

    @patch.multiple('webutil.util', DEBUG=False, TESTING=False, LOCAL_SERVER=False)
    def test_inbox_verify_sig_fetch_key_redirects_to_blocked_ip(self):
        body = json_dumps(NOTE)
        headers = sign('/ap/sharedInbox', body, key_id='https://mas.to/key/id')

        with patch('webutil.util.session', util.make_session()):
            orig_session_get = util.session.get
            call_count = 0
            def fake_get(url, *args, **kwargs):
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    return requests_response(
                        status=302, allow_redirects=False,
                        redirected_url='https://169.254.169.254/key')
                return orig_session_get(url, **kwargs)

            with patch.object(util.session, 'get', new=fake_get):
                resp = self.client.post('/ap/sharedInbox', data=body, headers=headers)

        self.assertEqual(400, resp.status_code, resp.get_data(as_text=True))
