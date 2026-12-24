"""Unit tests for admin.py."""
import re
import time
from unittest.mock import Mock, patch
from urllib.parse import quote

import arroba.server
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from google.auth import crypt, jwt
from google.cloud.ndb import Key

from google.cloud.tasks_v2.types import Task
from granary.tests.test_farcaster import message, user_data_message
from webutil.appengine_config import tasks_client
from webutil import util
from webutil.testutil import requests_response

from activitypub import ActivityPub
import admin
import common
import config
import filters
import memcache
import models
from models import DM, Follower, Object, Target
from .testutil import Fake, OtherFake, TestCase
from web import Web

IAP_KEY = ec.generate_private_key(ec.SECP256R1())
IAP_CERTS = {
    'kid1': IAP_KEY.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
}


def make_iap_jwt(key=IAP_KEY, **claims):
    now = int(time.time())
    payload = {
        'iss': admin.IAP_ISSUER,
        'aud': admin.IAP_AUDIENCE,
        'iat': now,
        'exp': now + 600,
        'sub': 'accounts.google.com:123',
        'email': 'alice@example.com',
        **claims,
    }
    return jwt.encode(crypt.ES256Signer(key, key_id='kid1'), payload).decode()


@patch.object(util.session, 'send',
              new=Mock(return_value=requests_response(IAP_CERTS)))
class AdminTest(TestCase):
    def setUp(self):
        super().setUp()
        self.user = self.make_user('fake:user', cls=Fake)
        for blocklist in 'content', 'domain', 'media':
            Object(id=f'internal:{blocklist}-blocklist', raw=[]).put()
        for reloader in admin.BLOCKLISTS.values():
            reloader.loaded_at = None
        self.client.environ_base['HTTP_X_GOOG_IAP_JWT_ASSERTION'] = make_iap_jwt()

    def assert_iap_401(self, token):
        if token is None:
            del self.client.environ_base['HTTP_X_GOOG_IAP_JWT_ASSERTION']
        else:
            self.client.environ_base['HTTP_X_GOOG_IAP_JWT_ASSERTION'] = token

        resp = self.client.get('/admin/')
        self.assertEqual(401, resp.status_code)

    def test_iap_auth_missing_header(self):
        self.assert_iap_401(None)

    def test_iap_auth_bad_signature(self):
        self.assert_iap_401(make_iap_jwt(key=ec.generate_private_key(ec.SECP256R1())))

    def test_iap_auth_wrong_audience(self):
        self.assert_iap_401(make_iap_jwt(aud='/projects/123/global/backendServices/456'))

    def test_iap_auth_wrong_issuer(self):
        self.assert_iap_401(make_iap_jwt(iss='https://accounts.google.com'))

    def test_iap_auth_expired(self):
        self.assert_iap_401(make_iap_jwt(iat=int(time.time()) - 1200,
                                         exp=int(time.time()) - 600))

    # request, not send, since the class decorator's send patch would override it
    @patch.object(util.session, 'request',
                  return_value=requests_response('', status=500))
    def test_iap_auth_certs_fetch_fails(self, _):
        self.assert_iap_401(make_iap_jwt())

    def test_all_admin_routes_require_auth(self):
        del self.client.environ_base['HTTP_X_GOOG_IAP_JWT_ASSERTION']

        rules = [r for r in admin.app.url_map.iter_rules()
                 if r.rule.startswith('/admin/')]
        self.assertGreater(len(rules), 10)

        for rule in rules:
            path = re.sub(r'<[^>]+>', 'x', rule.rule)
            for method in rule.methods - {'HEAD', 'OPTIONS'}:
                with self.subTest(method=method, path=path):
                    resp = self.client.open(path, method=method,
                                            base_url='https://fed.brid.gy')
                    self.assertEqual(401, resp.status_code)

    def test_memcache_evict_key(self):
        self.user.key.get()
        self.assertIsNotNone(self.user.key.get(use_cache=False, use_datastore=False,
                                               use_global_cache=True))

        resp = self.client.post('/admin/memcache/evict',
                                data={'key': self.user.key.urlsafe().decode()},
                                headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertIsNone(self.user.key.get(use_cache=False, use_datastore=False,
                                            use_global_cache=True))

    def test_memcache_evict_raw(self):

        resp = self.client.post('/admin/memcache/evict', data={'raw': 'foo'},
                                headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual('not found', resp.get_data(as_text=True))

        memcache.memcache.add('foo', 'bar')
        self.assertEqual(b'bar', memcache.memcache.get('foo'))

        resp = self.client.post('/admin/memcache/evict', data={'raw': 'foo'},
                                headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual('deleted', resp.get_data(as_text=True))
        self.assertIsNone(memcache.memcache.get('foo'))

    def test_memcache_evict_bad_auth(self):
        self.user.key.get()
        self.assertIsNotNone(self.user.key.get(use_cache=False, use_datastore=False,
                                               use_global_cache=True))

        resp = self.client.post('/admin/memcache/evict', data={
            'key': self.user.key.urlsafe().decode(),
        })
        self.assertEqual(401, resp.status_code)
        self.assertIsNotNone(self.user.key.get(use_cache=False, use_datastore=False,
                                               use_global_cache=True))

    def test_memcache_get_key(self):
        self.user.key.get()
        self.assertIsNotNone(self.user.key.get(use_cache=False, use_datastore=False,
                                               use_global_cache=True))

        resp = self.client.get(
            f'/admin/memcache/get?key={self.user.key.urlsafe().decode()}',
            headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual(repr(self.user.key.get()), resp.get_data(as_text=True))

    def test_memcache_get_raw(self):
        resp = self.client.get('/admin/memcache/get?raw=foo',
                               headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual('None', resp.get_data(as_text=True))

        memcache.memcache.set('foo', 'bar')
        resp = self.client.get('/admin/memcache/get?raw=foo',
                               headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual("b'bar'", resp.get_data(as_text=True))

    def test_memcache_get_no_key_or_raw(self):
        resp = self.client.get('/admin/memcache/get',
                               headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(400, resp.status_code)

    def test_memcache_evict_no_key_or_raw(self):
        resp = self.client.post('/admin/memcache/evict',
                                headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(400, resp.status_code)

    def test_sequences_alloc(self):
        resp = self.client.post('/admin/sequences/alloc', data={'nsid': 'foo.bar'},
                                headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual('1', resp.get_data(as_text=True))

        resp = self.client.post('/admin/sequences/alloc', data={'nsid': 'foo.bar'},
                                headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual('2', resp.get_data(as_text=True))

    def test_sequences_alloc_bad_auth(self):
        resp = self.client.post('/admin/sequences/alloc', data={'nsid': 'foo.bar'})
        self.assertEqual(401, resp.status_code)

    def test_sequences_last(self):
        resp = self.client.get('/admin/sequences/last?nsid=foo.bar',
                               headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual('None', resp.get_data(as_text=True))

        got = arroba.server.storage.sequences.allocate('foo.bar')
        resp = self.client.get('/admin/sequences/last?nsid=foo.bar',
                               headers={'Authorization': config.SECRET_KEY})
        self.assertEqual(200, resp.status_code)
        self.assertEqual(str(got), resp.get_data(as_text=True))

    def test_sequences_last_bad_auth(self):
        resp = self.client.get('/admin/sequences/last', data={'nsid': 'foo.bar'})
        self.assertEqual(401, resp.status_code)

    def test_home(self):
        resp = self.client.get('/admin/')
        self.assertEqual(200, resp.status_code)
        self.assertIn('<form', resp.get_data(as_text=True))

    def test_users_by_id(self):
        resp = self.client.get('/admin/user?query=fake:user')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('fake:user', body)
        self.assertIn('Created', body)
        self.assertIn('/admin/user?query=fake%3Auser', body)

    def test_users_by_handle(self):
        resp = self.client.get('/admin/user?query=fake:handle:user')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('fake:user', body)

    def test_users_by_handle_as_domain(self):
        resp = self.client.get('/admin/user?query=fake-handle-user')
        self.assertEqual(200, resp.status_code)
        self.assertIn('fake:user', resp.get_data(as_text=True))

    def test_users_by_copy_id(self):
        self.user.copies = [Target(protocol='other', uri='other:foo')]
        self.user.put()

        resp = self.client.get('/admin/user?query=other:foo')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('fake:user', body)

    def test_users_webfinger_with_leading_at(self):
        self.make_user('http://b.c/a', cls=ActivityPub, webfinger_addr='@a@b.c')
        resp = self.client.get('/admin/user?query=@A@b.C')
        self.assertEqual(200, resp.status_code)
        self.assertIn('http://b.c/a', resp.get_data(as_text=True))

    def test_users_webfinger_without_leading_at(self):
        self.make_user('http://b.c/a', cls=ActivityPub, webfinger_addr='@a@b.c')
        resp = self.client.get('/admin/user?query=a@b.c')
        self.assertEqual(200, resp.status_code)
        self.assertIn('http://b.c/a', resp.get_data(as_text=True))

    def test_users_activitypub_url(self):
        self.make_user('http://b.c/a', cls=ActivityPub, webfinger_addr='@a@b.c')
        resp = self.client.get('/admin/user?query=https://b.c/@a')
        self.assertEqual(200, resp.status_code)
        self.assertIn('http://b.c/a', resp.get_data(as_text=True))

    def test_users_activitypub_url_id_not_handle(self):
        # Misskey actor ids are /users/[opaque id], not /users/[username]
        self.make_user('https://b.c/users/9qvg', cls=ActivityPub,
                       webfinger_addr='@alice@b.c')
        resp = self.client.get('/admin/user?query=https://b.c/users/9qvg')
        self.assertEqual(200, resp.status_code)
        self.assertNotIn('No users found', resp.get_data(as_text=True))

    def test_users_not_found(self):
        resp = self.client.get('/admin/user?query=fake:nope')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertNotIn('fake:user', body)
        self.assertIn('No users found', body)

    def test_users_empty_query(self):
        for query in '', '%20':
            with self.subTest(query=query):
                resp = self.client.get(f'/admin/user?query={query}')
                self.assertEqual(400, resp.status_code)

    def test_users_multiple(self):
        # OtherFake('fake:handle:user').handle = 'fake:handle:user'
        # (replace('other:', ...) is noop) so both Fake('fake:user') and
        # OtherFake('fake:handle:user') match this handle
        self.make_user('fake:handle:user', cls=OtherFake, obj_key=self.user.obj_key)

        resp = self.client.get('/admin/user?query=fake:handle:user')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('fake:user', body)
        self.assertIn('fake:handle:user', body)
        # TOC with fragment links
        self.assertIn('href="#', body)

    def test_users_strip_brid_gy(self):
        resp = self.client.get('/admin/user?query=fake-handle-user.fa.brid.gy')
        self.assertEqual(200, resp.status_code)
        self.assertIn('fake:user', resp.get_data(as_text=True))

    def test_users_ap_brid_gy(self):
        # .ap.brid.gy suffix triggers translate_user_id (ATProto → AP)
        # for Fake protocol, translate_user_id(id=..., from_=ATProto, to=ActivityPub)
        # goes through the _, 'activitypub' case: subdomain_wrap(ATProto, '/ap/ID')
        # which gives https://atproto.brid.gy/ap/ID. That ID won't match anything,
        # so users list is empty — just verify the endpoint doesn't crash.
        resp = self.client.get('/admin/user?query=alice.ap.brid.gy')
        self.assertEqual(200, resp.status_code)

    def test_users_extra_fields(self):
        user = self.make_user('user.com', cls=Web, obj_mf2={
            'rel-urls': {
                'http://feed/foo': {
                    'rels': ['alternate'],
                    'type': 'application/rss+xml',
                },
                'http://wm/here': {
                    'rels': ['webmention'],
                },
            },
        }, sent_dms=[DM(type='private', protocol='fake'),
                     DM(type='moved', protocol='other')])
        resp = self.client.get('/admin/user?query=user.com')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('http://feed/foo', body)
        self.assertIn('http://wm/here', body)
        self.assertIn('moved', body)
        self.assertIn('private', body)

    def test_user(self):
        key = self.user.key.urlsafe().decode()
        resp = self.client.get(f'/admin/user/{key}')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/admin/user?query=fake%3Auser', resp.headers['Location'])

    def test_user_not_found(self):
        bad_key = Key('Fake', 'fake:nonexistent').urlsafe().decode()
        resp = self.client.get(f'/admin/user/{bad_key}')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/admin/', resp.headers['Location'])

    def test_user_id_not_key(self):
        for id in 'gregorlove.com', 'user.com', 'fake:user':
            with self.subTest(id=id):
                resp = self.client.get(f'/admin/user/{id}')
                self.assertEqual(302, resp.status_code)
                self.assertEqual(f'/admin/user?query={quote(id)}',
                                 resp.headers['Location'])

    def test_home_blocklists(self):
        Object(id='internal:content-blocklist', raw=['bad word', 'another']).put()
        resp = self.client.get('/admin/')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('content-blocklist', body)
        self.assertIn('bad word', body)
        self.assertIn('another', body)

    def test_save_blocklist(self):
        resp = self.client.post('/admin/blocklist', data={
            'id': 'internal:content-blocklist',
            'values': 'foo\nbar\n\nbaz\n',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual(['foo', 'bar', 'baz'],
                         Object.get_by_id('internal:content-blocklist').raw)
        self.assertEqual(['foo', 'bar', 'baz'], filters.CONTENT_BLOCKLIST.obj.raw)

    @patch.object(util.session, 'get')
    def test_object_lookup(self, mock_get):
        mock_get.return_value = self.as2_resp({'id': 'http://in.st/second'})

        resp = self.client.post('/admin/object', data={'id': 'http://in.st/first'})
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/admin/object/http://in.st/second', resp.headers['Location'])

    def test_object(self):
        obj = self.store_object(id='fake:obj', source_protocol='fake',
                                our_as1={'objectType': 'note', 'content': 'hi'})
        resp = self.client.get('/admin/object/fake:obj')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('fake:obj', body)
        self.assertIn('note', body)
        self.assert_multiline_in("""\
<div class="post-embed">
<article class="h-entry">
""", body, ignore_blanks=True)
        self.assert_multiline_in("""\
<div class="e-content p-name">
hi
</div>
""", body, ignore_blanks=True)

    def test_object_bridged_ids(self):
        self.user.enabled_protocols = ['activitypub', 'atproto', 'nostr']
        self.user.put()
        self.store_object(id='fake:obj', source_protocol='fake',
                          users=[self.user.key],
                          copies=[Target(protocol='atproto',
                                         uri='at://did:plc:alice/app.bsky.feed.post/123')],
                          our_as1={'objectType': 'note', 'content': 'hi'})

        resp = self.client.get('/admin/object/fake:obj')
        self.assertEqual(200, resp.status_code)
        self.assertEqual([
            'fake:obj',
            'at://did:plc:alice/app.bsky.feed.post/123',
            'https://fa.brid.gy/convert/ap/fake:obj',
        ], re.findall(r'<code class="id">(.+?)</code>', resp.get_data(as_text=True)))

    def test_object_bridged_ids_not_enabled(self):
        self.store_object(id='fake:obj', source_protocol='fake',
                          users=[self.user.key],
                          copies=[
                              Target(protocol='atproto',
                                     uri='at://did:plc:alice/app.bsky.feed.post/123'),
                              Target(protocol='farcaster', uri='farcaster://123/0xabc'),
                          ],
                          our_as1={'objectType': 'note', 'content': 'hi'})

        resp = self.client.get('/admin/object/fake:obj')
        self.assertEqual(200, resp.status_code)
        self.assertEqual([
            'fake:obj',
            'at://did:plc:alice/app.bsky.feed.post/123',
            'farcaster://123/0xabc',
        ], re.findall(r'<code class="id">(.+?)</code>', resp.get_data(as_text=True)))

    def test_object_bridged_ids_object_is_copy(self):
        self.store_object(id='https://inst/post', source_protocol='activitypub',
                          copies=[Target(protocol='atproto',
                                         uri='at://did:plc:alice/app.bsky.feed.post/123')],
                          our_as1={'objectType': 'note', 'content': 'hi'})
        self.store_object(id='at://did:plc:alice/app.bsky.feed.post/123',
                          source_protocol='atproto', users=[self.user.key],
                          our_as1={'objectType': 'note', 'content': 'hi'})

        resp = self.client.get(
            '/admin/object/at://did:plc:alice/app.bsky.feed.post/123')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(
            ['at://did:plc:alice/app.bsky.feed.post/123'],
            re.findall(r'<code class="id">(.+?)</code>', resp.get_data(as_text=True)))

    def test_object_farcaster(self):
        msgs = [
            user_data_message(456, 'USER_DATA_TYPE_DISPLAY', 'Alice'),
            user_data_message(456, 'USER_DATA_TYPE_BIO', 'Hello world'),
        ]

        obj = self.store_object(id='fake:obj', source_protocol='fake',
                                farcaster=[msg.SerializeToString() for msg in msgs])
        resp = self.client.get('/admin/object/fake:obj')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('farcaster', body)
        self.assertIn('Hello world', body)
        self.assertIn('Alice', body)

    def test_object_collapsed_scheme(self):
        """The GCP load balancer collapses // down to / in URL paths."""
        self.store_object(id='at://did:plc:user/app.bsky.feed.post/123',
                          source_protocol='atproto',
                          our_as1={'objectType': 'note', 'content': 'hi'})
        resp = self.client.get('/admin/object/at:/did:plc:user/app.bsky.feed.post/123')
        self.assertEqual(200, resp.status_code)
        self.assertIn('at://did:plc:user/app.bsky.feed.post/123',
                      resp.get_data(as_text=True))

    def test_object_not_found(self):
        resp = self.client.get('/admin/object/nonexistent')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/admin/', resp.headers['Location'])

    def test_object_crud_verb_redirect(self):
        inner = self.store_object(id='fake:inner')
        activity = self.store_object(id='fake:activity', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': {'id': 'fake:inner'},
        })
        resp = self.client.get('/admin/object/fake:activity')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/admin/object/fake:inner', resp.headers['Location'])

    def test_enable(self):
        key = self.user.key.urlsafe().decode()
        resp = self.client.post('/admin/enable', data={
            'key': key,
            'protocol': 'activitypub',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/admin/user/{key}', resp.headers['Location'])
        self.assertEqual(['activitypub'], self.user.key.get().enabled_protocols)

    def test_disable(self):
        self.user.enabled_protocols = ['other']
        self.user.put()

        Follower.get_or_create(
            from_=self.make_user('other:bob', cls=OtherFake),
            to=self.user)

        key = self.user.key.urlsafe().decode()
        resp = self.client.post('/admin/disable', data={
            'key': key,
            'protocol': 'other',
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/admin/user/{key}', resp.headers['Location'])
        self.assertEqual([], self.user.key.get().enabled_protocols)
        self.assertEqual([('other:bob:target', {
            'id': 'fake:profile:user#bridgy-fed-delete-user-other-2022-01-02T03:04:05+00:00',
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'fake:user',
            'object': 'fake:user',
        })], OtherFake.sent)

    @patch.object(tasks_client, 'create_task', return_value=Task(name='my task'))
    def test_receive(self, mock_create_task):
        common.RUN_TASKS_INLINE = False
        obj_key = Object(id='fake:obj').key.urlsafe()
        resp = self.client.post('/admin/receive', data={
            'obj_key': obj_key,
            'user_key': self.user.key.urlsafe().decode(),
        })
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/admin/object/fake:obj', resp.headers['Location'])
        self.assert_task(mock_create_task, 'receive', obj_id='fake:obj',
                         authed_as='fake:user', force='true')
