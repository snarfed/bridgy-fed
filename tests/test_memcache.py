"""Unit tests for memcache.py."""
from datetime import timedelta
from unittest.mock import patch

from arroba.datastore_storage import AtpBlock, AtpRepo
from google.cloud.ndb import Key

from activitypub import ActivityPub
from atproto import ATProto
import config
import memcache
from memcache import (
    evict_memoize,
    Lease,
    memoize,
    memoize_key,
    NONE,
    pickle_memcache,
    task_eta,
)
from models import Follower, get_original_user_key, Object, Target
from webutil import util
from webutil.testutil import NOW, requests_response
from .testutil import Fake, OtherFake, TestCase
from web import Web


class MemcacheTest(TestCase):
    def test_memoize_int(self):
        calls = []

        @memoize()
        def foo(x, y, z=None):
            calls.append((x, y, z))
            return len(calls)

        self.assertEqual(1, foo(1, 'a', z=1))
        self.assertEqual([(1, 'a', 1)], calls)
        self.assertEqual(1, foo(1, 'a', z=1))
        self.assertEqual([(1, 'a', 1)], calls)

        self.assertEqual(2, foo(2, 'b', z=2))
        self.assertEqual([(1, 'a', 1), (2, 'b', 2)], calls)
        self.assertEqual(1, foo(1, 'a', z=1))
        self.assertEqual(2, foo(2, 'b', z=2))
        self.assertEqual([(1, 'a', 1), (2, 'b', 2)], calls)

    def test_memoize_str(self):
        calls = []

        @memoize()
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('1', foo(1))
        self.assertEqual([1], calls)
        self.assertEqual('1', foo(1))
        self.assertEqual([1], calls)

    def test_memoize_Key(self):
        calls = []

        @memoize()
        def foo(x):
            calls.append(x)
            return Key(Object, x)

        a = Key(Object, 'a')
        self.assertEqual(a, foo('a'))
        self.assertEqual(['a'], calls)
        self.assertEqual(a, foo('a'))
        self.assertEqual(['a'], calls)

        b = Key(Object, 'b')
        self.assertEqual(b, foo('b'))
        self.assertEqual(['a', 'b'], calls)
        self.assertEqual(a, foo('a'))
        self.assertEqual(['a', 'b'], calls)
        self.assertEqual(b, foo('b'))
        self.assertEqual(['a', 'b'], calls)

    def test_memoize_None(self):
        calls = []

        @memoize()
        def foo(x):
            calls.append(x)
            return None

        self.assertIsNone(foo('a'))
        self.assertEqual(['a'], calls)
        self.assertIsNone(foo('a'))
        self.assertEqual(['a'], calls)

    def test_memoize_cache_none_false(self):
        calls = []

        @memoize(cache_none=False)
        def foo(x):
            calls.append(x)
            return None if len(calls) == 1 else x

        self.assertIsNone(foo('a'))
        self.assertEqual(['a'], calls)
        self.assertEqual('a', foo('a'))
        self.assertEqual(['a', 'a'], calls)
        self.assertEqual('a', foo('a'))
        self.assertEqual(['a', 'a'], calls)

    def test_memoize_cache_none_false_ignores_existing(self):
        def foo(x):
            return x

        pickle_memcache.set(memoize_key(foo, 'a'), NONE)
        self.assertIsNone(memoize()(foo)('a'))
        self.assertEqual('a', memoize(cache_none=False)(foo)('a'))
        self.assertEqual('a', pickle_memcache.get(memoize_key(foo, 'a')))

    def test_memoize_key_normalizes_to_signature(self):
        def foo(x, y=2, z=3):
            return x

        expected = memoize_key(foo, 1)
        for args, kwargs in (((1, 2), {}),
                             ((1,), {'y': 2}),
                             ((1,), {'y': 2, 'z': 3}),
                             ((1, 2, 3), {})):
            with self.subTest(args=args, kwargs=kwargs):
                self.assertEqual(expected, memoize_key(foo, *args, **kwargs))

        self.assertNotEqual(expected, memoize_key(foo, 1, y=9))

    def test_memoize_default_kwarg_hits_cache(self):
        calls = []

        @memoize()
        def foo(x, y=2):
            calls.append((x, y))
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([(5, 2)], calls)

        # passing y's default explicitly should still hit the cache
        self.assertEqual('5', foo(5, y=2))
        self.assertEqual([(5, 2)], calls)

        self.assertEqual('5', foo(5, 2))
        self.assertEqual([(5, 2)], calls)

    def test_memoize_key_fn(self):
        calls = []

        @memoize(key=lambda x: x + 1)
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

        self.assertIsNone(pickle_memcache.get(
            b'MemcacheTest.test_memoize_key_fn.<locals>.foo-2-(5,)-{}'))
        self.assertEqual('5', pickle_memcache.get(
            'MemcacheTest.test_memoize_key_fn.<locals>.foo-2-(6,)-{}'))

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

    def test_memoize_key_fn_returns_None(self):
        calls = []

        @memoize(key=lambda x: None)
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

        self.assertEqual('5', foo(5))
        self.assertEqual([5, 5], calls)

    def test_memoize_write_false(self):
        calls = []

        @memoize(write=False)
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)
        self.assertIsNone(pickle_memcache.get(
            b'MemcacheTest.test_memoize_key_fn.<locals>.foo-2-(5,)-{}'))

        self.assertEqual('5', foo(5))
        self.assertEqual([5, 5], calls)
        self.assertIsNone(pickle_memcache.get(
            b'MemcacheTest.test_memoize_key_fn.<locals>.foo-2-(5,)-{}'))

    def test_memoize_write_callable(self):
        calls = []

        @memoize(write=lambda x: x == 5)
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

        self.assertEqual('6', foo(6))
        self.assertEqual([5, 6], calls)

        self.assertEqual('6', foo(6))
        self.assertEqual([5, 6, 6], calls)

    @patch('memcache.pickle_memcache', new=None)
    def test_memoize_no_memcache(self):
        calls = []

        @memoize()
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

        self.assertEqual('5', foo(5))
        self.assertEqual([5, 5], calls)

    def test_memoize_version_callable(self):
        calls = []

        @memoize(version='x')
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)
        self.assertEqual('5', pickle_memcache.get(
            b'MemcacheTest.test_memoize_version_callable.<locals>.foo-x-(5,)-{}'))

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

    def test_evict_memoize(self):
        calls = []

        @memoize(version='x')
        def foo(x, y=2):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual('6', foo(6))
        self.assertEqual([5, 6], calls)

        evict_memoize(foo, 5, y=2)
        self.assertEqual('5', foo(5))
        self.assertEqual('6', foo(6))
        self.assertEqual([5, 6, 5], calls)

    def test_evict_memoize_key_fn(self):
        calls = []

        @memoize(key=lambda x: x + 1)
        def foo(x):
            calls.append(x)
            return str(x)

        self.assertEqual('5', foo(5))
        self.assertEqual([5], calls)

        evict_memoize(foo, _key_val=6)
        self.assertEqual('5', foo(5))
        self.assertEqual([5, 5], calls)

    def test_evict_memoize_key_val_mismatch(self):
        @memoize(key=lambda x: x + 1)
        def with_key_fn(x):
            pass

        @memoize()
        def without_key_fn(x):
            pass

        def not_memoized(x):
            pass

        with self.assertRaises(AssertionError):
            evict_memoize(with_key_fn, 5)

        with self.assertRaises(AssertionError):
            evict_memoize(with_key_fn, 5, _key_val=6)

        with self.assertRaises(AssertionError):
            evict_memoize(without_key_fn, _key_val=6)

        with self.assertRaises(AssertionError):
            evict_memoize(not_memoized, 5)

    def test_key(self):
        for input, expected in (
                ('foo', b'foo'),
                ('foo bar123', b'foo_bar123'),
                ('☃.net', b'\xe2\x98\x83.net'),
                ('x' * 250, b'x' * 250),
        ):
            with self.subTest(input=input):
                self.assertEqual(expected, memcache.key(input))

    def test_key_too_long(self):
        prefix = 'x' * 250
        foo = memcache.key(prefix + 'foo')
        self.assertEqual(250, len(foo))
        self.assertTrue(foo.startswith(b'x' * 185 + b'-'), foo)
        self.assertEqual(foo, memcache.key(prefix + 'foo'))
        self.assertNotEqual(foo, memcache.key(prefix + 'bar'))

        # 3 bytes per character
        self.assertEqual(250, len(memcache.key('☃' * 100)))

    def test_evict(self):
        key = Fake(id='fake:foo').put()
        key.get()
        self.assertIsNotNone(key.get(use_cache=False, use_datastore=False,
                                     use_global_cache=True))

        memcache.evict(key)
        self.assertIsNone(key.get(use_cache=False, use_datastore=False,
                                  use_global_cache=True))

    def test_evict_model_without_copies(self):
        key = AtpRepo(id='did:plc:foo', head='x', encrypted_signing_key=b'y').put()
        key.get()
        self.assertIsNotNone(key.get(use_cache=False, use_datastore=False,
                                     use_global_cache=True))

        memcache.evict(key)
        self.assertIsNone(key.get(use_cache=False, use_datastore=False,
                                  use_global_cache=True))

    def test_evict_nonexistent_entity(self):
        memcache.evict(Key(Fake, 'fake:nope'))

    def test_evict_user_clears_copies_from_memoize(self):
        user = Fake(id='fake:foo', copies=[Target(protocol='other', uri='other:a'),
                                           Target(protocol='other', uri='other:b')])
        user.put()

        # populate the get_original_user_key memoize cache
        self.assertEqual(user.key, get_original_user_key('other:a'))
        self.assertEqual(user.key, get_original_user_key('other:b'))

        memcache.evict(user.key)
        user.key.delete()

        self.assertIsNone(get_original_user_key('other:a'))
        self.assertIsNone(get_original_user_key('other:b'))

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_remote_evict(self, mock_post):
        key = Fake(id='fake:foo').key
        memcache.remote_evict(entity_key=key)
        mock_post.assert_has_calls([self.req(
            'https://fed.brid.gy/admin/memcache/evict',
            headers={'Authorization': config.SECRET_KEY},
            data={'key': key.urlsafe()},
        )])

    @patch.object(util.session, 'post', return_value=requests_response())
    def test_remote_evict_raw(self, mock_post):
        memcache.remote_evict(raw='foo')
        mock_post.assert_has_calls([self.req(
            'https://fed.brid.gy/admin/memcache/evict',
            headers={'Authorization': config.SECRET_KEY},
            data={'raw': 'foo'},
        )])

    def test_evict_raw(self):
        memcache.memcache.add('foo', 'bar')
        self.assertEqual(b'bar', memcache.memcache.get('foo'))
        memcache.evict_raw('foo')
        self.assertIsNone(memcache.memcache.get('foo'))

    def test_task_eta(self):
        self.assertEqual(NOW, task_eta('receive', 'alice'))
        self.assertEqual(NOW.timestamp(),
                         memcache.memcache.get('task-delay-receive-alice'))

        delay = memcache.PER_USER_TASK_RATES['receive'][None]
        delayed = NOW + delay
        self.assertEqual(delayed, task_eta('receive', 'alice'))
        self.assertEqual(delayed.timestamp(),
                         memcache.memcache.get('task-delay-receive-alice'))

        delayed_2x = delayed + delay
        self.assertEqual(delayed_2x, task_eta('receive', 'alice'))
        self.assertEqual(delayed_2x.timestamp(),
                         memcache.memcache.get('task-delay-receive-alice'))

    def test_task_eta_queue_not_rate_limited(self):
        self.assertIsNone(task_eta('send', 'alice'))
        self.assertIsNone(task_eta('send', 'alice', protocol='web'))
        self.assertIsNone(memcache.memcache.get('task-delay-send-alice'))

    def test_task_eta_memcache_in_past(self):
        memcache.memcache.set('task-delay-receive-alice', int(NOW.timestamp() - 100))

        self.assertEqual(NOW, task_eta('receive', 'alice'))
        self.assertEqual(NOW.timestamp(),
                         memcache.memcache.get('task-delay-receive-alice'))

    def test_task_eta_multiple_users(self):
        delay = memcache.PER_USER_TASK_RATES['receive'][None]

        self.assertEqual(NOW, task_eta('receive', 'alice'))
        self.assertEqual(NOW, task_eta('receive', 'bob'))
        self.assertEqual(NOW + delay, task_eta('receive', 'bob'))
        self.assertEqual(NOW + delay + delay, task_eta('receive', 'bob'))
        self.assertEqual(NOW + delay, task_eta('receive', 'alice'))

    def test_task_eta_protocol_specific(self):
        """Test protocol-specific rate limiting for send queue."""
        atproto_delay = memcache.PER_USER_TASK_RATES['send']['atproto']

        # first call returns NOW
        self.assertEqual(NOW, task_eta('send', 'alice', protocol='atproto'))
        self.assertEqual(NOW.timestamp(),
                         memcache.memcache.get('task-delay-send-alice'))

        # subsequent calls use atproto-specific delay
        delayed = NOW + atproto_delay
        self.assertEqual(delayed,
                         task_eta('send', 'alice', protocol='atproto'))
        self.assertEqual(delayed.timestamp(),
                         memcache.memcache.get('task-delay-send-alice'))

        # different protocol without specific delay returns None
        self.assertIsNone(task_eta('send', 'alice', protocol='web'))

    def test_task_eta_exponential(self):
        delay = memcache.PER_USER_TASK_RATES['receive'][None]

        self.assertEqual(NOW, task_eta('receive', 'alice', protocol='other'))
        self.assertEqual(NOW.timestamp(),
                         memcache.memcache.get('task-delay-receive-alice'))

        self.assertEqual(NOW + delay,
                         task_eta('receive', 'alice', protocol='other'))
        self.assertEqual(NOW + delay * 2,
                         task_eta('receive', 'alice', protocol='other'))
        self.assertEqual(NOW + delay * 4,
                         task_eta('receive', 'alice', protocol='other'))

    def test_cache_policy(self):
        for obj in (
            AtpBlock(id='xyz'),
            Object(id='did:plc:foo'),
            Object(id='https://mastodon.social/users/alice'),
            Object(id='at://did:plc:user/app.bsky.actor.profile/self'),
        ):
            with self.subTest(id=obj.key.id()):
                self.assertTrue(memcache.cache_policy(obj.key))

        for obj in (
            ATProto(id='alice'),
            ActivityPub(id='alice'),
            Web(id='alice'),
            Follower(id='abc'),
        ):
            with self.subTest(id=obj.key.id()):
                self.assertFalse(memcache.cache_policy(obj.key))

    def test_global_cache_timeout_policy(self):
        for obj in (
            ATProto(id='alice'),
            ActivityPub(id='alice'),
            Web(id='alice'),
            Object(id='https://mastodon.social/users/alice'),
            Object(id='https://mastodon.social/users/alice#main-key'),
            Object(id='did:plc:foo'),
            Object(id='did:web:foo.com'),
            Object(id='at://did:plc:user/app.bsky.actor.profile/self'),
        ):
            with self.subTest(id=obj.key.id()):
                self.assertEqual(7200, memcache.global_cache_timeout_policy(obj.key._key))

        for obj in (
            Follower(id='abc'),
            Object(id='abc'),
            Object(id='https://mastodon.social/users/alice/statuses/123'),
            Object(id='at://did:plc:user/app.bsky.feed.post/abc'),
            Object(id='https://web.site/post'),
            AtpBlock(id='abc123'),
        ):
            with self.subTest(id=obj.key.id()):
                self.assertEqual(7200, memcache.global_cache_timeout_policy(obj.key._key))


@patch('time.sleep')
class LeaseTest(TestCase):
    def test_acquire_and_release(self, _):
        lease = Lease(memcache.memcache, 'kee')
        lease.acquire()
        self.assertAlmostEqual(NOW + timedelta(minutes=5), lease.expires_at,
                               delta=timedelta(seconds=1))
        self.assertEqual(b'locked', memcache.memcache.get('kee'))

        lease.release()
        self.assertIsNone(memcache.memcache.get('kee'))

    def test_context_manager(self, _):
        with Lease(memcache.memcache, 'kee') as lease:
            self.assertAlmostEqual(NOW + timedelta(minutes=5), lease.expires_at,
                                   delta=timedelta(seconds=1))
            self.assertEqual(b'locked', memcache.memcache.get('kee'))

        self.assertIsNone(memcache.memcache.get('kee'))

    def test_acquire_retry_succeeds(self, _):
        # another worker holds the lease
        memcache.memcache.add('kee', 'locked')

        # simulate expiration by deleting after first attempt
        original_add = memcache.memcache.add
        attempts = [0]
        def mock_add(key, value, **kwargs):
            attempts[0] += 1
            if attempts[0] > 1:  # second attempt
                memcache.memcache.delete('kee')
            return original_add(key, value, **kwargs)

        with patch.object(memcache.memcache, 'add', side_effect=mock_add):
            lease = Lease(memcache.memcache, 'kee', retries=2,
                          initial_retry_delay=timedelta(seconds=0.1))
            lease.acquire()

        self.assertIsNotNone(NOW, lease.expires_at)
        self.assertEqual(b'locked', memcache.memcache.get('kee'))
        lease.release()

    def test_acquire_retry_fails(self, _):
        # another worker holds the lease with long expiration
        self.assertTrue(memcache.memcache.add('kee', 'locked', expire=999))

        lease = Lease(memcache.memcache, 'kee', retries=2)

        with self.assertRaises(RuntimeError) as ctx:
            lease.acquire()

        self.assertIn("couldn't acquire memcache lease kee after 3 attempts",
                      str(ctx.exception))
        self.assertIsNone(lease.expires_at)

    def test_release_without_acquire(self, _):
        lease = Lease(memcache.memcache, 'kee')
        with self.assertRaises(AssertionError):
            lease.release()

    def test_release_after_expiration(self, _):
        lease = Lease(memcache.memcache, 'kee', retries=1,
                      initial_retry_delay=timedelta(seconds=0.1))
        lease.acquire()

        # simulate expiration by setting expires_at far in the past
        lease.expires_at = NOW - timedelta(seconds=9999)

        # another worker could have acquired it
        memcache.memcache.set('kee', 'locked')

        lease.release()  # should not delete vals2's lease
        self.assertEqual(b'locked', memcache.memcache.get('kee'))
