"""Unit tests for common.py."""
from datetime import datetime, timedelta, timezone
from unittest import skip
from unittest.mock import Mock, patch

import flask
from google.api_core.exceptions import InvalidArgument
from granary import as2
import jwt
import multiformats.varint
from pymemcache.exceptions import MemcacheUnexpectedCloseError
from webutil.appengine_config import error_reporting_client
from webutil import models
from webutil.testutil import NOW
import typing_validation
import werkzeug.exceptions

# import first so that Fake is defined before URL routes are registered
from .testutil import ExplicitFake, Fake, OtherFake, TestCase

import common
import domains
from flask_app import app
from memcache import PER_USER_TASK_RATES
from models import Target
from web import Web


class CommonTest(TestCase):

    def test_pretty_link(self):
        for expected, url, text in (
                ('href="http://foo">bar</a>', 'http://foo', 'bar'),
                ('href="http://x.y/@z">@z@x.y</a>', 'http://x.y/@z', None),
                ('href="http://x.y/@z">foo</a>', 'http://x.y/@z', 'foo'),
                ('href="http://x.y/users/z">@z@x.y</a>', 'http://x.y/users/z', None),
                ('href="http://x.y/users/z">foo</a>', 'http://x.y/users/z', 'foo'),
                ('href="http://x.y/@z/123">x.y/@z/123</a>', 'http://x.y/@z/123', None),
        ):
            self.assertIn(expected, common.pretty_link(url, text=text))

        self.assertEqual('<a href="http://foo">foo</a>',
                         common.pretty_link('http://foo'))

        # current user's homepage gets converted to BF user page
        self.assert_multiline_equals("""\
<span class="logo" title="Web">🌐</span> <a class="h-card u-author mention" rel="me" href="https://user.com/" title="user.com"><span style="unicode-bidi: isolate">user.com</span></a>""", common.pretty_link('https://user.com/', user=Web(id='user.com')),
        ignore_blanks=True)

    @patch('common.DEBUG', new=False)
    @patch('common.error_reporting_client')
    def test_report_error_no_request_context(self, mock_client):
        mock_client.report = Mock(name='report_error')

        self.request_context.pop()
        assert not flask.has_request_context()

        try:
            common.report_error('foo', bar='baz')
        finally:
            self.request_context.push()

        mock_client.report.assert_called_with('foo', user=None, http_context=None,
                                              bar='baz')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_create_task_no_request_context(self, mock_create_task):
        common.RUN_TASKS_INLINE = False
        self.request_context.pop()
        common.create_task('foo')
        mock_create_task.assert_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_create_task_propagates_trace_headers(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        with app.test_request_context('/', headers={
                'traceparent': 'a1b2',
                'X-Cloud-Trace-Context': 'c3d4',
        }):
            common.create_task('receive')

        headers = mock_create_task.call_args[1]['task']['app_engine_http_request']['headers']
        self.assertEqual('a1b2', headers['traceparent'])
        self.assertEqual('c3d4', headers['X-Cloud-Trace-Context'])

    @patch('webutil.appengine_config.tasks_client.create_task',
           side_effect=InvalidArgument('Task size too large'))
    def test_create_task_payload_too_large(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        with self.assertRaises(werkzeug.exceptions.HTTPException) as e:
            common.create_task('receive')

        self.assertEqual(299, e.exception.code)

    @patch('memcache.memcache.incr', side_effect=ConnectionRefusedError('nope'))
    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_create_task_memcache_down(self, mock_create_task, _):
        common.RUN_TASKS_INLINE = False

        common.create_task('receive', authed_as='alice', received_at='foo')

        task = mock_create_task.call_args[1]['task']
        self.assertNotIn('schedule_time', task)
        self.assertIn(b'received_at=foo', task['app_engine_http_request']['body'])

    @patch('memcache.memcache.get', side_effect=MemcacheUnexpectedCloseError())
    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_create_task_memcache_down_with_delay(self, mock_create_task, _):
        common.RUN_TASKS_INLINE = False

        common.create_task('receive', authed_as='alice', protocol='other',
                           delay=timedelta(minutes=1))

        actual = mock_create_task.call_args[1]['task']['schedule_time']
        self.assertEqual(int((NOW + timedelta(minutes=1)).timestamp()), actual.seconds)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_create_task_rate_limited(self, mock_create_task):
        common.RUN_TASKS_INLINE = False

        def assert_eta(expected):
            actual = mock_create_task.call_args[1]['task']['schedule_time']
            self.assertEqual(int(expected.timestamp()), actual.seconds)

        now = NOW
        delay = PER_USER_TASK_RATES['receive'][None]
        common.create_task('receive', authed_as='alice', received_at='foo')

        task = mock_create_task.call_args[1]['task']
        self.assertNotIn('schedule_time', task)
        self.assertIn(b'received_at=foo', task['app_engine_http_request']['body'])

        common.create_task('receive', authed_as='alice', received_at='foo')
        assert_eta(now + delay)
        self.assertNotIn(
            b'received_at=foo',
            mock_create_task.call_args[1]['task']['app_engine_http_request']['body'])

        common.create_task('receive', authed_as='alice')
        assert_eta(now + delay + delay)

        common.create_task('receive', authed_as='bob')
        self.assertNotIn('schedule_time', mock_create_task.call_args[1]['task'])

        common.create_task('receive', authed_as='bob')
        assert_eta(now + delay)

        # no authed_as, skips rate limiting
        common.create_task('receive')
        self.assertNotIn('schedule_time', mock_create_task.call_args[1]['task'])

    def test_log_request_redacts_migrate_to(self):
        with app.test_request_context('/', method='POST', data={
            'id': 'fake:dm',
            'content': ' Migrate-To new.pds.com alice@pds.com aly.ce Hunter2',
        }), self.assertLogs() as logs:
            common.log_request()

        output = '\n'.join(logs.output)
        self.assertIn('fake:dm', output)
        self.assertNotIn('Hunter2', output)

    def test_log_request_redacts_migrate_to_after_mention(self):
        with app.test_request_context('/', method='POST', data={
            'id': 'fake:dm',
            'content': '<p><a href="https://bsky.brid.gy/">@bsky.brid.gy</a> migrate-to new.pds.com alice@pds.com aly.ce Hunter2</p>',
            'object': '{"content": "@bsky.brid.gy MIGRATE-TO new.pds.com alice@pds.com aly.ce Hunter3"}',
        }), self.assertLogs() as logs:
            common.log_request()

        output = '\n'.join(logs.output)
        self.assertIn('fake:dm', output)
        self.assertNotIn('Hunter2', output)
        self.assertNotIn('Hunter3', output)

    def test_bot_user_ids(self):
        self.make_user('fa.brid.gy', cls=Web, ap_subdomain='fa',
                       copies=[Target(protocol='efake', uri='efake:fa-bot'),
                               Target(protocol='other', uri='other:fa-bot')])
        self.make_user('other.brid.gy', cls=Web, ap_subdomain='other')

        self.assert_equals(list(domains.PROTOCOL_DOMAINS) + [
            'efake:fa-bot',
            'other:fa-bot',
            'https://fa.brid.gy/fa.brid.gy',
            'https://other.brid.gy/other.brid.gy',
        ], common.bot_user_ids())

    def test_make_jwt(self):
        user = Fake(id='fake:user')
        token = common.make_jwt(user=user, scope='foo',
                                expiration=timedelta(minutes=1))

        decoded = jwt.decode(token, key=models.ENCRYPTED_PROPERTY_KEYS_BYTES[0],
                             algorithms=['HS256'], options={'verify_exp': False})
        self.assertEqual({
            'sub': 'fake:user',
            'scope': 'foo',
            'exp': NOW.timestamp() + 60,
        }, decoded)

    @patch('webutil.util.now', return_value=datetime.now())
    def test_verify_jwt_success(self, _):
        user = Fake(id='fake:user')
        token = common.make_jwt(user=user, scope='foo')
        common.verify_jwt(token, user_id='fake:user', scope='foo')

    @patch('webutil.util.now', return_value=datetime.now())
    def test_verify_jwt_wrong_user(self, _):
        token = common.make_jwt(user=Fake(id='fake:alice'), scope='foo')
        with self.assertRaises(ValueError):
            common.verify_jwt(token, user_id='fake:bob', scope='foo')

    @patch('webutil.util.now', return_value=datetime.now())
    def test_verify_jwt_wrong_scope(self, _):
        user = Fake(id='fake:user')
        token = common.make_jwt(user=user, scope='foo')

        with self.assertRaises(ValueError):
            common.verify_jwt(token, user_id='fake:user', scope='bar')

    @patch('webutil.util.now', return_value=datetime.now())
    def test_verify_jwt_expired(self, _):
        user = Fake(id='fake:user')
        token = common.make_jwt(user=user, scope='foo',
                                expiration=timedelta(seconds=-1))

        with self.assertRaises(jwt.ExpiredSignatureError):
            common.verify_jwt(token, user_id='fake:user', scope='foo')

    @patch('webutil.util.now', return_value=datetime.now())
    def test_verify_jwt_invalid_signature(self, _):
        user = Fake(id='fake:user')
        token = common.make_jwt(user=user, scope='foo')
        invalid_token = token[:-10] + 'x' * 9 + token[-1]

        with self.assertRaises(jwt.InvalidSignatureError):
            common.verify_jwt(invalid_token, user_id='fake:user', scope='foo')

    def test_typing_validation_disabled(self):
        self.assertTrue(typing_validation.validate(1, str))
        self.assertTrue(multiformats.varint.validate(1, str))
