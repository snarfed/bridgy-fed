"""Unit tests for flask_app.py."""
import hashlib

from lexrpc.base import XrpcError
from lexrpc.server import Redirect

import flask_app

from .testutil import TestCase


class FlaskAppTest(TestCase):
    def test_csp_report(self):
        resp = self.client.post('/csp-report', data='{}',
                                content_type='application/reports+json')
        self.assertEqual(204, resp.status_code)

    def test_static(self):
        static = flask_app.app_dir / 'static'
        for path, file in (
            ('/static/style.css', static / 'style.css'),
            ('/oauth_dropins_static/util.js', flask_app.od_path / 'static/util.js'),
            ('/fonts/glyphicons-halflings-regular.svg',
             flask_app.od_path / 'fonts/glyphicons-halflings-regular.svg'),
            ('/favicon.ico', static / 'favicon.ico'),
            ('/robots.txt', static / 'robots.txt'),
            ('/.well-known/security.txt', static / 'security.txt'),
        ):
            with self.subTest(path=path):
                resp = self.client.get(path)
                self.assertEqual(200, resp.status_code)
                body = file.read_bytes()
                self.assertEqual(body, resp.get_data())
                self.assertEqual((hashlib.sha256(body).hexdigest(), False),
                                 resp.get_etag())

        self.assertEqual(404, self.client.get('/static/nope').status_code)

    def test_get_repo_redirect(self):
        with self.assertRaises(Redirect) as err, \
             flask_app.app.test_request_context('/xrpc/getRepo?did=foo'):
            flask_app.get_repo({}, did='did:plc:123')

        self.assertEqual(302, err.exception.status)
        self.assertEqual('https://bridgy-hubble.microcosm.blue/xrpc/getRepo?did=foo',
                         err.exception.to)

    def test_get_repo_authorization(self):
        with self.assertRaises(XrpcError), \
             flask_app.app.test_request_context('/', headers={'Authorization': 'x'}):
            flask_app.get_repo({}, did='did:plc:123')
