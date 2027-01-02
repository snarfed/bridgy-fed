"""Unit tests for convert.py.
"""
import copy
from unittest.mock import patch

from granary import as2
from granary.tests.test_as1 import ACTOR, COMMENT, DELETE_OF_ID, UPDATE
# TODO: this causes a circular/partial import if this file is loaded first
from models import Object, Target
from webutil import util
from webutil.testutil import requests_response
from webutil.util import json_loads, parse_mf2

# import first so that Fake is defined before URL routes are registered
from . import testutil
from .testutil import ExplicitFake, Fake, OtherFake

from activitypub import ActivityPub, INTERACTION_POLICY
from atproto import ATProto
from common import CONTENT_TYPE_HTML
from web import Web

from . import test_activitypub
from .test_atproto import DID_DOC, METAFORMATS_HTML
from .test_web import ACTOR_HTML

COMMENT_AS2 = {
    'type': 'Note',
    'id': 'https://web.brid.gy/r/https://fake.com/123456',
    'url': 'https://web.brid.gy/r/https://fake.com/123456',
    'attributedTo': 'https://web.brid.gy/user.com',
    'name': 'A ☕ reply',
    'content': '<p>A ☕ reply</p>',
    'contentMap': {'en': '<p>A ☕ reply</p>'},
    'inReplyTo': 'https://web.brid.gy/r/https://fake.com/123',
    'published': '2012-12-05T00:58:26+00:00',
    'interactionPolicy': INTERACTION_POLICY,
    'replies': 'https://web.brid.gy/ap/replies/aHR0cHM6Ly9mYWtlLmNvbS8xMjM0NTY=',
}
HTML = """\
<!DOCTYPE html>
<html>
<head><meta charset="utf-8">
<meta http-equiv="refresh" content="0;url=https://fake.com/123456"></head>
<body class="">
<article class="h-entry">
  <data class="p-uid" value="tag:fake.com:123456"></data>
  <a class="u-url" href="https://fake.com/123456"><time class="dt-published" datetime="2012-12-05T00:58:26+00:00">2012-12-05T00:58:26+00:00</time></a>
  <div class="e-content p-name">
  A ☕ reply
  </div>
  <a class="u-in-reply-to" href="https://fake.com/123"></a>
</article>
</body>
</html>
"""
HTML_NO_ID = HTML.replace('<data class="p-uid" value="tag:fake.com:123456"></data>', '')
AUTHOR_HTML = """\
<!DOCTYPE html>
<html>
<head><meta charset="utf-8">
<meta http-equiv="refresh" content="0;url=https://fake.com/123456"></head>
<body class="">
<article class="h-entry">
  <data class="p-uid" value="tag:fake.com:123456"></data>
  <a class="u-url" href="https://fake.com/123456"><time class="dt-published" datetime="2012-12-05T00:58:26+00:00">2012-12-05T00:58:26+00:00</time></a>
  <span class="p-author h-card">
    <data class="p-uid" value="tag:fake.com:444"></data>
    <a class="p-name u-url" href="https://plus.google.com/bob">Bob</a>
    <img class="u-photo" src="https://bob/picture" alt="" />
  </span>
  <div class="e-content p-name">
  A ☕ reply
  </div>
  <a class="u-in-reply-to" href="https://fake.com/123"></a>
</article>
</body>
</html>
"""


class ConvertTest(testutil.TestCase):

    def test_unknown_source(self):
        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://nope.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_unknown_dest(self):
        resp = self.client.get('/convert/nope/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_missing_url(self):
        resp = self.client.get('/convert/web/',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_fake_to_other(self):
        self.make_user('efake:user', cls=ExplicitFake,
                       enabled_protocols=['other'])
        self.store_object(id='efake:post', our_as1={'actor': 'efake:user'},
                          copies=[Target(protocol='other', uri='other:post')])
        resp = self.client.get('/convert/other/efake:post',
                               base_url='https://efake.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(OtherFake.CONTENT_TYPE, resp.content_type)
        self.assertEqual({
            'id': 'other:post',
            'actor': 'other:copy:efake:user',
        }, json_loads(resp.get_data()))
        self.assertEqual('<other:post>; rel="self"', resp.headers['Link'])

    def test_fake_to_other_query_param_order_not_cached_together(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['other'])
        for query in 'x=1&y=2', 'y=2&x=1':
            id = f'fake:post?{query}'
            self.store_object(id=id, source_protocol='fake', our_as1={
                'objectType': 'note',
                'id': id,
                'author': 'fake:alice',
                'content': query,
            }, copies=[Target(protocol='other', uri=f'other:{query}')])
            resp = self.client.get(f'/convert/other/{id}',
                                   base_url='https://fa.brid.gy/')
            self.assertEqual(200, resp.status_code)
            self.assertEqual(query, json_loads(resp.get_data())['content'])

    def test_fake_to_other_no_object_owner(self):
        self.store_object(id='fake:post', our_as1={'foo': 'bar'},
                          copies=[Target(protocol='other', uri='other:post')])
        resp = self.client.get('/convert/other/fake:post',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(OtherFake.CONTENT_TYPE, resp.content_type)
        self.assertEqual({
            'id': 'other:post',
            'foo': 'bar',
        }, json_loads(resp.get_data()))
        self.assertEqual('<other:post>; rel="self"', resp.headers['Link'])

    def test_fake_to_other_multiple_copies(self):
        """https://github.com/snarfed/bridgy-fed/issues/2782"""
        self.store_object(id='fake:post', our_as1={'foo': 'bar'}, copies=[
            Target(protocol='other', uri='other:post'),
            Target(protocol='atproto', uri='at://did:plc:abc/app.bsky.feed.post/123'),
            Target(protocol='other', uri='other:document'),
        ])
        resp = self.client.get('/convert/other/fake:post',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assertEqual('<other:post>; rel="self", <other:document>; rel="self"',
                         resp.headers['Link'])

    def test_fake_to_other_no_copy(self):
        """https://github.com/snarfed/bridgy-fed/issues/1248"""
        self.make_user('fake:user', cls=Fake, enabled_protocols=['other'])
        self.store_object(id='fake:post', our_as1={'foo': 'bar'}, copies=[])

        resp = self.client.get(f'/convert/other/fake:post',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(404, resp.status_code)

    @patch.object(Fake, 'HAS_COPIES', new=False)
    def test_efake_to_other_user_not_enabled(self):
        """https://github.com/snarfed/bridgy-fed/issues/1248"""
        self.make_user('efake:user', cls=ExplicitFake, enabled_protocols=[])
        self.store_object(id='efake:post', our_as1={'author': 'efake:user'},
                          copies=[Target(protocol='other', uri='other:post')])

        resp = self.client.get(f'/convert/other/efake:post',
                               base_url='https://efake.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_efake_to_other_repost_original_post_no_copy(self):
        """https://github.com/snarfed/bridgy-fed/issues/1248"""
        self.make_user('efake:user', cls=ExplicitFake,
                       enabled_protocols=['other'])
        self.make_user('efake:orig-user', cls=ExplicitFake,
                       enabled_protocols=['other'])

        self.store_object(id='efake:post', our_as1={'author': 'efake:orig-user'},
                          copies=[])
        self.store_object(id='efake:repost', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'object': 'efake:post',
            'actor': 'efake:user',
        })

        resp = self.client.get(f'/convert/other/efake:repost',
                               base_url='https://efake.brid.gy/')
        self.assertEqual(404, resp.status_code)

    @patch.object(Fake, 'HAS_COPIES', new=False)
    def test_efake_to_other_repost_original_author_not_enabled(self):
        """https://github.com/snarfed/bridgy-fed/issues/1248"""
        self.make_user('efake:user', cls=ExplicitFake,
                       enabled_protocols=['other'])
        self.make_user('efake:orig-user', cls=ExplicitFake,
                       enabled_protocols=[])

        self.store_object(id='efake:post', our_as1={'author': 'efake:orig-user'})
        self.store_object(id='efake:repost', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'object': 'efake:post',
            'actor': 'efake:user',
        })

        resp = self.client.get(f'/convert/other/efake:repost',
                               base_url='https://efake.brid.gy/')
        self.assertEqual(404, resp.status_code)

    @patch.object(Fake, 'HAS_COPIES', new=False)
    def test_fake_to_other_repost_of_efake_original_author_not_enabled(self):
        self.make_user('fake:user', cls=Fake, enabled_protocols=['other'])
        self.make_user('efake:orig-user', cls=ExplicitFake,
                       enabled_protocols=['fake'])  # not other

        self.store_object(id='efake:post', our_as1={'author': 'efake:orig-user'})
        self.store_object(id='fake:repost', our_as1={
            'objectType': 'activity',
            'verb': 'share',
            'object': 'efake:post',
            'actor': 'fake:user',
        })

        resp = self.client.get(f'/convert/other/fake:repost',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(404, resp.status_code)

    @patch.object(Fake, 'HAS_COPIES', new=False)
    def test_efake_to_other_reply_original_author_not_enabled(self):
        """https://github.com/snarfed/bridgy-fed/issues/1248"""
        self.make_user('efake:user', cls=ExplicitFake,
                       enabled_protocols=['other'])
        self.make_user('efake:orig-user', cls=ExplicitFake,
                       enabled_protocols=[])

        self.store_object(id='efake:post', our_as1={'author': 'efake:orig-user'})
        self.store_object(id='efake:reply', our_as1={
            'objectType': 'comment',
            'inReplyTo': 'efake:post',
            'author': 'efake:user',
        })

        resp = self.client.get(f'/convert/other/efake:reply',
                               base_url='https://efake.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_fake_to_activitypub_reply_to_activitypub_unlisted(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['activitypub'])
        self.store_object(id='http://inst/post', source_protocol='activitypub',
                          our_as1={
                              'objectType': 'note',
                              'author': 'http://inst/bob',
                              'to': [{'objectType': 'group', 'alias': '@unlisted'}],
                          })
        self.store_object(id='fake:reply', our_as1={
            'objectType': 'comment',
            'inReplyTo': 'http://inst/post',
            'author': 'fake:alice',
        })

        resp = self.client.get('/convert/ap/fake:reply',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            'type': 'Note',
            'id': 'https://fa.brid.gy/convert/ap/fake:reply',
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'inReplyTo': 'http://inst/post',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://fa.brid.gy/ap/replies/ZmFrZTpyZXBseQ==',
        }, json_loads(resp.get_data()), ignore=['@context'])

    def test_fake_to_activitypub_unlisted(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['activitypub'])
        self.store_object(id='fake:post', our_as1={
            'objectType': 'note',
            'author': 'fake:alice',
            'to': [{'objectType': 'group', 'alias': '@unlisted'}],
        })

        resp = self.client.get('/convert/ap/fake:post',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_fake_to_activitypub(self):
        self.make_user('fake:alice', cls=Fake, enabled_protocols=['activitypub'])
        self.store_object(id='fake:post', our_as1={
            'actor': 'fake:alice',
            'foo': 'bar',
        })
        resp = self.client.get('/convert/ap/fake:post',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(ActivityPub.CONTENT_TYPE, resp.content_type)
        ap_id = 'https://fa.brid.gy/convert/ap/fake:post'
        self.assertEqual({
            '@context': as2.CONTEXT,
            'id': ap_id,
            'actor': 'https://fa.brid.gy/ap/fake:alice',
            'foo': 'bar',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, json_loads(resp.get_data()))
        self.assertEqual(f'<{ap_id}>; rel="self"', resp.headers['Link'])

    def test_ui_to_activitypub(self):
        user = self.make_user('fake:alice', cls=Fake,
                              enabled_protocols=['activitypub'])
        self.store_object(id='ui:reply-fake:alice-fake:post', source_protocol='ui',
                          users=[user.key], our_as1={
                              'objectType': 'comment',
                              'author': 'fake:alice',
                              'content': 'hello',
                          })

        resp = self.client.get('/convert/ap/ui:reply-fake:alice-fake:post',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(ActivityPub.CONTENT_TYPE, resp.content_type)
        self.assert_equals({
            'type': 'Note',
            'id': 'https://fa.brid.gy/convert/ap/ui:reply-fake:alice-fake:post',
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'content': '<p>hello</p>',
            'contentMap': {'en': '<p>hello</p>'},
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://fa.brid.gy/ap/replies/dWk6cmVwbHktZmFrZTphbGljZS1mYWtlOnBvc3Q=',
        }, json_loads(resp.get_data()))

    def test_ui_to_activitypub_not_public(self):
        user = self.make_user('fake:alice', cls=Fake,
                              enabled_protocols=['activitypub'])
        self.store_object(id='ui:media-fake:alice-123', source_protocol='ui',
                          users=[user.key], our_as1={
                              'objectType': 'image',
                              'url': 'http://pic',
                              'to': [{'objectType': 'group', 'alias': '@private'}],
                          })

        resp = self.client.get('/convert/ap/ui:media-fake:alice-123',
                               base_url='https://fa.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_activitypub_to_web_not_public(self):
        Object(id='http://foo', our_as1={
            'objectType': 'note',
            'content': 'hi',
            'to': [{'objectType': 'group', 'alias': '@private'}],
        }).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_ui_to_activitypub_on_fed_subdomain(self):
        """ui: objects are ours, so we always serve them from fed.brid.gy."""
        user = self.make_user('fake:alice', cls=Fake,
                              enabled_protocols=['activitypub'])
        self.store_object(id='ui:reply-fake:alice-fake:post', source_protocol='ui',
                          users=[user.key], our_as1={
                              'objectType': 'comment',
                              'author': 'fake:alice',
                              'content': 'hello',
                          })

        resp = self.client.get('/convert/ap/ui:reply-fake:alice-fake:post',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            'type': 'Note',
            'id': 'https://fa.brid.gy/convert/ap/ui:reply-fake:alice-fake:post',
            'attributedTo': 'https://fa.brid.gy/ap/fake:alice',
            'content': '<p>hello</p>',
            'contentMap': {'en': '<p>hello</p>'},
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
            'interactionPolicy': INTERACTION_POLICY,
            'replies': 'https://fa.brid.gy/ap/replies/dWk6cmVwbHktZmFrZTphbGljZS1mYWtlOnBvc3Q=',
        }, json_loads(resp.get_data()))

    def test_activitypub_to_web_object(self):
        url = 'https://user.com/bar?baz=baj&biff'
        Object(id=url, our_as1=COMMENT).put()

        resp = self.client.get('/convert/web/https://user.com/bar?baz=baj&biff',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_equals(HTML, resp.get_data(as_text=True),
                                     ignore_blanks=True)
        self.assertEqual(
            '<https://ap.brid.gy/convert/web/https://user.com/bar?baz=baj&biff>; rel="self"',
            resp.headers['Link'])

    def test_activitypub_to_web_object_empty(self):
        Object(id='http://foo').put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(404, resp.status_code)

    @patch.object(util.session, 'get')
    def test_activitypub_to_web_fetch(self, mock_get):
        url = 'https://user.com/bar?baz=baj&biff'
        mock_get.return_value = self.as2_resp(as2.from_as1({**COMMENT, 'id': url}))

        resp = self.client.get(f'/convert/web/{url}',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))
        self.assertEqual(CONTENT_TYPE_HTML, resp.content_type)

        expected = HTML.replace(
            '<data class="p-uid" value="tag:fake.com:123456"></data>',
            '<data class="p-uid" value="https://ap.brid.gy/convert/web/https://user.com/bar?baz=baj&amp;biff"></data>')
        self.assert_multiline_equals(expected, resp.get_data(as_text=True),
                                     ignore_blanks=True)

        mock_get.assert_has_calls((self.as2_req(url),))

    @patch.object(util.session, 'get')
    def test_activitypub_to_web_fetch_fails(self, mock_get):
        mock_get.side_effect = [requests_response('', status=405)]

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(502, resp.status_code)
        mock_get.assert_has_calls((self.as2_req('http://foo'),))

    def test_activitypub_to_web_with_author(self):
        Object(id='http://fo/o', our_as1={**COMMENT, 'author': 'http://bob/by'},
               source_protocol='activitypub').put()
        self.make_user(id='http://bob/by', cls=ActivityPub, obj_as1=ACTOR)

        resp = self.client.get('/convert/web/http://fo/o',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_equals(
            AUTHOR_HTML.replace('tag:fake.com:444', 'http://bob/by'),
            resp.get_data(as_text=True), ignore_blanks=True)

    def test_activitypub_to_web_no_url(self):
        comment = copy.deepcopy(COMMENT)
        del comment['url']
        Object(id='http://foo', our_as1=comment).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(200, resp.status_code)
        expected = HTML.replace(
            '\n<meta http-equiv="refresh" content="0;url=https://fake.com/123456">', ''
            ).replace('<a class="u-url" href="https://fake.com/123456">', ''
            ).replace('</time></a>', '</time>')
        self.assert_multiline_equals(expected, resp.get_data(as_text=True),
                                     ignore_blanks=True)

    def test_activitypub_to_web_deleted_object(self):
        Object(id='http://foo', as2={'content': 'foo'}, deleted=True).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(410, resp.status_code)

    def test_activitypub_to_web_delete_activity(self):
        Object(id='http://foo', our_as1=DELETE_OF_ID).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(410, resp.status_code)

    def test_activitypub_to_web_update_inner_obj_exists_redirect(self):
        # UPDATE's object field is a full object
        Object(id='http://foo', our_as1=UPDATE).put()
        Object(id=UPDATE['object']['id'], as2={'content': 'foo'}).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(301, resp.status_code)
        self.assertEqual('/convert/web/tag:fake.com:123456', resp.headers['Location'])

    def test_activitypub_to_web_delete_inner_obj_exists_redirect(self):
        # DELETE_OF_ID's object field is a bare string id
        Object(id='http://foo', our_as1=DELETE_OF_ID).put()
        Object(id=DELETE_OF_ID['object'], as2={'content': 'foo'}).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(301, resp.status_code)
        self.assertEqual('/convert/web/tag:fake.com:123456', resp.headers['Location'])

    def test_activitypub_to_web_update_no_inner_obj_serve_as_is(self):
        # Update's object field is a full object
        Object(id='http://foo', our_as1=UPDATE).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_in("""\
<div class="e-content p-name">
A ☕ reply
</div>
<a class="u-in-reply-to" href="https://fake.com/123"></a>
""", resp.get_data(as_text=True), ignore_blanks=True)

    def test_activitypub_to_web_update_inner_obj_too_minimal_serve_as_is(self):
        # Update's object field is a full object
        Object(id='http://foo', our_as1=UPDATE).put()
        Object(id=UPDATE['object']['id'], as2={'id': 'foo'}).put()

        resp = self.client.get('/convert/web/http://foo',
                               base_url='https://ap.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_in("""\
<div class="e-content p-name">
A ☕ reply
</div>
<a class="u-in-reply-to" href="https://fake.com/123"></a>
""", resp.get_data(as_text=True), ignore_blanks=True)

    def test_convert_source_path_redirect(self):
        resp = self.client.get('/convert/activitypub/web/https:/foo%3Fbar%23baz',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(301, resp.status_code)
        self.assertEqual('https://ap.brid.gy/convert/web/https:/foo%3Fbar%23baz',
                         resp.headers['Location'])

        # the Flask/Werkeug test client strips the #baz here. but ideally we
        # should be testing it since somehow request.full_path URL-decodes in
        # prod but not here. ugh.

        # resp = self.client.get('/convert/activitypub/web/https:/foo?bar#baz')
        # self.assertEqual(301, resp.status_code)
        # self.assertEqual(f'https://ap.brid.gy/convert/web/https:/foo%3Fbar%23baz',
        #                  resp.headers['Location'])

    @patch.object(util.session, 'get', return_value=requests_response(HTML_NO_ID))
    def test_web_to_activitypub_collapsed_scheme(self, mock_get):
        """The GCP load balancer collapses // down to / in URL paths."""
        self.make_user('user.com', cls=Web, enabled_protocols=['activitypub'])

        Object(id='https://user.com/bar?baz=baj&biff',
               mf2=parse_mf2(HTML_NO_ID)['items'][0]).put()

        resp = self.client.get('/convert/ap/https:/user.com/bar?baz=baj&biff',
                               base_url='https://web.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_equals(COMMENT_AS2, resp.json, ignore=['to'])

    def test_atproto_to_activitypub_collapsed_scheme(self):
        """The GCP load balancer collapses // down to / in URL paths."""
        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.make_user('did:plc:user', cls=ATProto,
                       enabled_protocols=['activitypub'])
        self.store_object(id='at://did:plc:user/app.bsky.feed.post/123',
                          source_protocol='atproto', our_as1={'content': 'hello'})

        resp = self.client.get('/convert/ap/at:/did:plc:user/app.bsky.feed.post/123',
                               base_url='https://bsky.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assertEqual(
            '<https://bsky.brid.gy/convert/ap/at://did:plc:user/app.bsky.feed.post/123>; rel="self"',
            resp.headers['Link'])

    def _store_collapsed_scheme_post(self):
        """Sets up a signing AP actor and a bridged ATProto post."""
        actor = test_activitypub.add_key(copy.deepcopy(test_activitypub.ACTOR))
        self.make_user(actor['id'], cls=ActivityPub, obj_as2=actor)

        self.store_object(id='did:plc:user', raw=DID_DOC)
        self.make_user('did:plc:user', cls=ATProto,
                       enabled_protocols=['activitypub'])
        self.store_object(id='at://did:plc:user/app.bsky.feed.post/123',
                          source_protocol='atproto',
                          our_as1={
                              'objectType': 'note',
                              'author': 'did:plc:user',
                              'content': 'hello',
                          })
        return actor

    def test_atproto_to_activitypub_collapsed_scheme_signed(self):
        """The client signed the original URL; the load balancer collapsed it."""
        actor = self._store_collapsed_scheme_post()

        path = '/convert/ap/at://did:plc:user/app.bsky.feed.post/123'
        headers = test_activitypub.sign(path=path, body='', method='GET',
                                        host='bsky.brid.gy', key_id=actor['id'])

        resp = self.client.get(path.replace('at://', 'at:/'), headers=headers,
                               base_url='https://bsky.brid.gy/')
        self.assertEqual(200, resp.status_code)

    def test_atproto_to_activitypub_collapsed_scheme_signed_rfc9421(self):
        """The client signed the original URL with two //s in the path;
        the load balancer collapsed it to one.
        """
        actor = self._store_collapsed_scheme_post()

        url = 'https://bsky.brid.gy/convert/ap/at://did:plc:user/app.bsky.feed.post/123'
        headers = test_activitypub.sign_rfc9421(url, body='', method='GET',
                                                key_id=actor['id'], digest=False)

        resp = self.client.get(url.replace('at://', 'at:/'), headers=headers)
        self.assertEqual(200, resp.status_code, resp.get_data(as_text=True))

    def test_atproto_to_activitypub_collapsed_scheme_signed_collapsed(self):
        """The client collapsed the URL itself, before signing it."""
        actor = self._store_collapsed_scheme_post()

        path = '/convert/ap/at:/did:plc:user/app.bsky.feed.post/123'
        headers = test_activitypub.sign(path=path, body='', method='GET',
                                        host='bsky.brid.gy', key_id=actor['id'])

        resp = self.client.get(path, headers=headers,
                               base_url='https://bsky.brid.gy/')
        self.assertEqual(200, resp.status_code)

    @patch.object(util.session, 'get', return_value=requests_response(HTML_NO_ID))
    def test_web_to_activitypub_object(self, mock_get):
        self.make_user('user.com', cls=Web, enabled_protocols=['activitypub'])

        url = 'https://user.com/bar?baz=baj&biff'
        Object(id=url, mf2=parse_mf2(HTML_NO_ID)['items'][0]).put()

        resp = self.client.get(f'/convert/ap/{url}', base_url='https://web.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_equals(COMMENT_AS2, resp.json, ignore=['to'])
        self.assertEqual(
            '<https://web.brid.gy/r/https://user.com/bar?baz=baj&biff>; rel="self"',
            resp.headers['Link'])

    @patch.object(util.session, 'get')
    def test_web_to_activitypub_fetch(self, mock_get):
        mock_get.return_value = requests_response(HTML)  # protocol inference
        url = 'https://user.com/bar?baz=baj&biff'
        self.make_user('user.com', cls=Web, enabled_protocols=['activitypub'])

        Object(id=url, mf2=parse_mf2(HTML_NO_ID)['items'][0]).put()

        resp = self.client.get(f'/convert/ap/{url}', base_url='https://web.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_equals(COMMENT_AS2, resp.json, ignore=['to'])

    @patch.object(util.session, 'get')
    def test_web_to_activitypub_no_user(self, mock_get):
        hcard = requests_response(ACTOR_HTML, url='https://nope.com/')
        mock_get.side_effect = [
            # post protocol inference
            requests_response('<html><body class="h-entry"></body></html>'),
            hcard,
            hcard,
            hcard,
            hcard,
        ]

        resp = self.client.get(f'/convert/ap/https://nope.com/post',
                               base_url='https://web.brid.gy/')
        self.assertEqual(404, resp.status_code)

    @patch.object(util.session, 'get', return_value=requests_response(HTML_NO_ID))
    def test_web_to_activitypub_url_decode(self, mock_get):
        """https://github.com/snarfed/bridgy-fed/issues/581"""
        self.make_user('user.com', cls=Web, enabled_protocols=['activitypub'])
        self.store_object(id='http://user.com/a#b',
                          mf2=parse_mf2(HTML_NO_ID)['items'][0])

        resp = self.client.get(f'/convert/ap/http://user.com/a%23b',
                               base_url='https://web.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_equals(COMMENT_AS2, resp.json, ignore=['to'])
        self.assertEqual('<https://web.brid.gy/r/http://user.com/a#b>; rel="self"',
                         resp.headers['Link'])

    def test_fed_subdomain(self):
        url = 'https://user.com/post'
        Object(id=url, our_as1=COMMENT).put()

        resp = self.client.get('/convert/web/https://user.com/post',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(200, resp.status_code)
        self.assert_multiline_equals(HTML, resp.get_data(as_text=True),
                                     ignore_blanks=True)

    def test_fed_subdomain_object_not_stored(self):
        resp = self.client.get('/convert/fake/fake:obj',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(404, resp.status_code)

    def test_missing_protocols(self):
        resp = self.client.get('/convert/https:/user.com/post')
        self.assertEqual(404, resp.status_code)

        resp = self.client.get('/convert/https:/user.com/post',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(404, resp.status_code)

    @patch.object(util.session, 'get')
    def test_fake_to_activitypub_signed(self, mock_get):
        actor = test_activitypub.add_key(copy.deepcopy(test_activitypub.ACTOR))
        mock_get.return_value = self.as2_resp(actor)

        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])
        Object(id='fake:note', our_as1={'author': 'fake:user'}).put()

        path = '/convert/ap/fake:note'
        headers = test_activitypub.sign(path=path, body='', method='GET',
                                        host='fa.brid.gy', key_id=actor['id'])
        resp = self.client.get(path, headers=headers)
        self.assertEqual(200, resp.status_code)
        ap_id = 'https://fa.brid.gy/convert/ap/fake:note'
        self.assert_equals({
            'id': ap_id,
            'attributedTo': 'https://fa.brid.gy/ap/fake:user',
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, resp.json, ignore=['@context'])
        self.assertEqual(f'<{ap_id}>; rel="self"', resp.headers['Link'])

    @patch.object(util.session, 'get')
    def test_fake_to_activitypub_bad_signature(self, mock_get):
        actor = test_activitypub.add_key(copy.deepcopy(test_activitypub.ACTOR))
        mock_get.return_value = self.as2_resp(actor)

        self.make_user('fake:user', cls=Fake, enabled_protocols=['activitypub'])
        Object(id='fake:note', our_as1={'author': 'fake:user'}).put()

        path = '/convert/ap/fake:note'
        headers = test_activitypub.sign(path=path, body='', method='GET',
                                        host='fa.brid.gy', key_id=actor['id'])
        headers['Signature'] += 'foo'
        resp = self.client.get(path, headers=headers)
        self.assertEqual(401, resp.status_code)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(METAFORMATS_HTML, url='http://orig.co/post'),
        requests_response('blob contents', content_type='image/png'),
    ])
    def test_convert_to_bsky_link_preview_blob_json_serializable(self, mock_get):
        """Blob CID ref should be JSON-serializable for /convert/bsky/ endpoint."""
        self.store_object(
            id='https://ap.example.com/post/1',
            source_protocol='activitypub',
            our_as1={
                'objectType': 'note',
                'content': 'My <a href="http://orig.co/post">original</a> post',
                'published': '2022-01-02T03:04:05Z',
            },
            copies=[Target(protocol='atproto', uri='at://did:plc:abc/post/tid')],
        )
        resp = self.client.get('/convert/bsky/https://ap.example.com/post/1')
        body = resp.get_json()
        self.assert_equals(200, resp.status_code, body)
        self.assert_equals({
            '$type': 'app.bsky.feed.post',
            'text': 'My original post',
            'bridgyOriginalText': 'My <a href="http://orig.co/post">original</a> post',
            'bridgyOriginalUrl': 'https://ap.example.com/post/1',
            'community.lexicon.meta.links': {
                '$type': 'community.lexicon.meta.links',
                'links': [{
                    'href': 'https://ap.example.com/post/1',
                    'rel': 'canonical',
                    'mediaType': 'application/activity+json',
                }],
            },
            'createdAt': '2022-01-02T03:04:05.000Z',
            'embed': {
                '$type': 'app.bsky.embed.external',
                'external': {
                    '$type': 'app.bsky.embed.external#external',
                    'uri': 'http://orig.co/post',
                    'title': 'Titull',
                    'description': 'Descrypshun',
                    'thumb': {
                        '$type': 'blob',
                        'mimeType': 'image/png',
                        'ref': {
                            '$link': 'bafkreicqpqncshdd27sgztqgzocd3zhhqnnsv6slvzhs5uz6f57cq6lmtq',
                        },
                        'size': 13,
                    },
                },
            },
            'facets': [{
                '$type': 'app.bsky.richtext.facet',
                'features': [{
                    '$type': 'app.bsky.richtext.facet#link',
                    'uri': 'http://orig.co/post',
                }],
                'index': {'byteEnd': 11, 'byteStart': 3},
            }],
        }, body)
