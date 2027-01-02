"""Unit tests for webmention.py."""
import copy
from datetime import timedelta
from unittest.mock import ANY, patch

import arroba.server
from arroba.util import at_uri, dag_cbor_cid, parse_at_uri
from flask import get_flashed_messages
from google.cloud import ndb
from google.cloud.ndb.key import _MAX_KEYPART_BYTES
from granary import as1, as2, atom, microformats2, rss
from granary.source import html_to_text
from oauth_dropins import indieauth
from oauth_dropins.models import PkceCode
from oauth_dropins.views import STATES_SESSION_KEY
from webutil import util
from webutil import appengine_info
from webutil.flask_util import APP_ENGINE_CRON_HEADER, NoContent
from webutil.testutil import NOW, NOW_SECONDS, requests_response
from webutil.util import json_dumps, json_loads
import requests
from werkzeug.exceptions import BadGateway, BadRequest

# import first so that Fake is defined before URL routes are registered
from . import testutil

from activitypub import ActivityPub, INTERACTION_POLICY
from atproto import ATProto
import common
from common import CONTENT_TYPE_HTML, TASKS_LOCATION
import config
import domains
from flask_app import app
import ids
import memcache
from models import Follower, Object, Target
import protocol
import web
from web import OWNS_WEBFINGER, Web
from . import test_activitypub
from .testutil import ExplicitFake, Fake, OtherFake, TestCase


FULL_REDIR = requests_response(
    status=302,
    redirected_url='http://localhost/.well-known/webfinger?resource=acct:user.com@user.com')

ACTOR_HTML = """\
<html>
<head><link rel="webmention" href="/webmention" /></head>
<body class="h-card">
<a class="p-name u-url" rel="me" href="/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</body>
</html>
"""
ACTOR_HTML_RESP = requests_response(ACTOR_HTML, url='https://user.com/')
ACTOR_HTML_METAFORMATS = """\
<html>
<head>
<title>Ms. ☕ Baz</title>
<meta property="article:author" content="/" />
</head>
</html>
"""
ACTOR_MF2 = {
    'type': ['h-card'],
    'properties': {
        'url': ['https://user.com/'],
        'name': ['Ms. ☕ Baz'],
    },
    'url': 'https://user.com/',
}
ACTOR_MF2_REL_URLS = {
    **ACTOR_MF2,
    'rel-urls': {'https://user.com/': {'rels': ['me'], 'text': 'Ms. ☕ Baz'}}
}
ACTOR_HTML_REL_FEED_URL = """\
<html>
<head>
<title>Ms. ☕ Baz</title>
<meta property="article:author" content="/">
<link rel="me" href="https://foo">Ms. ☕ Baz</link>
<link rel="alternate" href="https://foo/feed" type='application/atom+xml; charset=utf-8'>
</head>
</html>
"""
ACTOR_MF2_REL_FEED_URL = {
    **ACTOR_MF2,
    'rel-urls': {
        'https://foo': {'rels': ['me'], 'text': 'Ms. ☕ Baz'},
        'https://foo/feed': {'rels': ['alternate'], 'type': atom.CONTENT_TYPE},
    },
}
ACTOR_MF2_REL_WEBMENTION_URL = copy.deepcopy(ACTOR_MF2_REL_URLS)
ACTOR_MF2_REL_WEBMENTION_URL['rel-urls']['https://foo/wm'] = {'rels': ['webmention']}
ACTOR_HTML_HFEED = """\
<html>
<body>
<div class="h-card">
<a class="p-name u-url" rel="me" href="/">Ms. ☕ Baz</a>
</div>
<div class="h-feed">
<article class="h-entry">
<a class="u-url" href="/post"></a>
<div class="e-content">I hereby ☕ post</div>
</article>
</div>
</body>
</html>
"""
ACTOR_MF2_HFEED = {**ACTOR_MF2, 'has-h-feed': True}
ACTOR_AS1_UNWRAPPED = {
    'objectType': 'person',
    'id': 'https://user.com/',
    'url': 'https://user.com/',
    'displayName': 'Ms. ☕ Baz',
}
ACTOR_AS1_UNWRAPPED_URLS = {
    **ACTOR_AS1_UNWRAPPED,
    'urls': [{'value': 'https://user.com/', 'displayName': 'Ms. ☕ Baz'}],
}
ACTOR_AS2 = {
    'type': 'Person',
    'id': 'http://localhost/user.com',
    'alsoKnownAs': ['https://user.com/'],
    'url': 'http://localhost/r/https://user.com/',
    'name': 'Ms. ☕ Baz',
    'preferredUsername': 'user.com',
    'discoverable': True,
    'indexable': True,
    'inbox': 'http://localhost/user.com/inbox',
    'outbox': 'http://localhost/user.com/outbox',
    'manuallyApprovesFollowers': False,
}
ACTOR_AS2_FULL = {
    **ACTOR_AS2,
    '@context': [
        'https://www.w3.org/ns/activitystreams',
        'https://w3id.org/security/v1',
    ],
    'attachment': [{
        'name': 'Web site',
        'type': 'PropertyValue',
        'value': '<a rel="me" href="https://user.com"><span class="invisible">https://</span>user.com</a>',
    }],
    'inbox': 'http://localhost/user.com/inbox',
    'outbox': 'http://localhost/user.com/outbox',
    'following': 'http://localhost/user.com/following',
    'followers': 'http://localhost/user.com/followers',
    'endpoints': {
        'sharedInbox': 'http://localhost/inbox',
    },
}
ACTOR_BSKY = {
  "$type": "app.bsky.actor.profile",
  "displayName": "Ms. ☕ Baz [Unofficial]",
  "website": "https://new.com/",
  "description": "🌉 bridged from 🌐 https://new.com/: https://fed.brid.gy/web/new.com",
  "labels": {
    "$type": "com.atproto.label.defs#selfLabels",
    "values": [{"val": "bridged-from-bridgy-fed-web"}],
  },
  "bridgyOriginalUrl": "https://new.com/",
  'community.lexicon.meta.links': {
      '$type': 'community.lexicon.meta.links',
      'links': [{
          'href': 'https://new.com/',
          'rel': 'canonical',
          'mediaType': 'text/html',
      }],
  },
}

REPOST_HTML = """\
<html>
<body class="h-entry">
<a class="u-repost-of p-name" href="https://mas.to/toot/id">reposted!</a>
<a class="u-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</body>
</html>
"""
REPOST = requests_response(REPOST_HTML, url='https://user.com/repost')
REPOST_MF2 = util.parse_mf2(REPOST_HTML)['items'][0]
REPOST_AS2 = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    'type': 'Announce',
    'id': 'http://localhost/r/https://user.com/repost',
    'name': 'reposted!',
    'actor': 'http://localhost/user.com',
    'object': 'https://mas.to/toot/id',
    'url': {
        'type': 'Link',
        'rel': 'canonical',
        'href': 'https://user.com/repost',
        'mediaType': 'text/html',
    },
    'to': [as2.PUBLIC_AUDIENCE],
    'cc': [
        'https://mas.to/author',
        'https://mas.to/bystander',
        'https://mas.to/recipient',
        as2.PUBLIC_AUDIENCE,
    ],
}

REPOST_HCITE_HTML = """\
<html>
<body class="h-entry">
<span class="p-name">reposted!</span>
<div class="u-repost-of h-cite">
  <a class="p-author h-card" href="https://mas.to/@foo">Mr. Foo</a>:</p>
  <a class="u-url" href="https://mas.to/toot/id">a post</a>
</div>
<a class="u-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</body>
</html>
"""
REPOST_HCITE = requests_response(REPOST_HTML, url='https://user.com/repost')

WEBMENTION_REL_LINK = requests_response(
    '<html><head><link rel="webmention" href="/webmention"></html>',
    url='https://user.com/')
WEBMENTION_NO_REL_LINK = requests_response('<html></html>')

DELETE_AS1 = {
    'objectType': 'activity',
    'verb': 'delete',
    'id': 'https://user.com/post#bridgy-fed-delete-2022-01-02T03:04:05+00:00',
    'actor': 'http://localhost/user.com',
    'object': 'https://user.com/post',
}
DELETE_AS2 = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    'type': 'Delete',
    'id': 'http://localhost/r/https://user.com/post#bridgy-fed-delete-2022-01-02T03:04:05+00:00',
    'actor': 'http://localhost/user.com',
    'object': 'http://localhost/r/https://user.com/post',
    'to': [as2.PUBLIC_AUDIENCE],
}

TOOT_HTML = requests_response("""\
<html>
<meta>
<link href='https://mas.to/toot/atom' rel='alternate' type='application/atom+xml'>
<link href='https://mas.to/toot/id' rel='alternate' type='application/activity+json'>
</meta>
</html>
""", url='https://mas.to/toot')
TOOT_AS2_DATA = {
    '@context': as2.CONTEXT,
    'type': 'Article',
    'id': 'https://mas.to/toot/id',
    'content': 'Lots of ☕ words...',
    'actor': {'url': 'https://mas.to/author'},
    'to': ['https://mas.to/recipient', as2.PUBLIC_AUDIENCE],
    'cc': ['https://mas.to/bystander', as2.PUBLIC_AUDIENCE],
}
TOOT_AS2 = requests_response(
    TOOT_AS2_DATA, url='https://mas.to/toot/id',
    content_type=as2.CONTENT_TYPE + '; charset=utf-8')
REPLY_HTML = """\
<html>
<body>
<div class="h-entry">
<p class="e-content p-name">
<a class="u-in-reply-to" href="http://no.tt/fediverse"></a>
<a class="u-in-reply-to" href="https://mas.to/toot/id">foo ☕ bar</a>
<a href="http://localhost/"></a>
</p>
<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
</div>
</body>
</html>
"""
REPLY = requests_response(REPLY_HTML, url='https://user.com/reply')
REPLY_MF2 = util.parse_mf2(REPLY_HTML)['items'][0]
REPLY_AS1 = microformats2.json_to_object(REPLY_MF2)
REPLY_AS1['id'] = 'https://user.com/reply'
REPLY_AS1['author']['id'] = 'user.com'
CREATE_REPLY_AS1 = {
    'objectType': 'activity',
    'verb': 'post',
    'id': 'https://user.com/reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
    'actor': ACTOR_AS1_UNWRAPPED,
    'object': REPLY_AS1,
    'published': '2022-01-02T03:04:05+00:00',
}
REPLY_AS2 = as2.from_as1(REPLY_AS1)

LIKE_HTML = """\
<html>
<body class="h-entry">
<a class="u-like-of" href="https://mas.to/toot"></a>
<!--<a class="u-like-of p-name" href="https://mas.to/toot">liked!</a>-->
<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</body>
</html>
"""
LIKE = requests_response(LIKE_HTML, url='https://user.com/like')
LIKE_MF2 = util.parse_mf2(LIKE_HTML)['items'][0]
ACTOR = TestCase.as2_resp({
    'type': 'Person',
    'name': 'Mrs. ☕ Foo',
    'id': 'https://mas.to/mrs-foo',
    'inbox': 'https://mas.to/inbox',
    'image': 'http://pic',
})

AS2_CREATE = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    'type': 'Create',
    'id': 'http://localhost/r/https://user.com/reply#bridgy-fed-create-2022-01-02T03:04:05+00:00',
    'actor': 'http://localhost/user.com',
    'published': '2022-01-02T03:04:05+00:00',
    'object': {
        'type': 'Note',
        'id': 'http://localhost/r/https://user.com/reply',
        'name': 'foo ☕ bar',
        'content': """\
<p><a class="u-in-reply-to" href="http://no.tt/fediverse"></a>
<a class="u-in-reply-to" href="https://mas.to/toot/id">foo ☕ bar</a>
<a href="http://localhost/"></a></p>""",
        'contentMap': {
            'en': """\
<p><a class="u-in-reply-to" href="http://no.tt/fediverse"></a>
<a class="u-in-reply-to" href="https://mas.to/toot/id">foo ☕ bar</a>
<a href="http://localhost/"></a></p>""",
        },
        'inReplyTo': 'https://mas.to/toot/id',
        'to': [as2.PUBLIC_AUDIENCE],
        'cc': [
            'https://mas.to/author',
            'https://mas.to/bystander',
            'https://mas.to/recipient',
            as2.PUBLIC_AUDIENCE,
        ],
        'attributedTo': 'http://localhost/user.com',
        'tag': [{
            'type': 'Mention',
            'href': 'https://mas.to/author',
        }],
        'interactionPolicy': INTERACTION_POLICY,
        'replies': 'http://localhost/ap/replies/aHR0cHM6Ly91c2VyLmNvbS9yZXBseQ==',
        'url': {
            'type': 'Link',
            'rel': 'canonical',
            'href': 'https://user.com/reply',
            'mediaType': 'text/html',
        },
    },
    'to': [as2.PUBLIC_AUDIENCE],
    'cc': [
        'https://mas.to/author',
        'https://mas.to/bystander',
        'https://mas.to/recipient',
        as2.PUBLIC_AUDIENCE,
    ],
}
AS2_UPDATE = copy.deepcopy(AS2_CREATE)
AS2_UPDATE.update({
    'id': 'http://localhost/r/https://user.com/reply#bridgy-fed-update-2022-01-02T03:04:05+00:00',
    'type': 'Update',
})
del AS2_UPDATE['published']
# we should generate this if it's not already in mf2 because Mastodon
# requires it for updates
AS2_UPDATE['object']['updated'] = NOW.isoformat()

FOLLOW_HTML = """\
<html>
<body class="h-entry">
<a class="u-follow-of" href="https://mas.to/mrs-foo"></a>
<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</body>
</html>
"""

FOLLOW = requests_response(FOLLOW_HTML, url='https://user.com/follow')
FOLLOW_MF2 = util.parse_mf2(FOLLOW_HTML)['items'][0]
FOLLOW_AS1 = microformats2.json_to_object(FOLLOW_MF2)
FOLLOW_AS2 = {
    '@context': as2.CONTEXT,
    'type': 'Follow',
    'id': 'http://localhost/r/https://user.com/follow',
    'object': 'https://mas.to/mrs-foo',
    'actor': 'http://localhost/user.com',
    'url': {
        'type': 'Link',
        'rel': 'canonical',
        'href': 'https://user.com/follow',
        'mediaType': 'text/html',
    },
    'to': [as2.PUBLIC_AUDIENCE],
}

FOLLOW_FRAGMENT_HTML = """\
<html>
<body>
<article class=h-entry id=1>
<h1>Ignored</h1>
</article>
<article class=h-entry id=2>
<a class="u-follow-of" href="https://mas.to/mrs-foo"></a>
<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</article>
</body>
</html>
"""
FOLLOW_FRAGMENT = requests_response(
    FOLLOW_FRAGMENT_HTML, url='https://user.com/follow')
FOLLOW_FRAGMENT_MF2 = util.parse_mf2(FOLLOW_FRAGMENT_HTML, id='2')['items'][0]
FOLLOW_FRAGMENT_AS2 = {
    **FOLLOW_AS2,
    'id': 'http://localhost/r/https://user.com/follow#2',
    'url': {
        'type': 'Link',
        'rel': 'canonical',
        'href': 'https://user.com/follow#2',
        'mediaType': 'text/html',
    },
}

NOTE_HTML = """\
<html>
<body class="h-entry">
<p class="e-content p-name">hello i am a post</p>
<a class="p-author h-card" href="https://user.com/">
  <p class="p-name">Ms. ☕ <span class="p-nickname">Baz</span></p>
</a>
<a href="http://localhost/"></a>
</body>
</html>
"""
NOTE = requests_response(NOTE_HTML, url='https://user.com/post')
NOTE_MF2 = util.parse_mf2(NOTE_HTML)['items'][0]

HENTRY_WITH_ID_HTML = """\
<html>
<body>
<article class="h-entry" id="post1">
<p class="e-content p-name">hello i am a post</p>
<a href="http://localhost/"></a>
</article>
</body>
</html>
"""
HENTRY_WITH_ID_MF2 = util.parse_mf2(HENTRY_WITH_ID_HTML, id='post1')
HENTRY_WITH_ID_MF2['items'][0]['properties']['author'] = ['https://user.com/']

NOTE_AS1 = microformats2.json_to_object(NOTE_MF2)
NOTE_AS1['id'] = 'https://user.com/post'
NOTE_AS1['author']['id'] = 'user.com'
CREATE_AS1 = {
    'objectType': 'activity',
    'verb': 'post',
    'id': 'https://user.com/post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
    'actor': ACTOR_AS1_UNWRAPPED,
    'object': copy.deepcopy(NOTE_AS1),
    'published': '2022-01-02T03:04:05+00:00',
}
NOTE_AS2 = {
    'type': 'Note',
    'id': 'http://localhost/r/https://user.com/post',
    'attributedTo': 'http://localhost/user.com',
    'name': 'hello i am a post',
    'content': '<p>hello i am a post</p>',
    'contentMap': {'en': '<p>hello i am a post</p>'},
    'to': [as2.PUBLIC_AUDIENCE],
    'interactionPolicy': INTERACTION_POLICY,
    'replies': 'http://localhost/ap/replies/aHR0cHM6Ly91c2VyLmNvbS9wb3N0',
    'url': {
        'type': 'Link',
        'rel': 'canonical',
        'href': 'https://user.com/post',
        'mediaType': 'text/html',
    },
}
CREATE_AS2 = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    'type': 'Create',
    'id': 'http://localhost/r/https://user.com/post#bridgy-fed-create-2022-01-02T03:04:05+00:00',
    'actor': 'http://localhost/user.com',
    'object': NOTE_AS2,
    'published': '2022-01-02T03:04:05+00:00',
    'to': [as2.PUBLIC_AUDIENCE],
}
UPDATE_AS2 = copy.deepcopy(CREATE_AS2)
UPDATE_AS2.update({
    'type': 'Update',
    'id': 'http://localhost/r/https://user.com/post#bridgy-fed-update-2022-01-02T03:04:05+00:00',
})
del UPDATE_AS2['published']
UPDATE_AS2['object']['updated'] = NOW.isoformat()

NOT_FEDIVERSE = requests_response("""\
<html>
<body class="h-entry">
<a class="u-author h-card" href="https://not/">Mr. Not</a>
<div class="e-content">foo</div>
</body>
</html>
""", url='http://no.tt/fediverse')
ACTIVITYPUB_GETS = [
    REPLY,
    NOT_FEDIVERSE,  # AP
    NOT_FEDIVERSE,  # Web
    TOOT_AS2,       # AP
    ACTOR,
]
def web_user_gets(domain='user.com'):
    return [
        requests_response(ACTOR_HTML, url=f'https://{domain}/'),
        requests_response(status=404),  # webfinger
    ]


@patch.object(util.session, 'post')
@patch.object(util.session, 'get')
class WebTest(TestCase):
    def setUp(self):
        super().setUp()

        obj = Object(id='https://user.com/', mf2=ACTOR_MF2, source_protocol='web')
        obj.put()
        self.user = self.make_user('user.com', cls=Web, has_redirects=True, obj=obj,
                                   enabled_protocols=['activitypub'],
                                   last_webmention_in=None)

        self.mrs_foo = ndb.Key(ActivityPub, 'https://mas.to/mrs-foo')

    def make_followers(self):
        self.followers = []

        for id, kwargs, actor in [
            ('https://mastodon/aaa', {}, None),
            ('https://mastodon/bbb', {}, {
                'publicInbox': 'https://public/inbox',
                'inbox': 'https://unused',
            }),
            ('https://mastodon/ccc', {}, {
                'endpoints': {
                    'sharedInbox': 'https://shared/inbox',
                },
            }),
            ('https://mastodon/ddd', {}, {
               'inbox': 'https://inbox',
            }),
            ('https://mastodon/ggg', {'status': 'inactive'}, {
                'inbox': 'https://unused/2',
            }),
            ('https://mastodon/hhh', {}, {
                # dupe of ddd; should be de-duped
                'inbox': 'https://inbox',
            }),
        ]:
            from_ = self.make_user(id, cls=ActivityPub, obj_as2=actor)
            f = Follower.get_or_create(to=self.user, from_=from_, **kwargs)
            if f.status != 'inactive':
                self.followers.append(from_.key)

    def test_put_validates_domain_id(self, *_):
        for bad in (
            'AbC.cOm',
            'foo',
            '@user.com',
            '@user.com@user.com',
            'acct:user.com',
            'acct:@user.com@user.com',
            'acc:me@user.com',
            'localhost',
        ):
            with self.subTest(id=bad):
                with self.assertRaises(AssertionError):
                    Web(id=bad).put()

    def test_get_or_create_lower_cases_domain(self, mock_get, mock_post):
        mock_get.side_effect = web_user_gets('abc.org')
        user = Web.get_or_create('AbC.oRg')
        self.assertEqual('abc.org', user.key.id())
        self.assert_entities_equal(user, Web.get_by_id('abc.org'))
        self.assertIsNone(Web.get_by_id('AbC.oRg'))

    def test_get_or_create_unicode_domain(self, mock_get, mock_post):
        mock_get.side_effect = web_user_gets('☃.net')
        user = Web.get_or_create('☃.net')
        self.assertEqual('☃.net', user.key.id())
        self.assert_entities_equal(user, Web.get_by_id('☃.net'))

    def test_get_or_create_home_page_url(self, mock_get, mock_post):
        mock_get.side_effect = web_user_gets('foo.com')
        user = Web.get_or_create('https://foo.com/')
        self.assertEqual('foo.com', user.key.id())
        self.assert_entities_equal(user, Web.get_by_id('foo.com'))

    def test_get_or_create_scripts_leading_trailing_dots(self, mock_get, mock_post):
        mock_get.side_effect = web_user_gets('foo.bar')
        user = Web.get_or_create('..foo.bar.')
        self.assertEqual('foo.bar', user.key.id())
        self.assert_entities_equal(user, Web.get_by_id('foo.bar'))
        self.assertIsNone(Web.get_by_id('..foo.bar.'))

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_get_or_create_existing_no_poll_feed_task(self, mock_create_task, _, __):
        user = Web.get_or_create('user.com')
        mock_create_task.assert_not_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_get_or_create_new_creates_poll_feed_task(self, mock_create_task,
                                                      mock_get, __):
        common.RUN_TASKS_INLINE = False
        new = requests_response(ACTOR_HTML, url='https://new.com/')
        mock_get.side_effect = [
            new,
            requests_response(status=404),  # webfinger
            new,
        ]
        user = Web.get_or_create('new.com', enabled_protocols=['activitypub'])
        self.assert_task(mock_create_task, 'poll-feed', domain='new.com')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_get_or_create_new_not_bridged_no_poll_feed_task(self, mock_create_task,
                                                             mock_get, __):
        common.RUN_TASKS_INLINE = False
        new = requests_response(ACTOR_HTML, url='https://new.com/')
        mock_get.side_effect = [
            new,
            requests_response(status=404),  # webfinger
            new,
        ]
        user = Web.get_or_create('new.com')
        self.assertEqual([], user.enabled_protocols)
        mock_create_task.assert_not_called()

    def test_get_or_create_nobridge_opted_out(self, *_):
        self.user.obj.mf2['properties']['summary'] = '#nobridge'
        self.user.obj.put()
        self.user.put()
        self.assertIsNone(Web.get_or_create('user.com'))

    def test_get_or_create_manual_opted_out(self, _, __):
        self.user.manual_opt_out = True
        self.user.put()
        self.assertIsNone(Web.get_or_create('user.com'))

    def test_get_or_create_manual_opted_out_normalize_case(self, *_):
        self.user.manual_opt_out = True
        self.user.put()
        self.assertIsNone(Web.get_or_create('uSeR.cOm'))

    def test_get_or_create_non_domain_url(self, *_):
        self.assertIsNone(Web.get_or_create('https://foo.com/bar/baz'))

    @patch.object(Web, 'DEFAULT_ENABLED_PROTOCOLS', ['other'])
    def test_get_or_create_propagate_fetch_opted_out(self, mock_get, _):
        no_feed = requests_response(ACTOR_HTML_METAFORMATS, url='https://new.com/')
        mock_get.side_effect = [
            no_feed,
            requests_response(status=404),  # webfinger
            no_feed,
        ]

        user = Web.get_or_create('new.com', propagate=True, allow_opt_out=True,
                                 enabled_protocols=['efake'])
        self.assertEqual('new.com', user.key.id())
        self.assertEqual('no-feed-or-webmention', user.status)
        self.assertEqual([], OtherFake.created_for)
        self.assertEqual([], ExplicitFake.created_for)

    def test_get_or_create_re_verify(self, mock_get, _):
        mock_get.side_effect = [
            requests_response(status=404),  # webfinger
            ACTOR_HTML_RESP,
        ]

        self.user.redirects_error = OWNS_WEBFINGER
        self.user.put()

        user = Web.get_or_create('user.com', verify=True)
        self.assertEqual('user.com', user.key.id())
        self.assertIsNone(user.status)
        self.assertEqual([], OtherFake.created_for)
        self.assertEqual([], ExplicitFake.created_for)

    @patch('webutil.appengine_info.DEBUG', False)
    def test_get_or_create_bridgy_subdomain(self, *_):
        for subdomain in '', 'fa.', 'fed.', 'web.':
            self.assertIsNone(Web.get_or_create(f'{subdomain}brid.gy'))

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_get_or_create_new_propagate_atproto(self, mock_create_task,
                                                 mock_get, mock_post):
        common.RUN_TASKS_INLINE = False
        mock_get.side_effect = web_user_gets('new.com')
        html = requests_response(ACTOR_HTML, url='https://new.com/')
        mock_get.side_effect = [
            html,
            requests_response(status=404),  # webfinger
        ]
        mock_post.return_value = requests_response('OK')  # create DID on PLC

        user = Web.get_or_create('new.com', enabled_protocols=['atproto'],
                                 propagate=True)

        # check user, repo, profile record
        assert user
        did = user.get_copy(ATProto)
        repo = arroba.server.storage.load_repo(did)
        profile = repo.get_record('app.bsky.actor.profile', 'self')
        _, _, link_rkey = parse_at_uri(profile['links'][0]['uri'])
        link = repo.get_record('app.bsky.actor.link', link_rkey)
        self.assertEqual({
            '$type': 'app.bsky.actor.link',
            'url': 'https://new.com/',
            'title': 'Ms. ☕ Baz',
            'createdAt': '1970-01-01T00:00:00.000Z',
        }, link)
        self.assert_equals({
            **ACTOR_BSKY,
            'links': [{
                'uri': at_uri(did, 'app.bsky.actor.link', link_rkey),
                'cid': dag_cbor_cid(link).encode('base32'),
            }],
        }, profile)
        uri = at_uri(did, 'app.bsky.actor.profile', 'self')
        self.assertIn(Target(uri=uri, protocol='atproto'),
                      Object.get_by_id(id='https://new.com/').copies)

        self.assert_task(mock_create_task, 'poll-feed', domain='new.com')

        # check that AP conversion includes [Unofficial]
        actor = ActivityPub.convert(user.obj, from_user=user)
        self.assertEqual('Ms. ☕ Baz [Unofficial]', actor['name'])

    def test_get_or_create_www_uses_root_domain(self, mock_get, _):
        got = Web.get_or_create('www.user.com')
        self.assertEqual(self.user.key, got.key)
        self.assertIsNone(Web.get_by_id('www.user.com'))
        mock_get.assert_not_called()

    def test_bad_source_url(self, *mocks):
        self.user = self.make_user('fed.brid.gy', cls=Web)

        orig_count = Object.query().count()

        for data in [
                b'',
                {'source': 'bad'},
                {'source': 'https://'},
                {'source': 'http://user.com/not/https'},
                {'source': 'https://fed.brid.gy/r/https://user.com/foo'},
        ]:
            got = self.post('/webmention', data=data)
            self.assertEqual(400, got.status_code)
            self.assertEqual(orig_count, Object.query().count())

    def test_username(self, *mocks):
        self.assertEqual('user.com', self.user.username())

        self.user.obj = Object(id='a', as2={
            'type': 'Person',
            'name': 'foo',
            'url': ['bar'],
            'preferredUsername': 'baz',
        })
        self.assertEqual('user.com', self.user.username())

        # bad acct: URI, util.parse_acct_uri raises ValueError
        # https://console.cloud.google.com/errors/detail/CPLmrpzFs4qTUA;time=P30D?project=bridgy-federated
        self.user.obj.as2['url'].append('acct:@user.com')
        self.assertEqual('user.com', self.user.username())

        self.user.obj.as2['url'].append('acct:alice@foo.com')
        self.assertEqual('user.com', self.user.username())

        self.user.obj.as2['url'].append('acct:alice@user.com')
        self.assertEqual('alice', self.user.username())

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_webmention_make_task(self, mock_create_task, mock_get, mock_post):
        common.RUN_TASKS_INLINE = False
        mock_get.side_effect = [NOTE, ACTOR]

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })

        self.assertEqual(202, got.status_code)
        self.assert_task(mock_create_task, 'receive', obj_id='https://user.com/post',
                         authed_as='user.com', received_at='2022-01-02T03:04:05+00:00')
        self.assert_object('https://user.com/post', source_protocol='web',
                           mf2=NOTE_MF2, type='note', ignore=['our_as1'])
        self.assertEqual(NOW, self.user.key.get().last_webmention_in)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_webmention_make_task_changed(self, mock_create_task, mock_get, mock_post):
        common.RUN_TASKS_INLINE = False
        mock_get.side_effect = [NOTE, ACTOR]

        self.store_object(id='https://user.com/post', source_protocol='web', mf2={
            **NOTE_MF2,
            'properties': {
                **NOTE_MF2['properties'],
                'content': ['something else'],
            },
        })

        got = self.post('/webmention', data={'source': 'https://user.com/post'})

        self.assertEqual(202, got.status_code)
        self.assert_task(mock_create_task, 'receive', obj_id='https://user.com/post',
                         changed=True, authed_as='user.com',
                         received_at='2022-01-02T03:04:05+00:00')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_webmention_make_task_force(self, mock_create_task, mock_get, mock_post):
        common.RUN_TASKS_INLINE = False
        mock_get.side_effect = [NOTE, ACTOR]

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'force': '',
        })

        self.assertEqual(202, got.status_code)
        self.assert_task(mock_create_task, 'receive', obj_id='https://user.com/post',
                         force='', authed_as='user.com',
                         received_at='2022-01-02T03:04:05+00:00')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_webmention_make_task_delete(self, mock_create_task, mock_get, mock_post):
        common.RUN_TASKS_INLINE = False
        mock_get.return_value = requests_response('', status=410)

        got = self.post('/webmention', data={'source': 'https://user.com/post'})

        self.assertEqual(202, got.status_code)
        id = 'https://user.com/post#bridgy-fed-delete-2022-01-02T03:04:05+00:00'
        self.assert_task(mock_create_task, 'receive', id=id, source_protocol='web',
                         our_as1={
                             'id': id,
                             'objectType': 'activity',
                             'verb': 'delete',
                             'actor': 'https://user.com/',
                             'object': 'https://user.com/post',
                         }, authed_as='user.com',
                         received_at='2022-01-02T03:04:05+00:00')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_webmention_make_task_author_without_url(self, mock_create_task, mock_get,
                                                     mock_post):
        """We should store the default author so that the receive task sees it."""
        common.RUN_TASKS_INLINE = False
        mock_get.return_value = requests_response("""\
<html><body class="h-entry">
<p class="e-content">I hereby post</p>
<span class="p-author h-card">Alice</span>
<a href="http://localhost/"></a>
</body></html>
""", url='https://user.com/post')

        got = self.post('/webmention', data={'source': 'https://user.com/post'})

        self.assertEqual(202, got.status_code)
        self.assert_task(mock_create_task, 'receive', obj_id='https://user.com/post',
                         authed_as='user.com', received_at='2022-01-02T03:04:05+00:00')
        obj = Object.get_by_id('https://user.com/post')
        self.assertEqual(['user.com'], as1.get_owners(obj.as1))

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_webmention_read_only(self, mock_create_task, mock_get, mock_post):
        common.RUN_TASKS_INLINE = False
        appengine_info.READ_ONLY = True

        got = self.post('/webmention', data={'source': 'https://user.com/post'})

        self.assertEqual(503, got.status_code)
        mock_get.assert_not_called()
        mock_create_task.assert_not_called()
        self.assertIsNone(self.user.key.get().last_webmention_in)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_webmention_make_task_internal(self, mock_create_task, mock_get, mock_post):
        common.RUN_TASKS_INLINE = False
        self.make_user('fed.brid.gy', cls=Web)
        source = 'https://fed.brid.gy/r/https://user.com/foo'
        mock_get.side_effect = [requests_response(NOTE_HTML, url=source), ACTOR]

        got = self.post('/webmention', data={'source': source},
                        headers={'Authorization': config.SECRET_KEY})

        self.assertEqual(202, got.status_code)
        self.assert_task(mock_create_task, 'receive', obj_id=source,
                         authed_as='fed.brid.gy',
                         received_at='2022-01-02T03:04:05+00:00')

    def test_webmention_source_on_our_domain_not_internal(self, mock_get, mock_post):
        """The internal param is ours; requests can't set it themselves."""
        self.make_user('fed.brid.gy', cls=Web)

        got = self.post('/webmention', data={
            'source': 'https://fed.brid.gy/r/https://user.com/foo',
            'internal': 'true',
        })
        self.assertEqual(400, got.status_code)
        mock_get.assert_not_called()

    def test_no_user(self, mock_get, mock_post):
        orig_count = Object.query().count()

        got = self.post('/webmention', data={'source': 'https://nope.com/post'})
        self.assertEqual(400, got.status_code)
        self.assertEqual(orig_count, Object.query().count())

    def test_source_fetch_fails(self, mock_get, mock_post):
        orig_count = Object.query().count()

        mock_get.side_effect = (
            requests_response(REPLY_HTML, status=405),
        )

        got = self.post('/webmention', data={'source': 'https://user.com/post'})
        self.assertEqual(502, got.status_code)
        self.assertEqual(orig_count, Object.query().count())

    def test_no_source_entry(self, mock_get, mock_post):
        orig_count = Object.query().count()

        mock_get.return_value = requests_response("""
<html>
<body>
<p>nothing to see here except <a href="http://localhost/">link</a></p>
</body>
</html>""", url='https://user.com/post')

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(400, got.status_code)
        mock_get.assert_has_calls((self.req('https://user.com/post'),))

    def test_no_targets(self, mock_get, mock_post):
        mock_get.return_value = requests_response("""
<html>
<body class="h-entry">
<p class="e-content">no one to send to!</p>
</body>
<a href="http://localhost/"></a>
</html>""", url='https://user.com/post')

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(204, got.status_code)

        mock_get.assert_has_calls((self.req('https://user.com/post'),))

    def test_bad_target_url(self, mock_get, mock_post):
        mock_get.side_effect = (
            requests_response(
                REPLY_HTML.replace('https://mas.to/toot', 'bad:nope')\
                          .replace('http://no.tt/fediverse', ''),
                content_type=CONTENT_TYPE_HTML, url='https://user.com/reply'),
            ValueError('foo bar'),  # AS2 fetch
            ValueError('foo bar'),  # HTML fetch
        )

        got = self.post('/webmention',
                        data={'source': 'https://user.com/reply'})
        self.assertEqual(204, got.status_code)

        self.assert_object('https://user.com/reply',
                           source_protocol='web',
                           type='comment',
                           users=[self.user.key],
                           in_reply_to=[Object(id='bad:nope/id').key,
                                        Object(id='https://user.com/reply').key],
                           deleted=False,
                           ignore=['mf2', 'our_as1'])

    def test_target_fetch_fails(self, mock_get, mock_post):
        mock_get.side_effect = [
            requests_response(
                REPLY_HTML.replace('https://mas.to/toot', 'bad:nope'),
                url='https://user.com/post'),
            # http://no.tt/fediverse AP protocol discovery
            requests.Timeout('foo bar'),
            # http://no.tt/fediverse web protocol discovery
            requests.Timeout('foo bar'),
        ]

        got = self.post('/webmention',
                               data={'source': 'https://user.com/reply'})
        self.assertEqual(204, got.status_code)

    def test_target_fetch_has_no_content_type(self, mock_get, mock_post):
        Object(id='http://no.tt/fediverse', mf2=NOTE_MF2, source_protocol='web').put()

        no_content_type = requests_response(REPLY_HTML, content_type='')

        mock_get.side_effect = (
            requests_response(REPLY_HTML, url='https://user.com/reply'),
            # requests:
            no_content_type,  # https://mas.to/toot AP protocol discovery
            no_content_type,  # https://mas.to/toot Web protocol discovery
            no_content_type,  # https://user.com/ webmention discovery
            no_content_type,  # http://no.tt/fediverse webmention discovery
        )
        got = self.post('/webmention', data={'source': 'https://user.com/reply'})
        self.assertEqual(204, got.status_code)
        mock_post.assert_not_called()

    def test_missing_backlink(self, mock_get, mock_post):
        orig_count = Object.query().count()

        mock_get.return_value = requests_response(
            REPLY_HTML.replace('<a href="http://localhost/"></a>', ''),
            url='https://user.com/reply')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(400, got.status_code)
        self.assertEqual(orig_count, Object.query().count())

        mock_get.assert_has_calls((self.req('https://user.com/reply'),))

    def test_backlink_without_trailing_slash(self, mock_get, mock_post):
        mock_get.return_value = requests_response(
            REPLY_HTML.replace('<a href="http://localhost/"></a>',
                               '<a href="http://localhost"></a>'),
            content_type=CONTENT_TYPE_HTML, url='https://user.com/reply')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(204, got.status_code)

    def test_create_reply(self, mock_get, mock_post):
        mock_get.side_effect = ACTIVITYPUB_GETS
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/reply'),
            self.as2_req('http://no.tt/fediverse'),
            self.req('http://no.tt/fediverse'),
            self.as2_req('https://mas.to/toot/id'),
            self.as2_req('https://mas.to/author'),
        ))

        self.assert_ap_deliveries(mock_post, ['https://mas.to/inbox'], AS2_CREATE)

        author = ndb.Key(ActivityPub, 'https://mas.to/author')
        self.assert_object('https://user.com/reply',
                           source_protocol='web',
                           our_as1=REPLY_AS1,
                           users=[self.user.key],
                           notify=[author],
                           type='comment',
                           deleted=False,
                           )
    def test_update_reply(self, mock_get, mock_post):
        self.make_followers()

        mf2 = {
            'properties': {
                'content': ['other'],
            },
        }
        Object(id='https://user.com/reply', mf2=mf2).put()

        mock_get.side_effect = ACTIVITYPUB_GETS
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        self.assertEqual(1, mock_post.call_count)
        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals(AS2_UPDATE, json_loads(kwargs['data']))

    def test_redo_repost_isnt_update(self, mock_get, mock_post):
        """Like and Announce shouldn't use Update, they should just resend as is."""
        Object(id='https://user.com/repost', mf2={}).put()

        mock_get.side_effect = [REPOST, TOOT_AS2, ACTOR, ACTOR]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/repost',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)
        self.assert_ap_deliveries(mock_post, ['https://mas.to/inbox'], REPOST_AS2,
                               ignore=['cc'])

    def test_skip_update_if_already_handled_and_content_unchanged(
            self, mock_get, mock_post):
        """https://github.com/snarfed/bridgy-fed/issues/78"""
        self.store_object(id='https://user.com/reply', mf2=REPLY_MF2)

        key = protocol.activity_id_memcache_key('https://user.com/reply')
        memcache.memcache.set(key, 'leased')

        mock_get.side_effect = ACTIVITYPUB_GETS

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(204, got.status_code)
        mock_post.assert_not_called()

    def test_create_if_fetched_but_not_yet_handled(self, mock_get, mock_post):
        """https://github.com/snarfed/bridgy-fed/issues/1835"""
        self.store_object(id='https://user.com/reply', mf2=REPLY_MF2)
        self.test_create_reply()

    def test_force_with_content_unchanged_sends_create(self, mock_get, mock_post):
        Object(id='https://user.com/reply', mf2=REPLY_MF2).put()

        mock_get.side_effect = ACTIVITYPUB_GETS
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
            'force': '',
        })
        self.assertEqual(202, got.status_code)

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals(AS2_CREATE, json_loads(kwargs['data']))

    def test_create_reply_attributed_to_id_only(self, mock_get, mock_post):
        """Based on PeerTube's AS2.

        https://github.com/snarfed/bridgy-fed/issues/40
        """
        toot_as2_data = copy.deepcopy(TOOT_AS2_DATA)
        del toot_as2_data['actor']
        toot_as2_data['attributedTo'] = {
            'type': 'Person',
            'id': 'https://mas.to/author',
        }

        mock_get.side_effect = [
            REPLY,
            NOT_FEDIVERSE,  # AP
            NOT_FEDIVERSE,  # Web
            self.as2_resp(toot_as2_data),  # AP
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/reply'),
            self.as2_req('http://no.tt/fediverse'),
            self.req('http://no.tt/fediverse'),
            self.as2_req('https://mas.to/toot/id'),
            self.as2_req('https://mas.to/author'),
        ))

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals(AS2_CREATE, json_loads(kwargs['data']))

    def test_repost(self, mock_get, mock_post):
        self._test_repost(REPOST_HTML, REPOST_AS2, mock_get, mock_post)

    def test_repost_composite_hcite(self, mock_get, mock_post):
        self._test_repost(REPOST_HCITE_HTML, REPOST_AS2, mock_get, mock_post)

    def _test_repost(self, html, expected_as2, mock_get, mock_post):
        self.make_followers()

        REPOSTED_ACTOR = self.as2_resp({
            'type': 'Person',
            'name': 'Mas To Foo',
            'id': 'https://mas.to/@foo',
            'inbox': 'https://mas.to/inbox',
        })
        mock_get.side_effect = [
            requests_response(html, url='https://user.com/repost'),
            TOOT_AS2,
            ACTOR,  # webmention task
            ACTOR,  # send task
            REPOSTED_ACTOR,
            REPOSTED_ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/repost',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/repost'),
            self.as2_req('https://mas.to/toot/id'),
            self.as2_req('https://mas.to/author'),
        ))

        inboxes = ('https://inbox', 'https://public/inbox',
                   'https://shared/inbox', 'https://mas.to/inbox')
        self.assert_ap_deliveries(mock_post, inboxes, expected_as2)

        for args, kwargs in mock_get.call_args_list[1:]:
            with self.subTest(url=args[0]):
                self.assert_cavage_signed_by(self.user, 'GET', args[0], kwargs)

        mf2 = util.parse_mf2(html)['items'][0]
        author_key = ndb.Key('ActivityPub', 'https://mas.to/author')
        self.assert_object('https://user.com/repost',
                           users=[self.user.key],
                           notify=[author_key],
                           source_protocol='web',
                           mf2=mf2,
                           type='share',
                           ignore=['our_as1'],
                           )

    def test_link_rel_alternate_as2(self, mock_get, mock_post):
        mock_get.side_effect = [
            REPLY,
            NOT_FEDIVERSE,  # AP
            NOT_FEDIVERSE,  # Web
            TOOT_HTML,      # AP
            TOOT_AS2,       # AP via rel-alternate
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/reply'),
            self.as2_req('http://no.tt/fediverse'),
            self.req('http://no.tt/fediverse'),
            self.as2_req('https://mas.to/toot/id'),
            self.as2_req('https://mas.to/toot/id', headers=as2.CONNEG_HEADERS),
            self.as2_req('https://mas.to/author'),
        ))

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals(AS2_CREATE, json_loads(kwargs['data']))

    def test_create_reply_in_reply_to_user_facing_url(self, mock_get, mock_post):
        """u-in-reply-to is the original's user-facing URL, not its AS2 id."""
        mock_get.side_effect = [
            requests_response(
                REPLY_HTML.replace('https://mas.to/toot/id', 'https://mas.to/toot'),
                url='https://user.com/reply'),
        ] + ACTIVITYPUB_GETS[1:]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/reply',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        reply = Object.get_by_id('https://user.com/reply')
        self.assert_equals(['http://no.tt/fediverse', 'https://mas.to/toot/id'],
                           reply.as1['inReplyTo'])
        self.assert_equals([ndb.Key(Object, 'http://no.tt/fediverse'),
                            ndb.Key(Object, 'https://mas.to/toot/id')],
                           reply.in_reply_to)

    def test_like_stored_object(self, mock_get, mock_post):
        Object(id='https://mas.to/toot', source_protocol='ap').put()
        Object(id='https://user.com/', mf2=ACTOR_MF2).put()
        mock_get.side_effect = [
            LIKE,
            ACTOR_HTML_RESP,
        ]

        got = self.post('/webmention', data={
            'source': 'https://user.com/like',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(204, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/like'),
        ))
        mock_post.assert_not_called()

        self.assert_object('https://user.com/like',
                           users=[self.user.key],
                           source_protocol='web',
                           mf2=LIKE_MF2,
                           type='like',
                           ignore=['our_as1'],
                           )

    def test_post_type_discovery_multiple_types(self, mock_get, mock_post):
        self.make_followers()

        mock_get.return_value = requests_response(
            NOTE_HTML.replace('<a href="http://localhost/"></a>', """
  <a class="u-like-of" href="https://alice.com/post"></a>
  <a class="u-repost-of" href="http://bob.com/post"></a>
  <a class="u-url" href=""></a>
  <a href="http://localhost/"></a>
"""))

        got = self.post('/webmention', data={
            'source': 'https://user.com/multiple',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        inboxes = ['https://inbox', 'https://public/inbox', 'https://shared/inbox']
        self.assert_ap_deliveries(mock_post, inboxes, {
            '@context': as2.CONTEXT,
            'type': 'Announce',
            'id': 'http://localhost/r/https://user.com/multiple',
            'actor': 'http://localhost/user.com',
            'content': '<p>hello i am a post</p>',
            'contentMap': {'en': '<p>hello i am a post</p>'},
            'name': 'hello i am a post',
            'object': 'http://localhost/r/http://bob.com/post',
            'url': {
                'type': 'Link',
                'rel': 'canonical',
                'href': 'https://user.com/multiple',
                'mediaType': 'text/html',
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
            'cc': ['http://localhost/user.com',
                   'https://www.w3.org/ns/activitystreams#Public'],
        })

    def test_create_default_url_to_wm_source(self, mock_get, mock_post):
        """Source post has no u-url. AS2 id should default to webmention source."""
        missing_url = requests_response("""\
<html>
<body class="h-entry">
<a class="u-repost-of p-name" href="https://mas.to/toot/id">reposted!</a>
<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</body>
</html>
""", url='https://user.com/repost')
        mock_get.side_effect = [missing_url, TOOT_AS2, ACTOR, ACTOR]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/repost',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals(REPOST_AS2, json_loads(kwargs['data']))

    def test_create_with_other_u_url(self, mock_get, mock_post):
        """Source post u-url points elsewhere. AS2 id should be webmention source."""
        missing_url = requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="https://unused"></a>
<a class="u-repost-of p-name" href="https://mas.to/toot/id">reposted!</a>
<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>
<a href="http://localhost/"></a>
</body>
</html>
""", url='https://user.com/repost')
        mock_get.side_effect = [missing_url, TOOT_AS2, ACTOR, ACTOR]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/repost',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals({
            **REPOST_AS2,
            'url': ['http://localhost/r/https://unused', REPOST_AS2['url']],
        }, json_loads(kwargs['data']))

    def test_create_author_only_url(self, mock_get, mock_post):
        """Mf2 author property is just a URL. We should run full authorship.

        https://indieweb.org/authorship
        """
        repost = requests_response("""\
<html>
<body class="h-entry">
<a class="u-repost-of p-name" href="https://mas.to/toot">reposted!</a>
<a class="u-author" href="https://user.com/"></a>
<a href="http://localhost/"></a>
</body>
</html>
""", url='https://user.com/repost')
        mock_get.side_effect = [repost, ACTOR, TOOT_AS2, ACTOR, ACTOR]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/repost',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals(REPOST_AS2, json_loads(kwargs['data']))

    def test_create_no_author(self, mock_get, mock_post):
        """No mf2 author. We should default to the user's homepage."""
        mock_get.side_effect = [
            requests_response("""\
<html>
<body class="h-entry">
<a class="u-repost-of p-name" href="https://mas.to/toot/id">reposted!</a>
<a href="http://localhost/"></a>
</body>
</html>
""", url='https://user.com/repost'),
            NOT_FEDIVERSE,
            TOOT_AS2,
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/repost',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        repost_mf2 = copy.deepcopy(REPOST_MF2)
        repost_mf2['properties']['author'] = ['https://user.com/']
        self.assert_object('https://user.com/repost',
                           users=[self.user.key],
                           source_protocol='web',
                           mf2=repost_mf2,  # includes author https://user.com/
                           type='share',
                           notify=[ndb.Key('ActivityPub', 'https://mas.to/author')],
                           ignore=['our_as1'],
                           )

    def test_create_non_domain_author(self, mock_get, mock_post):
        """Author is a page on the user's domain."""
        self.make_followers()

        mock_get.side_effect = [
            requests_response(NOTE_HTML.replace(
                '<a class="p-author h-card" href="https://user.com/">',
                '<a class="p-author h-card" href="https://user.com/hcard">'
            ), url='https://user.com/post'),
            ACTOR_HTML_RESP,
            TOOT_AS2,
            ACTOR,
        ]

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        self.assert_object('https://user.com/post',
                           source_protocol='web',
                           our_as1=NOTE_AS1,
                           type='note',
                           users=[self.user.key],
                           deleted=False,
                           )

    def test_create_author_different_domain(self, mock_get, mock_post):
        """Author URL is on a completely different domain than the source URL.

        Should succeed; should not fail auth with 299.

        https://github.com/snarfed/bridgy-fed/issues/1512
        """
        self.make_followers()

        html = NOTE_HTML.replace(
            '<a class="p-author h-card" href="https://user.com/">',
            '<a class="p-author h-card" href="https://other.com/">',
        )
        mock_get.side_effect = [
            requests_response(html, url='https://user.com/post'),
            ACTOR_HTML_RESP,
            TOOT_AS2,
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

    def test_create_post_use_instead_strip_www(self, mock_get, mock_post):
        self.user.obj.mf2 = {
            'type': ['h-card'],
            'properties': {
                'url': ['https://unused'],
                'name': ['Ms. ☕ Baz'],
            },
            # this is the key part to test; Object.as1 uses this as id
            'url': 'https://www.user.com/',
        }
        self.user.obj.put()
        self.make_user('www.user.com', cls=Web, use_instead=self.user.key)
        self.make_followers()

        note_html = NOTE_HTML.replace('https://user.com/', 'https://www.user.com/')
        mock_get.side_effect = [
            requests_response(note_html, url='https://www.user.com/post'),
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://www.user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://www.user.com/post'),
        ))

        inboxes = ('https://inbox', 'https://public/inbox', 'https://shared/inbox')
        create_as2 = copy.deepcopy(CREATE_AS2)
        create_as2['id'] = 'http://localhost/r/https://www.user.com/post#bridgy-fed-create-2022-01-02T03:04:05+00:00'
        create_as2['object']['id'] = 'http://localhost/r/https://www.user.com/post'
        create_as2['object']['replies'] = 'http://localhost/ap/replies/aHR0cHM6Ly93d3cudXNlci5jb20vcG9zdA=='
        create_as2['object']['url']['href'] = 'https://www.user.com/post'
        self.assert_ap_deliveries(mock_post, inboxes, create_as2)

    def test_create_post(self, mock_get, mock_post):
        mock_get.return_value = NOTE
        mock_post.return_value = requests_response('abc xyz')
        self.make_followers()

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/post'),
        ))
        inboxes = ('https://inbox', 'https://public/inbox', 'https://shared/inbox')
        self.assert_ap_deliveries(mock_post, inboxes, CREATE_AS2)

        self.assert_object('https://user.com/post',
                           our_as1=NOTE_AS1,
                           type='note',
                           source_protocol='web',
                           users=[self.user.key],
                           deleted=False,
                           )

    def test_create_post_homepage_query_param(self, mock_get, mock_post):
        self.make_followers()

        mock_get.return_value = requests_response(
            NOTE_HTML, url='https://user.com/?post=1')

        got = self.post('/webmention', data={
            'source': 'https://user.com/?post=1',
            'target': 'https://fed.brid.gy/',
        })
        self.assert_equals(202, got.status_code)
        self.assert_object('https://user.com/?post=1',
                           type='note',
                           source_protocol='web',
                           users=[self.user.key],
                           deleted=False,
                           mf2=NOTE_MF2,
                           ignore=['our_as1'],
                           )

    def test_create_post_homepage_fragment(self, mock_get, mock_post):
        self.make_followers()

        mock_get.return_value = requests_response(
            HENTRY_WITH_ID_HTML, url='https://user.com/')

        got = self.post('/webmention', data={
            'source': 'https://user.com/#post1',
            'target': 'https://fed.brid.gy/',
        })
        self.assert_equals(202, got.status_code)
        self.assert_object('https://user.com/#post1',
                           type='note',
                           source_protocol='web',
                           users=[self.user.key],
                           deleted=False,
                           mf2=HENTRY_WITH_ID_MF2,
                           ignore=['our_as1'],
                           )

    def test_update_post(self, mock_get, mock_post):
        mock_get.return_value = NOTE
        mock_post.return_value = requests_response('abc xyz')

        mf2 = copy.deepcopy(NOTE_MF2)
        mf2['properties']['content'] = ['different']
        Object(id='https://user.com/post', users=[self.user.key], mf2=mf2).put()

        self.make_followers()

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/post'),
        ))
        inboxes = ('https://inbox', 'https://public/inbox', 'https://shared/inbox')
        self.assert_ap_deliveries(mock_post, inboxes, UPDATE_AS2)
        self.assert_object(
            'https://user.com/post',
            source_protocol='web',
            our_as1={
                **NOTE_AS1,
                'updated': '2022-01-02T03:04:05+00:00',
            },
            type='note',
            users=[self.user.key],
            deleted=False,
        )

    def test_create_with_image(self, mock_get, mock_post):
        create_html = NOTE_HTML.replace(
            '</body>', '<img class="u-photo" src="http://im/age" />\n</body>')
        mock_get.side_effect = [
            requests_response(create_html, url='https://user.com/post',
                              content_type=CONTENT_TYPE_HTML),
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz ')

        Follower.get_or_create(
            to=self.user,
            from_=self.make_user('https://a/b', cls=ActivityPub,
                                 obj_as2={'inbox': 'https://inbox'}))
        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        self.assertEqual(('https://inbox',), mock_post.call_args[0])
        create = copy.deepcopy(CREATE_AS2)
        create['object'].update({
            'image': {'url': 'http://im/age', 'type': 'Image'},
            'attachment': [{'url': 'http://im/age', 'type': 'Image'}],
        })
        self.assert_equals(create, json_loads(mock_post.call_args[1]['data']))

    def test_follow(self, mock_get, mock_post):
        mock_get.side_effect = [FOLLOW, ACTOR, ACTOR, WEBMENTION_REL_LINK]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/follow'),
            self.as2_req('https://mas.to/mrs-foo'),
        ))

        self.assert_ap_deliveries(mock_post, ['https://mas.to/inbox'], FOLLOW_AS2)

        follow_as1 = copy.deepcopy(FOLLOW_AS1)
        follow_as1['actor']['id'] = 'https://user.com/'
        obj = self.assert_object('https://user.com/follow',
                                 users=[self.user.key],
                                 notify=[self.mrs_foo],
                                 source_protocol='web',
                                 our_as1=follow_as1,
                                 type='follow',
                                 ignore=['our_as1'],
                                 )

        to = self.assert_user(ActivityPub, 'https://mas.to/mrs-foo',
                              has_object_feed_followers_on=['web'],
                              obj_as2={
            '@context': as2.CONTEXT + [
                as2.DISCOVERABLE_INDEXABLE_CONTEXT,
                as2.PROPERTY_VALUE_CONTEXT,
            ],
            'type': 'Person',
            'id': 'https://mas.to/mrs-foo',
            'name': 'Mrs. ☕ Foo',
            'image': {'url': 'http://pic/', 'type': 'Image'},
            'icon': {'url': 'http://pic/', 'type': 'Image'},
            'inbox': 'https://mas.to/inbox',
            'discoverable': True,
            'indexable': True,
        })

        followers = Follower.query().fetch()
        self.assertEqual(1, len(followers))
        self.assertEqual(self.user.key, followers[0].from_)
        self.assertEqual(to.key, followers[0].to)
        self.assert_equals(obj.key, followers[0].follow)

    def test_follow_profile_url_resolves_to_actor_id(self, mock_get, mock_post):
        # https://github.com/snarfed/bridgy-fed/issues/1172
        html = FOLLOW_HTML.replace('https://mas.to/mrs-foo',
                                   'https://mas.to/@mrs-foo')
        follow = requests_response(html, url='https://user.com/follow')
        mock_get.side_effect = [follow, ACTOR, ACTOR]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/follow'),
            self.as2_req('https://mas.to/@mrs-foo'),
        ))

        self.assert_ap_deliveries(mock_post, ['https://mas.to/inbox'], FOLLOW_AS2)

        followers = Follower.query().fetch()
        self.assertEqual(1, len(followers))
        self.assertEqual(self.user.key, followers[0].from_)
        self.assertEqual(ActivityPub(id='https://mas.to/mrs-foo').key,
                         followers[0].to)

    def test_follow_no_actor(self, mock_get, mock_post):
        self.user.obj_key = Object(id='a', as2=ACTOR_AS2).put()
        self.user.put()

        html = FOLLOW_HTML.replace(
            '<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>', '')
        follow = requests_response(html, url='https://user.com/follow',
                                   content_type=CONTENT_TYPE_HTML)

        mock_get.side_effect = [
            follow,
            ACTOR_HTML_RESP,  # authorship on follower
            ACTOR,  # followee AS2
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        args, kwargs = mock_post.call_args
        self.assertEqual(('https://mas.to/inbox',), args)
        self.assert_equals(FOLLOW_AS2, json_loads(kwargs['data']))

    def test_follow_no_target(self, mock_get, mock_post):
        self.make_followers()

        html = FOLLOW_HTML.replace(
            '<a class="u-follow-of" href="https://mas.to/mrs-foo"></a>',
            '<a class="u-follow-of"></a>')
        follow = requests_response(html, url='https://user.com/follow',
                                   content_type=CONTENT_TYPE_HTML)

        mock_get.side_effect = [follow, ACTOR]

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(204, got.status_code)
        mock_post.assert_not_called()

    def test_follow_fragment(self, mock_get, mock_post):
        mock_get.side_effect = [
            FOLLOW_FRAGMENT,
            ACTOR,
            ACTOR,
        ]
        mock_post.return_value = requests_response('abc xyz')

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow#2',
            'target': 'https://fed.brid.gy/',
        })
        self.assert_equals(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/follow'),
            self.as2_req('https://mas.to/mrs-foo'),
        ))

        self.assert_ap_deliveries(mock_post, ['https://mas.to/inbox'],
                                  FOLLOW_FRAGMENT_AS2)

        self.assert_object('https://user.com/follow#2',
                           users=[self.user.key],
                           notify=[self.mrs_foo],
                           source_protocol='web',
                           mf2=FOLLOW_FRAGMENT_MF2,
                           type='follow',
                           ignore=['our_as1'],
                           )

        followers = Follower.query().fetch()
        self.assert_equals(1, len(followers))
        self.assert_equals(self.user.key, followers[0].from_)
        self.assert_equals(ActivityPub(id='https://mas.to/mrs-foo').key,
                           followers[0].to)

    def test_follow_multiple(self, mock_get, mock_post):
        html = FOLLOW_HTML.replace(
            '<a class="u-follow-of" href="https://mas.to/mrs-foo"></a>',
            '<a class="u-follow-of" href="https://mas.to/mrs-foo"></a> '
            '<a class="u-follow-of" href="https://mas.to/mr-biff"></a>')

        biff = self.as2_resp({
                'type': 'Person',
                'id': 'https://mas.to/mr-biff',
                'name': 'Mr. ☕ Biff',
                'image': 'http://pic',
                'inbox': 'https://mas.to/inbox/biff',
            })
        mock_get.side_effect = [
            requests_response(
                html, url='https://user.com/follow',
                content_type=CONTENT_TYPE_HTML),
            ACTOR,
            biff,
        ]
        mock_post.return_value = requests_response('unused')

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/follow'),
            self.as2_req('https://mas.to/mrs-foo'),
            self.as2_req('https://mas.to/mr-biff'),
        ))

        self.assertCountEqual([
            (('https://mas.to/inbox',), FOLLOW_AS2),
            (('https://mas.to/inbox/biff',), {
                **FOLLOW_AS2,
                'object': 'https://mas.to/mr-biff',
            }),
        ], [(args, json_loads(kwargs['data']))
            for args, kwargs in mock_post.call_args_list])

        mf2 = util.parse_mf2(html)['items'][0]
        mr_biff = ndb.Key(ActivityPub, 'https://mas.to/mr-biff')
        obj = self.assert_object('https://user.com/follow',
                                 users=[self.user.key],
                                 notify=[self.mrs_foo, mr_biff],
                                 source_protocol='web',
                                 mf2=mf2,
                                 type='follow',
                                 ignore=['our_as1'],
                                 )

        followers = Follower.query().fetch()
        # Queries without an explicit sort order may return either follower first.
        self.assertCountEqual([
            (self.user.key, mr_biff, obj.key),
            (self.user.key, self.mrs_foo, obj.key),
        ], [(f.from_, f.to, f.follow) for f in followers])

    def test_error_fragment_missing(self, mock_get, mock_post):
        mock_get.return_value = requests_response(
            FOLLOW_FRAGMENT_HTML, url='https://user.com/follow',
            content_type=CONTENT_TYPE_HTML)

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow#3',
            'target': 'https://fed.brid.gy/',
        })
        self.assert_equals(400, got.status_code)
        mock_get.assert_has_calls((
            self.req('https://user.com/follow'),
        ))

    def test_delete(self, mock_get, mock_post):
        mock_get.return_value = requests_response('"unused"', status=410,
                                                  url='http://final/delete')
        mock_post.return_value = requests_response('unused', status=200)
        Object(id='https://user.com/post', mf2=NOTE_MF2, source_protocol='web').put()

        self.make_followers()

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code, got.text)

        inboxes = ('https://inbox', 'https://public/inbox', 'https://shared/inbox')
        self.assert_ap_deliveries(mock_post, inboxes, DELETE_AS2)
        self.assertTrue(Object.get_by_id('https://user.com/post').deleted)

    def test_delete_no_object(self, mock_get, mock_post):
        mock_get.return_value = requests_response('"unused"', status=410,
                                                  url='http://final/delete')

        got = self.post('/webmention', data={
            'source': 'https://user.com/post',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(204, got.status_code, got.text)
        mock_post.assert_not_called()

    def test_delete_web_actor(self, mock_get, mock_post):
        mock_get.return_value = requests_response('')  # https://user.com/#delete
        mock_post.return_value = requests_response('unused', status=200)

        self.user.obj.copies = [Target(protocol='fake', uri='fake:user.com')]
        alice = self.make_user('fake:foo', cls=Fake)
        follower = Follower.get_or_create(to=self.user, from_=alice)

        body, status = Web.receive(Object(id='https://user.com/#delete', our_as1={
            'objectType': 'activity',
            'verb': 'delete',
            'actor': 'user.com',
            'object': 'user.com',
        }), authed_as='user.com')
        self.assertEqual(202, status, body)

        self.assertTrue(Object.get_by_id('https://user.com/').deleted)
        self.assertEqual('inactive', follower.key.get().status)

    def test_webmention_home_page_404_doesnt_delete_user(self, mock_get, mock_post):
        mock_get.return_value = requests_response('', status=404)
        self.make_followers()

        self.user.enabled_protocols = ['efake']
        self.user.copies = [Target(protocol='efake', uri='efake:user')]
        self.user.put()

        got = self.post('/webmention', data={
            'source': 'https://user.com/',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(502, got.status_code, got.text)

        user = self.user.key.get()
        self.assertIsNone(user.status)
        mock_post.assert_not_called()
        self.assertEqual([], ExplicitFake.sent)

    def test_inbox_delivery_error(self, mock_get, mock_post):
        mock_get.side_effect = [FOLLOW, ACTOR, ACTOR]
        mock_post.return_value = requests_response(
            'abc xyz', status=405, url='https://mas.to/inbox')

        got = self.post('/webmention', data={
            'source': 'https://user.com/follow',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/follow'),
            self.as2_req('https://mas.to/mrs-foo'),
        ))

        self.assert_ap_deliveries(mock_post, ['https://mas.to/inbox'], FOLLOW_AS2)

        self.assert_object('https://user.com/follow',
                           users=[self.user.key],
                           notify=[self.mrs_foo],
                           source_protocol='web',
                           mf2=FOLLOW_MF2,
                           type='follow',
                           ignore=['our_as1'],
                           )

    def test_repost_twitter_blocklisted(self, *mocks):
        self._test_repost_blocklisted_error('https://twitter.com/foo', *mocks)

    def test_repost_bridgy_fed_blocklisted(self, *mocks):
        self._test_repost_blocklisted_error('https://fed.brid.gy/foo', *mocks)

    def _test_repost_blocklisted_error(self, orig_url, mock_get, mock_post):
        """Reposts of non-fediverse (ie blocklisted) sites aren't yet supported."""
        repost_html = REPOST_HTML.replace('https://mas.to/toot', orig_url)
        repost_resp = requests_response(repost_html, url='https://user.com/repost')
        mock_get.side_effect = [repost_resp]

        got = self.post('/webmention', data={
            'source': 'https://user.com/repost',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(204, got.status_code)
        mock_post.assert_not_called()

    def test_update_profile(self, mock_get, mock_post):
        mock_get.side_effect = web_user_gets()
        mock_post.return_value = requests_response('abc xyz')
        Follower.get_or_create(to=self.user, from_=self.make_user(
            'http://c/cc', cls=ActivityPub, obj_as2={
                'endpoints': {
                    'sharedInbox': 'https://shared/inbox',
                },
            }))
        Follower.get_or_create(to=self.user, from_=self.make_user(
            'http://d/dd', cls=ActivityPub, obj_as2={'inbox': 'https://inbox'}))

        mf2 = copy.deepcopy(ACTOR_MF2)
        mf2['properties']['name'] = 'original'
        self.store_object(id='https://user.com/', mf2=mf2)

        got = self.post('/webmention', data={
            'source': 'https://user.com/',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)
        mock_get.assert_has_calls((
            self.req('https://user.com/'),
        ))

        id = 'https://user.com/#bridgy-fed-update-2022-01-02T03:04:05+00:00'
        wrapped_id = f'http://localhost/r/{id}'
        expected_as2 = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Update',
            'id': wrapped_id,
            'actor': 'http://localhost/user.com',
            'object': {
                **ACTOR_AS2,
                'attachment': ACTOR_AS2_FULL['attachment'],
                'url': ['http://localhost/r/https://user.com/', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'https://user.com/',
                    'mediaType': 'text/html',
                }],
                'updated': NOW.isoformat(),
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }
        self.assert_ap_deliveries(mock_post, ('https://shared/inbox', 'https://inbox'),
                                  expected_as2)

        # updated Web user
        ndb.context.get_context().cache.clear()
        expected_actor_as2 = {
            '@context': as2.CONTEXT + [
                as2.DISCOVERABLE_INDEXABLE_CONTEXT,
                as2.PROPERTY_VALUE_CONTEXT,
            ],
            'type': 'Person',
            'id': 'https://user.com/',
            'url': 'https://user.com/',
            'name': 'Ms. ☕ Baz',
            'attachment': [{
                'name': 'Ms. ☕ Baz',
                'type': 'PropertyValue',
                'value': '<a rel="me" href="https://user.com"><span class="invisible">https://</span>user.com</a>',
            }],
            'updated': '2022-01-02T03:04:05+00:00',
            'discoverable': True,
            'indexable': True,
        }
        self.assert_user(Web, 'user.com', obj_as2=expected_actor_as2,
                         has_redirects=True, last_webmention_in=NOW,
                         enabled_protocols=['activitypub'])

        # homepage object
        actor = {
            'objectType': 'person',
            'id': 'https://user.com/',
            'url': 'https://user.com/',
            'urls': [{'displayName': 'Ms. ☕ Baz', 'value': 'https://user.com/'}],
            'displayName': 'Ms. ☕ Baz',
            'updated': '2022-01-02T03:04:05+00:00',
        }
        self.assert_object('https://user.com/',
                           source_protocol='web',
                           our_as1=actor,
                           type='person',
                           users=[self.user.key],
                           deleted=False,
                           )

    def test_update_profile_homepage_no_mf2_or_metaformats(self, mock_get, mock_post):
        mock_get.return_value = requests_response("""
<html>
<body>
<p>nothing to see here except <a href="http://localhost/">link</a></p>
</body>
</html>""", url='https://user.com/')

        mock_post.return_value = requests_response('OK')
        Follower.get_or_create(to=self.user, from_=self.make_user(
            'http://d/dd', cls=ActivityPub, obj_as2={'inbox': 'https://inbox'}))

        got = self.post('/webmention', data={
            'source': 'https://user.com/',
            'target': 'https://fed.brid.gy/',
        })
        self.assertEqual(202, got.status_code)
        mock_get.assert_has_calls((
            self.req('https://user.com/'),
        ))

        update_as2 = {
            '@context': 'https://www.w3.org/ns/activitystreams',
            'type': 'Update',
            'id': f'http://localhost/r/https://user.com/#bridgy-fed-update-2022-01-02T03:04:05+00:00',
            'actor': 'http://localhost/user.com',
            'object': {
                **ACTOR_AS2_FULL,
                'name': 'user.com',
                'url': ['http://localhost/r/https://user.com/', {
                    'type': 'Link',
                    'rel': 'canonical',
                    'href': 'https://user.com/',
                    'mediaType': 'text/html',
                }],
                'updated': NOW.isoformat(),
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
            },
            'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }
        del update_as2['object']['endpoints']
        del update_as2['object']['followers']
        del update_as2['object']['following']
        self.assert_ap_deliveries(mock_post, ('https://inbox',), update_as2)

        # updated Web user
        self.assert_user(Web, 'user.com', has_redirects=True, last_webmention_in=NOW,
                         enabled_protocols=['activitypub'], obj_as2={
            '@context': [
                'https://www.w3.org/ns/activitystreams',
                as2.DISCOVERABLE_INDEXABLE_CONTEXT,
                as2.PROPERTY_VALUE_CONTEXT,
            ],
            'type': 'Person',
            'id': 'https://user.com/',
            'url': 'https://user.com/',
            'name': 'user.com',
            'discoverable': True,
            'indexable': True,
            'attachment': [{
                'name': 'Link',
                'type': 'PropertyValue',
                'value': '<a rel="me" href="https://user.com"><span class="invisible">https://</span>user.com</a>',
            }],
            'updated': NOW.isoformat(),
        })

    def test_update_profile_mf2_preserved(self, mock_get, mock_post):
        """After /update-profile, mf2 (and feed_url) should still work."""
        mock_get.return_value = requests_response(ACTOR_HTML_REL_FEED_URL,
                                                  url='https://user.com/')

        got = self.client.post('/web/user.com/update-profile')
        self.assertEqual(302, got.status_code)

        user = self.user.key.get()
        self.assertEqual(('https://foo/feed', 'atom'), user.feed_url())

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_keeps_other_changes_to_user(self, _, mock_get, __):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        # another request opts the user out while we're fetching their feed
        def get(*args, **kwargs):
            self.modify_elsewhere(self.user, manual_opt_out=True)
            return requests_response(status=304, headers={'ETag': '"abc123"'})

        mock_get.side_effect = get
        resp = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, resp.status_code)

        stored = self.user.key.get(use_cache=False, use_global_cache=False)
        self.assertTrue(stored.manual_opt_out)
        self.assertEqual('"abc123"', stored.feed_etag)
        self.assertEqual(NOW, stored.last_polled_feed)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_atom(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.last_polled_feed = NOW
        self.user.put()
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
  <link rel="alternate" type="text/html" href="https://user.com/post" />
  <content>I hereby ☕ post</content>
</entry>
"""
        mock_get.side_effect = [
            requests_response(feed, headers={
                'Content-Type': atom.CONTENT_TYPE,
                'Last-Modified': 'Sat, 01 Jan 2024 01:02:03 GMT',
                'ETag': '"abc123"',
            }),
            # fetch post to look for image
            WEBMENTION_NO_REL_LINK,
        ]
        # order matters here for assert_task below
        post_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://user.com/post',
            'url': 'https://user.com/post',
            'object':{
                'objectType': 'note',
                'id': 'https://user.com/post',
                'url': 'https://user.com/post',
                'content': 'I hereby ☕ post',
                'author': {'id': 'https://user.com/'},
            },
            'actor': {'id': 'https://user.com/'},
        }

        got = self.post('/queue/poll-feed', data={
            'domain': 'user.com',
            'last_polled': NOW.isoformat(),
        })
        self.assertEqual(200, got.status_code)

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertEqual('https://user.com/post', user.feed_last_item)
        self.assertEqual('"abc123"', user.feed_etag)
        self.assertEqual('Sat, 01 Jan 2024 01:02:03 GMT', user.feed_last_modified)

        mock_get.assert_has_calls((
            self.req('https://foo/feed'),
        ))
        self.assert_task(mock_create_task, 'receive', id='https://user.com/post',
                         source_protocol='web', our_as1=post_as1,
                         authed_as='user.com', received_at='2022-01-02T03:04:05+00:00')

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_atom_bad_published_timestamps(self, mock_create_task,
                                                     mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.last_polled_feed = NOW
        self.user.put()
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/a" />
  <content>I hereby ☕ post</content>
  <published>nope nope</published>
</entry>
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/b" />
  <content>ok then</content>
  <published>2024-13-99</published>
</entry>
</feed>
"""
        # mock_get.return_value = requests_response()
        mock_get.side_effect = [
            requests_response(feed, headers={'Content-Type': atom.CONTENT_TYPE}),
            # fetch post to look for image
            WEBMENTION_NO_REL_LINK,
            WEBMENTION_NO_REL_LINK,
        ]

        got = self.post('/queue/poll-feed', data={
            'domain': 'user.com',
            'last_polled': NOW.isoformat(),
        })
        self.assertEqual(200, got.status_code)

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertEqual('https://user.com/a', user.feed_last_item)

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_rss(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.last_polled_feed = NOW
        self.user.put()
        self.user.obj.mf2 = {
            **ACTOR_MF2,
            'rel-urls': {
                'https://foo/rss': {'rels': ['alternate'], 'type': rss.CONTENT_TYPE},
            },
        }
        self.user.obj.put()

        feed = """\
<?xml version='1.0' encoding='UTF-8'?>
<rss version="2.0">
<channel>
  <item>
    <guid>http://po.st/a</guid>
    <description>I hereby ☕ post a</description>
    <pubDate>Tue, 08 Dec 2012 08:00:00 +0000</pubDate>
  </item>
  <item>
    <guid>http://po.st/b</guid>
    <description>I hereby ☕ post b</description>
    <pubDate>Tue, 07 Dec 2012 22:00:00</pubDate>
  </item>
  <item>
    <guid>http://po.st/c</guid>
    <description>I hereby ☕ post c</description>
    <pubDate>Tue, 08 Dec 2012 04:00:00 +0000</pubDate>
  </item>
</channel>
</rss>
"""
        mock_get.side_effect = [
            requests_response(feed, headers={'Content-Type': rss.CONTENT_TYPE}),
            # fetch posts to look for images
            WEBMENTION_NO_REL_LINK,
            WEBMENTION_NO_REL_LINK,
            WEBMENTION_NO_REL_LINK,
        ]

        got = self.post('/queue/poll-feed', data={
            'domain': 'user.com',
            'last_polled': NOW.isoformat(),
        })
        self.assertEqual(200, got.status_code)

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertEqual('http://po.st/a', user.feed_last_item)

        mock_get.assert_has_calls((
            self.req('https://foo/rss'),
        ))

        for i, (id, published) in enumerate([
                ('a', '2012-12-08T08:00:00+00:00'),
                ('b', '2012-12-07T22:00:00'),
                ('c', '2012-12-08T04:00:00+00:00')]):
            url = f'http://po.st/{id}'
            expected_as1 = {
                'objectType': 'activity',
                'verb': 'post',
                'id': url,
                'url': url,
                'actor': {'id': 'https://user.com/'},
                'object':{
                    'objectType': 'note',
                    'id': url,
                    'url': url,
                    'author': {'id': 'https://user.com/'},
                    'content': f'I hereby ☕ post {id}',
                    'published': published,
                },
            }
            # b and c get rate limited
            if id == 'a':
                timing_params = {'received_at': '2022-01-02T03:04:05+00:00'}
            if id == 'b':
                timing_params = {'eta_seconds': int(NOW.timestamp() + 5)}
            elif id == 'c':
                timing_params = {'eta_seconds': int(NOW.timestamp() + 10)}
            with self.subTest(id=id):
                self.assert_task(mock_create_task, 'receive', id=url,
                                 our_as1=expected_as1, source_protocol='web',
                                 authed_as='user.com', **timing_params)

        # delay is average of 10h and 6h between posts (b's naive timestamp
        # treated as UTC)
        expected_eta = NOW_SECONDS + timedelta(hours=8).total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_xml_content_type(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
<uri>https://user.com/post</uri>
<content>I hereby ☕ post</content>
</entry>
"""
        mock_get.side_effect = [
            requests_response(
                feed, headers={'Content-Type': 'application/xml; charset=utf-8'}),
            # fetch post to look for image
            WEBMENTION_NO_REL_LINK,
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)
        self.assertEqual(NOW, self.user.key.get().last_polled_feed)

        mock_get.assert_has_calls((
            self.req('https://foo/feed'),
        ))

        queue, body = self.parse_tasks(mock_create_task)[0]
        self.assertEqual('receive', queue)
        self.assertEqual('https://user.com/post', body['id'])

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_use_url_as_id(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
  <id>tag:user.com,2999:abc</id>
  <link rel="alternate" type="text/html" href="https://user.com/post" />
  <content>I hereby ☕ post</content>
</entry>
"""
        mock_get.side_effect = [
            requests_response(feed, headers={'Content-Type': atom.CONTENT_TYPE}),
            # fetch post to look for image
            WEBMENTION_NO_REL_LINK,
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertEqual('https://user.com/post', user.feed_last_item)

        mock_get.assert_has_calls((
            self.req('https://foo/feed'),
        ))

        expected_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://user.com/post',
            'url': 'https://user.com/post',
            'actor': {'id': 'https://user.com/'},
            'object':{
                'objectType': 'note',
                'id': 'https://user.com/post',
                'url': 'https://user.com/post',
                'author': {'id': 'https://user.com/'},
                'content': 'I hereby ☕ post',
            },
        }
        self.assert_task(mock_create_task, 'receive', id='https://user.com/post',
                         our_as1=expected_as1, source_protocol='web',
                         authed_as='user.com', received_at='2022-01-02T03:04:05+00:00')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_hfeed(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_HFEED
        self.user.obj.put()

        mock_get.side_effect = [
            requests_response(ACTOR_HTML_HFEED, url='https://user.com/'),
            # fetch post to look for image
            WEBMENTION_NO_REL_LINK,
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertIsNone(user.feed_last_item)

        mock_get.assert_has_calls((
            self.req('https://user.com/'),
        ))

        expected_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://user.com/post',
            'actor': {'id': 'https://user.com/'},
            'object':{
                'objectType': 'note',
                'id': 'https://user.com/post',
                'url': 'https://user.com/post',
                'author': {'id': 'https://user.com/'},
                'content': 'I hereby ☕ post',
                'content_is_html': True,
            },
        }
        self.assert_task(mock_create_task, 'receive', id='https://user.com/post',
                         our_as1=expected_as1, source_protocol='web',
                         authed_as='user.com', received_at='2022-01-02T03:04:05+00:00')

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_hfeed_hevents(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_HFEED
        self.user.obj.put()

        mock_get.side_effect = [
            requests_response("""\
<html>
<body>
<div class="h-feed">
<article class="h-event">
<a class="u-url p-name" href="/party">Big ☕ party</a>
<time class="dt-start" datetime="2022-02-03T18:00:00+00:00"></time>
<time class="dt-end" datetime="2022-02-03T22:00:00+00:00"></time>
<div class="e-content">Come one, come all</div>
</article>
<article class="h-event">
<a class="u-url p-name" href="/meetup">Small meetup</a>
<time class="dt-start" datetime="2022-01-05T12:00:00+00:00"></time>
</article>
</div>
</body>
</html>
""", url='https://user.com/'),
            # fetch posts to look for images
            WEBMENTION_NO_REL_LINK,
            WEBMENTION_NO_REL_LINK,
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)
        self.assertIsNone(self.user.key.get().feed_last_item)

        self.assert_task(mock_create_task, 'receive', id='https://user.com/party',
                         source_protocol='web', authed_as='user.com',
                         received_at='2022-01-02T03:04:05+00:00', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://user.com/party',
            'actor': {'id': 'https://user.com/'},
            'object': {
                'objectType': 'event',
                'id': 'https://user.com/party',
                'url': 'https://user.com/party',
                'author': {'id': 'https://user.com/'},
                'displayName': 'Big ☕ party',
                'startTime': '2022-02-03T18:00:00+00:00',
                'endTime': '2022-02-03T22:00:00+00:00',
                'content': 'Come one, come all',
                'content_is_html': True,
            },
        })
        self.assert_task(mock_create_task, 'receive', id='https://user.com/meetup',
                         source_protocol='web', authed_as='user.com',
                         eta_seconds=int(NOW.timestamp() + 5), our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://user.com/meetup',
            'actor': {'id': 'https://user.com/'},
            'object': {
                'objectType': 'event',
                'id': 'https://user.com/meetup',
                'url': 'https://user.com/meetup',
                'author': {'id': 'https://user.com/'},
                'displayName': 'Small meetup',
                'startTime': '2022-01-05T12:00:00+00:00',
                'content_is_html': True,
            },
        })

    @patch('web.MAX_FEED_ITEMS_PER_POLL', 2)
    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_hfeed_skips_existing_not_last_item(
            self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_HFEED
        self.user.obj.put()
        self.user.feed_last_item = 'https://user.com/party'
        self.user.put()
        self.store_object(id='https://user.com/party', our_as1={'objectType': 'event'})

        mock_get.side_effect = [
            requests_response("""\
<html>
<body>
<div class="h-feed">
<article class="h-event">
<a class="u-url p-name" href="/party">Big party</a>
</article>
<article class="h-event">
<a class="u-url p-name" href="/meetup">Small meetup</a>
</article>
<article class="h-event">
<a class="u-url p-name" href="/picnic">Nice picnic</a>
</article>
</div>
</body>
</html>
""", url='https://user.com/'),
            # fetch posts to look for images
            WEBMENTION_NO_REL_LINK,
            WEBMENTION_NO_REL_LINK,
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        self.assertEqual([
            ('receive', 'https://user.com/meetup'),
            ('receive', 'https://user.com/picnic'),
            ('poll-feed', None),
        ], [(queue, params.get('id'))
            for queue, params in self.parse_tasks(mock_create_task)])

        self.assertEqual('https://user.com/party',
                         self.user.key.get().feed_last_item)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_hfeed_gone(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_HFEED
        self.user.obj.put()

        mock_get.return_value = ACTOR_HTML_RESP

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(204, got.status_code)
        self.assertEqual(ACTOR_MF2, self.user.obj.key.get().mf2)
        mock_create_task.assert_not_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_hfeed_gone_keeps_other_changes_to_profile(self, _, mock_get, __):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_HFEED
        self.user.obj.put()

        # another request changes the profile while we're fetching the feed
        copies = [Target(uri='fake:foo', protocol='fake')]
        def get(*args, **kwargs):
            self.modify_elsewhere(self.user.obj, copies=copies)
            return ACTOR_HTML_RESP

        mock_get.side_effect = get
        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(204, got.status_code)

        stored = self.user.obj_key.get(use_cache=False, use_global_cache=False)
        self.assertEqual(copies, stored.copies)
        self.assertEqual(ACTOR_MF2, stored.mf2)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_mf2_html_link_no_hfeed(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = {
            **ACTOR_MF2,
            'rel-urls': {
                'https://user.com/notes': {
                    'rels': ['alternate'],
                    'type': 'text/mf2+html',
                },
            },
        }
        self.user.obj.put()

        mock_get.return_value = ACTOR_HTML_RESP

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(204, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://user.com/notes'),
        ))

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_fails(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        mock_get.side_effect = requests.ConnectionError()

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(204, got.status_code)
        self.assertEqual(NOW, self.user.key.get().last_polled_feed)

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_unsupported_content_types(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        for content_type in None, 'text/plain':
            mock_get.return_value = requests_response(
                'nope', headers={'Content-Type': content_type})
            got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
            self.assertEqual(204, got.status_code)
            self.assertEqual(NOW, self.user.key.get().last_polled_feed)

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_mismatched_content_type(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        mock_get.return_value = requests_response(
            '<rss version="2.0"></rss>', headers={'Content-Type': atom.CONTENT_TYPE})
        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(204, got.status_code)
        self.assertEqual(NOW, self.user.key.get().last_polled_feed)

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_parse_error(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
  <link rel="alternate" type="text/html" href="http://localhost:8080/foo" />
  <content>I hereby ☕ post</content>
</entry>
"""
        mock_get.return_value = requests_response(
            feed, headers={'Content-Type': atom.CONTENT_TYPE})

        for content_type in None, 'text/plain':
            mock_get.return_value = requests_response(
                'nope', headers={'Content-Type': content_type})
            got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
            self.assertEqual(204, got.status_code)
            self.assertEqual(NOW, self.user.key.get().last_polled_feed)

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_user_feed_last_item(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        # bad unescaped & char in title, raises xml.etree.ElementTree.ParseError
        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
  <title>Xerox 820 & CP/M</title>
</entry>
"""
        mock_get.return_value = requests_response(
            feed, headers={'Content-Type': atom.CONTENT_TYPE})
        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})

        self.assertEqual(204, got.status_code)
        self.assertEqual(1, Object.query().count())  # only user profile

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_first_item_already_seen(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()
        self.user.feed_last_item = 'https://user.com/post'
        self.user.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
  <link rel="alternate" type="text/html" href="https://user.com/post" />
  <content>I hereby ☕ post</content>
</entry>
"""
        mock_get.return_value = requests_response(
            feed, headers={'Content-Type': atom.CONTENT_TYPE})

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertEqual('https://user.com/post', user.feed_last_item)

        # only the feed itself should have been fetched, not the post, since
        # it was already seen last poll
        mock_get.assert_called_once()
        # only the poll-feed reschedule task, no receive task
        self.assertEqual(1, mock_create_task.call_count)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_new_item_before_already_seen(self, mock_create_task,
                                                    mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()
        self.user.feed_last_item = 'https://user.com/b'
        self.user.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/a" />
  <content>new</content>
</entry>
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/b" />
  <content>already seen</content>
</entry>
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/c" />
  <content>older</content>
</entry>
</feed>
"""
        mock_get.side_effect = [
            requests_response(feed, headers={'Content-Type': atom.CONTENT_TYPE}),
            requests_response('', url='https://user.com/a'),
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)
        self.assertEqual('https://user.com/a', self.user.key.get().feed_last_item)

        # only the feed and the new post should have been fetched
        self.assertEqual(['https://foo/feed', 'https://user.com/a'],
                         [call.args[0] for call in mock_get.call_args_list])
        # receive task for the new post, poll-feed reschedule task
        self.assertEqual(2, mock_create_task.call_count)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_last_webmention_in_noop(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False

        self.user.last_webmention_in = NOW
        self.user.put()
        self.user.obj.mf2 = {
            **ACTOR_MF2,
            'rel-urls': {
                'https://foo/rss': {'rels': ['alternate'], 'type': rss.CONTENT_TYPE},
            },
        }
        self.user.obj.put()

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)
        self.assertIsNone(self.user.key.get().last_polled_feed)
        mock_create_task.assert_not_called()
        mock_get.assert_not_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_fetch_post_for_image(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
<uri>https://user.com/post</uri>
<content>I hereby ☕ post</content>
</entry>
"""
        mock_get.side_effect = [
            requests_response(
                feed, headers={'Content-Type': 'application/atom+xml; charset=utf-8'}),
            requests_response("""\
<html>
<head>
  <title>A post</title>
  <meta property="og:image" content="http://example.com/pic.png" />
</head>
</html>
""", url='https://user.com/post', headers={'Content-Type': 'text/html'}),
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)
        self.assertEqual(NOW, self.user.key.get().last_polled_feed)

        mock_get.assert_has_calls((
            self.req('https://foo/feed'),
            self.req('https://user.com/post'),
        ))

        expected_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://user.com/post',
            'url': 'https://user.com/post',
            'actor': {'id': 'https://user.com/'},
            'object': {
                'objectType': 'note',
                'id': 'https://user.com/post',
                'url': 'https://user.com/post',
                'author': {'id': 'https://user.com/'},
                'content': 'I hereby ☕ post',
                'image': ['http://example.com/pic.png'],
            },
        }
        self.assert_task(mock_create_task, 'receive', id='https://user.com/post',
                         source_protocol='web', our_as1=expected_as1,
                         authed_as='user.com', received_at='2022-01-02T03:04:05+00:00')

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_fetch_post_for_image_fails(self, mock_create_task,
                                                  mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
<uri>https://user.com/post</uri>
<content>I hereby ☕ post</content>
</entry>
"""
        mock_get.side_effect = [
            requests_response(
                feed, headers={'Content-Type': 'application/atom+xml; charset=utf-8'}),
            # eg if we fetch the post to look for metaformats and find nothing
            BadRequest('foo'),
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        mock_get.assert_has_calls((
            self.req('https://foo/feed'),
            self.req('https://user.com/post'),
        ))

        expected_as1 = {
            'objectType': 'activity',
            'verb': 'post',
            'id': 'https://user.com/post',
            'url': 'https://user.com/post',
            'actor': {'id': 'https://user.com/'},
            'object': {
                'objectType': 'note',
                'id': 'https://user.com/post',
                'url': 'https://user.com/post',
                'author': {'id': 'https://user.com/'},
                'content': 'I hereby ☕ post',
            },
        }
        self.assert_task(mock_create_task, 'receive', id='https://user.com/post',
                         source_protocol='web', our_as1=expected_as1,
                         authed_as='user.com', received_at='2022-01-02T03:04:05+00:00')

    def test_webmention_redirects_to_homepage(self, mock_get, _):
        """Posts that redirect to the home page shouldn't overwrite the profile."""
        orig = self.user.obj.key.get()
        self.assertEqual('person', orig.type)

        mock_get.return_value = requests_response("""\
<html><body class="h-entry">
<p class="e-content">I hereby ☕ post</p>
<a class="p-author h-card" href="https://user.com/">me</a>
<a href="http://localhost/"></a>
</body></html>
""", url='https://user.com/post', redirected_url='https://user.com/')

        got = self.post('/webmention', data={'source': 'https://user.com/post'})
        self.assertEqual(204, got.status_code)
        self.assert_entities_equal(orig, Object.get_by_id('https://user.com/'))

    def test_poll_feed_item_link_is_homepage(self, mock_get, _):
        """Feed items that link to the home page shouldn't overwrite the profile."""
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()
        orig = self.user.obj.key.get()
        self.assertEqual('person', orig.type)

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
  <id>tag:user.com,2999:abc</id>
  <link rel="alternate" type="text/html" href="https://user.com/" />
  <content>I hereby ☕ post</content>
</entry>
"""
        mock_get.side_effect = [
            requests_response(feed, headers={'Content-Type': atom.CONTENT_TYPE}),
            # fetch post to look for image
            requests_response('<html></html>', url='https://user.com/'),
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        self.assert_entities_equal(orig, Object.get_by_id('https://user.com/'))
        self.assertEqual(orig.key, self.user.key.get().obj_key)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_fetch_post_for_image_same_as_user_profile(
            self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = copy.deepcopy(ACTOR_MF2_REL_FEED_URL)
        self.user.obj.mf2['properties']['photo'] = ['http://ava/tar']
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom">
<uri>https://user.com/post</uri>
<content>I hereby ☕ post</content>
</entry>
"""
        mock_get.side_effect = [
            requests_response(
                feed, headers={'Content-Type': 'application/atom+xml; charset=utf-8'}),
            requests_response("""\
<html><head>
  <meta property="og:image" content="http://ava/tar" />
</head></html>
""", url='https://user.com/post', headers={'Content-Type': 'text/html'}),
        ]

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)
        self.assertEqual(NOW, self.user.key.get().last_polled_feed)

        mock_get.assert_has_calls((
            self.req('https://foo/feed'),
            self.req('https://user.com/post'),
        ))

        queue, body = self.parse_tasks(mock_create_task)[0]
        self.assertEqual('receive', queue)
        self.assertNotIn('image', body['our_as1'])
        self.assertEqual([], body['our_as1']['object']['image'])

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_etag_last_modified(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        self.user.feed_etag = '"abc123"'
        self.user.feed_last_modified ='Sat, 01 Jan 2024 01:02:03 GMT'
        self.user.put()

        mock_get.return_value = requests_response('', status=304, headers={
            'Last-Modified': 'Sat, 99 Jan 2024 01:02:03 GMT',
            'ETag': '"def789"',
        })

        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertEqual('"def789"', user.feed_etag)
        self.assertEqual('Sat, 99 Jan 2024 01:02:03 GMT', user.feed_last_modified)

        mock_get.assert_has_calls([self.req('https://foo/feed', headers={
            'If-None-Match': '"abc123"',
            'If-Modified-Since': 'Sat, 01 Jan 2024 01:02:03 GMT',
        })])

        expected_eta = NOW_SECONDS + web.MIN_FEED_POLL_PERIOD.total_seconds()
        self.assert_task(mock_create_task, 'poll-feed', domain='user.com',
                         last_polled=NOW.isoformat(), eta_seconds=expected_eta)

    @patch('web.MAX_FEED_ITEMS_PER_POLL', 2)
    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_max_items_per_poll(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.user.obj.put()

        feed = """\
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/A" />
  <content>I hereby ☕ post AAA</content>
</entry>
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/B" />
  <content>I hereby ☕ post BBB</content>
</entry>
<entry>
  <link rel="alternate" type="text/html" href="https://user.com/C" />
  <content>I hereby ☕ post CCC</content>
</entry>
</feed>
"""
        mock_get.side_effect = [
            requests_response(feed, headers={'Content-Type': atom.CONTENT_TYPE}),
            # fetch posts to look for images
            WEBMENTION_NO_REL_LINK,
            WEBMENTION_NO_REL_LINK,
        ]
        got = self.post('/queue/poll-feed', data={'domain': 'user.com'})
        self.assertEqual(200, got.status_code)

        tasks = self.parse_tasks(mock_create_task)
        self.assertEqual(3, len(tasks))
        self.assertEqual('receive', tasks[0][0])
        self.assertEqual('https://user.com/A', tasks[0][1]['id'])
        self.assertEqual('receive', tasks[1][0])
        self.assertEqual('https://user.com/B', tasks[1][1]['id'])
        self.assertEqual('poll-feed', tasks[2][0])

        user = self.user.key.get()
        self.assertEqual(NOW, user.last_polled_feed)
        self.assertEqual('https://user.com/A', user.feed_last_item)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_poll_feed_duplicate_task(self, mock_create_task, _, __):
        common.RUN_TASKS_INLINE = False
        self.user.last_polled_feed = NOW
        self.user.put()

        got = self.post('/queue/poll-feed', data={
            'domain': 'user.com',
            'last_polled': (NOW - timedelta(minutes=1)).isoformat(),
        })
        self.assertEqual(204, got.status_code)
        self.assertEqual(NOW, self.user.key.get().last_polled_feed)
        mock_create_task.assert_not_called()

    def _test_verify(self, redirects, hcard, actor, redirects_error=None):
        self.user.has_redirects = False
        self.user.obj_key = None
        self.user.put()

        got = self.user.verify()
        self.assertEqual(self.user.key, got.key)

        with self.subTest(redirects=redirects, hcard=hcard, actor=actor,
                          redirects_error=redirects_error):
            self.assert_equals(redirects, self.user.has_redirects)
            if actor is None:
                assert not self.user.obj or not self.user.obj.as1
            else:
                got = {k: v for k, v in self.user.obj.as1.items()
                       if k in actor}
                self.assert_equals(actor, got)
            self.assert_equals(redirects_error, self.user.redirects_error)

    def test_verify_neither(self, mock_get, _):
        empty = requests_response('')
        mock_get.side_effect = [empty, empty]
        self._test_verify(False, False, None, """\
https://user.com/.well-known/webfinger?resource=acct:user.com@user.com
  returned HTTP 200""")

    def test_verify_temporary_failure(self, mock_get, _):
        """Should keep the existing values."""
        url = 'https://user.com/.well-known/webfinger?resource=acct:user.com@user.com'

        for resp in (
            requests.ConnectionError('nope'),
            requests_response(status=503, url=url),
            requests_response(status=429, url=url),
        ):
            for has_redirects, redirects_error in (
                (True, None),
                (False, web.OWNS_WEBFINGER),
            ):
                with self.subTest(resp=resp, has_redirects=has_redirects):
                    self.user.has_redirects = has_redirects
                    self.user.redirects_error = redirects_error
                    self.user.put()

                    mock_get.side_effect = [resp, requests_response('')]
                    self.user.verify()

                    for got in self.user, self.user.key.get(use_cache=False):
                        self.assertEqual(has_redirects, got.has_redirects)
                        self.assertEqual(redirects_error, got.redirects_error)

    def test_verify_host_meta_temporary_failure(self, mock_get, _):
        """Webfinger doesn't redirect to us, but we don't know if it's their own."""
        for resp in requests.ConnectionError('nope'), requests_response(status=503):
            with self.subTest(resp=resp):
                self.user.has_redirects = True
                self.user.redirects_error = web.OWNS_WEBFINGER
                self.user.put()

                mock_get.side_effect = [
                    requests_response(status=404,
                                      url='https://user.com/.well-known/webfinger'),
                    resp,                   # host-meta
                    requests_response(''),  # home page
                ]
                self.user.verify()

                self.assertFalse(self.user.has_redirects)
                self.assertEqual(web.OWNS_WEBFINGER, self.user.redirects_error)

    def test_verify_permanent_failure(self, mock_get, _):
        self.user.has_redirects = True
        self.user.redirects_error = 'foo'
        self.user.put()

        mock_get.side_effect = [
            requests.TooManyRedirects(response=requests_response(status=302)),
            requests_response(''),  # home page
        ]
        self.user.verify()

        self.assertFalse(self.user.has_redirects)
        self.assertIsNone(self.user.redirects_error)

    def test_verify_redirect_strips_query_params(self, mock_get, _):
        half_redir = requests_response(
            status=302, redirected_url='http://localhost/.well-known/webfinger')
        no_hcard = requests_response('<html><body></body></html>')
        mock_get.side_effect = [
            half_redir,  # webfinger
            half_redir,  # host-meta
            no_hcard,
        ]
        self._test_verify(False, False, None, """\
Current vs expected:
- http://localhost/.well-known/webfinger
+ https://fed.brid.gy/.well-known/webfinger?resource=acct:user.com@user.com""")

    def test_verify_multiple_redirects(self, mock_get, _):
        two_redirs = requests_response(
            status=302, redirected_url=[
                'https://www.user.com/.well-known/webfinger?resource=acct:user.com@user.com',
                'http://localhost/.well-known/webfinger?resource=acct:user.com@user.com',
            ])
        no_hcard = requests_response('<html><body></body></html>')
        mock_get.side_effect = [two_redirs, no_hcard]
        self._test_verify(True, False, None)

    def test_verify_redirect_404_wrong_destination(self, mock_get, _):
        redir_404 = requests_response(status=404, redirected_url='http://this/404s')
        no_hcard = requests_response('<html><body></body></html>')
        mock_get.side_effect = [redir_404, redir_404, no_hcard]
        self._test_verify(False, False, None, """\
Current vs expected:
- http://this/404s
+ https://fed.brid.gy/.well-known/webfinger?resource=acct:user.com@user.com""")

    def test_verify_redirect_404_right_destination(self, mock_get, _):
        redir_404 = requests_response(status=404, redirected_url='http://localhost/.well-known/webfinger?resource=acct:user.com@user.com')
        no_hcard = requests_response('<html><body></body></html>')
        mock_get.side_effect = [redir_404, no_hcard]
        self._test_verify(True, False, None)

    def test_verify_webfinger_urlencoded(self, mock_get, _):
        mock_get.side_effect = [
            requests_response(
                status=302,
                redirected_url='http://localhost/.well-known/webfinger?resource=acct%3Auser.com%40user.com'),
            requests_response(''),
        ]
        self._test_verify(True, False, None)

    def test_verify_non_bridgy_fed_webfinger(self, mock_get, _):
        mock_get.side_effect = [
            # webfinger
            requests_response(
                {}, status=404,
                url='https://user.com/.well-known/webfinger?resource=acct:user.com@user.com'),
            # host-meta
            requests_response('some XRD', url='https://user.com/.well-known/host-meta',
                              headers={'Content-Type': 'application/xrd+xml; foo'}),
            # h-card
            requests_response(''),
        ]

        self.user.has_redirects = False
        self.user.put()
        got = self.user.verify()
        self.assertFalse(self.user.has_redirects)
        self.assertEqual(web.OWNS_WEBFINGER, self.user.redirects_error)
        self.assertEqual('owns-webfinger', self.user.status)

    def test_verify_non_bridgy_fed_webfinger_redirect_to_non_json(self, mock_get, _):
        mock_get.side_effect = [
            # webfinger redirects to /, which serves HTML
            requests_response(status=302, url='/?resource=acct:user.com@user'),
            requests_response(status=200, url='/?resource=acct:user.com@user',
                              content_type='text/html'),
            # host-meta serves HTML
            requests_response(status=200, content_type='text/html'),
            requests_response(''),  # h-card
        ]

        self.user.has_redirects = False
        self.user.put()
        got = self.user.verify()
        self.assertFalse(self.user.has_redirects)
        self.assertEqual('no-feed-or-webmention', self.user.status)

    def test_verify_webfinger_host_meta_no_content_type(self, mock_get, _):
        no_content_type = requests.Response()
        no_content_type.status_code = 200

        mock_get.side_effect = [
            # webfinger redirects to /, which serves HTML
            requests_response(status=200, url='/?resource=acct:user.com@user'),
            # host-meta without Content-Type
            no_content_type,
            # requests_response(status=200, headers={'Content-Type': None}),
            requests_response(''),  # h-card
        ]

        self.user.has_redirects = False
        self.user.put()
        got = self.user.verify()
        self.assertFalse(self.user.has_redirects)
        self.assertEqual('no-feed-or-webmention', self.user.status)

    def test_verify_non_bridgy_fed_webfinger_host_meta_redirects(self, mock_get, _):
        mock_get.side_effect = [
            # webfinger
            requests_response({}, status=404, url='-'),
            # host-meta
            requests_response(url='https://user.com/other', status=302),
            # h-card
            ACTOR_HTML_RESP,
        ]

        self.user.has_redirects = False
        self.user.put()
        got = self.user.verify()
        self.assertFalse(self.user.has_redirects)
        self.assertNotEqual(web.OWNS_WEBFINGER, self.user.redirects_error)
        self.assertIsNone(self.user.status)

    def test_verify_no_hcard(self, mock_get, _):
        mock_get.side_effect = [
            FULL_REDIR,
            requests_response("""
<body>
<div class="h-review">
  <p class="e-content">foo bar</p>
</div>
</body>
"""),
        ]
        self._test_verify(True, False, None)

    def test_verify_non_representative_hcard(self, mock_get, _):
        bad_hcard = requests_response(
            '<html><body><a class="h-card u-url" href="https://a.b/">acct:me@user.com</a></body></html>',
            url='https://user.com/',
        )
        mock_get.side_effect = [FULL_REDIR, bad_hcard]
        self._test_verify(True, True, {
            'objectType': 'person',
            'url': 'https://user.com/',
        })

    def test_verify_both_work(self, mock_get, _):
        hcard = requests_response("""
<html><body class="h-card">
  <a class="u-url p-name" href="/">me</a>
  <a class="u-url" href="acct:myself@user.com">Masto</a>
</body></html>""",
            url='https://user.com/',
        )
        mock_get.side_effect = [FULL_REDIR, hcard]
        self._test_verify(True, True, {
            'objectType': 'person',
            'displayName': 'me',
            'url': 'https://user.com/',
            'urls': [
                {'value': 'https://user.com/'},
                {'value': 'acct:myself@user.com'},
            ],
        })

    def test_verify_representative_hcard_url_without_trailing_slash(self, mock_get, _):
        hcard = requests_response("""
<html><body class="h-card">
  <a class="u-url" href="https://user.com"></a>
</body></html>""",
            url='https://user.com/',
        )
        mock_get.side_effect = [FULL_REDIR, hcard]
        self._test_verify(True, True, {
            'objectType': 'person',
            'url': 'https://user.com',
        })

    def test_verify_actor_rel_me_links(self, mock_get, _):
        mock_get.side_effect = [
            FULL_REDIR,
            requests_response("""
<body>
<div class="h-card">
<a class="u-url" rel="me" href="/about-me">Mrs. ☕ Foo</a>
<a class="u-url" rel="me" href="/">should be ignored</a>
<a class="u-url" rel="me" href="http://one" title="one title">
  one text
</a>
<a class="u-url" rel="me" href="https://two" title=" two title "> </a>
</div>
</body>
""", url='https://user.com/'),
        ]
        self._test_verify(True, True, {
            'urls': [{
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
            }],
        })

    def test_verify_override_preferredUsername(self, mock_get, _):
        mock_get.side_effect = [
            FULL_REDIR,
            requests_response("""
<body>
<a class="h-card u-url" rel="me" href="/about-me">
  <span class="p-nickname">Nick</span>
</a>
</body>
""", url='https://user.com/'),
            NOT_FEDIVERSE,
            NOT_FEDIVERSE,
        ]
        self._test_verify(True, True, {})

        # preferredUsername stays y.za despite user's username. since Mastodon
        # queries Webfinger for preferredUsername@fed.brid.gy
        # https://github.com/snarfed/bridgy-fed/issues/77#issuecomment-949955109
        postprocessed = ActivityPub.convert(self.user.obj, from_user=self.user)
        self.assertEqual('user.com', postprocessed['preferredUsername'])

    def test_web_url(self, _, __):
        self.assertEqual('https://user.com/', self.user.web_url())

    def test_is_web_url(self, *_):
        self.assertTrue(self.user.is_web_url('https://user.com/'))
        self.assertTrue(self.user.is_web_url('https://www.user.com/'))
        self.assertFalse(self.user.is_web_url('https://other.com/'))

    def test_is_profile(self, *_):
        for bad in 'x', 'a.b':
            self.assertFalse(self.user.is_profile(Object(id=bad)))

        for good in ('user.com', 'https://user.com', 'https://user.com/',
                     'http://user.com'):
            with self.subTest(id=good):
                self.assertTrue(self.user.is_profile(Object(id=good)))

    def test_is_profile_no_key_uses_as1_id(self, *_):
        self.assertFalse(self.user.is_profile(Object(our_as1={'id': 'other.com'})))
        self.assertTrue(self.user.is_profile(Object(our_as1={'id': 'https://user.com/'})))

    def test_is_profile_crud_activity(self, *_):
        self.assertFalse(self.user.is_profile(Object(id='https://user.com/update', our_as1={
            'objectType': 'activity', 'verb': 'update',
            'object': {'id': 'other.com', 'objectType': 'person'},
        })))
        self.assertTrue(self.user.is_profile(Object(id='https://user.com/update', our_as1={
            'objectType': 'activity', 'verb': 'update',
            'object': {'id': 'https://user.com/', 'objectType': 'person'},
        })))

    def test_handle_as(self, *_):
        self.user.ap_subdomain = 'web'

        self.assertEqual('@user.com@user.com', self.user.handle_as(ActivityPub))

        self.user.obj = Object(id='a', as2={'type': 'Person'})
        self.assertEqual('@user.com@user.com', self.user.handle_as(ActivityPub))

        self.user.obj.as2 = {'url': 'http://foo'}
        self.assertEqual('@user.com@user.com', self.user.handle_as(ActivityPub))

        self.user.has_redirects = False
        self.assertEqual('@user.com@web.brid.gy', self.user.handle_as(ActivityPub))

        self.user.obj.as2 = {'url': ['http://foo', 'acct:bar@foo', 'acct:baz@user.com']}
        self.user.has_redirects = True
        self.assertEqual('@baz@user.com', self.user.handle_as(ActivityPub))

        self.user.has_redirects = False
        self.assertEqual('@user.com@web.brid.gy', self.user.handle_as(ActivityPub))
        self.assertEqual('@user.com', self.user.handle_as(ActivityPub, short=True))

        self.assertEqual('fake:handle:user.com', self.user.handle_as(Fake))
        self.assertEqual('user.com.web.brid.gy', self.user.handle_as('atproto'))

        self.user.ap_subdomain = 'fed'
        self.assertEqual('@user.com@fed.brid.gy', self.user.handle_as(ActivityPub))
        self.assertEqual('@user.com', self.user.handle_as(ActivityPub, short=True))

    def test_handle_as_bot_users(self, *_):
        fed = Web(id='fed.brid.gy', ap_subdomain='fed')
        self.assertEqual('@fed.brid.gy@fed.brid.gy', fed.handle_as(ActivityPub))

        bsky = Web(id='bsky.brid.gy', ap_subdomain='bsky')
        self.assertEqual('@bsky.brid.gy@bsky.brid.gy', bsky.handle_as(ActivityPub))

    def test_id_as(self, *_):
        self.assertEqual('http://localhost/user.com', self.user.id_as(ActivityPub))

        ids.web_ap_base_domain.cache.clear()
        with app.test_request_context('', base_url='https://web.brid.gy/'):
            self.assertEqual('https://web.brid.gy/user.com',
                             self.user.id_as(ActivityPub))

        ids.web_ap_base_domain.cache.clear()
        self.user.ap_subdomain = 'fed'
        with app.test_request_context('', base_url='https://web.brid.gy/'):
            self.assertEqual('https://fed.brid.gy/user.com',
                             self.user.id_as(ActivityPub))

    def test_web_site_read_only(self, *_):
        common.READ_ONLY = True
        resp = self.client.get('/web-site')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('planned maintenance', body)
        self.assertNotIn('user.com', body)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_enable_web_site_confirm(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False

        redir = 'http://localhost/.well-known/webfinger?resource=acct:user.com@user.com'
        mock_get.side_effect = (
            ACTOR_HTML_RESP,
            requests_response(status=302, redirected_url=redir),
            ACTOR_HTML_RESP,
        )
        self.user.enabled_protocols = []
        self.user.put()

        got = self.post('/web-site', data={'url': 'https://user.com/',
                                           'confirm': 'true'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/user.com', got.headers['Location'])

        user = Web.get_by_id('user.com')
        self.assertEqual('person', user.obj.as1['objectType'])
        self.assertEqual(['activitypub', 'atproto'], sorted(user.enabled_protocols))
        self.assertIsNotNone(user.get_copy(ATProto))

        self.assert_task(mock_create_task, 'poll-feed', domain='user.com')
        for proto in 'activitypub', 'atproto':
            self.assert_task(mock_create_task, 'user-enabled', protocol=proto,
                             user=user.key.urlsafe())

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_enable_web_site_confirm_feed(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        mock_get.side_effect = [
            requests_response(ACTOR_HTML_REL_FEED_URL, url='https://new.com/'),
            requests_response(status=404),  # webfinger
        ]

        got = self.post('/web-site', data={'url': 'https://new.com/'})
        self.assert_equals(200, got.status_code)

        body = got.get_data(as_text=True)
        self.assertIn('Do you want to bridge', body)
        self.assertIn('We found', body)
        self.assertIn('an Atom feed', body)

        # not bridged yet
        user = Web.get_by_id('new.com', allow_opt_out=True)
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], user.copies)
        mock_create_task.assert_not_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_enable_web_site_confirm_hfeed(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        mock_get.side_effect = [
            requests_response(ACTOR_HTML_HFEED, url='https://new.com/'),
            requests_response(status=404),  # webfinger
        ]

        got = self.post('/web-site', data={'url': 'https://new.com/'})
        self.assert_equals(200, got.status_code)

        body = got.get_data(as_text=True)
        self.assertIn('Do you want to bridge', body)
        self.assertIn('We found an HTML h-feed at', body)
        mock_create_task.assert_not_called()

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_enable_web_site_confirm_webmention(self, mock_create_task, mock_get, _):
        common.RUN_TASKS_INLINE = False
        mock_get.side_effect = web_user_gets('new.com')

        got = self.post('/web-site', data={'url': 'https://new.com/'})
        self.assert_equals(200, got.status_code)

        body = got.get_data(as_text=True)
        self.assertIn('Do you want to bridge', body)
        self.assertIn('Your posts will come from the microformats', body)

        user = Web.get_by_id('new.com', allow_opt_out=True)
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], user.copies)
        mock_create_task.assert_not_called()

    def test_enable_web_site_already_bridged(self, mock_get, _):
        self.user.enabled_protocols = ['atproto', 'activitypub']
        self.user.put()

        mock_get.side_effect = (
            ACTOR_HTML_RESP,
            requests_response(status=404),  # webfinger
            ACTOR_HTML_RESP,
        )

        got = self.post('/web-site', data={'url': 'https://user.com/'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/user.com', got.headers['Location'])
        self.assertEqual(['user.com is already bridged!'], get_flashed_messages())

    def test_enable_web_site_partially_bridged(self, mock_get, _):
        self.assertEqual(['activitypub'], self.user.enabled_protocols)

        mock_get.side_effect = (
            ACTOR_HTML_RESP,
            requests_response(status=404),  # webfinger
            ACTOR_HTML_RESP,
        )

        got = self.post('/web-site', data={'url': 'https://user.com/'})
        self.assert_equals(200, got.status_code)
        self.assertIn('Do you want to bridge', got.get_data(as_text=True))
        self.assertEqual([], get_flashed_messages())

    def test_enable_web_site_no_feed_or_webmention(self, mock_get, _):
        mock_get.side_effect = [
            requests_response(ACTOR_HTML_METAFORMATS, url='https://new.com/'),
            requests_response(status=404),  # webfinger
            requests_response(ACTOR_HTML_METAFORMATS, url='https://new.com/'),
        ]

        got = self.post('/web-site', data={'url': 'https://new.com/'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(
            ["Sorry, we can't bridge new.com: web site doesn't have a feed (RSS, Atom, or h-feed) or webmention endpoint. <a href=\"/docs#web-get-started\">More details.</a>"],
            get_flashed_messages())

    def test_enable_web_site_confirm_no_feed_or_webmention(self, mock_get, _):
        mock_get.side_effect = [
            requests_response(ACTOR_HTML_METAFORMATS, url='https://new.com/'),
            requests_response(status=404),  # webfinger
            requests_response(ACTOR_HTML_METAFORMATS, url='https://new.com/'),
        ]

        got = self.post('/web-site', data={'url': 'https://new.com/',
                                           'confirm': 'true'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(
            ["Sorry, we can't bridge new.com: web site doesn't have a feed (RSS, Atom, or h-feed) or webmention endpoint. <a href=\"/docs#web-get-started\">More details.</a>"],
            get_flashed_messages())

        user = Web.get_by_id('new.com', allow_opt_out=True)
        self.assertEqual([], user.enabled_protocols)
        self.assertEqual([], user.copies)

    @patch.object(ATProto, 'create_for', side_effect=requests.ConnectionError('foo'))
    def test_enable_web_site_confirm_new_user_create_for_fails(self, _, mock_get, __):
        mock_get.side_effect = web_user_gets('new.com')

        got = self.post('/web-site', data={'url': 'https://new.com/',
                                           'confirm': 'true'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/new.com', got.headers['Location'])
        self.assertEqual(["Couldn&#39;t enable bridging to the Atmosphere (Bluesky): foo"],
                         get_flashed_messages())

        user = Web.get_by_id('new.com')
        self.assertEqual(['activitypub'], user.enabled_protocols)
        self.assertEqual([], user.copies)

    def test_enable_web_site_unicode_domain(self, mock_get, _):
        mock_get.side_effect = web_user_gets('☃.net')

        got = self.post('/web-site', data={'url': 'https://☃.net/',
                                           'confirm': 'true'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/%E2%98%83.net', got.headers['Location'])
        self.assertEqual(["Couldn&#39;t enable bridging to the Atmosphere (Bluesky): handle ☃.net translated to the Atmosphere (Bluesky) is ☃.net.web.brid.gy, which isn&#39;t supported there"],
                         get_flashed_messages())

        user = Web.get_by_id('☃.net')
        self.assertEqual(['activitypub'], user.enabled_protocols)
        self.assertIsNone(user.get_copy(ATProto))

    def test_enable_web_site_lower_cases_domain(self, mock_get, _):
        gets = [
            requests_response(ACTOR_HTML, url='https://abc.org/'),
            requests_response(status=404),  # webfinger
        ]
        mock_get.side_effect = gets
        got = self.post('/web-site', data={'url': 'https://AbC.oRg/',
                                           'confirm': 'true'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/abc.org', got.headers['Location'])
        self.assertIsNotNone(Web.get_by_id('abc.org'))
        self.assertIsNone(Web.get_by_id('AbC.oRg'))

    def test_enable_web_site_bad_url(self, _, __):
        got = self.post('/web-site', data={'url': '!!!'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(
            ['!!! is not a <a href="/docs#web-get-started">valid or supported web site</a>'],
            get_flashed_messages())
        self.assertEqual(1, Web.query().count())

    def test_enable_web_site_sanitize_url(self, _, __):
        got = self.post('/web-site', data={'url': '"><script>alert()</script>'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(
            ['&#34;&gt;&lt;script&gt;alert()&lt;/script&gt; is not a <a href="/docs#web-get-started">valid or supported web site</a>'],
            get_flashed_messages())
        self.assertEqual(1, Web.query().count())

    def test_enable_web_site_url_with_path(self, _, __):
        got = self.post('/web-site', data={'url': 'https://a.site/foo/bar'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(['Only top-level web sites and domains are supported.'],
                         get_flashed_messages())
        self.assertEqual(1, Web.query().count())

    def test_enable_web_site_bridgy_fed_domain(self, _, __):
        got = self.post('/web-site', data={'url': 'https://web.brid.gy/foo'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(
            ['<a href="https://web.brid.gy/foo">web.brid.gy/foo</a> is not a <a href="/docs#web-get-started">valid or supported web site</a>'],
            get_flashed_messages())
        self.assertEqual(1, Web.query().count())

    def test_enable_web_site_blocklisted(self, _, __):
        got = self.post('/web-site', data={'url': 'https://t.co/'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(
            ['<a href="https://t.co/">t.co</a> is not a <a href="/docs#web-get-started">valid or supported web site</a>'],
            get_flashed_messages())
        self.assertEqual(1, Web.query().count())

    def test_enable_web_site_opted_out(self, _, __):
        self.user.manual_opt_out = True
        self.user.put()

        got = self.post('/web-site', data={'url': 'user.com'})
        self.assert_equals(400, got.status_code)
        self.assertEqual(
            ['Sorry, we can\'t bridge user.com: account or instance has requested to be opted out. <a href="/docs#web-get-started">More details.</a>'],
            get_flashed_messages())
        self.assertEqual(1, Web.query().count())

    def test_enable_web_site_opted_out_reloads_ok(self, mock_get, __):
        self.user.enabled_protocols = ['activitypub', 'atproto']
        self.user.has_redirects = False
        self.user.put()
        self.assertIsNotNone(self.user.status)

        mock_get.side_effect = [
            ACTOR_HTML_RESP,
            requests_response(status=404),  # webfinger
        ACTOR_HTML_RESP,
    ]

        got = self.post('/web-site', data={'url': 'user.com'})
        self.assert_equals(302, got.status_code)
        self.assert_equals('/web/user.com', got.headers['Location'])

        self.assertIsNone(self.user.key.get().status)

    @patch('webutil.appengine_config.tasks_client.create_task')
    def test_check_webfinger_redirects_then_fails(self, mock_task, mock_get, __):
        common.RUN_TASKS_INLINE = False

        redir = 'http://localhost/.well-known/webfinger?resource=acct:orig@orig'
        mock_get.side_effect = (
            ACTOR_HTML_RESP,
            # webfinger
            requests_response('', status=503, redirected_url=redir),
            # host-meta
            requests_response('', status=404),
            # h-card
            ACTOR_HTML_RESP,
        )

        got = self.post('/web-site', data={'url': 'https://orig.co/',
                                           'confirm': 'true'})
        self.assert_equals(302, got.status_code, got.headers)
        self.assert_equals('/web/orig.co', got.headers['Location'])

    def test_enable_web_site_fetch_fails(self, mock_get, _):
        mock_get.return_value = requests_response('', status=503)

        got = self.post('/web-site', data={'url': 'https://orig.co/'})
        self.assert_equals(400, got.status_code, got.headers)
        self.assertEqual(
            ['Sorry, we can\'t bridge orig.co: web site doesn\'t have a feed (RSS, Atom, or h-feed) or webmention endpoint. <a href="/docs#web-get-started">More details.</a>'],
            get_flashed_messages())


@patch.object(util.session, 'post')
@patch.object(util.session, 'get')
class WebUtilTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('user.com', cls=Web,
                                   obj_mf2=ACTOR_MF2_REL_WEBMENTION_URL)

    def test_id_uri(self, *_):
        self.assertEqual('https://user.com/', self.user.id_uri())

    def test_key_for(self, *_):
        for id in ('user.com', 'http://user.com', 'https://user.com/', 'uSeR.cOm',
                   'www.user.com', 'https://www.user.com/'):
            with self.subTest(id=id):
                self.assertEqual(Web(id='user.com').key, Web.key_for(id))

        # in WWW_DOMAINS
        self.assertEqual(Web(id='www.jvt.me').key, Web.key_for('www.jvt.me'))

        for bad in '', 'foo', 'https://foo/', 'foo bar', 'user.json':
            with self.subTest(bad=bad):
                self.assertIsNone(Web.key_for(bad))

        # no stored user
        self.assertEqual(Web(id='foo.com').key, Web.key_for('foo.com'))

    def test_key_for_use_instead(self, *_):
        Web(id='www.user.com', use_instead=self.user.key).put()
        self.assertEqual(self.user.key, Web.key_for('www.user.com'))

    def test_handle(self, *_):
        self.assertEqual('user.com', self.user.handle)

    def test_handle_ignores_custom_username(self, *_):
        self.user.obj = Object(id='a', as2={
            'type': 'Person',
            'url': ['acct:alice@user.com'],
        })
        self.assertEqual('alice', self.user.username())
        self.assertEqual('user.com', self.user.handle)

    def test_handle_as_domain(self, *_):
        self.assertEqual('user.com', self.user.handle_as_domain)

    def test_verified_domain(self, *_):
        self.assertEqual('user.com', self.user.verified_domain)

    def test_owns_id(self, *_):
        self.assertIsNone(Web.owns_id('http://foo.com'))
        self.assertIsNone(Web.owns_id('https://bar.com/'))
        self.assertIsNone(Web.owns_id('https://bar.com/baz'))
        self.assertEqual(False, Web.owns_id('at://did:plc:foo/bar/123'))
        self.assertEqual(False, Web.owns_id('e45fab982'))
        self.assertEqual(False, Web.owns_id('foo.bad'))
        self.assertEqual(False, Web.owns_id('foo.json'))
        self.assertEqual(False, Web.owns_id('mariushosting.com@bsky.brid.gy'))
        self.assertTrue(Web.owns_id('user.com'))

        # extra /, urlparse thinks domain is None
        self.assertFalse(Web.owns_id('https:///github.com/puddly'))

    def test_owns_id_blocklisted(self, *_):
        self.assertIs(False, Web.owns_id('localhost'))
        self.assertIs(False, Web.owns_id('http://localhost/foo'))
        self.assertIs(False, Web.owns_id('http://localhost:8080/foo'))
        self.assertIs(False, Web.owns_id('https://twitter.com/'))
        self.assertIs(True, Web.owns_id('https://ap.brid.gy/foo'))
        self.assertIs(True, Web.owns_id('https://ap.brid.gy/internal/foo'))

    def test_id_type(self, *_):
        self.assertEqual(ids.IdType.USER, Web.id_type('user.com'))
        self.assertEqual(ids.IdType.OBJECT, Web.id_type('https://bar.com/baz'))

        for id in (
            # home page URLs are unclear: they identify the user, but they're
            # also the user's profile object id
            'http://foo.com',
            'https://bar.com/',
            'https://fed.brid.gy/',
            '',
            'at://did:plc:foo/bar/123',
            'e45fab982',
            'foo.bad',
            'foo.json',
            'alice.com@bsky.brid.gy',
            'localhost',
            'https://twitter.com/',
        ):
            with self.subTest(id=id):
                self.assertIsNone(Web.id_type(id))

    def test_owns_handle(self, *_):
        self.assertIsNone(Web.owns_handle('foo.com'))
        self.assertIsNone(Web.owns_handle('foo.bar.com'))

        self.assertEqual(False, Web.owns_handle('foo'))
        self.assertEqual(False, Web.owns_handle('@foo'))
        self.assertEqual(False, Web.owns_handle('@foo.com'))
        self.assertEqual(False, Web.owns_handle('@foo@bar.com'))
        self.assertEqual(False, Web.owns_handle('foo@bar.com'))
        self.assertEqual(False, Web.owns_handle('localhost'))

        self.assertEqual(True, Web.owns_handle('fed.brid.gy'))
        self.assertEqual(True, Web.owns_handle('bsky.brid.gy'))

    def test_handle_to_id(self, *_):
        self.assertEqual('foo.com', Web.handle_to_id('foo.com'))

    def test_profile_id(self, *_):
        self.assertEqual('https://foo.com/', Web(id='foo.com').profile_id())

    def test_status(self, *_):
        self.user.obj.mf2 = None
        self.assertEqual('no-feed-or-webmention', self.user.status)

        self.user.last_webmention_in = NOW
        self.assertIsNone(self.user.status)

        self.user.last_webmention_in = None
        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.assertIsNone(self.user.status)

        self.user.obj.mf2 = ACTOR_MF2_REL_WEBMENTION_URL
        self.assertIsNone(self.user.status)

        self.user.obj.mf2 = ACTOR_MF2_HFEED
        self.assertIsNone(self.user.status)

        self.user.obj.mf2 = ACTOR_MF2_REL_URLS
        self.assertEqual('no-feed-or-webmention', self.user.status)

        self.user.obj.mf2 = ACTOR_MF2
        self.user.key = Web(id='fa.brid.gy').key
        self.assertIsNone(self.user.status)

    def test_micropub_endpoint(self, mock_get, _):
        self.assertIsNone(self.user.micropub_endpoint())

        self.user.obj.mf2 = {
            **ACTOR_MF2,
            'rel-urls': {
                'https://user.com/other': {'rels': ['other']},
                'https://user.com/mp': {'rels': ['foo', 'micropub']},
            },
        }
        self.user.obj.put()
        self.assertEqual('https://user.com/mp', self.user.micropub_endpoint())
        mock_get.assert_not_called()

    def test_micropub_endpoint_stale_refetches(self, mock_get, _):
        mock_get.return_value = requests_response(
            ACTOR_HTML, url='https://user.com/',
            headers={'Link': '</new-mp>; rel="micropub"'})

        self.user.obj.mf2 = {
            **ACTOR_MF2,
            'rel-urls': {'https://user.com/mp': {'rels': ['micropub']}},
        }
        too_old = NOW.replace(tzinfo=None) - protocol.OBJECT_REFRESH_AGE - timedelta(days=1)
        with patch('models.Object.updated._now', return_value=too_old):
            self.user.obj.put()

        for _ in range(2):
            self.assertEqual('https://user.com/new-mp', self.user.micropub_endpoint())
        mock_get.assert_called_once()

    def test_micropub_endpoint_stale_refetch_fails(self, mock_get, _):
        mock_get.return_value = requests_response('', status=500)

        self.user.obj.mf2 = {
            **ACTOR_MF2,
            'rel-urls': {'https://user.com/mp': {'rels': ['micropub']}},
        }
        too_old = NOW.replace(tzinfo=None) - protocol.OBJECT_REFRESH_AGE - timedelta(days=1)
        with patch('models.Object.updated._now', return_value=too_old):
            self.user.obj.put()

        self.assertEqual('https://user.com/mp', self.user.micropub_endpoint())
        mock_get.assert_called_once()

    def test_feed_url(self, *_):
        self.user.obj.mf2 = ACTOR_MF2
        self.assertEqual((None, None), self.user.feed_url())

        self.user.obj.mf2 = ACTOR_MF2_REL_FEED_URL
        self.assertEqual(('https://foo/feed', 'atom'), self.user.feed_url())

    def test_feed_url_hfeed(self, *_):
        self.user.obj.mf2 = ACTOR_MF2_HFEED
        self.assertEqual(('https://user.com/', 'html'), self.user.feed_url())

    def test_feed_url_mf2_html(self, *_):
        self.user.obj.mf2 = {
            **ACTOR_MF2_HFEED,
            'rel-urls': {
                'https://user.com/notes': {
                    'rels': ['alternate'],
                    'type': 'text/mf2+html',
                },
            },
        }
        self.assertEqual(('https://user.com/notes', 'html'), self.user.feed_url())

    def test_feed_url_prefers_rss_atom(self, *_):
        self.user.obj.mf2 = {
            **ACTOR_MF2_HFEED,
            'rel-urls': {
                'https://user.com/notes': {
                    'rels': ['alternate'],
                    'type': 'text/mf2+html',
                },
                'https://foo/feed': {
                    'rels': ['alternate'],
                    'type': atom.CONTENT_TYPE,
                },
            },
        }
        self.assertEqual(('https://foo/feed', 'atom'), self.user.feed_url())

    def test_fetch(self, mock_get, __):
        mock_get.return_value = REPOST

        obj = Object(id='https://user.com/post')
        Web.fetch(obj)

        self.assert_equals({**REPOST_MF2, 'url': 'https://user.com/repost'}, obj.mf2)

    def test_fetch_post_proxy_link_rel_urls(self, mock_get, __):
        mock_get.return_value = requests_response("""\
<html>
<head>
<link rel="alternate" type="application/activity+json" href="https://in.st.example/post">
<link rel="canonical" href="https://user.com/post">
<link rel="stylesheet" href="https://user.com/style.css">
<link rel="me" href="https://in.st.example/@alice">
</head>
<body class="h-entry">
<p class="e-content">hello</p>
</body>
</html>
""", url='https://user.com/post')

        obj = Object(id='https://user.com/post')
        Web.fetch(obj)

        self.assertEqual({
            'https://in.st.example/post': {
                'rels': ['alternate'],
                'type': 'application/activity+json',
                'text': '',
            },
            'https://user.com/post': {
                'rels': ['canonical'],
                'text': '',
            },
        }, obj.mf2['rel-urls'])
        self.assertEqual([{
            'value': 'https://in.st.example/post',
            'rel': 'alternate',
            'mimeType': 'application/activity+json',
        }], obj.as1['urls'])

    def test_fetch_redirect(self, mock_get, __):
        mock_get.return_value = requests_response(
            REPOST_HTML, redirected_url='http://new/url')
        obj = Object(id='https://orig/url')
        Web.fetch(obj)

        self.assert_equals('http://new/url', obj.mf2['url'])
        self.assert_equals({**REPOST_MF2, 'url': 'http://new/url'}, obj.mf2)
        self.assertIsNone(Object.get_by_id('http://new/url'))

    def test_load_redirect_other_domain(self, mock_get, __):
        mock_get.return_value = requests_response(
            REPOST_HTML, redirected_url='https://ot.her/url')

        obj = Web.load('https://user.com/post')
        self.assert_equals('https://ot.her/url', obj.mf2['url'])
        self.assertEqual('https://user.com/post', obj.as1['id'])
        self.assertEqual(obj, Object.get_by_id('https://user.com/post'))

    def test_load_redirect_same_domain(self, mock_get, __):
        mock_get.return_value = requests_response(
            REPOST_HTML, redirected_url='https://www.user.com/new')

        obj = Web.load('https://user.com/post')
        self.assert_equals('https://www.user.com/new', obj.mf2['url'])
        self.assertEqual(obj, Object.get_by_id('https://user.com/post'))

    def test_fetch_error(self, mock_get, __):
        mock_get.return_value = requests_response(REPOST_HTML, status=405)
        with self.assertRaises(BadGateway):
            Web.fetch(Object(id='https://foo'), gateway=True)

    def test_fetch_bridgy_fed_domain(self, mock_get, __):
        self.assertFalse(Web.fetch(Object(id='https://fed.brid.gy/foo')))
        mock_get.assert_not_called()

        self.assertFalse(Web.fetch(Object(id='https://ap.brid.gy/foo')))
        mock_get.assert_not_called()

    def test_fetch_internal(self, mock_get, __):
        mock_get.return_value = NOTE

        obj = Object(id='https://bsky.brid.gy/internal/snarfed.org/post')
        self.assertTrue(Web.fetch(obj, internal=True))
        self.assert_equals({
            **NOTE_MF2,
            'url': 'https://user.com/post',
        }, obj.mf2)

    def test_fetch_run_authorship(self, mock_get, __):
        mock_get.side_effect = [
            # post
            requests_response(
                REPOST_HTML.replace(
                    '<a class="p-author h-card" href="https://user.com/">Ms. ☕ Baz</a>',
                    '<a class="u-author" href="https://user.com/"></a>'),
                content_type=CONTENT_TYPE_HTML, url='https://user.com/repost'),
            # author URL
            ACTOR,
        ]

        obj = Object(id='https://user.com/repost')
        Web.fetch(obj)
        self.assert_equals({**REPOST_MF2, 'url': 'https://user.com/repost'}, obj.mf2)

    def test_fetch_default_missing_author_to_user(self, mock_get, __):
        mock_get.return_value = requests_response("""\
<html>
<body class="h-entry">
<p class="p-name">hello i am a post</p>
</body>
</html>
""", url='https://user.com/post')

        obj = Object(id='https://user.com/post')
        Web.fetch(obj)
        self.assert_equals({
            'type': ['h-entry'],
            'properties': {
                'name': ['hello i am a post'],
                'author': ['https://user.com/'],
            },
            'url': 'https://user.com/post',
        }, obj.mf2)

    def test_fetch_default_author_missing_url_to_user(self, mock_get, __):
        mock_get.return_value = requests_response("""\
<html>
<body class="h-entry">
<p class="p-author h-card">Alice</p>
</body>
</html>
""", url='https://user.com/post')

        obj = Object(id='https://user.com/post')
        Web.fetch(obj)
        self.assert_equals({
            'type': ['h-entry'],
            'properties': {
                'author': [{
                    'type': ['h-card'],
                    'properties': {
                        'name': ['Alice'],
                        'url': ['https://user.com/'],
                    },
                    'value': 'Alice',
                }],
            },
            'url': 'https://user.com/post',
        }, obj.mf2)

    def test_load_id_is_url_not_uid(self, mock_get, __):
        mock_get.return_value = requests_response(NOTE_HTML.replace(
            '<a href="http://localhost/"></a>', """\
<data class="p-uid" value="abc123"></data>
<a href="http://localhost/"></a>
"""))

        obj = Web.load('https://user.com/post')
        self.assertEqual('https://user.com/post', obj.key.id())
        self.assertEqual('https://user.com/post', obj.as1['id'])

        self.assertEqual(NOTE_MF2, obj.mf2)
        self.assertNotIn('uid', obj.mf2['properties'])

    def test_load_url_id_is_too_long(self, mock_get, _):
        mock_get.return_value = requests_response(NOTE_HTML)

        url = 'https://user.com/' + 'x' * _MAX_KEYPART_BYTES
        obj = Web.load(url)

        truncated = 'https://user.com/' + 'x' * (_MAX_KEYPART_BYTES - 17)
        self.assertEqual(truncated, obj.key.id())
        self.assert_equals(NOTE_MF2, obj.mf2)
        mock_get.assert_has_calls([self.req(truncated)])

    def test_fetch_user_homepage(self, mock_get, __):
        mock_get.return_value = ACTOR_HTML_RESP

        obj = Object(id='https://user.com/')
        Web.fetch(obj)

        self.assert_equals({
            **ACTOR_MF2_REL_WEBMENTION_URL,
            'url': 'https://user.com/',
        }, obj.mf2, ignore=['rel-urls'])
        self.assert_equals(ACTOR_AS1_UNWRAPPED_URLS, obj.as1)

    def test_fetch_user_homepage_hfeed(self, mock_get, __):
        mock_get.return_value = requests_response(ACTOR_HTML_HFEED,
                                                  url='https://user.com/')

        obj = Object(id='https://user.com/')
        Web.fetch(obj)

        self.assert_equals(ACTOR_MF2_HFEED, obj.mf2, ignore=['rel-urls'])

    def test_fetch_user_homepage_child_hfeed_no_properties(self, mock_get, __):
        mock_get.return_value = requests_response("""\
<html>
<body class="h-card">
<a class="p-name u-url" rel="me" href="/">Ms. ☕ Baz</a>
<div class="h-feed">
<div class="h-entry"><p class="e-content">hello</p></div>
</div>
</body>
</html>
""", url='https://user.com/')

        obj = Object(id='https://user.com/')
        Web.fetch(obj)

        self.assertEqual({}, obj.mf2['children'][0]['properties'])
        self.assert_equals(ACTOR_AS1_UNWRAPPED_URLS, obj.as1)

    def test_fetch_user_homepage_other_u_url(self, mock_get, __):
        mock_get.return_value = requests_response(
            ACTOR_HTML.replace(
                '<body class="h-card">',
                '<body class="h-card"><a class="u-url" href="https://ot/her"></a>'),
            url='https://user.com/')

        obj = Object(id='https://user.com/')
        Web.fetch(obj)

        expected_mf2 = {
            **copy.deepcopy(ACTOR_MF2_REL_WEBMENTION_URL),
            'url': 'https://user.com/',
        }
        expected_mf2['properties']['url'] = ['https://user.com/', 'https://ot/her']
        self.assert_equals(expected_mf2, obj.mf2, ignore=['rel-urls'])
        self.assert_equals({
            **ACTOR_AS1_UNWRAPPED,
            'url': 'https://ot/her',
            'urls': [
                {'value': 'https://ot/her'},
                {'value': 'https://user.com/', 'displayName': 'Ms. ☕ Baz'},
            ],
        }, obj.as1)

    def test_load_user_domain(self, mock_get, __):
        loaded = Web.load('user.com')
        self.assert_entities_equal(loaded, self.user.obj)
        self.assertFalse(loaded.changed)
        self.assertFalse(loaded.new)

    def test_fetch_user_homepage_metaformats(self, mock_get, __):
        mock_get.return_value = requests_response(
            ACTOR_HTML_METAFORMATS, url='https://user.com/')

        obj = Object(id='https://user.com/')
        Web.fetch(obj)

        self.assert_equals(ACTOR_MF2, obj.mf2, ignore=['rel-urls', 'url'])
        self.assert_equals(ACTOR_AS1_UNWRAPPED, obj.as1, ignore=['author'])
        self.assertFalse(obj.is_csv)

    def test_fetch_user_homepage_metaformats_mf2_but_no_hcard(self, mock_get, __):
        html = ACTOR_HTML_METAFORMATS.replace('</html>', """\
<div class="h-entry"><span class="e-content">foo</span></div>
</html>""")
        mock_get.return_value = requests_response(html, url='https://user.com/')

        obj = Object(id='https://user.com/')
        Web.fetch(obj)

        self.assert_equals(ACTOR_MF2, obj.mf2, ignore=['rel-urls', 'url'])
        self.assert_equals(ACTOR_AS1_UNWRAPPED, obj.as1, ignore=['author'])

    def test_fetch_user_homepage_no_hcard(self, mock_get, __):
        mock_get.return_value = requests_response('<html><body>foo<body><html>',
                                                  url='https://user.com/')

        obj = Object(id='https://user.com/')
        self.assertTrue(Web.fetch(obj))
        self.assert_equals({
            'type': ['h-card'],
            'properties': {
                'url': ['https://user.com/'],
                'name': ['user.com'],
            },
        }, obj.mf2, ignore=['rel-urls', 'url'])

    def test_fetch_user_homepage_non_representative_hcard(self, mock_get, __):
        mock_get.return_value = requests_response(
            '<html><body><a class="h-card u-url" href="https://a.b/">acct:me@y.za</a></body></html>',
            content_type=CONTENT_TYPE_HTML)

        obj = Object(id='https://user.com/')
        with self.assertRaises(BadRequest):
            Web.fetch(obj)

    def test_fetch_user_homepage_acct_url(self, mock_get, __):
        mock_get.return_value = requests_response("""\
<html><body class="h-card">
  <a class="u-url" href="/"></a>
  <a class="u-url" href="acct:bob@user.com"></a>
</body></html>""",
            content_type=CONTENT_TYPE_HTML)

        obj = Object(id='https://user.com/')
        Web.fetch(obj)

        self.user.obj = obj
        self.assertEqual('bob', self.user.username())

    def test_fetch_user_homepage_fail(self, mock_get, __):
        mock_get.return_value = requests_response('', status=500)

        obj = Object(id='https://user.com/')
        with self.assertRaises(requests.HTTPError) as e:
            Web.fetch(obj)
            self.assertEqual(500, e.status_code)

    def test_fetch_not_html(self, mock_get, __):
        mock_get.return_value = self.as2_resp({})

        obj = Object(id='https://user.com/post')
        self.assertFalse(Web.fetch(obj))
        self.assertIsNone(obj.as1)
        self.assertIsNone(Object.get_by_id('https://user.com/post'))

    def test_fetch_non_url(self, mock_get, __):
        obj = Object(id='x y z')
        self.assertFalse(Web.fetch(obj))
        self.assertIsNone(obj.as1)
        self.assertIsNone(Object.get_by_id('x y z'))

    def test_fetch_bad_url(self, mock_get, __):
        obj = Object(id='http://a[b]')
        self.assertFalse(Web.fetch(obj))
        self.assertIsNone(obj.as1)
        self.assertIsNone(Object.get_by_id('http://a[b]'))

    def test_fetch_no_mf2(self, mock_get, __):
        mock_get.return_value = requests_response(
            '<html>\n<body>foo</body>\n</html>')

        obj = Object(id='https://user.com/post')
        self.assertFalse(Web.fetch(obj))
        self.assertIsNone(obj.as1)

        stored = self.assert_object('https://user.com/post', source_protocol='web')
        self.assertIsNone(stored.mf2)
        self.assertIsNone(stored.as1)

    def test_fetch_no_mf2_existing_object(self, mock_get, __):
        mock_get.return_value = requests_response(
            '<html>\n<body>foo</body>\n</html>')

        key = Object(id='https://user.com/post', source_protocol='web',
                     our_as1=NOTE_AS1,
                     copies=[Target(uri='at://did:plc:abc/x/123', protocol='atproto')],
                     ).put()
        before = key.get(use_cache=False, use_global_cache=False)

        self.assertFalse(Web.fetch(Object(id='https://user.com/post')))
        mock_get.assert_called_once()

        # bypass caches to check what's actually stored
        self.assertEqual(before, key.get(use_cache=False, use_global_cache=False))

    def test_load_remote_no_mf2_existing_object(self, mock_get, __):
        mock_get.return_value = requests_response(
            '<html>\n<body>foo</body>\n</html>')

        key = Object(id='https://user.com/post', source_protocol='web',
                     our_as1=NOTE_AS1,
                     copies=[Target(uri='at://did:plc:abc/x/123', protocol='atproto')],
                     ).put()
        before = key.get(use_cache=False, use_global_cache=False)

        self.assertIsNone(Web.load('https://user.com/post', remote=True))
        mock_get.assert_called_once()

        # bypass caches to check what's actually stored
        self.assertEqual(before, key.get(use_cache=False, use_global_cache=False))

    def test_fetch_metaformats_not_homepage_default_off(self, mock_get, __):
        mock_get.return_value = requests_response(
            ACTOR_HTML_METAFORMATS, url='https://user.com/post')

        obj = Object(id='https://user.com/post')
        self.assertFalse(Web.fetch(obj))
        self.assertIsNone(obj.as1)

    def test_fetch_instance_actor(self, _, __):
        obj = Object(id=f'https://{common.PRIMARY_DOMAIN}/')
        self.assertTrue(Web.fetch(obj))
        self.assertEqual(obj.as2, json_loads(util.read('fed.brid.gy.as2.json')))

    def test_fetch_resolves_relative_urls(self, mock_get, __):
        mock_get.return_value = requests_response("""\
<html>
<body class="h-entry">
<a class="u-url" href="repost"></a>
<a class="u-repost-of" href="/orig/post">reposted!</a>
<a class="u-author" href="/me"></a>
<p class="e-content">
  Hello <img src="hi.jpg" class="u-photo"> <a href="/there">there</a>.
</p>
</body>
</html>
""", url='https://user.com/my/post')

        obj = Object(id='https://user.com/post')
        Web.fetch(obj)
        self.assert_equals({
            'type': ['h-entry'],
            'properties': {
                'url': ['https://user.com/my/repost'],
                'repost-of': ['https://user.com/orig/post'],
                'author': ['https://user.com/me'],
                'photo': ['https://user.com/my/hi.jpg'],
                'content': [{
                    'html': 'Hello <img class="u-photo" src="https://user.com/my/hi.jpg"/> <a href="https://user.com/there">there</a>.',
                    'value': 'Hello  https://user.com/my/hi.jpg there.',
                }],
            },
            'url': 'https://user.com/my/post',
        }, obj.mf2)

    def test_send_note_does_nothing(self, mock_get, mock_post):
        Follower.get_or_create(
            to=self.make_user('https://mas.to/bob', cls=ActivityPub),
            from_=self.user)

        self.assertFalse(Web.send(
            Object(id='http://mas.to/note', as2=test_activitypub.NOTE),
            'https://user.com/'))
        mock_get.assert_not_called()
        mock_post.assert_not_called()

    def test_send_unrelated_repost_does_nothing(self, mock_get, mock_post):
        Follower.get_or_create(
            to=self.make_user('https://mas.to/bob', cls=ActivityPub),
            from_=self.user)

        self.assertFalse(Web.send(
            Object(id='http://mas.to/note', as2={
                **test_activitypub.REPOST,
                'actor': 'https://mas.to/bob',
            }),
            'https://user.com/'))
        mock_get.assert_not_called()
        mock_post.assert_not_called()

    def test_send_unrelated_reply_does_nothing(self, mock_get, mock_post):
        Follower.get_or_create(
            to=self.make_user('https://mas.to/bob', cls=ActivityPub),
            from_=self.user)

        self.assertFalse(Web.send(
            Object(id='http://mas.to/note', as2={
                **test_activitypub.REPLY,
                'actor': 'https://mas.to/bob',
            }),
            'https://user.com/'))
        mock_get.assert_not_called()
        mock_post.assert_not_called()

    def test_send_like(self, mock_get, mock_post):
        mock_get.return_value = WEBMENTION_REL_LINK
        mock_post.return_value = requests_response()

        obj = Object(id='http://mas.to/like#ok', as2=test_activitypub.LIKE,
                     source_protocol='ui')
        self.assertTrue(Web.send(obj, 'https://user.com/post'))

        self.assert_req(mock_get, 'https://user.com/post')
        args, kwargs = mock_post.call_args
        self.assertEqual(('https://user.com/webmention',), args)
        self.assertEqual({
            'source': 'https://fed.brid.gy/convert/web/http://mas.to/like%23ok',
            'target': 'https://user.com/post',
        }, kwargs['data'])

    def test_send_no_endpoint(self, mock_get, mock_post):
        mock_get.return_value = WEBMENTION_NO_REL_LINK
        obj = Object(id='http://mas.to/like#ok', as2=test_activitypub.LIKE,
                     source_protocol='activitypub')

        self.assertFalse(Web.send(obj, 'https://user.com/post'))

        self.assert_req(mock_get, 'https://user.com/post')
        mock_post.assert_not_called()

    def test_send_skips_add_to_collection(self, mock_get, mock_post):
        obj = Object(id='fake:add', source_protocol='fake', as2={
            'type': 'Add',
            'object': 'fake:bob',
            'target': 'fake:list',
        })
        self.assertFalse(Web.send(obj, 'https://user.com/'))
        mock_get.assert_not_called()
        mock_post.assert_not_called()

    def test_send_blocklisted(self, mock_get, mock_post):
        obj = Object(id='http://mas.to/like#ok', as2={
            **test_activitypub.LIKE,
            'object': 'https://fed.brid.gy/foo',
        })
        self.assertFalse(Web.send(obj, 'https://fed.brid.gy/foo'))
        mock_get.assert_not_called()
        mock_post.assert_not_called()

    def test_send_errors(self, mock_get, mock_post):
        for err in [
                requests.HTTPError(response=util.Struct(status_code='429', text='')),
                requests.ConnectionError(),
        ]:
            with self.subTest(err=str(err)):
                mock_get.return_value = WEBMENTION_REL_LINK
                mock_post.side_effect = err

                obj = Object(id='http://mas.to/like#ok', as2=test_activitypub.LIKE,
                             source_protocol='ui')
                with self.assertRaises(err.__class__):
                    Web.send(obj, 'https://user.com/post')

                self.assert_req(mock_get, 'https://user.com/post')
                args, kwargs = mock_post.call_args
                self.assertEqual(('https://user.com/webmention',), args)
                self.assertEqual({
                    'source': 'https://fed.brid.gy/convert/web/http://mas.to/like%23ok',
                    'target': 'https://user.com/post',
                }, kwargs['data'])

    def test_convert(self, mock_get, __):
        mock_get.return_value = ACTOR_HTML_RESP

        obj = Object(id='https://user.com/', mf2=ACTOR_MF2, source_protocol='web')
        self.assert_multiline_equals("""\
<!DOCTYPE html>
<html>
<head><meta charset="utf-8">
<meta http-equiv="refresh" content="0;url=https://user.com/"></head>
<body class="">
  <span class="h-card">
    <data class="p-uid" value="https://user.com/"></data>
    <a class="p-name u-url" href="https://user.com/">Ms. ☕ Baz</a>
  </span>
</body>
</html>
""", Web.convert(obj, from_user=None), ignore_blanks=True)

    def test_convert_rel_me_other_protocols(self, *_):
        user = self.make_user(
            'fake:user', cls=Fake, enabled_protocols=['web', 'atproto'],
            copies=[Target(protocol='atproto', uri='did:plc:abc')])
        obj = self.store_object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'content': 'hello',
        })

        self.assert_multiline_equals("""\
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body class="">
<article class="h-entry">
<data class="p-uid" value="https://fa.brid.gy/convert/web/fake:post"></data>
<div class="e-content p-name">
hello
</div>
</article>
</body>
</html>
""", Web.convert(obj, from_user=user), ignore_blanks=True)

    def test_convert_translates_ids(self, *_):
        self.store_object(id='http://fed/post', source_protocol='activitypub')
        obj = self.store_object(id='fake:reply', source_protocol='fake', our_as1={
            'objectType': 'activity',
            'verb': 'post',
            'object': {
                'id': 'fake:reply',
                'objectType': 'note',
                'inReplyTo': 'http://fed/post',
                'author': {
                    'id': 'fake:alice',
                    'displayName': 'Ms. Alice',
                },
            },
        })

        self.assert_multiline_in("""\
<article class="h-entry">
<data class="p-uid" value="https://fa.brid.gy/convert/web/fake:reply"></data>
<span class="p-author h-card">
  <data class="p-uid" value="https://fa.brid.gy/web/fake:alice"></data>
  <span class="p-name">Ms. Alice</span>
</span>
<span class="p-name"></span>
<div class="">
</div>
<a class="u-in-reply-to" href="https://ap.brid.gy/convert/web/http://fed/post"></a>
</article>""", Web.convert(obj, from_user=None), ignore_blanks=True)

    def test_convert_hydrates_author_via_profile_id(self, *_):
        # carol isn't one of the special cased Fake usernames in
        # ids.normalize_object_id, so this exercises hydrating a bare author id
        # whose profile object is stored at a different id, eg ATProto DIDs
        # vs their at://.../app.bsky.actor.profile/self profile records.
        self.make_user('fake:carol', cls=Fake, obj_as1={
            'objectType': 'person',
            'id': 'fake:profile:carol',
            'displayName': 'Ms. Carol',
        })
        obj = Object(id='fake:post', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:post',
            'content': 'hello',
            'author': 'fake:carol',
        })

        self.assert_multiline_in("""\
<span class="p-author h-card">
  <data class="p-uid" value="https://fa.brid.gy/web/fake:carol"></data>
  <span class="p-name">Ms. Carol</span>
</span>""", Web.convert(obj), ignore_blanks=True)

    def test_convert_mention_web_user_translate_domain_id_to_homepage_url(self, *_):
        obj = self.store_object(id='fake:mention', source_protocol='fake', our_as1={
            'objectType': 'note',
            'id': 'fake:mention',
            'tags': [{
                'objectType': 'mention',
                'url': 'user.com',
                'displayName': '@user.com@user.com',
            }],
        })
        self.assert_multiline_in("""\
<article class="h-entry">
<data class="p-uid" value="https://fa.brid.gy/convert/web/fake:mention"></data>
<div class="e-content p-name">
<a class="u-mention" aria-hidden="true" href="https://user.com/"></a>
</div>
</article>""", Web.convert(obj), ignore_blanks=True)

    def test_target_for(self, _, __):
        self.assertIsNone(Web.target_for(Object(id='x')))

        self.assertEqual('http://foo', Web.target_for(
            Object(id='http://foo', source_protocol='web')))
        self.assertEqual('http://foo', Web.target_for(
            Object(id='http://foo', source_protocol='web'), shared=True))

    def test_load_csv(self, mock_get, __):
        mock_get.return_value = requests_response(
            'a,b,c\n1,2,3', content_type='text/csv; charset=utf-8')
        ret = Web.load('https://foo.com/bar', csv=True)

        for obj in ret, Object.get_by_id('https://foo.com/bar'):
            self.assertEqual('a,b,c\n1,2,3', obj.csv)
            self.assertEqual('web', obj.source_protocol)
            self.assertTrue(obj.csv)

    def test_fetch_csv_wrong_content_type(self, mock_get, __):
        mock_get.return_value = requests_response(
            'a,b,c\n1,2,3', content_type='text/html')
        self.assertIsNone(Web.load('https://foo.com/bar', csv=True))
        self.assertIsNone(Object.get_by_id('https://foo.com/bar'))

    def test_reload_csvs(self, mock_get, _):
        mock_get.return_value = requests_response(
            'domain\nfoo.com\nbar.org', headers={'Content-Type': 'text/csv'})

        Object(id='https://li.st/1', csv='domain\nold.com', is_csv=True).put()
        Object(id='https://li.st/2', csv='domain\nold.org', is_csv=True).put()
        Object(id='https://not-csv', is_csv=False).put()

        got = self.get('/cron/reload-csvs', headers={APP_ENGINE_CRON_HEADER: ''})
        self.assertEqual(200, got.status_code)

        self.assertEqual(2, mock_get.call_count)
        self.assertEqual('https://li.st/1', mock_get.call_args_list[0][0][0])
        self.assertEqual('https://li.st/2', mock_get.call_args_list[1][0][0])

        list1 = Object.get_by_id('https://li.st/1')
        list2 = Object.get_by_id('https://li.st/2')
        self.assertEqual('domain\nfoo.com\nbar.org', list1.csv)
        self.assertEqual('domain\nfoo.com\nbar.org', list2.csv)

    def test_reload_csvs_error(self, mock_get, _):
        mock_get.side_effect = [
            requests.exceptions.SSLError('foo'),
            requests_response('domain\nnew.net', headers={'Content-Type': 'text/csv'}),
        ]

        a = self.store_object(id='https://li.st/a', csv='domain\nold.com', is_csv=True)
        b = self.store_object(id='https://li.st/b', csv='domain\nold.org', is_csv=True)

        got = self.get('/cron/reload-csvs', headers={APP_ENGINE_CRON_HEADER: ''})
        self.assertEqual(200, got.status_code)

        self.assertEqual(2, mock_get.call_count)
        self.assertEqual('domain\nold.com', a.key.get().csv)
        self.assertEqual('domain\nnew.net', b.key.get().csv)

    def test_reload_csvs_load_returns_false(self, mock_get, _):
        mock_get.side_effect = [
            requests_response('not a csv', headers={'Content-Type': 'text/html'}),
            requests_response('domain\nnew.net', headers={'Content-Type': 'text/csv'}),
        ]

        a = self.store_object(id='https://li.st/a', csv='domain\nold.com', is_csv=True)
        b = self.store_object(id='https://li.st/b', csv='domain\nold.org', is_csv=True)

        got = self.get('/cron/reload-csvs', headers={APP_ENGINE_CRON_HEADER: ''})
        self.assertEqual(200, got.status_code)

        self.assertEqual(2, mock_get.call_count)
        self.assertEqual('domain\nold.com', a.key.get().csv)
        self.assertEqual('domain\nnew.net', b.key.get().csv)

    def test_reload_csvs_reraise_non_http_exception(self, mock_get, _):
        mock_get.side_effect = ValueError('unexpected error')

        self.store_object(id='https://li.st/a', csv='domain\nold.com', is_csv=True)
        self.store_object(id='https://li.st/b', csv='domain\nold.org', is_csv=True)

        got = self.get('/cron/reload-csvs', headers={APP_ENGINE_CRON_HEADER: ''})
        self.assertEqual(500, got.status_code)


class IndieAuthTest(TestCase):

    def setUp(self):
        super().setUp()
        self.user = self.make_user('alice.com', cls=Web,
                                   enabled_protocols=['activitypub'])

    @patch.object(util.session, 'get', return_value=requests_response(''))
    def test_start(self, mock_get):
        resp = self.client.post('/oauth/indieauth/start', data={
            'me': 'https://alice.com',
        })
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].startswith(indieauth.INDIELOGIN_URL),
                        resp.headers['Location'])

    @patch.object(util.session, 'post', return_value=requests_response('me=https://alice.com'))
    @patch.object(util.session, 'get', return_value=requests_response(''))
    def test_callback(self, mock_get, mock_post):
        PkceCode(id='my_state', verifier='my_verifier', challenge='my_challenge',
                 auth_endpoint=indieauth.INDIELOGIN_URL, me='https://alice.com').put()
        with self.client.session_transaction(base_url='https://fed.brid.gy/') as sess:
            sess[STATES_SESSION_KEY] = ['my_state']

        resp = self.client.get('/oauth/indieauth/finish?code=my_code&state=my_state&iss=https://indielogin.com/',
                               base_url='https://fed.brid.gy/')
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].startswith('/settings'),
                        resp.headers['Location'])

        auth = indieauth.IndieAuth.get_by_id('https://alice.com')
        self.assertIsNotNone(auth)
