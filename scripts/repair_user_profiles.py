"""Repairs users whose stored profile object isn't actually a profile.

Two kinds:
* obj_key points to a different object, eg one of a web site's posts, or a DID doc.
  Points it to the user's stored profile object instead.
* A web site's home page object also has a post's data in our_as1 or as2, which
  override the h-card in mf2. Clears our_as1 and as2.

Skips users whose stored profile is missing or needs to be re-fetched. Doesn't make
any network requests to other servers.

Fixing a profile can change the user's status. Skips users with enabled_protocols
who this would un-block, ie who could start being bridged, unless --activate is set.

Usage: repair_user_profiles.py [--apply] [--activate] CSV

CSV needs kind and user columns, ie the users' datastore kinds and key ids. Defaults
to a dry run. Safe to run more than once. prod may still use cached entities for up
to 2h afterward.

Run with:

env PYTHONPATH=. DATASTORE_DB=us-single-region GOOGLE_CLOUD_PROJECT=bridgy-federated \
  GOOGLE_APPLICATION_CREDENTIALS=service_account_creds.json \
  python scripts/repair_user_profiles.py ...
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import timedelta
import logging

from google.cloud import ndb
from granary import as1
from webutil import appengine_info
appengine_info.DEBUG = False
appengine_info.LOCAL_SERVER = True  # use in memory memcache
from webutil import appengine_config

import activitypub, atproto, farcaster, nostr, ui, web
import models
from models import Object, PROTOCOLS_BY_KIND
import protocol

models.reset_protocol_properties()
# don't re-fetch old DID docs etc
protocol.OBJECT_REFRESH_AGE = timedelta(days=365 * 100)

logging.getLogger().setLevel(logging.WARNING)

parser = argparse.ArgumentParser()
parser.add_argument('csv')
parser.add_argument('--apply', action='store_true', help='write changes')
parser.add_argument('--activate', action='store_true',
                    help='include users who could start being bridged')
args = parser.parse_args()

# the (default) database is old and unused
assert appengine_config.ndb_client.database == 'us-single-region', appengine_config.ndb_client.database


def clear_post(obj):
    obj.our_as1 = obj.as2 = None


def repair(kind, id):
    """Returns a string description of the result."""
    user = ndb.Key(PROTOCOLS_BY_KIND[kind], id).get()
    if not user or not user.obj_key:
        return 'skipped, no user or obj_key'
    elif user.obj and user.obj.type in as1.ACTOR_TYPES:
        return 'skipped, already ok'

    profile = Object.get_by_id(user.profile_id())
    if not profile or profile.deleted:
        return 'skipped, no stored profile'

    old_status = user.status
    old_key = user.obj_key.id()

    overwritten = profile.type not in as1.ACTOR_TYPES
    if overwritten:
        if not profile.mf2:
            return 'skipped, needs fetch'
        clear_post(profile)
        if profile.type not in as1.ACTOR_TYPES:
            return 'skipped, needs fetch'

    user.obj = profile
    status = user.status
    result = 'cleared post from profile' if overwritten else 'changed obj_key'
    print(f'{kind} {id} : {result}, {old_key} => {profile.key.id()} , status {old_status} => {status}, enabled {user.enabled_protocols}')

    if old_status and not status and user.enabled_protocols and not args.activate:
        return 'skipped, would activate'

    if args.apply:
        if overwritten:
            profile = profile.update(clear_post)
        user.update(obj=profile)

    return result


def run(row):
    """Returns a (kind, result) tuple."""
    kind, id = row
    with appengine_config.ndb_client.context():
        try:
            return kind, repair(kind, id)
        except Exception as e:
            print(f'{kind} {id} : failed, {e!r}')
            return kind, 'failed'


with open(args.csv) as f:
    users = sorted({(row['kind'], row['user']) for row in csv.DictReader(f)})

with ThreadPoolExecutor(10) as executor:
    results = Counter(executor.map(run, users))

print()
print('Applied' if args.apply else 'Dry run')
for (kind, result), count in sorted(results.items()):
    print(f'{count:>5} {kind} {result}')
