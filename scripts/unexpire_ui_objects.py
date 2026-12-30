"""Clears expire on existing ui Objects, so that TTL doesn't delete them.

Object._expire used to expire ui Objects without copies. TTL uses the stored value,
so existing Objects need to be updated too.

Uses the raw datastore client, not ndb, to leave everything else as is, notably
updated, which is auto_now.

Usage: unexpire_ui_objects.py [--apply]

Defaults to a dry run. Safe to run more than once.

Run with:

env GOOGLE_APPLICATION_CREDENTIALS=service_account_creds.json \
  python scripts/unexpire_ui_objects.py ...
"""
import argparse

from google.cloud import datastore
from google.cloud.datastore.query import PropertyFilter

BATCH_SIZE = 100

parser = argparse.ArgumentParser()
parser.add_argument('--apply', action='store_true', help='write changes')
args = parser.parse_args()

client = datastore.Client(project='bridgy-federated', database='us-single-region')

# expire isn't indexed, so filter on it here
query = client.query(kind='Object')
query.add_filter(filter=PropertyFilter('source_protocol', '=', 'ui'))
total = 0
keys = []
for obj in query.fetch():
    total += 1
    if obj.get('expire') and not obj.get('deleted'):
        keys.append(obj.key)

print(f'{total} ui Objects, {len(keys)} to update')

if args.apply:
    updated = 0
    for i in range(0, len(keys), BATCH_SIZE):
        with client.transaction() as txn:
            # omits Objects that have been deleted since the query
            objs = [obj for obj in client.get_multi(keys[i:i + BATCH_SIZE], transaction=txn)
                    if obj.get('expire') and not obj.get('deleted')]
            for obj in objs:
                obj['expire'] = None
            client.put_multi(objs)
        updated += len(objs)
        print(f'updated {updated}')
