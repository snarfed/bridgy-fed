"""Point at output from find_dead_instances.py."""
import csv

from google.cloud import ndb

from activitypub import ActivityPub
from models import Follower

CSV = '/Users/ryan/dead_instances_v2.csv'
VERDICTS = {'dead_dns', 'dead_ssl', 'dead_timeout', 'dead_conn', 'dead_http',
            'dead_other', 'shut_down', 'parked', 'redirected', 'up_non_fedi'}

with open(CSV) as f:
    domains = sorted({r['domain'] for r in csv.DictReader(f) if r['verdict'] in VERDICTS})
print(f'{len(domains)} domains')

futures = [Follower.query(
    Follower.from_ >= ndb.Key(ActivityPub, f'https://{domain}/'),
    Follower.from_ < ndb.Key(ActivityPub, f'https://{domain}/\ufffd'),
).fetch_async(keys_only=True) for domain in domains]
keys = [key for future in futures for key in future.result()]

updated = [f for f in ndb.get_multi(keys) if f and f.status == 'active']
for follower in updated:
    follower.status = 'server-down'
written = ndb.put_multi(updated)

print(f'{len(keys)} followers, marked {len(written)} active => server-down')
