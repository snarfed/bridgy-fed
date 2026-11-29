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

total = 0
for domain in domains:
    keys = Follower.query(
        Follower.from_ >= ndb.Key(ActivityPub, f'https://{domain}/'),
        Follower.from_ < ndb.Key(ActivityPub, f'https://{domain}/\ufffd'),
    ).fetch(keys_only=True)
    print(f'{domain}: {len(keys)}', end='', flush=True)
    updated = [f for f in ndb.get_multi(keys) if f and f.status == 'active']
    for follower in updated:
        follower.status = 'server-down'
    print(f' {len(updated)}', flush=True)
    # comment out for a dry run
    ndb.put_multi(updated)
    total += len(updated)

print(f'Marked {total} followers server-down')
