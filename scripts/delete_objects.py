"""Bulk deletes the Objects in the objects_to_delete BigQuery table.

https://github.com/snarfed/bridgy-fed/issues/1149

The table is from a datastore export. It has the Objects that should have expired, but
were last stored before we added Object.expire's current logic, so TTL ignores them.

Splits the ids into random shards, in a new delete_shards_[PROTOCOL] BigQuery table,
to spread deletes across the key space. If objects_to_delete changes, drop that table
and delete the progress file.

Skips Objects that have been updated since the export. Before each shard, loads a
random sample of its Objects from the datastore and quits if any of them shouldn't be
deleted.

Starts at 500 deletes/s and increases by 50% every 5m, up to --rate. Slows down when
commits are slow or fail.
https://docs.cloud.google.com/datastore/docs/cloud-datastore-best-practices#ramping_up_traffic

Records finished shards in a progress file and skips them next time, so it's ok to
interrupt and re-run.

Usage: delete_objects.py [--apply] [--limit N] [--rate N] PROTOCOL

PROTOCOL is a source_protocol value, eg activitypub. Defaults to a dry run.

Install: uv sync --extra scripts

Run with:

env GOOGLE_APPLICATION_CREDENTIALS=service_account_creds.json \
  caffeinate -i python scripts/delete_objects.py ...
"""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random
import statistics
import sys
import threading
import time

from google.api_core import exceptions
from google.cloud import bigquery, datastore
from google.cloud.datastore.query import PropertyFilter
from granary import as1

PROJECT = 'bridgy-federated'
DATASET = f'{PROJECT}.datastore'
EXPORT_START = datetime(2026, 12, 30, 4, 4, 29, tzinfo=timezone.utc)

SHARD_SIZE = 100_000
BATCH_SIZE = 500
SAMPLE_SIZE = 100
THREADS = 100
MAX_ATTEMPTS = 8

START_RATE = 500  # deletes per second
MIN_RATE = 100
RAMP_UP = 1.5
RAMP_UP_PERIOD = 5 * 60  # seconds
SLOW_COMMIT = 5  # seconds
SLOW_DOWN_PERIOD = 30

CHANGED_PERIOD = 60
CHANGED_OVERLAP = timedelta(minutes=5)

RETRY_EXCEPTIONS = (
    exceptions.Aborted,
    exceptions.DeadlineExceeded,
    exceptions.InternalServerError,
    exceptions.ResourceExhausted,
    exceptions.ServiceUnavailable,
)

parser = argparse.ArgumentParser()
parser.add_argument('protocol', choices=('activitypub', 'atproto', 'bsky', 'nostr', 'web'))
parser.add_argument('--apply', action='store_true', help='actually delete')
parser.add_argument('--limit', type=int, help='maximum number of Objects to delete')
parser.add_argument('--rate', type=int, default=10_000, help='maximum deletes per second')
parser.add_argument('--progress', type=Path, help='progress file')
args = parser.parse_args()

progress = args.progress or Path.home() / f'delete_objects_{args.protocol}.txt'
shards_table = f'{DATASET}.delete_shards_{args.protocol}'

bq = bigquery.Client(project=PROJECT, location='us-central1')
ds = datastore.Client(project=PROJECT, database='us-single-region')

lock = threading.Lock()
rate = min(START_RATE, args.rate)
rate_changed = time.time()
slowed_down = 0
latencies = deque(maxlen=50)
deleted = 0
# limits how many commits are queued or running
commits = threading.Semaphore(THREADS)


def create_shards():
    """Returns the number of shards."""
    count = next(iter(bq.query_and_wait(
        f'SELECT COUNT(*) FROM `{DATASET}.objects_to_delete` WHERE source_protocol = "{args.protocol}"')))[0]
    num = count // SHARD_SIZE + 1
    bq.query_and_wait(f"""
CREATE TABLE IF NOT EXISTS `{shards_table}`
PARTITION BY RANGE_BUCKET(shard, GENERATE_ARRAY(0, {num}, 1))
AS SELECT id, ABS(MOD(FARM_FINGERPRINT(id), {num})) AS shard
FROM `{DATASET}.objects_to_delete`
WHERE source_protocol = "{args.protocol}"
""")

    sharded, max_shard = next(iter(bq.query_and_wait(
        f'SELECT COUNT(*), MAX(shard) FROM `{shards_table}`')))
    assert sharded == count, f'{shards_table} is stale, has {sharded} ids, expected {count}'
    assert max_shard < num, (max_shard, num)
    print(f'{count:,} {args.protocol} Objects in {num} shards')
    return num


def load_shard(shard):
    ids = [row[0] for row in bq.query_and_wait(
        f'SELECT id FROM `{shards_table}` WHERE shard = {shard}')]
    random.shuffle(ids)
    return ids


def load_changed(start, end):
    """Returns the ids of Objects updated in a given time range."""
    query = ds.query(kind='Object')
    query.add_filter(filter=PropertyFilter('updated', '>=', start))
    query.add_filter(filter=PropertyFilter('updated', '<', end))
    query.keys_only()
    return {obj.key.name for obj in query.fetch()}


def check_sample(ids):
    """Quits if any of a random sample of ids shouldn't be deleted."""
    sample = random.sample(ids, min(SAMPLE_SIZE, len(ids)))
    for obj in ds.get_multi([ds.key('Object', id) for id in sample]):
        if obj['updated'] >= EXPORT_START:
            continue  # updated just now
        elif (obj.get('copies.uri') or obj.get('raw') or obj.get('is_csv')
              or obj.get('expire') or obj.get('type') in as1.ACTOR_TYPES
              or obj.get('source_protocol') != args.protocol):
            sys.exit(f"Quitting! {obj.key.name} shouldn't be deleted: {dict(obj)}")


def slow_down(reason):
    global rate, rate_changed, slowed_down
    with lock:
        if time.time() - slowed_down > SLOW_DOWN_PERIOD:
            rate = max(rate / 2, MIN_RATE)
            rate_changed = slowed_down = time.time()
            latencies.clear()
            print(f'Slowing down to {rate:,.0f}/s: {reason}')


def delete(ids):
    global deleted
    keys = [ds.key('Object', id) for id in ids]
    for attempt in range(MAX_ATTEMPTS):
        start = time.time()
        try:
            ds.delete_multi(keys, timeout=60)
            break
        except RETRY_EXCEPTIONS as e:
            slow_down(repr(e)[:200])
            if attempt == MAX_ATTEMPTS - 1:
                raise
            time.sleep(2 ** attempt * random.uniform(.5, 1))

    with lock:
        deleted += len(ids)
        latencies.append(time.time() - start)
        median = statistics.median(latencies)
        full = len(latencies) == latencies.maxlen

    if full and median > SLOW_COMMIT:
        slow_down(f'median commit took {median:.1f}s')


num_shards = create_shards()
done = set()
if progress.exists():
    done = {int(line) for line in progress.read_text().split()}
    print(f'{len(done)} shards already done, from {progress}')
todo = deque(shard for shard in range(num_shards) if shard not in done)

changed_until = datetime.now(timezone.utc)
hours = int((changed_until - EXPORT_START) / timedelta(hours=1)) + 1
starts = [EXPORT_START + timedelta(hours=h) for h in range(hours)]
with ThreadPoolExecutor(8) as executor:
    changed = set().union(*executor.map(
        load_changed, starts, starts[1:] + [changed_until]))
print(f'{len(changed):,} Objects updated since export')

print(f'Deleting, up to {args.rate:,}/s' if args.apply else 'Dry run')

started = next_batch = next_print = time.time()
changed_checked = time.time()
last_print = time.time()
last_deleted = 0
total = skipped = 0
loading = deque()  # (shard, future)
deleting = deque()  # (shard, futures)


def finish_shards(wait=False):
    """Records shards whose deletes have all finished. Raises if any failed."""
    while deleting and (wait or all(f.done() for f in deleting[0][1])):
        shard, futures = deleting.popleft()
        for future in futures:
            future.result()
        with progress.open('a') as f:
            print(shard, file=f)


with ThreadPoolExecutor(4) as loader, ThreadPoolExecutor(THREADS) as deleter:
    while (todo or loading) and (args.limit is None or total < args.limit):
        while todo and len(loading) < 4:
            shard = todo.popleft()
            loading.append((shard, loader.submit(load_shard, shard)))

        shard, future = loading.popleft()
        loaded = future.result()
        ids = [id for id in loaded if id not in changed]
        skipped += len(loaded) - len(ids)
        if ids:
            check_sample(ids)

        finished = True
        if args.limit is not None and len(ids) > args.limit - total:
            ids = ids[:args.limit - total]
            finished = False

        if not args.apply:
            total += len(ids)
            if time.time() >= next_print:
                print(f'{total:,} to delete, {skipped:,} skipped')
                next_print = time.time() + 10
            continue

        futures = []
        for i in range(0, len(ids), BATCH_SIZE):
            now = time.time()
            if now - changed_checked > CHANGED_PERIOD:
                end = datetime.now(timezone.utc)
                changed |= load_changed(changed_until - CHANGED_OVERLAP, end)
                changed_until = end
                changed_checked = now

            batch = [id for id in ids[i:i + BATCH_SIZE] if id not in changed]
            skipped += len(ids[i:i + BATCH_SIZE]) - len(batch)

            with lock:
                if now - rate_changed > RAMP_UP_PERIOD and rate < args.rate:
                    rate = min(rate * RAMP_UP, args.rate)
                    rate_changed = now
                    print(f'Speeding up to {rate:,.0f}/s')
                delay = len(batch) / rate

            next_batch = max(next_batch, now) + delay
            time.sleep(max(next_batch - time.time(), 0))

            if batch:
                commits.acquire()
                future = deleter.submit(delete, batch)
                future.add_done_callback(lambda _: commits.release())
                futures.append(future)
                total += len(batch)

            now = time.time()
            if now >= next_print:
                with lock:
                    median = statistics.median(latencies) if latencies else 0
                    current = (deleted - last_deleted) / (now - last_print)
                    print(f'{deleted:,} deleted, {skipped:,} skipped, {len(todo) + len(loading)} shards left, {current:,.0f}/s, {rate:,.0f}/s limit, {median:.2f}s median commit')
                    last_deleted = deleted
                last_print = now
                next_print = now + 10

        if finished:
            deleting.append((shard, futures))
        else:
            for future in futures:
                future.result()
        finish_shards()

    finish_shards(wait=True)

print()
if args.apply:
    print(f'Deleted {deleted:,}, skipped {skipped:,}, in {timedelta(seconds=int(time.time() - started))}')
else:
    print(f'Dry run, would delete {total:,}, skip {skipped:,}')
