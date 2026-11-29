"""Finds fediverse instances that seem down, based on our outbound HTTP logs.

https://github.com/snarfed/bridgy-fed/issues/2480

1. Queries the last N days of logs, via Cloud Logging's linked BigQuery dataset,
   for outbound HTTP requests and failures, and aggregates them per domain. Only
   considers domains we've POSTed to an inbox on, ie fediverse instances.
2. Resolves each domain's DNS via public resolvers, then attributes connection
   errors, which are logged by IP, to domains.
3. Picks candidates: domains that don't resolve, or where nearly every request
   failed over a long enough span.
4. Probes each candidate's nodeinfo, webfinger, and home page to double check
   whether it's still up, up but not fediverse any more, or truly down.

Skips IPv6-only instances, since we can't currently reach them at all.

Caveats: request and response log lines can't be paired reliably, since
concurrent tasks share trace and span ids, so successes are inferred as requests
minus failures. GET failures are undercounted, since requests_fn only logs them
with the URL when gateway=True. Depends on the log message formats in
webutil.util.requests_fn and requests/urllib3 exception messages.

Each BigQuery query scans ~150GB for 30 days, ~$1 each.

Install: uv sync --extra scripts

Usage:
  python scripts/find_dead_instances.py [--days 30] [--out dead_instances.csv]
  python scripts/find_dead_instances.py --candidates dead_instances.csv
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
import json
import logging
import re
import sys
from urllib.parse import urlparse

import dns.resolver
from google.cloud import bigquery
import requests
import urllib3

logger = logging.getLogger(__name__)

PROJECT = 'bridgy-federated'
USER_AGENT = 'Bridgy Fed (https://fed.brid.gy/)'
RESOLVERS = ['8.8.8.8', '1.1.1.1']
HTTP_TIMEOUT = 10
MAX_BODY = 500_000
THREADS = 50

MIN_FAIL_RATIO = .95
MIN_REQS = 20
MIN_DAYS = 7

HTTP_ERRS = ('h5xx', 'h_denied', 'h4xx_other')
CONN_ERRS = ('ssl', 'timeout', 'conn')

FEDI_RE = re.compile(r'(?i)\b(mastodon|misskey|sharkey|iceshrimp|firefish|calckey|pleroma|akkoma|gotosocial|pixelfed|lemmy|kbin|mbin|friendica|hubzilla|peertube|bonfire|takahe|wafrn|fedibird|glitch-soc|activitypub|fediverse)\b')
PARKED_RE = re.compile(r'(?i)domain (is )?(for sale|parked)|buy this domain|this domain (name )?(has expired|may be for sale|is available)|domain has expired|parkingcrew|sedoparking|afternic|hugedomains|bodis\.com|dan\.com|godaddy\.com/domainsearch|parked free')
SHUT_DOWN_RE = re.compile(r'(?i)(has|have|is|are|was|were) (been )?(shut ?down|shutting down|offline|closed|closing)|shutdown notice|service (has )?ended|서비스 종료|サービス終了|サービスを終了|410 Gone')
CHALLENGE_RE =re.compile(r'(?i)<title>just a moment|challenge-platform|cf-browser-verification|anubis')
TITLE_RE = re.compile(r'(?is)<title[^>]*>(.*?)</title>')

MESSAGE = 'COALESCE(text_payload, JSON_VALUE(json_payload.message))'

DOMAINS_QUERY = f"""
WITH lines AS (
  SELECT timestamp, {MESSAGE} AS msg
  FROM `{PROJECT}.logs._AllLogs`
  WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY)
    AND log_id = 'python'
    AND REGEXP_CONTAINS({MESSAGE},
      r'^((get|post|head) https?://|\\d{{3}} (Client|Server) Error: .* for url: https?://)')
),
classified AS (
  SELECT timestamp, msg,
    LOWER(COALESCE(
      REGEXP_EXTRACT(msg, r'^\\w+ https?://([^/:? ]+)'),
      REGEXP_EXTRACT(msg, r' for url: https?://([^/:? ]+)'))) AS domain,
    CASE
      WHEN REGEXP_CONTAINS(msg, r'^post https?://\\S*inbox') THEN 'inbox_post'
      WHEN REGEXP_CONTAINS(msg, r'^(get|head) ') THEN 'get'
      WHEN REGEXP_CONTAINS(msg, r'^post ') THEN 'other_post'
      WHEN REGEXP_CONTAINS(msg, r'^5\\d\\d ') THEN 'h5xx'
      WHEN REGEXP_CONTAINS(msg, r'^(401|403|410) ') THEN 'h_denied'
      ELSE 'h4xx_other'
    END AS kind
  FROM lines
)
SELECT domain,
  COUNTIF(kind = 'inbox_post') AS inbox_posts,
  COUNTIF(kind = 'get') AS gets,
  COUNTIF(kind = 'other_post') AS other_posts,
  COUNTIF(kind = 'h5xx') AS h5xx,
  COUNTIF(kind = 'h_denied') AS h_denied,
  COUNTIF(kind = 'h4xx_other') AS h4xx_other,
  MIN(IF(kind = 'inbox_post', timestamp, NULL)) AS first_post,
  MAX(IF(kind = 'inbox_post', timestamp, NULL)) AS last_post,
  ANY_VALUE(IF(kind NOT IN ('inbox_post', 'get', 'other_post'), SUBSTR(msg, 1, 250), NULL)) AS err_sample,
  ANY_VALUE(IF(kind = 'inbox_post', REGEXP_EXTRACT(msg, r'^post (\\S+)'), NULL)) AS inbox,
  SUM(COUNTIF(kind IN ('inbox_post', 'get', 'other_post'))) OVER () AS all_reqs,
  SUM(COUNTIF(kind = 'inbox_post')) OVER () AS all_inbox_posts
FROM classified
WHERE domain IS NOT NULL
GROUP BY domain
QUALIFY inbox_posts > 0
"""

# webutil's hardened requests session connects by IP, so these have IPs, not domains
IPS_QUERY = f"""
WITH lines AS (
  SELECT {MESSAGE} AS msg
  FROM `{PROJECT}.logs._AllLogs`
  WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY)
    AND log_id = 'python'
    AND REGEXP_CONTAINS({MESSAGE}, r'^HTTPS?ConnectionPool\\(host=')
)
SELECT LOWER(REGEXP_EXTRACT(msg, r"^HTTPS?ConnectionPool\\(host='([^']+)'")) AS ip,
  COUNTIF(REGEXP_CONTAINS(msg, r'(?i)certificate|SSL')) AS ssl,
  COUNTIF(NOT REGEXP_CONTAINS(msg, r'(?i)certificate|SSL') AND REGEXP_CONTAINS(msg, r'(?i)timed? ?out')) AS timeout,
  COUNTIF(NOT REGEXP_CONTAINS(msg, r'(?i)certificate|SSL|timed? ?out')) AS conn
FROM lines
GROUP BY ip
"""

resolver = dns.resolver.Resolver(configure=False)
resolver.nameservers = RESOLVERS
resolver.lifetime = 10


def resolve(domain):
    """Resolves a domain's A and AAAA records.

    Returns:
      (str, list of str) tuple: status, one of ``ok``, ``ipv6_only``,
      ``NXDOMAIN``, ``no_records``, or ``SERVFAIL``, and IPv4 addresses
    """
    found = {}
    for rtype in ('A', 'AAAA'):
        try:
            found[rtype] = sorted(r.address for r in resolver.resolve(domain, rtype))
        except dns.resolver.NXDOMAIN:
            return 'NXDOMAIN', []
        except dns.resolver.NoAnswer:
            found[rtype] = []
        except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout,
                dns.name.LabelTooLong, dns.name.EmptyLabel):
            return 'SERVFAIL', []

    if found['A']:
        return 'ok', found['A']
    elif found['AAAA']:
        return 'ipv6_only', []
    return 'no_records', []


def query(client, sql, days, dry_run=False):
    config = bigquery.QueryJobConfig(
        dry_run=dry_run, query_parameters=[
            bigquery.ScalarQueryParameter('days', 'INT64', days)])
    job = client.query(sql, job_config=config)
    if dry_run:
        logger.info(f'Will scan {job.total_bytes_processed / 1e9:.0f} GB')
        return []
    return [dict(row) for row in job.result()]


def find_candidates(days, dry_run=False):
    """Queries logs and returns candidate dead instances.

    Returns:
      list of dict: one per domain, with ``category`` ``down``, ``dns``, or
      ``denied``, request and error counts, etc
    """
    client = bigquery.Client(project=PROJECT)
    for sql in DOMAINS_QUERY, IPS_QUERY:
        query(client, sql, days, dry_run=True)
    if dry_run:
        return []

    logger.info('Querying requests and HTTP errors per domain')
    domains = {r['domain']: r for r in query(client, DOMAINS_QUERY, days)}
    logger.info('Querying connection errors per IP')
    ip_errs = {r['ip']: r for r in query(client, IPS_QUERY, days)}
    if not domains or not ip_errs:
        sys.exit(f"Got {len(domains)} domains, {len(ip_errs)} IPs; log formats may have changed")

    logger.info(f'Resolving {len(domains)} domains')
    with ThreadPoolExecutor(THREADS) as executor:
        resolved = dict(zip(domains, executor.map(resolve, domains)))

    ip_domains = defaultdict(list)
    for domain, r in domains.items():
        r['reqs'] = r['inbox_posts'] + r['gets'] + r['other_posts']
        r['dns_status'], r['ips'] = resolved[domain]
        r['shared_ip'] = False
        for kind in CONN_ERRS:
            r[kind] = 0
        for ip in r['ips']:
            ip_domains[ip].append(r)

    # attribute each IP's connection errors to its domains, by request count
    for ip, rows in ip_domains.items():
        if not (errs := ip_errs.get(ip)):
            continue
        total = sum(r['reqs'] for r in rows)
        for r in rows:
            share = r['reqs'] / total / len(r['ips'])
            for kind in CONN_ERRS:
                r[kind] += round(errs[kind] * share)
            r['shared_ip'] |= len(rows) > 1

    candidates = []
    for r in domains.values():
        fails = sum(r[kind] for kind in HTTP_ERRS + CONN_ERRS)
        r['fail_ratio'] = round(min(1, fails / r['reqs']), 3)
        r['dominant'] = max(HTTP_ERRS + CONN_ERRS, key=lambda k: r[k]) if fails else ''
        days_span = (r['last_post'] - r['first_post']).total_seconds() / 86400

        if r['dns_status'] == 'ipv6_only':
            continue
        elif r['dns_status'] != 'ok':
            r['category'] = 'dns'
        elif (r['fail_ratio'] >= MIN_FAIL_RATIO and r['reqs'] >= MIN_REQS
              and days_span >= MIN_DAYS):
            r['category'] = 'denied' if r['dominant'] == 'h_denied' else 'down'
        else:
            continue
        candidates.append(r)

    first = next(iter(domains.values()))
    logger.info(f"{len(domains)} fediverse domains, {first['all_reqs']} requests, {first['all_inbox_posts']} inbox POSTs")
    for category, count in Counter(r['category'] for r in candidates).items():
        reqs = sum(r['reqs'] for r in candidates if r['category'] == category)
        logger.info(f"  {category}: {count} domains, {reqs} requests, {100 * reqs / first['all_reqs']:.1f}%")

    return candidates


def fetch(url, verify=True):
    """GETs a URL, follows redirects, reads up to ``MAX_BODY`` bytes.

    Returns:
      (requests.Response, str) tuple:
    """
    resp = requests.get(url, timeout=HTTP_TIMEOUT, stream=True, verify=verify,
                        headers={'User-Agent': USER_AGENT})
    body = next(resp.iter_content(MAX_BODY), b'')
    resp.close()
    return resp, body.decode(resp.encoding or 'utf-8', errors='replace')


def probe(domain, inbox=None):
    """Checks whether a domain is still up and serving the fediverse.

    If it serves nodeinfo or webfinger, also POSTs an empty, unsigned activity
    to its inbox, which should be rejected with 400 or 401 if the inbox is up.

    Args:
      domain (str)
      inbox (str): inbox URL; defaults to ``https://[domain]/inbox``

    Returns:
      dict: with keys ``verdict``, ``software``, ``inbox_status``,
      ``home_status``, ``home_url``, ``home_title``, ``probe_detail``.
      ``verdict`` is one of ``up_fedi``, ``up_fedi_inbox_broken``,
      ``up_fedi_maybe``, ``up_non_fedi``, ``shut_down``, ``parked``,
      ``redirected``, ``challenge``, ``dead_dns``, ``dead_ssl``,
      ``dead_timeout``, ``dead_conn``, ``dead_http``, ``dead_other``, or
      ``ipv6_only``.
    """
    result = {'verdict': '', 'software': '', 'inbox_status': '', 'home_status': '',
              'home_url': '', 'home_title': '', 'probe_detail': ''}

    dns_status, _ = resolve(domain)
    if dns_status == 'ipv6_only':
        return {**result, 'verdict': 'ipv6_only'}
    elif dns_status != 'ok':
        return {**result, 'verdict': 'dead_dns', 'probe_detail': dns_status}

    try:
        resp, text = fetch(f'https://{domain}/.well-known/nodeinfo')
        if resp.ok:
            hrefs = [link.get('href') for link in json.loads(text).get('links', [])
                     if 'nodeinfo' in link.get('rel', '')]
            if hrefs:
                resp, text = fetch(hrefs[-1])
                software = json.loads(text).get('software') or {}
                if name := software.get('name'):
                    result['software'] = f"{name} {software.get('version') or ''}".strip()
    except (requests.RequestException, ValueError, AttributeError) as e:
        logger.debug(f'{domain} nodeinfo: {e}')

    if not result['software']:
        try:
            resp, text = fetch(f'https://{domain}/.well-known/webfinger?resource=acct:{domain}@{domain}')
            if resp.ok and json.loads(text).get('subject'):
                result['software'] = 'unknown, has webfinger'
        except (requests.RequestException, ValueError, AttributeError) as e:
            logger.debug(f'{domain} webfinger: {e}')

    if result['software']:
        try:
            resp = requests.post(inbox or f'https://{domain}/inbox', data='{}',
                                 timeout=HTTP_TIMEOUT, allow_redirects=False,
                                 headers={'User-Agent': USER_AGENT,
                                          'Content-Type': 'application/activity+json'})
            result['inbox_status'] = resp.status_code
        except requests.RequestException as e:
            result['inbox_status'] = type(e).__name__

    try:
        resp, text = fetch(f'https://{domain}/')
    except requests.RequestException as e:
        result['probe_detail'] = str(e)[:250]
        if result['software']:
            result['verdict'] = ('up_fedi' if result['inbox_status'] in (202, 400, 401)
                                 else 'up_fedi_inbox_broken')
        elif isinstance(e, requests.exceptions.SSLError):
            result['verdict'] = 'dead_ssl'
            try:
                resp, _ = fetch(f'https://{domain}/', verify=False)
                result['probe_detail'] = f'without cert verification: {resp.status_code} ; {result["probe_detail"]}'
            except requests.RequestException:
                pass
        elif isinstance(e, requests.exceptions.Timeout):
            result['verdict'] = 'dead_timeout'
        elif isinstance(e, requests.exceptions.ConnectionError):
            result['verdict'] = 'dead_conn'
        else:
            result['verdict'] = 'dead_other'
        return result

    title = TITLE_RE.search(text)
    result.update({
        'home_status': resp.status_code,
        'home_url': resp.url,
        'home_title': ' '.join(title.group(1).split())[:100] if title else '',
    })
    home_host = (urlparse(resp.url).hostname or '').removeprefix('www.')

    if result['software']:
        result['verdict'] = ('up_fedi' if result['inbox_status'] in (202, 400, 401)
                             else 'up_fedi_inbox_broken')
    elif resp.status_code == 410 or SHUT_DOWN_RE.search(result['home_title']
                                                        or text[:5000]):
        result['verdict'] = 'shut_down'
    elif resp.headers.get('cf-mitigated') or CHALLENGE_RE.search(text):
        result['verdict'] = 'challenge'
    elif resp.status_code >= 500:
        result['verdict'] = 'dead_http'
    elif home_host != domain.removeprefix('www.'):
        result['verdict'] = 'redirected'
    elif PARKED_RE.search(text):
        result['verdict'] = 'parked'
    elif FEDI_RE.search(text):
        result['verdict'] = 'up_fedi_maybe'
    elif resp.ok:
        result['verdict'] = 'up_non_fedi'
    else:
        result['verdict'] = 'dead_http'

    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--days', type=int, default=30,
                        help='how many days of logs to query, max 30')
    parser.add_argument('--out', default='dead_instances.csv', help='output CSV')
    parser.add_argument('--candidates',
                        help='CSV from a previous run. Skips querying logs, just re-probes these domains.')
    parser.add_argument('--no-probe', action='store_true',
                        help="don't probe candidates")
    parser.add_argument('--dry-run', action='store_true',
                        help='only print how much data the BigQuery queries will scan')
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
    urllib3.disable_warnings()

    if args.candidates:
        with open(args.candidates) as f:
            candidates = [r for r in csv.DictReader(f)
                          if r.get('category') != 'ipv6_only']
    else:
        candidates = find_candidates(args.days, dry_run=args.dry_run)
        if args.dry_run:
            return

    if not args.no_probe:
        logger.info(f'Probing {len(candidates)} domains')
        with ThreadPoolExecutor(THREADS) as executor:
            results = executor.map(probe, [r['domain'] for r in candidates],
                                   [r.get('inbox') for r in candidates])
            for i, (r, result) in enumerate(zip(candidates, results)):
                r.update(result)
                if i % 100 == 0:
                    logger.info(f'  {i}')

        candidates = [r for r in candidates if r['verdict'] != 'ipv6_only']
        counts = Counter((r['category'], r['verdict']) for r in candidates)
        for (category, verdict), count in sorted(counts.items()):
            reqs = sum(int(r['reqs']) for r in candidates
                       if r['category'] == category and r['verdict'] == verdict)
            logger.info(f'  {category:7} {verdict:14} {count:5} domains, {reqs:>9} requests')

    candidates.sort(key=lambda r: (r['category'], -int(r['reqs'])))
    fields = list(dict.fromkeys(['domain', 'category', 'verdict']
                                + [field for r in candidates for field in r]))

    with open(args.out, 'w') as f:
        writer = csv.DictWriter(f, fields)
        writer.writeheader()
        for r in candidates:
            writer.writerow({k: ' '.join(v) if isinstance(v, list) else v
                             for k, v in r.items()})
    logger.info(f'Wrote {len(candidates)} domains to {args.out}')


if __name__ == '__main__':
    main()
