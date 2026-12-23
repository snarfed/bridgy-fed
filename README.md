<img src="https://raw.github.com/snarfed/bridgy-fed/main/static/bridgy_logo.jpg" width="120" /> [Bridgy Fed](https://fed.brid.gy/) [![Circle CI](https://dl.circleci.com/status-badge/img/gh/snarfed/bridgy-fed/tree/main.svg?style=svg)](https://circleci.com/gh/snarfed/bridgy-fed) [![Coverage Status](https://coveralls.io/repos/github/snarfed/bridgy-fed/badge.svg)](https://coveralls.io/github/snarfed/bridgy-fed)
===

Bridgy Fed connects different decentralized social network protocols. It currently supports the [fediverse](https://en.wikipedia.org/wiki/Fediverse) (eg [Mastodon](https://joinmastodon.org)) via [ActivityPub](https://activitypub.rocks/), [Bluesky](https://bsky.social/) via the [AT Protocol](https://atproto.com/), and the [IndieWeb](https://indieweb.org/) via [webmentions](https://webmention.net/) and [microformats2](https://microformats.org/wiki/microformats2). [Farcaster](https://github.com/snarfed/bridgy-fed/issues/447) and [Nostr](https://github.com/snarfed/bridgy-fed/issues/446) are under consideration. Bridgy Fed translates profiles, likes, reposts, mentions, follows, and more from any supported network to any other. [See the user docs](https://fed.brid.gy/docs) and [developer docs](https://bridgy-fed.readthedocs.io/) for more details.

https://fed.brid.gy/

License: This project is placed in the public domain. You may also use it under the [CC0 License](https://creativecommons.org/publicdomain/zero/1.0/).


Development
---
Development reference docs are at [bridgy-fed.readthedocs.io](https://bridgy-fed.readthedocs.io/). Pull requests are welcome! Feel free to [ping me in #indieweb-dev](https://indieweb.org/discuss) with any questions.

First, fork and clone this repo. Then, install the [Google Cloud SDK](https://cloud.google.com/sdk/) and run `gcloud components install cloud-firestore-emulator` to install the [Firestore emulator](https://cloud.google.com/firestore/docs/emulator). Once you have them, set up your environment by running these commands in the repo root directory:


```sh
gcloud config set project bridgy-federated
python3 -m venv local
source local/bin/activate
pip install -r requirements.txt
# needed to serve static files locally
ln -sf local/lib/python3*/site-packages/oauth_dropins/static oauth_dropins_static
```

You can also use `uv` instead of `pip`, but if you do, pass it `--no-sources`.

Now, run the tests to check that everything is set up ok:

```shell
gcloud emulators firestore start --host-port=:8089 --database-mode=datastore-mode < /dev/null >& /dev/null &
python3 -m unittest discover
```

Finally, run this in the repo root directory to start the web app locally:

```shell
env FLASK_ENV=development APPVIEW_HOST=api.bsky.app PLC_HOST=plc.directory BGS_HOST=bsky.network PDS_HOST=atproto.brid.gy flask --debug run -p 8080
```

If you send a pull request, please include (or update) a test for the new functionality!

You may need to change [granary](https://github.com/snarfed/granary), [oauth-dropins](https://github.com/snarfed/oauth-dropins), [mf2util](https://github.com/kylewm/mf2util), or other dependencies as well as as Bridgy Fed. To do that, clone their repo locally, then install them in "source" mode with e.g.:

```sh
pip uninstall -y granary
pip install -e <path to granary>
```

To deploy to the production instance on App Engine - if @snarfed has added you as an owner - run:

```sh
gcloud -q beta app deploy --no-cache --project bridgy-federated *.yaml
```


Our authlib fork
---
Our OAuth server, for ATProto OAuth and the Mastodon API, uses [authlib](https://github.com/authlib/authlib), but it needs features that upstream doesn't have yet. We maintain those in [our fork](https://github.com/snarfed/authlib), one branch per feature:

* `rfc9126`: [Pushed Authorization Requests (PAR)](https://www.rfc-editor.org/rfc/rfc9126), server side.
* `client-id-metadata`: [Client ID Metadata Documents (CIMD)](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), server side.
* `rfc9449`: [DPoP](https://www.rfc-editor.org/rfc/rfc9449), server side.
* `response-mode-fragment`: `response_mode=fragment` for plain OAuth 2 authorization code grants, not just OpenID Connect, with the [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) `iss` parameter and errors in the requested response mode.

The `all` branch has all four, as a linear series of commits on top of upstream's latest stable release branch, currently `release/1.9`. We install authlib from the `all` branch in [`requirements.txt`](https://github.com/snarfed/bridgy-fed/blob/main/requirements.txt). When updating the fork, rebase each feature branch onto that release branch, then rebuild `all` from them.


How to add a new protocol
---

1. Determine [how you'll map the new protocol to other existing Bridgy Fed protocols](https://fed.brid.gy/docs#translate), specifically identity, protocol inference, events, and operations. [Add those to the existing tables in the docs](https://github.com/snarfed/bridgy-fed/blob/main/templates/docs.html) in a PR. This is an important step before you start writing code.
1. Add the new protocol to `DEBUG_PROTOCOLS` in [`models.py`](https://github.com/snarfed/bridgy-fed/blob/main/models.py).
1. Implement the id and handle conversions in [`ids.py`](https://github.com/snarfed/bridgy-fed/blob/main/ids.py).
1. If the new protocol uses a new data format - which is likely - add that format to [granary](https://github.com/snarfed/granary) in a new file with functions that convert to/from [ActivityStreams 1](https://activitystrea.ms/specs/json/1.0/) and tests. See [`nostr.py`](https://github.com/snarfed/granary/blob/main/granary/nostr.py) and [`test_nostr.py`](https://github.com/snarfed/granary/blob/main/granary/tests/test_nostr.py) for examples.
1. Implement the protocol in a new `.py` file as a subclass of both [`Protocol`](https://github.com/snarfed/bridgy-fed/blob/main/protocol.py) and [`User`](https://github.com/snarfed/bridgy-fed/blob/main/models.py). Implement `send`, `fetch`, `serve`, `target_for`, `create_for`, and other necessary methods from `Protocol`, and `handle`, `handle_for_id`, `web_url`, and other necessary methods from `User` .
1. TODO: add a new usage section to the docs for the new protocol.
1. TODO: does the new protocol need any new UI or signup functionality? Unusual, but not impossible. Add that if necessary.
1. Protocol logos may be emoji and/or image files. If this one has a file, add it `static/`. Then add the emoji and/or file `<img>` tag to the `Protocol` subclass's `LOGO_EMOJI` and/or `LOGO_HTML` constants.


How to post as the protocol bot accounts: @ap.brid.gy, @bsky.brid.gy, etc
---
The protocol bot accounts - [@ap.brid.gy](https://bsky.app/profile/ap.brid.gy), [@bsky.brid.gy](https://mastodon.social/@bsky.brid.gy@bsky.brid.gy), and so on - don't have user-facing UIs to log into and post as, but it's still possible to post as them! And repost etc. Here's how.

They're currently set up as [bridged _web_ accounts](https://fed.brid.gy/docs#web-get-started). To post to them, first create a blog post _without title_ on [snarfed.org](https://snarfed.org/), _check that it's under 300 chars for Bluesky_, then send a [webmention](https://webmention.net/) to Bridgy Fed to make it bridge the post. The source should be of the form eg `https://[subdomain].brid.gy/internal/[URL]`, where URL is the snarfed.org post's URL, _without_ `https://`, eg `https://ap.brid.gy/internal/snarfed.org/2025-06-09_55084`.

```
cd ~/src/bridgy-fed && curl -v -H "Authorization: `cat flask_secret_key`" \
  -d source=https://ap.brid.gy/internal/snarfed.org/... \
  -d force=true \
  https://fed.brid.gy/webmention

cd ~/src/bridgy-fed && curl -v -H "Authorization: `cat flask_secret_key`" \
  -d source=https://bsky.brid.gy/internal/snarfed.org/... \
  -d force=true \
  https://fed.brid.gy/webmention
```

(Ideally we'd like to be able to do this from [blog.anew.social](https://blog.anew.social/) too! [They don't support microformats in the default theme](https://indieweb.org/Ghost#Rejected_microformats2_markup_in_default_theme), though, so we'd need to switch to a microformats-enabled theme first. 😕)


Load balancer
---
One part of our production architecture on GCP is a [Global Application Load Balancer](https://docs.cloud.google.com/load-balancing/docs/load-balancing-overview#application-lb). This lets us do layer 7 (ie HTTP) routing, by URL path, across both App Engine and Cloud Run, and also lets us put `/admin/*` URL paths behind [IAP](https://docs.cloud.google.com/iap/docs/concepts-overview).

The IAP policy for which accounts are allowed to access `/admin/*` paths is in IAM, but separate from other principals/roles on the project. It's only `roles/iap.httpsResourceAccessor`, which is currently only granted to `domain:anew.social`.

The URL routing is in [`url-map.yaml`](https://github.com/snarfed/bridgy-fed/blob/main/url-map.yaml). Here's how set up the load balancer:

```sh
# Create ALB on https://console.cloud.google.com/net-services/loadbalancing/list/loadBalancers?project=bridgy-federated

# Create serverless NEGs
# https://console.cloud.google.com/compute/networkendpointgroups/list?project=bridgy-federated

gcloud compute network-endpoint-groups create hub --region=us-central1 --network-endpoint-type=SERVERLESS --app-engine-service=hub

gcloud compute network-endpoint-groups create frontend --region=us-central1 --network-endpoint-type=SERVERLESS --cloud-run-service=frontend


# Create backend services, attach NEGs
#
# note that serverless NEGs don't support most backend services' options/flags,
# they need to be left to their defaults.
#
# specifically, they'll say their IP address selection policy is IPv4 only
# (the default), but it doesn't matter, serverless NEGs don't actually use that.

gcloud compute backend-services create hub --global --load-balancing-scheme=EXTERNAL_MANAGED
gcloud compute backend-services add-backend hub --global --network-endpoint-group=hub --network-endpoint-group-region=us-central1

gcloud compute backend-services create frontend --global --load-balancing-scheme=EXTERNAL_MANAGED
gcloud compute backend-services add-backend frontend --global --network-endpoint-group=frontend --network-endpoint-group-region=us-central1

# this one will go behind IAP
gcloud compute backend-services create frontend-admin --global --load-balancing-scheme=EXTERNAL_MANAGED
gcloud compute backend-services add-backend frontend-admin --global --network-endpoint-group=frontend --network-endpoint-group-region=us-central1

# toggle IAP on for frontend-admin in
# https://console.cloud.google.com/security/iap?project=bridgy-federated
# use web console instead of gcloud since the web console handles the OAuth
# client id and secret automatically

# if you recreate frontend-admin, update IAP_AUDIENCE in admin.py with its new id


# Validate and import url-map.yaml

gcloud compute url-maps validate --source=url-map.yaml

gcloud compute url-maps import bridgy-fed --source=url-map.yaml --global


# Reserve IPs, create SSL cert
# https://console.cloud.google.com/networking/addresses/list?project=bridgy-federated

gcloud compute addresses create load-balancer --ip-version=IPV4 --global
gcloud compute addresses create lb-ipv6-address --ip-version=IPV6 --global

# https://console.cloud.google.com/networking/addresses/list?project=bridgy-federated
136.68.247.97
2600:1901:0:584a::

# now add DNS for foo.brid.gy with a single A record pointing to 136.68.247.97

gcloud compute ssl-certificates create managed-ssl-cert --domains=foo.brid.gy,... --global

gcloud compute ssl-certificates describe managed-ssl-cert

# https://console.cloud.google.com/security/ccm/list/certificates?project=bridgy-federated

# for a real prod domain like atproto.brid.gy, I made a cert with DNS Authorization instead. doable in the web console and with gcloud.
# https://docs.cloud.google.com/certificate-manager/docs/dns-authorizations


# Create target HTTP[S] proxies, forwarding rules

gcloud compute target-https-proxies create bridgy-fed --ssl-certificates=managed-ssl-cert --url-map=bridgy-fed --global

gcloud compute target-http-proxies create bridgy-fed-http --url-map=bridgy-fed --global

gcloud compute forwarding-rules create bridgy-fed --load-balancing-scheme=EXTERNAL_MANAGED --address=load-balancer --target-https-proxy=bridgy-fed --ports=443 --global

gcloud compute forwarding-rules create bridgy-fed-ipv6 --load-balancing-scheme=EXTERNAL_MANAGED --address=lb-ipv6-address --target-https-proxy=bridgy-fed --ports=443 --global

gcloud compute forwarding-rules create bridgy-fed-http --load-balancing-scheme=EXTERNAL_MANAGED --address=load-balancer --target-http-proxy=bridgy-fed-http --ports=80 --global

gcloud compute forwarding-rules create bridgy-fed-http-ipv6 --load-balancing-scheme=EXTERNAL_MANAGED --address=lb-ipv6-address --target-http-proxy=bridgy-fed-http --ports=80 --global


# view!

https://console.cloud.google.com/net-services/loadbalancing/details/httpAdvanced/bridgy-fed?project=bridgy-federated
```

To move a subdomain onto the load balancer:

```sh
gcloud dns --project=brid-gy record-sets delete --zone=brid-gy x.brid.gy. --type=CNAME
gcloud dns --project=brid-gy record-sets create --zone brid-gy x.brid.gy --type A --rrdatas 136.68.247.97
gcloud dns --project=brid-gy record-sets create --zone brid-gy x.brid.gy --type AAAA --rrdatas 2600:1901:0:584a::
```

...and to move it back to Cloud Run ([check first that CR has a domain mapping for it!](https://console.cloud.google.com/run/detail/us-central1/frontend/networking?project=bridgy-federated)). Don't do this for `fed.brid.gy`! It would skip the load balancer and IAP, so `admin.iap_auth` would reject all requests to the IAP-protected `/admin/*` pages, since they wouldn't have IAP's signed JWT header.

```sh
gcloud dns --project=brid-gy record-sets delete --zone brid-gy x.brid.gy --type A
gcloud dns --project=brid-gy record-sets delete --zone brid-gy x.brid.gy --type AAAA
gcloud dns --project=brid-gy record-sets create x.brid.gy. --type=CNAME --zone=brid-gy --rrdatas=ghs.googlehosted.com. --ttl=10800
```


IPv6
---
We can _receive_ requests over IPv6, via the load balancer, but we can't currently _send_ requests to IPv6 addresses. None of our three serving environments support outbound IPv6 to the public internet:

* **Cloud Run** (`frontend`): Direct VPC egress supports [dual-stack subnets](https://docs.cloud.google.com/run/docs/configuring/vpc-dual-stack-subnet), but only with _internal_ IPv6: "Cloud Run services and jobs can only send IPv6 traffic through a subnet that uses internal IPv6 addresses." Internal IPv6 can't reach the internet without NAT66, and [Cloud NAT](https://docs.cloud.google.com/nat/docs/overview) only translates IPv4 to IPv4 and IPv6 to IPv4, not IPv6 to IPv6. [Google's IPv6 support matrix](https://docs.cloud.google.com/vpc/docs/ipv6-support) also lists Cloud Run as internal IPv6 only.
* **App Engine Standard** (`bounce`): Same as Cloud Run. [Dual-stack](https://docs.cloud.google.com/appengine/docs/standard/vpc-dual-stack-subnet) is only available with [Direct VPC egress](https://docs.cloud.google.com/appengine/docs/standard/vpc-direct-vpc), which would replace our Serverless VPC Access connector, is "available only by invitation in certain regions," and has the same internal-only IPv6 limitation.
* **App Engine Flexible** (`router`, `hub`): No IPv6 support is documented at all. The [`network` settings in `app.yaml`](https://docs.cloud.google.com/appengine/docs/flexible/reference/app-yaml#network_settings) don't include a stack type, and App Engine isn't in the [IPv6 support matrix](https://docs.cloud.google.com/vpc/docs/ipv6-support). Flex VMs are Compute Engine VMs, but App Engine creates them, so we can't configure their network interfaces as dual-stack.

Also, any IPv6 subnet requires a [custom mode VPC network](https://docs.cloud.google.com/vpc/docs/subnets), and our `default` network is auto mode. [Switching to custom mode](https://docs.cloud.google.com/vpc/docs/create-modify-vpc-networks#switch-network-mode) is harmless but one-way.

[Compute Engine VMs _do_ support dual-stack with external IPv6](https://docs.cloud.google.com/vpc/docs/ipv6-support), so one solution would be a small proxy VM that all of our services reach over its internal IPv4 address in our VPC, which then connects out to the internet over IPv6. Too much complexity to be worth it right now though.


Publishing lexicons
---
Here's how we [publish our lexicons](https://atproto.com/specs/lexicon#lexicon-publication-and-resolution), right now just [`gy.brid.record`](https://github.com/snarfed/bridgy-fed/blob/main/lexicons/gy/brid/record.json):

```py
# create DID
did_plc = arroba.did.create_plc('lexicon.brid.gy', pds_url=ATProto.DEFAULT_TARGET)
did_plc  # did:plc:zyborkzwgpcu772incnjkiyf
Object.get_or_create(did_plc.did, raw=did_plc.doc, authed_as=did_plc)

handle = 'lexicon.brid.gy'
ATProto.set_dns(handle=handle, did=did_plc.did)

# create repo
from arroba.repo import Repo, Write

repo = Repo.create(arroba.server.storage, did_plc.did, handle=handle,
                   signing_key=did_plc.signing_key, rotation_key=did_plc.rotation_key)

# create DNS _lexicon.brid.gy
https://console.cloud.google.com/net-services/dns/zones/brid-gy/details?project=brid-gy
TXT did={did}

# generate record, validate, store as com.atproto.lexicon.schema/gy.brid.record
with open('/Users/ryan/src/bridgy-fed/lexicons/gy/brid/record.json') as f:
  lex = json.load(f)

lex["$type"] = "com.atproto.lexicon.schema"


with open('/Users/ryan/src/atproto/lexicons/com/atproto/lexicon/schema.json') as f:
  lexicons = [json.load(f)]

from lexrpc.client import Client
client = Client(lexicons=lexicons)
client.validate('com.atproto.lexicon.schema', 'record', lex)

arroba.server.storage.commit(
  repo, [Write(action=Action.CREATE, record=lex,
         collection='com.atproto.lexicon.schema', rkey='gy.brid.record')])
```


CircleCI deploy credentials
---
CircleCI deploys to GCP as the `circleci-continuous-deploy` service account, with short-lived credentials via OpenID Connect and workload identity federation ([CircleCI docs](https://circleci.com/docs/guides/permissions-authentication/openid-connect-tokens/#setting-up-gcp), [GCP docs](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)). There's no service account key.

* **CircleCI:** the `gcp-deploy` context, in Organization Settings → Contexts. It has no env vars. Only deploy jobs use it, in `.circleci/config.yml`.
* **GCP:** the `circleci` workload identity pool and provider in `bridgy-federated`. The provider's attribute condition only accepts `$CIRCLE_OIDC_TOKEN_V3` tokens from this CircleCI project, for code and CI config from this repo's `main` branch, in jobs that use the `gcp-deploy` context. It maps `google.subject` to the CircleCI job id, which shows up in audit logs.
* **IAM:** the provider's `attribute.project_id` principal set has `roles/iam.workloadIdentityUser` on the service account.
* **Jobs:** `auth-gcloud` in `.circleci/config.yml` writes the token to a file, generates a credential config with `gcloud iam workload-identity-pools create-cred-config`, and logs in with it.

Gotchas:

* CircleCI's docs map `google.subject` to `assertion.sub`, but the V3 token's `sub` is over GCP's 253 byte limit.
* The condition's error doesn't say which check failed. To see the token's claims, print its payload, not the whole token: `echo $CIRCLE_OIDC_TOKEN_V3 | cut -d. -f2 | tr '_-' '/+' | base64 -d`.
* Always read the condition back with `describe` after changing it, especially if it's built with shell variables. An empty value can silently break it, or even make it accept tokens it shouldn't.


GCP Artifact Registry cleanup policies
---
`[artifact-registry-cleanup-policy.json](https://github.com/snarfed/bridgy-fed/blob/main/artifact-registry-cleanup-policy.json)` is an [Artifact Registry cleanup policy](https://docs.cloud.google.com/artifact-registry/docs/repositories/cleanup-policy) that automatically deletes old Docker images built by Cloud Build in our repos. [Background.](https://github.com/snarfed/bridgy-fed/issues/2473)

Apply with:

```sh
gcloud artifacts repositories set-cleanup-policies gae-flexible \
    --location us-central1 \
    --policy=artifact-registry-cleanup-policy.json

gcloud artifacts repositories set-cleanup-policies gae-standard \
    --location us-central1 \
    --policy=artifact-registry-cleanup-policy.json

gcloud artifacts repositories set-cleanup-policies cloud-run-source-deploy \
    --location us-central1 \
    --policy=artifact-registry-cleanup-policy.json
```


Cloud Profiler
---
We can CPU profile frontend and router in prod with [Cloud Profiler](https://docs.cloud.google.com/profiler/docs/profiling-python). Its Python agent only supports Python 3.11, and adds overhead, so it's off by default. [Background.](https://github.com/snarfed/bridgy-fed/issues/2488)

To turn it on temporarily:

1. Uncomment the `googlecloudprofiler` import and `start()` calls in `app.py` and `router.py`.
1. Add `google-cloud-profiler==4.1.0` to `requirements.pinned.txt`, and change `typing-validation` there to `typing-validation<2`.
1. In `router.yaml`, set `runtime_version` to `"3.11"` and `operating_system` to `ubuntu22`.
1. Deploy router locally:
    ```
    gcloud -q app deploy --project bridgy-federated router.yaml --no-promote
    ```
1. Check that it starts ok, then migrate traffic to it.
1. Deploy frontend locally:
    ```
    gcloud run deploy frontend --base-image python311 --source=. --no-traffic
    ```
1. Check that it starts ok, then migrate traffic to it.
1. After a few minutes, [see results here](https://console.cloud.google.com/profiler/). The agent picks up service names and versions automatically on App Engine and Cloud Run.
1. To disable, revert changes, deploy router, and deploy frontend with:
    ```
    gcloud run deploy frontend --base-image python314 --source=.
    ```


How to SSH into a router instance
---
This is sometimes useful for debugging in prod, eg to connect to Memorystore, which is only accessible from inside our VPC. Only router and hub run on [App Engine flexible](https://docs.cloud.google.com/appengine/docs/flexible/debugging-an-instance), which supports SSH.

SSHing into an instance puts it into debug mode, which disables its health checks, but _it still serves traffic_. It stays in debug mode after you log out, so you need to disable it, _which deletes the VM_ and everything on it. App Engine then starts a new one if it needs to.

This connects to an instance in the version that's serving traffic, and disables debug mode automatically when you log out, or if you hit Ctrl-C, close the terminal, or lose the connection.

```sh
bash -c 'p="--service=router --project=bridgy-federated"; v=$(gcloud app versions list $p --hide-no-traffic --format="value(id)" --limit=1); i=$(gcloud app instances list $p --version=${v:?none found} --format="value(id)" --limit=1); args="${i:?none found} --version=$v $p"; trap "gcloud -q app instances disable-debug $args" EXIT; gcloud app instances ssh $args'
```

Afterward, run the `list` command again and check that no instances have `DEBUG_MODE` set. If one does, eg because your computer went to sleep or crashed, disable it by hand:

```sh
gcloud app instances disable-debug INSTANCE --service=router --version=VERSION --project=bridgy-federated
```

Once you're in, there are two different environments:

* **The VM**, where you start out. It's minimal. It has `bash`, `grep`, and `docker` (with `sudo`), but don't count on much else, eg `python3` or `nc`.
* **The app's Docker container**, `gaeapp`. It's Ubuntu 24 (`operating_system` in `router.yaml`), with our code in `/workspace`, Python packages in `/layers`, and the environment variables from `router.yaml`. Changes here affect the running app!

To open a shell in the container:

```sh
sudo docker exec -it gaeapp /cnb/lifecycle/launcher bash
```

As an example of what to run inside docker, his gets stats from Memorystore. Its node IP is in `gcloud memcache instances list --region=us-central1`.

```sh
python3 - <<'END'
import socket
s = socket.create_connection(('10.126.144.68', 11211), 10)
s.sendall(b'stats\r\nquit\r\n')
print(s.makefile().read())
END
```


Stats
---

Here's how to export the datastore to BigQuery to do analytics, [like with Bridgy](https://bridgy.readthedocs.io/#stats).

1. [Export the full datastore to Google Cloud Storage.](https://cloud.google.com/datastore/docs/export-import-entities) Include all entities except `MagicKey`. Check to see if any new kinds have been added since the last time this command was run.

    ```
    gcloud datastore export --async gs://bridgy-federated.appspot.com/stats/ --kinds Follower,Object
    ```

    Note that `--kinds` is required. [From the export docs](https://cloud.google.com/datastore/docs/export-import-entities#limitations):
    > _Data exported without specifying an entity filter cannot be loaded into BigQuery._
1. Wait for it to be done with `gcloud datastore operations list | grep done`.
1. [Import it into BigQuery](https://cloud.google.com/bigquery/docs/loading-data-cloud-datastore#loading_cloud_datastore_export_service_data):

    ```
    for kind in Follower Object; do
      bq load --replace --nosync --source_format=DATASTORE_BACKUP datastore.$kind gs://bridgy-federated.appspot.com/stats/all_namespaces/kind_$kind/all_namespaces_kind_$kind.export_metadata
    done
    ```
1. Check the jobs with `bq ls -j`, then wait for them with `bq wait`.
1. [Run the full stats BigQuery query.](https://console.cloud.google.com/bigquery?sq=664405099227:58879d2908824a21b737eee98fff2de8) Download the results as CSV.
1. [Open the stats spreadsheet.](https://docs.google.com/spreadsheets/d/1OtOZ2Rb4EqAGEp9rHziWkyJD4BaRFb_971KjOqMKePA/edit) Import the CSV, replacing the _data_ sheet.
1. Check out the graphs! Save full size images with OS or browser screenshots, thumbnails with the _Download Chart_ button.
