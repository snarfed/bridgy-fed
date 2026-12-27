# Threat model

This is Bridgy Fed's [threat model](https://en.wikipedia.org/wiki/Threat_model) and security posture: what we're protecting, who might attack it, what could go wrong, and what we're doing about it.

We maintain a more detailed internal version. This public version is largely the same document, minus a few specific gaps that are withheld, and some operational details that are described at high level only.

[More background](https://blog.anew.social/a-threat-model-for-bridgy-fed/) [and discussion.](https://github.com/snarfed/bridgy-fed/issues/773) Also see our [design doc](https://bridgy-fed.readthedocs.io/source/design.html). Found a vulnerability? [Please let us know!](https://fed.brid.gy/docs#vulnerability)

```{contents}
:depth: 2
```


## Methodology

We follow the [Four Question Framework](https://github.com/adamshostack/4QuestionFrame): what are we working on, what can go wrong, what are we going to do about it, and did we do a good job? We also include a trust and safety section on user safety and abuse.

Each threat has an ID, eg KEY-1, and most have an impact rating H, M, or L, a likelihood rating on the same scale, and a priority: P0 now, P1 next quarter, P2 on the roadmap, P3 backlog.


## Summary

Overall, we're fairly confident in the application level security of the service itself:

* **We're careful with security-relevant logic**.
  * Authentication and authorization ([#566](https://github.com/snarfed/bridgy-fed/issues/566)) are relatively mature.
  * Private keys are encrypted at rest ([#794](https://github.com/snarfed/bridgy-fed/issues/794)).
  * System-level anti-abuse controls are comprehensive ([#1941](https://github.com/snarfed/bridgy-fed/issues/1941)).
  * SSRF protection is also comprehensive ([#2140](https://github.com/snarfed/bridgy-fed/issues/2140)).
* **We limit risk and liability exposure by design.**
  * We only bridge or otherwise handle fully public content.
  * We don't host media directly, we only redirect to it hosted elsewhere.
  * We aren't an identity provider; we have no direct accounts, passwords, or other logins of our own.
* **Our development workflow and supply chain have decent controls.**
  * External dependencies are pinned to individual versions, installed with [Socket Firewall](https://docs.socket.dev/docs/socket-firewall-overview), and updated by Dependabot.
  * Our GitHub, Google, and other relevant accounts all have phishing-resistant 2FA.
  * Security reports are welcome, we handle them quickly, and we publish [advisories](https://github.com/snarfed/bridgy-fed/security/advisories) in GitHub.

Most of our risk is in key custody and operations:

* **Key custody is concentrated.** Each bridged user has their own keys, but they're encrypted in the datastore with the same single key. A remote code execution vulnerability could decrypt them all.
* **GCP runtime service accounts are over-provisioned.**
* **No intrusion detection, SIEM, etc.** Among other things, we have the usual discoverability problem: if we get owned, we're unlikely to discover it quickly on our own.
* **No incident response prep.** We don't yet have playbooks for incident response, key rotation, etc.

What we're doing:

* **Move secrets into a secrets manager.**
* **Use [KMS envelope encryption](https://docs.cloud.google.com/kms/docs/envelope-encryption) for keys.**
* **Narrow cloud permissions.**
* **Monitor [plc.directory](https://plc.directory/).**
* **And more...**


## 1. What are we working on?

### 1.1 Overview

Bridgy Fed is a bridge between decentralized social networks, including ActivityPub (the fediverse), ATProto (Bluesky), the IndieWeb (webmention, microformats, feeds), and Nostr and Farcaster (not launched). It owns the identities of bridged accounts, including their keys.

See the [design doc](design.md) for more on the architecture and technical details.


### 1.2 Production architecture

Bridgy Fed runs on Google Cloud, on four services in a single GCP project. That's the main production network trust boundary. These services deploy the same codebase, run as GCP's broadly privileged default service accounts with the same key-encryption key (A2) and secrets (A4), and have full access to the main VPC (including memcache) and datastore. An RCE in any one of them exposes all of them (KEY-4, INF-1).

* **`frontend`** runs on [Cloud Run](https://cloud.google.com/run) and serves almost all external HTTP traffic: the web UI, webfinger, ActivityPub, ATProto XRPC, OAuth, the Mastodon API, etc. `fed.brid.gy` reaches it through our external load balancer, where admin endpoints go through [IAP](https://cloud.google.com/iap) (C14). Our protocol subdomains, eg `ap.brid.gy` and `bsky.brid.gy`, are mapped to it directly.
* **`router`** runs on [App Engine Flex](https://cloud.google.com/appengine/docs/flexible/). It runs task queue and cron handlers (C3).
* **`hub`** runs on App Engine Flex. It serves the ATProto firehose and consumes the Bluesky, Nostr, and Farcaster firehoses. It's reachable directly, since it's a websocket server and client. Its internal endpoints authenticate requests themselves (C3).
* **[Bounce](https://bounce.anew.social/)** runs on [App Engine standard](https://cloud.google.com/appengine/docs/standard/). It's a sibling app for migrating accounts between networks (C3).
* **[Memorystore](https://cloud.google.com/memorystore) memcache.** Only reachable from our VPC, but it has no authentication of its own, so all services above can read and write to it.

GCP services used, outside the trust boundary:

* **[Cloud Firestore in Datastore mode](https://cloud.google.com/products/firestore)** (A3, A7, A8, A9).
* **Task queue:** [Cloud Tasks](https://cloud.google.com/tasks) and App Engine cron deliver tasks to `router`.
* **[Cloud DNS](https://docs.cloud.google.com/dns/)**, which serves the `brid.gy` zone (A5).
* **[Cloud Storage](https://docs.cloud.google.com/storage/)** for blobs that Bounce migrates in from bsky.social PDSes.

Outside GCP:

* **CI/CD:** GitHub and CircleCI, which deploys to production with its own deploy-only service account (C34, SC-*).
* **Operators**, ie us, with GCP and GitHub access (A1, ADM-6, INF-5).
* **Trusted upstream services:** plc.directory, the Bluesky relay, appview, and mod service, Farcaster hubs, and Nostr relays (adversary 5, AUTH-3, AUTH-4).
* **The internet:** users, fediverse instances, PDSes, web sites, and everything else that sends us requests or that we fetch from (adversaries 1-4).


### 1.3 Assets, in rough order of value

* **A1: GCP IAM, GitHub snarfed account.** Prod access and commit access give an attacker full access to everything.
* **A2: Key-encryption key.** Decrypts every stored private key (A3). Also signs the JWTs in our notification links.
* **A3: Per-user keys on most bridged networks.** Would let an attacker impersonate any bridged user on those networks.
* **A4: Web app session, internal API, and OAuth token signing secrets.** Would let an attacker act as a logged-in user, or as Bridgy Fed itself.
* **A5: DNS for brid.gy, TLS certificates.** These control handle resolution, webfinger, and the PDS hostname for every bridged account.
* **A6: Reputation and federation standing of `*.brid.gy`.** Defederation is a big blow to our ability to function.
* **A7: User profiles, content, social graph.** Important for data integrity.
* **A8: Web sessions and OAuth tokens for Mastodon API and ATProto OAuth.** These let attackers post, block and migrate as users.
* **A9: Migration credentials, email addresses, donor data.** Credentials and personal data.
* **A10: Availability and cost.**


### 1.4 Adversaries

1. **Remote unauthenticated attackers:** inbox posts, webmentions, web UI requests, OAuth flows, or a malicious server we fetch from.
2. **Malicious operators of instances, PDSes, relays, web hosts.** They control their servers and DNS.
3. **Malicious bridged users.**
4. **Spammers and harassers**, especially working at scale.
5. **Trusted upstream services:** plc.directory; Bluesky relay, appview, mod service; Farcaster Snapchain hub; Nostr relays. Reasonable to trust, but still.
6. **Supply chain attackers:** GitHub repos, malicious dependency release, CircleCI.
7. **Insider compromise or account takeover** of a maintainer's accounts or devices.
8. **Legal or state pressure:** data requests, takedowns, etc.


### 1.5 Security invariants

These are the base properties that the rest of the system depends on.

* **I1:** An activity is applied only if its actor is the authenticated actor or the request is internal.
* **I2:** A request is internal only when it's authenticated as Bridgy Fed itself or a `*.brid.gy` domain. No external identity may ever authenticate as a `*.brid.gy` domain.
* **I3:** An object may only be updated or deleted by its owner/author.
* **I4:** Private keys and user credentials are only decrypted into plain text in process memory, and otherwise never leave the datastore.
* **I5:** Outbound fetches never reach internal addresses: memcache, cloud metadata server, the private network, loopback.
* **I6:** For origin (eg DNS domain) based ids, data stored for a given id comes only from that id's origin or its authenticated owner.
* **I7:** An account's settings, eg which networks they're bridged to, migrating them in or out, etc. are only modified by that account itself.


### 1.6 External input

These are the places where we accept external input. Most authorization bugs are one of these where we didn't check the appropriate requirement.

* **Stored objects**: incoming activities, fetches (I1, I3, I6)
* **Copies**: which bridged object or account corresponds to which original. Sending to other networks, migrations. (I6)
* **Followers**: Follows, unfollows, blocks, migrations (I1)
* **Profiles, including pinned posts**: Profile updates, `Add` and `Remove` (I1, I3)
* **Bridging**: Follows and blocks of bot accounts, DM commands, web UI (I1, I7)
* **Handles, migrations, aliases**: DM commands, the web UI, `Move` activities (I1, I7)


### 1.7 Controls

These are our concrete security controls that enforce the invariants above and mitigate the threats below.

Authentication and authorization:

* **C1: Inbound signatures.** We verify ActivityPub HTTP signatures, both [draft-cavage](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12) and [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) (`ActivityPub.authed_user_for_request`), and Nostr event signatures (`nostr_hub`). For Bluesky and Farcaster, we trust our relay and hub instead (AUTH-3, AUTH-4). (I1, AUTH-1, KEY-6)
* **C2: Actor is the authenticated identity.** `Protocol.receive` rejects any activity whose actor isn't the authenticated identity, unless it's internal. (I1, AUTH-1)
* **C3: Internal requests.** Only tasks authenticated as Bridgy Fed itself or one of its protocol domains are internal (`receive_task`). Task and cron handlers only accept requests from Cloud Tasks and App Engine cron (`cloud_tasks_only`). That check relies on App Engine stripping `X-AppEngine-*` headers from external requests, so these handlers are only served by our App Engine services, never the Cloud Run frontend, which doesn't strip them. (I2, AUTH-6, ADM-4)
* **C4: Owner check.** `Object.check_owner` checks that CRUD operations are authenticated as the owner of the object that they're creating, updating, or deleting. It denies changes to existing objects that have no owner. (I3, AUTH-8)
* **C5: Every object has an owner.** We don't store fetched objects without an owner (`Protocol.load`), and we report an error if any other code path stores one (`Object._pre_put_hook`). (I3, AUTH-8)
* **C6: Fetched id check.** `Protocol.load` requires each fetched object's own native id to match the id we fetched. For `Web` and `ActivityPub` objects, if we get a different id, we re-fetch it from that id if it's on the same domain (origin). (I6, AUTH-2)
* **C7: One web account per domain**, subject to the [Public Suffix List](https://publicsuffix.org/). (I6, AUTH-7)
* **C8: Public content only.** We drop non-public activities (`Protocol.check_supported`). We do handle DMs to/from the bot users, but we don't store them (`Object._pre_put_hook` etc).
* **C26: SSL required for web page fetches.** Web site domains are their identity, so we use SSL as authentication for web sites when we fetch their posts and feeds.
* **C30: Same-domain ActivityPub activities.** Our ActivityPub inbox rejects activities whose id or object id is on a different domain than their actor. Likewise, when we fetch a user's outbox, we skip objects that aren't by that user or are on a different domain (`mastodon_api.fetch_outbox`). (I1, I6, AUTH-1)
* **C31: Move and migration aliases.** We only accept an inbound `Move` if the target actor, refetched, lists the source actor in its `alsoKnownAs` (`Protocol.handle_move`). Likewise, we only migrate a bridged account out to an ActivityPub account that lists it in its `alsoKnownAs` (`ActivityPub.check_can_migrate_out`). (I7, LIFE-7)
* **C32: Account settings.** Settings pages require a logged in session for the account they modify (`pages.require_login`). Custom handles must resolve to the user's DID before we update PLC (`ATProto.set_username`). (I7)

Web app:

* **C9: CSRF (cross-site request forgery) protection.** A [Fetch Metadata](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/CSRF#fetch_metadata) same-origin check (`webutil.flask_util.block_cross_origin`) rejects cross-origin and same-site state-changing browser requests, except to endpoints that authenticate with their own credentials instead of our session cookie, eg OAuth token endpoints and the Mastodon API. Session cookies are `SameSite=Lax`, and GETs are all read only. (WEB-2)
* **C10: Session cookies** are `Secure`, `HttpOnly`, and use the [`__Host-` prefix](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#cookie_prefixes), so other subdomains can't set them. (WEB-8)
* **C11: Signed notification tokens.** Notification links and form POST endpoints require a per-user JWT (`common.make_jwt`, `verify_jwt`) bound to the user, the object and the action scope. Those JWTs have a one week expiration. (WEB-6)
* **C12: HTML escaping and CSP.** Templates use Jinja autoescaping, and HTML we build in Python, including flashed messages, uses `markupsafe.Markup`, which escapes interpolated values. Our Content-Security-Policy only allows scripts from our own origin, with no inline scripts or `eval`, and we never serve user-controlled content as scripts: media is redirect-only, and responses are `nosniff`. (WEB-1)
* **C13: No open redirects.** Redirect endpoints only redirect to bridged users' own domains and a fixed list of hosts. Remote follow only redirects to `http` and `https` subscribe templates from the follower's own instance. (WEB-7)
* **C14: Admin access.** Admin endpoints are behind [IAP](https://cloud.google.com/iap), limited to admins' Google accounts, and only served on `fed.brid.gy`; other hostnames redirect them there. The app also validates IAP's signed JWT header on each request. Our App Engine services are reachable directly via `*.appspot.com`, which skips the load balancer and IAP, so their internal endpoints authenticate requests themselves (C3), and `router` only serves task and cron handlers. The Cloud Run frontend's default `run.app` URL is disabled. (ADM-*, INF-5)
* **C33: OAuth redirects and consent.** Redirect URIs have to match one that the client registered or published, and we reject malformed ones that browsers might parse differently than we do (`oauth_server.valid_redirect_uri`). We never redirect to an app, even with an error, before the user has responded to the consent page. Client names and URLs are self-asserted, so that page also shows the redirect URI's host or scheme, and the permissions the app is asking for (`oauth_server.Proxy.authorize_response`). Users can only grant access to an account they're logged into in that browser (`oauth_server.Proxy.consent_response`), and can only finish logins that they started in that browser (`oauth_dropins.views.Callback.pop_state`). (WEB-4)
* **C35: OAuth codes, tokens and scopes.** Authorization codes expire after a minute, only work for the client they were issued to, and are single use, as are ATProto refresh tokens (`oauth_server.mark_used`). ATProto clients must use PAR, PKCE and DPoP, and their access tokens expire after 15 minutes. Both the Mastodon API and our PDS check tokens' scopes on every request (`mastodon_api.auth`, `arroba.permissions`). We only ask users' own servers for the scopes we need. (WEB-4)

Outbound requests and abuse:

* **C15: SSRF protection.** Our HTTP and websocket clients filter out internal/private IPs on every request, including redirects, and pin them for the connection (`webutil.util.requests_fn`/`websocket_connect`). (I5, OUT-1)
* **C16: Per-user rate limits** on receive and send tasks (`memcache.task_eta`, [#1788](https://github.com/snarfed/bridgy-fed/issues/1788)). (OUT-3, AV-4)
* **C17: Abuse filters.** Rate limits, duplicate content detection, keyword, media and domain blocklists, and account age and profile requirements ([#1941](https://github.com/snarfed/bridgy-fed/issues/1941)). (SAFE-3)
* **C18: DM prompt limits.** 10 per user per day, one per target total. (LIFE-6)
* **C27: Mention handles in content**: display names are escaped, bidi-isolated and truncated.

Secrets and data:

* **C19: Encryption at rest.** Users' private keys are encrypted in the datastore (`User.keypairs.private_key_bytes`, `webutil.models.EncryptedProperty`). (I4, KEY-1)
* **C20: Log redaction** of secrets, migration passwords, DM text. (LIFE-2, WEB-5, INF-3)
* **C21: Webhook signatures.** Patreon webhooks are verified with a constant-time HMAC comparison. (INF-6)

Development and operations:

* **C28: Google account security.** Phishing-resistant 2FA required.
* **C22: GitHub account security.** Hardware security key 2FA, only read-only CI deploy keys, audited tokens and authorized apps. Pull requests from forks get no secrets. Deploys run from `main` only. Force pushes are blocked. (SC-3, SC-6)
* **C23: Dependencies.** External dependencies are pinned to individual versions, installed with [Socket Firewall](https://docs.socket.dev/docs/socket-firewall-overview), and updated by Dependabot. GitHub Actions are all GitHub's own. (SC-4, SC-5, SC-7)
* **C34: Deploy-only CI account with short-lived credentials.** CircleCI's service account can only deploy and change traffic on our App Engine and Cloud Run services, create datastore indexes, update task queues, act as our two runtime service accounts, and upload to App Engine's staging bucket. Its role grants are all limited to those. CI deploys with short-lived credentials using [OpenID Connect and workload identity federation](https://circleci.com/docs/guides/permissions-authentication/openid-connect-tokens/). (SC-3, INF-1)
* **C24: Manual opt-out review.** Opt-out requests are checked manually, including DMARC, SPF and DKIM results. (LIFE-3)
* **C25: Vulnerability disclosure** through private [GitHub security advisories](https://github.com/snarfed/bridgy-fed/security/advisories), documented in [our docs](https://fed.brid.gy/docs#vulnerability) and `SECURITY.md`. (ORG-3)
* **C29:** internal only.


## 2. What can go wrong?

### 2.1 Key custody and cryptography

**KEY-1: Key-encryption key leak (H/L, P1).** Keys are unique per user, but they're all encrypted with the same static key-encryption key (A2), which isn't stored in a KMS or HSM. An attacker with that key and datastore access or code execution could decrypt them all.  
*Plans:* Move to KMS envelope encryption. Write a recovery playbook. Monitor PLC for unexpected operations on our DIDs. Encourage users to subscribe to an independent PLC notification service, eg [PLC Keeper](https://plckeeper.app/), which keeps working even if Bridgy Fed is compromised.

**KEY-2: Internal keys overly reused (H/M, P1).** The key-encryption key is also the HMAC key for the JWTs in our notification links, so if it leaks, they're exposed too.  
Similarly, the Flask secret key (`config.SECRET_KEY`) is reused for `/admin/memcache/*`, `/admin/sequences/*`, and internal `/webmention`s.  
*Mitigated:* OAuth tokens, authorization codes, client ids and secrets, and DPoP nonces have their own independent signing key, `config.OAUTH_SECRET_KEY`, which is only deployed to the web frontend service.  
*Plan:* separate keys for notification link JWTs and internal APIs, and KMS envelope encryption for the key-encryption key.

**KEY-3: Secrets handling (H/M, P1).** Production secrets aren't yet in a secrets manager.  
*Plan:* move them to Secret Manager, loaded at runtime, then rotate everything.

**KEY-4: Sibling apps share our trust boundary (H/M, P1).** [Bounce](https://bounce.anew.social/) runs as a service in Bridgy Fed's GCP project, with the same service account, datastore, memcache, and key-encryption key, and it imports Bridgy Fed's code directly. A vulnerability in Bounce that gives code execution or datastore access exposes everything Bridgy Fed has, including A2, A3, and A8.  
Sharing this trust boundary is necessary right now because Bounce and Bridgy Fed operate on the same datastore for bridged users and data, and Bounce needs access to memcache, which is only accessible inside Bridgy Fed's VPC.  
*Plan:* ...?

**KEY-5: System key rotation has never been exercised (M/M, P2).** The code supports a list of keys.  
*Plan:* write and practice a rotation playbook.

**KEY-7: We keep a rotation key on DIDs that have migrated out (L/L, P3).** Users who migrate their bridged Bluesky account to their own PDS still depend on our key custody. Our key is lower priority than theirs, so if it's misused, they can reverse the operation within 72 hours, but only if they notice. We don't monitor migrated-out DIDs ourselves.  
*Plan:* remove our key after a grace period.


### 2.2 Inbound authentication and authorization

**AUTH-6: Internal identity spoofing (H/L, P2).** If an attacker can authenticate as an internal `*.brid.gy` identity, that's privilege escalation.  
*Plan:* one central assertion where tasks are created, plus a new-protocol checklist item with tests.

**AUTH-11: Spoofed DM commands (H/M, P1).** `stop`, `start`, `username`, `block` and `migrate-to` are only as trustworthy as the inbound protocol's authentication.  
*Plan:* A second factor for high-impact commands.


### 2.3 Account lifecycle: opt in and out, handles, migration

**LIFE-1:** Internal only.

**LIFE-4:** Internal only.


### 2.4 Web app, OAuth server and Mastodon API

**WEB-3: Host header poisoning (M/L, P2).** A [past advisory](https://github.com/snarfed/bridgy-fed/security/advisories), fixed.  
*Plan:* pin absolute URLs to configured domains, reject unknown `Host` headers in the app.

**WEB-4: Bridgy Fed as an OAuth authorization server (H/M, P1)** for Mastodon API and ATProto OAuth clients, authenticating users via their upstream logins.
*Mitigated:* redirect URI tricks, misleading consent prompts, code replay, overly broad scopes (C33, C35), and sharing a signing key with other uses (KEY-2).
*Plan:* token expiration and revocation, with a UI for users.


### 2.5 Admin and internal surfaces

**ADM-5: Admin dashboard (H/L, P3)** can enable/disable bridging, trigger receive/send tasks, etc. Currently admin-only via IAP.  
*Plan:* audit log admin actions with the admin's identity.

**ADM-6: Operator devices with production access (H/M, P1).** Every relevant operator account, including Google, GitHub, Gandi (brid.gy domain registrar), and password manager (1Password), uses hardware security keys for 2FA.  
*Plan:* short-lived credentials via service account impersonation instead of long-lived keys.


### 2.6 Outbound requests: SSRF and amplification

**OUT-2: Pickle deserialization in memcache (H/L, P2).** Some memcache values are serialized with Python's `pickle`, eg memoized function results and OAuth request data, and memcache has no authentication. Anyone who can write to it, eg via an SSRF bypass (OUT-1) or another foothold on its network, could run code in every app instance, which hold the key that decrypts all users' private keys.  
*Plan:* switch these values to a non-executable serialization like JSON, or sign them and verify before deserializing.


### 2.7 Integrity of translated content

**INT-1: Id mapping confusion (M/L, P3)** across protocols: case, trailing slashes, internationalized domains, `www`, handles vs URLs. A collision would be impersonation through us. Currently heavily tested, and covered by the new-protocol checklist.

**INT-2: Markup injection across protocols (M/M, P2)**, eg HTML to Bluesky facets to ActivityPub HTML. Stored XSS in other apps, spoofed mentions, hidden links.  
*Plan:* fuzz [granary](https://github.com/snarfed/granary); sanitize outbound ActivityPub content to a safe subset.

**INT-3: Visibility downgrade (H/L, P2):** misinterpreting followers-only, unlisted, DM, Bluesky's logged-out visibility setting, or reply controls as public. A likely privacy incident. Tests cover several cases.  
*Plan:* treat unknown visibility values as non-public, and make visibility mapping a new-protocol checklist item.


### 2.8 User safety, abuse and moderation

**SAFE-1: Block evasion across the bridge.** Blocks translate, but don't follow a person to a new bridged identity, and domain blocklists are best effort.  
*Plan:* document the limits.

**SAFE-2: Context collapse.** Content reaches communities with different norms and reach. Opt-in per network helps.  
*Plan:* show clearly where a post will go.

**SAFE-3: Reputation and defederation.** One instance's spammers could get `ap.brid.gy` or `bsky.brid.gy` defederated for everyone. We have rate limits, duplicate content detection, keyword, media and domain blocklists, and account age and profile requirements ([#1941](https://github.com/snarfed/bridgy-fed/issues/1941)).  
*Plan:* Count activities that hit our abuse filters per instance; limit instances when they spike.

**SAFE-4: Report routing gaps.** Fediverse reports go to Bluesky's moderation service, so reports about bridged web, Nostr and Farcaster users have no destination, and report text crosses to Bluesky.  
*Plan:* find moderation services for Farcaster/Nostr. Write a playbook for illegal content. Get legal advice on reporting obligations.

**SAFE-5: Notification DMs as a harassment channel.** We have the `mute` command, but it's all or nothing.

**SAFE-7: Impersonation:** someone bridges their own account and uses it to pose as someone else, via look-alike domains, internationalized domain homoglyphs ([#2222](https://github.com/snarfed/bridgy-fed/issues/2222)), or names the real person hasn't claimed on that network. Nothing is taken over.  
*Plan:* a takedown path and verification signals ([#1309](https://github.com/snarfed/bridgy-fed/issues/1309)). Homoglyph collision checks, though they're hard to scale across all existing users.


### 2.9 Availability and cost

**AV-1: The firehose service is a single instance (H/M, P2)**, and a single point of failure for Bluesky, Nostr and Farcaster, with a 5 to 10 minute startup.  
*Plan:* a warm standby, or speed up startup, or set a recovery time objective.

**AV-2: Financial denial of service (M/M, P2).** Traffic floods scale up task processing and logs.  
*Plan:* budget alerts that trigger read-only mode or a circuit breaker.


### 2.10 Supply chain and CI/CD

**SC-3: CI credentials (H/L, P2).** CI holds deploy secrets (KEY-3). Pull requests from forks get none, and deploys only run from `main`. The service account is deploy-only, with short-lived credentials limited to `main` and deploy jobs (C34).  
*Plan:* limit deploy secrets to deploy jobs too.

**SC-5: Socket Firewall in CI isn't pinned (M/L, P2).** It's the control that makes fast dependency auto-merge safe (SC-4), so it should be trustworthy itself.  
*Plan:* pin it to a release with a checksum.


### 2.11 Cloud infrastructure and data

**INF-1: Cloud permissions are much broader than necessary (H/M, P1).** Our runtime service accounts, GCP's default App Engine and Compute accounts, have Editor on the whole project.  
*Plan:* least-privilege service accounts per service, guided by Google's IAM Recommender.

**INF-2:** Internal only.

**INF-7:** Internal only.


### 2.12 Organizational

**ORG-1: Bus factor of two**, with one primary developer.  
*Plan:* break-glass access, eg sealed credentials held by a trustee or the [A New Social](https://anew.social/) board.

**ORG-2: No written incident response plan yet:** who decides, full rotation order, how to tell users and instance admins, mass PLC recovery.  
*Plan:* playbooks, roadmap item 12.

**ORG-4: Legal requests**, eg copyright takedowns, subpoenas and other law enforcement requests, and data protection requests like GDPR deletion. We don't host media, but we do serve copies of posts and profiles, and our logs hold some user data. We don't have a designated copyright agent or a process for these yet.  
*Plan:* register a DMCA agent, and write a playbook for legal requests, alongside the legal review in SAFE-4.


## 3. What are we going to do about it?

### P0: now

Currently none.


### P1: next quarter

1. **Narrow access:** Narrow GCP runtime service accounts to least privilege. (INF-1)
2. **Start using Secrets Manager** ([#2495](https://github.com/snarfed/bridgy-fed/issues/2495)), then rotate every secret. (KEY-3)
3. **Split keys:** KMS envelope encryption for encrypting private keys, and separate keys for notification links, sessions, internal APIs and other apps. (KEY-2, KEY-4)
4. **PLC monitoring:** alert on any PLC operation we didn't create for the DIDs we host. (KEY-1, KEY-7)
5. **OAuth tokens:** expiration, revocation, and a UI for users to disconnect apps. (WEB-4)
6. **Policy for rotation keys on migrated-out DIDs:** remove after a grace period, or make it an explicit, monitored recovery feature. (KEY-7)
7. **Operator hygiene:** short-lived credentials. (ADM-6)


### P2: roadmap

8. **Security checklist for new protocols:** origin checks, signature verification, id mapping, visibility mapping that treats unknown values as non-public, SSRF on new endpoints, log redaction, and one central I2 assertion. (AUTH-2, AUTH-6, INT-1, INT-3)
9. **Cost:** circuit breaker and budget-triggered read-only mode. (AV-2)
10. **Availability:** firehose standby or recovery time objective. (AV-1)
11. **Moderation and legal:** a destination for non-Bluesky reports, an illegal content playbook, legal review, report routing docs, a DMCA agent, and a legal request playbook. (SAFE-*, ORG-4)
12. **Playbooks:** system key rotation, mass PLC recovery, full secret rotation, incident communications, and break-glass access. (KEY-5, ORG-1, ORG-2)
13. **Hygiene:** pin Socket Firewall, stop using pickle in memcache. (SC-5, OUT-2)


### 3.1 Done

* **AUTH-1:** Forged ActivityPub activities: bad signatures, keyId/actor mismatches, inbox forwarding.\
  *Mitigated:* C1, C2.
* **AUTH-2:** Object id squatting/cache poisoning, eg a server returning an object with another server's id when we fetch it. We had one vulnerability here, [GHSA-37r7-jqmr-3472](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-37r7-jqmr-3472), and it's a class that may recur with new protocols.  
  *Mitigated:* C6, C4. Verifying ATProto commit signatures on fetch is future work.
* **AUTH-3:** We trust the Bluesky PBC relay, so we don't verify commit signatures locally.  
  *Accepted:* Revisit if we add a new relay.
* **AUTH-4:** We trust Network School's Farcaster (Snapchain) hub, so we don't verify message signatures locally.  
  *Accepted:* Revisit if we add a new relay.
* **AUTH-5:** Domain takeover, eg an expired domain, NIP-05 or custom handle.  
  *Accepted:* Inherent to domain-based identity. Doesn't escalate into Bridgy Fed.
* **AUTH-7:** Webmention source abuse: redirect chains, fragments, shared hosts.  
  *Mitigated:* C7.
* **AUTH-8:** Objects with no owner, ie no author or actor, which would let anyone modify them (I3).  
  *Mitigated:* We backfilled owners into existing objects, we don't store fetched objects without owners, and we deny changes to any ownerless object that does get stored (C4, C5).
* **AUTH-9:** `Object.copies` injection via forged id.  
  *Mitigated:* C6.
* **AUTH-10:** Cross-repo copy injection via `bskyPostRef`.  
  *Mitigated:* `atproto_firehose._handle_standard_site_document` now ignores `bskyPostRef` outside `event.repo`.
* **KEY-6:** ActivityPub uses draft-cavage-12 HTTP signatures.  
  *Mitigated:* We now double-knock with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) (C1).
* **LIFE-2, WEB-5, INF-3:** Logs could contain OAuth tokens, migration passwords and DM text.  
  *Mitigated:* C20.  
  *Accepted:* platform request logs (CR, GAE, load balancer) can still contain secrets in query params on GETs. Similarly, external servers' logs for eg `migrate-to` DMs, `createAccount`, etc.
* **LIFE-3:** Social-engineered web opt-out via email from a spoofed domain.  
  *Mitigated:* Opt-out request domains are checked manually. [Gmail requires at least SPF or DKIM on all inbound emails.](https://support.google.com/mail/answer/81126)
* **LIFE-5:** Deletes and opt-outs don't reach caches; edits don't always propagate.  
  *Accepted:* Inherent to federation. Documented.
* **LIFE-6:** Bridge request DMs can be a harassment vector.  
  *Accepted:* Limited and sanitized (C18).
* **LIFE-7:** Forced bridging via unverified `Move`.  
  *Mitigated:* C31.
* **SC-1:** Production installs several of our own libraries, and a few forks, at git HEAD.  
  *Accepted:* Only our own GitHub account can push to them, so pinning adds little against account takeover (SC-6).
* **SC-2:** Deploys pull static assets from one of those libraries at HEAD.  
  *Accepted:* Same as SC-1.
* **SC-4:** Dependabot auto-merges minor and patch updates.  
  *Accepted:* A deliberate tradeoff: known vulnerabilities likely outnumber supply-chain compromises. Socket Firewall is the compensating control (C23).
* **SC-6:** Takeover of our GitHub account.  
  *Mitigated:* C22.
* **SC-7:** GitHub Actions pinned by tag, not commit.  
  *Accepted:* All of our actions are GitHub's own, and auto-merge only runs for Dependabot (C23). GHA workflow permissions are read only on all repos.
* **WEB-1:** Cross-site scripting. Three [advisories](https://github.com/snarfed/bridgy-fed/security/advisories) for user input in flash messages, errors and templates, all fixed, and we've audited templates and messages.  
  *Mitigated:* C12.
* **WEB-2:** Cross-site request forgery.  
  *Mitigated:* C9.
* **WEB-6:** Forged reply, like, repost and block requests via notification response links.  
  *Mitigated:* C11, C9.
* **WEB-7:** Redirect endpoints used for phishing.  
  *Closed:* They aren't open redirects (C13).
* **WEB-8:** Session fixation from a sibling subdomain.  
  *Mitigated:* C10.
* **WEB-9:** Web UI unfollow deactivates any `Follower`.  
  *Mitigated:* callback now checks that `follower.from_` is the logged in user.
* **OUT-1:** Server-side request forgery via external network fetches. Targets would be internal services and the cloud metadata server, eg poisoning our memcache.  
  *Mitigated:* C15.
* **OUT-3:** Amplification via fan-out, or repeated fetches of a victim URL.  
  *Accepted:* Fan-out is how ActivityPub works. Per-user rate limits cap fetch reflection (C16).
* **AV-3:** Outages in upstream services: the Bluesky relay, PLC directory and moderation service, Farcaster Snapchain hubs, Nostr relays.  
  *Accepted:* Inherent to bridging these networks. We monitor them.
* **AV-4:** Queue backlogs from mass deletes, unfollow floods, big tasks.  
  *Mitigated:* C16.
* **INF-4:** Bulk exports of objects and followers.  
  *Closed:* Deleted.
* **INF-5:** Admin identities: admin access goes through Google Workspace accounts.  
  *Mitigated:* Phishing-resistant (passkey/security key) 2FA (C28), IAP (C14), and audited.
* **INF-6:** Patreon webhook signature check.  
  *Closed:* Constant-time comparison; HMAC-MD5 is still sound as a MAC (C21).
* **ADM-1:** `/admin/*` handlers relied on IAP alone, but our protocol subdomains reach Cloud Run directly, skipping the load balancer and IAP.  
  *Mitigated:* The app validates IAP's signed JWT header on every IAP-protected admin request, and a test checks that every `/admin/*` route rejects unauthenticated requests (C14).
* **ADM-3:** `/admin/hub` on the hub service has no authentication. It shows firehose subscriber state, including reverse DNS of client IPs.  
  *Accepted:* Intentionally public.
* **ADM-4:** Internal endpoints reachable directly from outside, skipping the load balancer and IAP.  
  *Closed:* External requests to task and cron handlers are rejected, and the Cloud Run frontend no longer serves any (C3, C14).
* **ORG-3:** Vulnerability disclosure.  
  *Closed:* C25.

Past [security advisories](https://github.com/snarfed/bridgy-fed/security/advisories?state=published), all fixed:

* [GHSA-j5pm-6g43-8ccc](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-j5pm-6g43-8ccc) (Nov 2026, medium): Inadequate authorization on pinned post `Add` and `Remove` activities.
* [GHSA-hr4q-m9hw-vg98](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-hr4q-m9hw-vg98) (Jul 2026, medium): Reflected XSS via CSRF.
* [GHSA-j9wx-fg55-6j6m](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-j9wx-fg55-6j6m) (Jul 2026, medium): Reflected XSS.
* [GHSA-9h2g-q53c-qg8q](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-9h2g-q53c-qg8q) (Feb 2026, low): Host header poisoning in OAuth client metadata.
* [GHSA-3m75-xhjm-8h36](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-3m75-xhjm-8h36) (Jun 2025, medium): XSS on fed.brid.gy.
* [GHSA-37r7-jqmr-3472](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-37r7-jqmr-3472) (Dec 2024, medium): Activity cache poisoning via ActivityPub inbox.


## 4. Did we do a good job?

* **A regression test per threat**, eg that logs don't contain secrets, that no external identity can authenticate as a protocol domain, that SSRF protection blocks the metadata server after a redirect, and that followers-only posts aren't bridged.
* **A security section in "How to add a new protocol"** in the README, from the checklist above.
* **Review cadence:** with each new protocol or authentication surface, and every 6 months, including an audit of admin access. P0 and P1 items are tracked as issues linked from [#773](https://github.com/snarfed/bridgy-fed/issues/773).
* **Tabletop exercises:** key-encryption key leak, hostile migration detected, CI credentials leaked, etc.
* **External review:** scoped audit and/or penetration test.
* **Metrics:** time to fix advisories; secrets outside Secret Manager (target 0); secrets found in sampled logs (0).
