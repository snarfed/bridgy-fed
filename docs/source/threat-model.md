# Threat model

This is Bridgy Fed's [threat model](https://en.wikipedia.org/wiki/Threat_model) and security posture: what we're protecting, who might attack it, what could go wrong, and what we're doing about it.

We maintain a more detailed internal version. This public version is largely the same document, minus a few specific gaps that are withheld, and some operational details that are described at high level only.

[More background and discussion here.](https://github.com/snarfed/bridgy-fed/issues/773) Found a vulnerability? [Please let us know!](https://fed.brid.gy/docs#vulnerability)

```{contents}
:depth: 2
```


## Methodology

We follow the [Four Question Framework](https://github.com/adamshostack/4QuestionFrame): what are we working on, what can go wrong, what are we going to do about it, and did we do a good job? For technical threats we use [STRIDE](https://en.wikipedia.org/wiki/STRIDE_model). We also include a trust and safety section on user safety and abuse.

Each threat has an ID, eg KEY-1, an impact rating H, M, or L, a likelihood rating on the same scale, and a priority: P0 now, P1 next quarter, P2 on the roadmap, P3 backlog.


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
  * Dependencies are pinned to individual versions, installed with [Socket Firewall](https://docs.socket.dev/docs/socket-firewall-overview), and updated by Dependabot.
  * Our GitHub, Google, and other relevant accounts all have phishing-resistant 2FA.
  * Security reports are welcome, we handle them quickly, and we publish [advisories](https://github.com/snarfed/bridgy-fed/security/advisories) in GitHub.

Most of our risk is in key custody and operations:

* **Key custody is concentrated.** Each bridged user has their own keys, but they're encrypted in the datastore with the same single key. A remote code execution vulnerability could decrypt them all.
* **GCP account permissions are over-provisioned.**
* **No intrusion detection, SIEM, etc.** Among other things, we have the usual discoverability problem: if we get owned, we're unlikely to discover it quickly on our own.
* **No incident response prep.** We don't yet have playbooks for incident response, key rotation, etc.

What we're doing:

* **Move secrets into a secrets manager.**
* **Use envelope encryption for keys,** with a managed KMS.
* **Narrow cloud and CI permissions.**
* **Monitor [plc.directory](https://plc.directory/).**
* **And more...**


## 1. What are we working on?

### 1.1 Overview

Bridgy Fed is a bridge between decentralized social networks, including ActivityPub (the fediverse), ATProto (Bluesky), the IndieWeb (webmention, microformats, feeds), and Nostr and Farcaster (not launched). It owns the identities of bridged accounts, including their keys.

See the [design doc](design.md) for more on the architecture and technical details.


### 1.3 Assets, in rough order of value

* **A1: GCP IAM, GitHub snarfed account.** Prod access and commit access give an attacker full access to everything.
* **A2: Key-encryption key.** Decrypts every stored private key (A2). Also signs our JWTs and OAuth tokens.
* **A3: Per-user keys on most bridged networks.** Would let an attacker impersonate any bridged user on those networks.
* **A4: Web app session and internal API secrets.** Would let an attacker act as a logged-in user, or as Bridgy Fed itself.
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
5. **Trusted upstream services:** plc.directory; Bluesky relay, appview, mod service; Farcaster Snapchain hub. Nostr relays, Reasonable to trust, but still.
6. **Supply chain attackers:** GitHub reposmalicious dependency release, CircleCI.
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
* **Copies**: which bridged object or account corresponds to which original (Sending to other networks, migrations (I6)
* **Followers**: Follows, unfollows, blocks, migrations (I1)
* **Profiles, including pinned posts**: (Profile updates, `Add` and `Remove` (I1, I3)
* **Bridging**: Follows and blocks of bot accounts, DM commands web UI (I1, I7)
* **Handles, migrations, aliases**: DM commands, the web UI, `Move` activities (I1, I7)


## 2. What can go wrong?

### 2.1 Key custody and cryptography

**KEY-1: Key-encryption key leak (H/L, P1).** Keys are unique per user, but they're all encrypted with the static same key-encryption key (A1), which isn't stored in a KSM or HSM. An attacker with that key and datastore access or code execution could decrypt them all.  
*Plans:* Move to KMS envelope encryption. Write a recovery playbook. Monitor PLC for unexpected operations on our DIDs. Encourage users to subscribe to an independent PLC notification service, eg [PLC Keeper](https://plckeeper.app/), which keeps working even if Bridgy Fed is compromised.

**KEY-2: Internal keys overly reused (H/M, P1).** The key-encryption key is also the HMAC key for our JWTs and OAuth tokens, so if it leaks, both are exposed.  
*Plan:* derive separate subkeys, or KMS envelope encryption plus a separate token signing key.

**KEY-3: Secrets handling (H/M, P1).** Production secrets aren't yet in a secrets manager.  
*Plan:* move them to Secret Manager, loaded at runtime, then rotate everything.

**KEY-4: Shared secrets across apps (H/M, P1).** Some secrets are shared with sibling apps we run, eg [Bounce](https://bounce.anew.social/).  
*Plan:* give each app its own.

**KEY-5: System key rotation has never been exercised (M/M, P2).** The code supports a list of keys.  
*Plan:* write and practice a rotation playbook.

**KEY-7: We keep a rotation key on DIDs that have migrated out (L/L, P3).** Users who migrate their bridged Bluesky account to their own PDS still depend on our key custody. Our key is lower priority than theirs, so if it's misused, they can reverse the operation within 72 hours, but only if they notice. We don't monitor migrated-out DIDs ourselves.
*Plan:* remove our key after a grace period.


### 2.2 Inbound authentication and authorization

**AUTH-2: Object id squatting/cache poisoning (M/L, P3).** We already had one vulnerability here, [GHSA-37r7-jqmr-3472](https://github.com/snarfed/bridgy-fed/security/advisories/GHSA-37r7-jqmr-3472)/[e658f10](https://github.com/snarfed/bridgy-fed/commit/e658f103692df05536217c149c4b1f63753a5225). It's a class that's likely to recur with new protocols.  
*Plan:* one generic origin check in the core receive path, with a regression test per protocol.

**AUTH-6: Internal identity spoofing (H/L, P2).** If an attacker can authenticate as an internal `*.brid.gy`, identity, that's privilege escalation.  
*Plan:* one central assertion where tasks are created, plus a new-protocol checklist item with tests.


### 2.3 Account lifecycle: opt in and out, handles, migration

**LIFE-3: Social-engineered web opt-out (M/L, P3)** via email "from" your domain, which is spoofable without DMARC. Opt-out requests are checked manually, including DMARC, SPF and DKIM results.

**LIFE-4: Handle hijack (M/M, P2):** someone gains control of a handle that belongs to someone else, via custom handles, automated `_atproto` TXT records, or reuse of departed users' handles. Handles are verified by DNS or HTTPS. Derived handles also collide: different fediverse and Nostr handles can map to the same bridged handle, eg `a.b@c.d` and `a@b.c.d`, or `a_b@c.d` and `a-b@c.d` ([#1994](https://github.com/snarfed/bridgy-fed/issues/1994)). When that happens, the second user to bridge silently takes over the handle's `_atproto` DNS record. Rare, and hard to trigger deliberately. For look-alike handles that only fool people, see SAFE-7.  
*Plan:* when creating an account, don't overwrite an `_atproto` record that points to another user's DID; refuse, or disambiguate the handle.


### 2.4 Web app, OAuth server and Mastodon API

**WEB-1: Cross-site scripting (H/L, P2).** Three [advisories](https://github.com/snarfed/bridgy-fed/security/advisories) for user input in flash messages, errors and templates. All fixed, and we've audited templates and messages. Media is redirect-only, so there's no SVG-on-origin risk.  
*Plan:* Stronger Content-Security-Policy and/or nonces.

**WEB-3: Host header poisoning (M/L, P2).** A [past advisory](https://github.com/snarfed/bridgy-fed/security/advisories), fixed.  
*Plan:* pin absolute URLs to configured domains, reject unknown `Host` headers in the app.

**WEB-4: Bridgy Fed as an OAuth authorization server (H/M, P1)** for Mastodon API and ATProto OAuth clients, authenticating users via their upstream logins. The usual risks: `redirect_uri` matching, PKCE and DPoP misuse, code replay.  
*Plan:* minimal scopes, short token lifetimes, refresh token rotation, a revocation UI, and a dedicated review of the OAuth server.


### 2.5 Admin and internal surfaces

**ADM-5: Admin actions (H/L, P3)** can enable/disable bridging, trigger receive/send tasks, etc. Currently admin-only via IAP.  
*Plan:* audit log admin actions with the admin's identity.

**ADM-6: Operator devices with production access (H/M, P1).** Every relevant operator account, including Google, GitHub, Gandi (brid.gy domain registrar), and password manager (1Password), uses hardware security keys for 2FA.  
*Plan:* short-lived credentials via service account impersonation instead of long-lived keys.


### 2.6 Outbound requests: SSRF and amplification

**OUT-1: Server-side request forgery (H/L, P2)** via external network fetches. Targets would be internal services and the cloud metadata server, eg poisoning our memcache. Our HTTP client resolves and filters the IP on every request and redirect hop, and pins it for the connection, via [requests-hardened](https://github.com/saleor/requests-hardened). Other connection types, eg WebSockets, are checked before connecting, but not pinned, so they're vulnerable to DNS rebinding.  
*Plan:* pin the checked IP for non-HTTP connections too, and don't cache the check indefinitely.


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
*Plan:* ...?

**SAFE-7: Impersonation:** someone bridges their own account and uses it to pose as someone else, via look-alike domains, internationalized domain homoglyphs ([#2222](https://github.com/snarfed/bridgy-fed/issues/2222)), or names the real person hasn't claimed on that network. Nothing is taken over; for that, see LIFE-4.  
*Plan:* a takedown path and verification signals ([#1309](https://github.com/snarfed/bridgy-fed/issues/1309)). Homoglyph collision checks, though they're hard to scale across all existing users.


### 2.9 Availability and cost

**AV-1: The firehose service is a single instance (H/M)**, and a single point of failure for Bluesky, Nostr and Farcaster, with a 5 to 10 minute startup.  
*Plan:* a warm standby, or speed up startup, or set a recovery time objective.

**AV-2: Financial denial of service (M/M).** Traffic floods scale up task processing and logs.  
*Plan:* budget alerts that trigger read-only mode or a circuit breaker.


### 2.10 Supply chain and CI/CD

**SC-3: CI credentials (H/M, P1).** CI holds deploy credentials and secrets. Pull requests from forks get none, and deploys only run from `main`.  
*Plan:* move CI to short-lived OIDC credentials with workload identity federation, limited to `main`, with a deploy-only role.

**SC-5: Socket Firewall in CI isn't pinned (M/L, P2).** It's the control that makes fast dependency auto-merge safe (SC-4), so it should be trustworthy itself.  
*Plan:* pin it to a release with a checksum.


### 2.11 Cloud infrastructure and data

**INF-1: Cloud permissions are much broader than necessary (P1).**  
*Plan:* least-privilege service accounts per service, guided by Google's IAM Recommender.

**INF-5: Admin identities (P1).** Admin access goes through Google Workspace accounts. We currently require phishing-resistant (passkey/security key) 2FA.  
*Plan:* audit admin access.


### 2.12 Organizational

**ORG-1: Bus factor of two**, with one primary developer.  
*Plan:* break-glass access, eg sealed credentials held by a trustee or the [A New Social](https://anew.social/) board.

**ORG-2: No written incident response plan yet:** who decides, full rotation order, how to tell users and instance admins, mass PLC recovery.  
*Plan:* playbooks, roadmap item 12.


## 3. What are we going to do about it?

### P1: next quarter

1. **Narrow access:** Narrow GCP service accounts to least privilege. Switch the account CircleCI uses to deploy-only, [via OpenID Connect](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-providers).
(SC-3, INF-1)
2. **Start using Secrets Manager** ([#2495](https://github.com/snarfed/bridgy-fed/issues/2495)), then rotate every secret. (KEY-3)
3. **Split keys:** KMS envelope encryption for encrypting private keys, and separate keys for tokens, sessions, internal APIs and other apps. (KEY-2, KEY-4)
4. **PLC monitoring:** alert on any PLC operation we didn't create for the DIDs we host. (KEY-1, KEY-7)
5. **OAuth server review:** short-lived tokens, refresh rotation, a revocation UI, and a `redirect_uri` audit. (WEB-4)
6. **Policy for rotation keys on migrated-out DIDs:** remove after a grace period, or make it an explicit, monitored recovery feature. (KEY-7)
7. **Operator hygiene:** short-lived credentials, admin access audit. (ADM-6, INF-5)


### P2: roadmap

8. **Security checklist for new protocols:** origin checks, signature verification, id mapping, visibility mapping that treats unknown values as non-public, SSRF on new endpoints, log redaction, and one central I2 assertion. (AUTH-2, AUTH-6, IN1, INT-3)
9. **Cost:** circuit breaker and budget-triggered read-only mode. (AV-2)
10. **Availability:** firehose standby or recovery time objective. (AV-1)
11. **Moderation:** a destination for non-Bluesky reports, an illegal content playbook, legal review, and report routing docs. (SAFE-*)
12. **Playbooks:** system key rotation, mass PLC recovery, full secret rotation, incident communications, and break-glass access. (KEY-5, ORG-1, ORG-2)
13. **Hygiene:** pin Socket Firewall, enforce a nonce-based CSP. (SC-5, WEB-1)


### 3.1 Done

* **AUTH-1:** Forged ActivityPub activities: bad signatures, keyId/actor mismatches, inbox forwarding.\
  *Mitigated:* We verify HTTP signatures and require the authenticated identity to match the actor ([#566](https://github.com/snarfed/bridgy-fed/issues/566)), with regression tests for edge cases: GoToSocial keyId actors, relays, groups, and Updates and Deletes of objects attributed to other hosts.
* **AUTH-3:** We trust the Bluesky PBC relay, so we don't verify commit signatures locally.  
  *Accepted:* Revisit if we add a new relay.
* **AUTH-4:** We trust Network School's Farcaster (Snapchain) hub, so we don't verify message signatures locally.  
  *Accepted:* Revisit if we add a new relay.
* **AUTH-5:** Domain takeover, eg an expired domain, NIP-05 or custom handle.  
  *Accepted:* Inherent to domain-based identity. Doesn't escalate into Bridgy Fed.
* **AUTH-7:** Webmention source abuse: redirect chains, fragments, shared hosts.  
  *Mitigated:* Web accounts are one per domain, and subject to the [Public Suffix List](https://publicsuffix.org/).
* **KEY-6:** ActivityPub uses draft-cavage-12 HTTP signatures.  
  *Mitigated:* We now double-knock with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421).
* **LIFE-2, WEB-5, INF-3:** Logs could contain OAuth tokens, migration passwords and DM text.  
  *Mitigated:* Redacted secrets and other sensitive info.
* **LIFE-5:** Deletes and opt-outs don't reach caches; edits don't always propagate.  
  *Accepted:* Inherent to federation. Documented.
* **LIFE-6:** Bridge request DMs can be a harassment vector.  
  *Accepted:* Rate limited per requester per day; limited to one per target, total. Display names are escaped, bidi-isolated and truncated.
* **SC-1:** Production installs several of our own libraries, and a few forks, at git HEAD.  
  *Accepted:* Only our own GitHub account can push to them, so pinning adds little against account takeover (SC-6).
* **SC-2:** Deploys pull static assets from one of those libraries at HEAD.  
  *Accepted:* Same as SC-1.
* **SC-4:** Dependabot auto-merges minor and patch updates.  
  *Accepted:* A deliberate tradeoff: known vulnerabilities likely outnumber supply-chain compromises. Socket Firewall is the compensating control (SC-5).
* **SC-6:** Takeover of our GitHub account.  
  *Mitigated:* Hardware security key 2FA, audited tokens and authorized apps, only read-only CI deploy keys.
* **SC-7:** GitHub Actions pinned by tag, not commit.  
  *Accepted:* All of our actions are GitHub's own, and auto-merge only runs for Dependabot.
* **WEB-2:** Cross-site request forgery.  
  *Mitigated:* A [Fetch Metadata](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/CSRF#fetch_metadata) same-origin check (`webutil.flask_util.block_cross_origin`) rejects cross-origin and same-site state-changing browser requests, except to endpoints that authenticate with their own credentials instead of our session cookie, eg OAuth token endpoints and the Mastodon API. Session cookies are also `SameSite=Lax`, we audited the brid.gy DNS zone for dangling records in December 2026, and no GET handler changes state.
* **WEB-6:** Forged reply, like, repost and block requests via notification response links.  
  *Mitigated:* Each request requires a signed token from the notification, bound to the user, the object and the action scope, that expires after a week. Also covered by the WEB-2 same-origin check.
* **WEB-7:** Redirect endpoints used for phishing.  
  *Closed:* They aren't open redirects. They only redirect to bridged users' own domains and a fixed list of hosts.
* **WEB-8:** Session fixation from a sibling subdomain.  
  *Mitigated:* The session cookie uses the [`__Host-` prefix](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#cookie_prefixes), so other subdomains can't set it.
* **OUT-3:** Amplification via fan-out, or repeated fetches of a victim URL.  
  *Accepted:* Fan-out is how ActivityPub works. Per-user rate limits ([#1788](https://github.com/snarfed/bridgy-fed/issues/1788)) cap fetch reflection.
* **AV-3:** Outages in upstream services: the Bluesky relay, PLC directory and moderation service, Farcaster Snapchain hubs, Nostr relays.  
  *Accepted:* Inherent to bridging these networks. We monitor them.
* **AV-4:** Queue backlogs from mass deletes, unfollow floods, big tasks.  
  *Mitigated:* Per-user rate limits ([#1788](https://github.com/snarfed/bridgy-fed/issues/1788)).
* **INF-4:** Bulk exports of objects and followers.  
  *Closed:* Deleted.
* **INF-6:** Patreon webhook signature check.  
  *Closed:* Constant-time comparison; HMAC-MD5 is still sound as a MAC.
* **ADM-4:** App Engine URLs that skip the load balancer.  
  *Closed:* External requests are rejected.
* **ORG-3:** Vulnerability disclosure.  
  *Closed:* Reports go through private [GitHub security advisories](https://github.com/snarfed/bridgy-fed/security/advisories), documented in [our docs](https://fed.brid.gy/docs#vulnerability) and `SECURITY.md`.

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
* **Review cadence:** with each new protocol or authentication surface, and every 6 months. P0 and P1 items are tracked as issues linked from [#773](https://github.com/snarfed/bridgy-fed/issues/773).
* **Tabletop exercises:** key-encryption key leak, hostile migration detected, CI credentials leaked, etc.
* **External review:** scoped audit and/or penetration test.
* **Metrics:** time to fix advisories; secrets outside Secret Manager (target 0); secrets found in sampled logs (0).
