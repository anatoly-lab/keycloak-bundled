# keycloak-bundled

Custom Keycloak OCI image that bundles Herdo's `remember-me` SPI authenticator so every authentication path produces a persistent SSO cookie.

## Why

Keycloak's built-in "Remember Me" checkbox lives on the username/password form. Social-login users (Google, GitHub, any external IdP) are redirected away before they ever see that form, so their `KEYCLOAK_IDENTITY` cookie is issued without a `Max-Age` and dies on browser close — even when the realm's `ssoSessionMaxLifespanRememberMe` is set to weeks. Herdo's authenticator closes the gap by unconditionally setting `remember_me=true` on the auth session after authentication, regardless of the flow. The pattern is endorsed by Keycloak's lead maintainer in [keycloak#37372](https://github.com/keycloak/keycloak/issues/37372).

## What's in the image

- `quay.io/keycloak/keycloak:<KC_VERSION>` as the base.
- A vendored build of [Herdo/keycloak-remember-me-authenticator](https://github.com/Herdo/keycloak-remember-me-authenticator), rebuilt against the matching Keycloak BOM and dropped into `/opt/keycloak/providers/`.
- A `resource-audience` OIDC protocol mapper plus a `resource-audience-scope` client-registration policy, for RFC 8707 resource-indicator support on dynamically-registered MCP clients. See `docs/design/2026-08-25-resource-audience-mapper.md`. Both are per-realm configuration — the image ships the provider classes, but they're inert unless a realm's config actually attaches the scope/mapper/policy (see "Deployment topology" below). The mapper only applies to the authorization-code flow (and its refreshes) — not device flow; see the design doc's "Known limitations" section.
- An `email-code-authenticator` for passwordless login with a one-time code sent by email. Does nothing until an admin adds it to a flow; see "Email code login" below.
- An "optimized" server: `kc.sh build` runs at image-build time so Quarkus augmentation is already done on container start.
- User-event metrics plumbing enabled at build (`--event-metrics-user-enabled=true`); counters appear once the consuming deployment selects events to track, with bounded cardinality and tags defaulting to realm.
- A per-realm client-count gauge on the management `/metrics` endpoint (`client-count-metrics` SPI, package `io.mcpwarp.keycloak.clientcount`), for alerting before anonymous DCR fills a realm up to its Max Clients policy cap. Every node counts clients per realm on its own timer and exports `keycloak_bundled_realm_clients{realm="<realm name>"}` — the same count the Max Clients policy compares against, built-in clients included — plus `keycloak_bundled_realm_clients_last_refresh_timestamp_seconds` (epoch seconds of the last successful refresh). A failed refresh removes the realm series rather than serving a stale value; the timestamp then stops advancing. Runtime options, in seconds: `--spi-client-count-metrics--default--refresh-interval` (default `60`) and `--spi-client-count-metrics--default--initial-delay` (default `10`), or `KC_SPI_CLIENT_COUNT_METRICS__DEFAULT__REFRESH_INTERVAL` / `KC_SPI_CLIENT_COUNT_METRICS__DEFAULT__INITIAL_DELAY`. Temporary: to be removed once CIMD replaces DCR.
- The `scim-api` feature (on by default since Keycloak 26.8.0) disabled at build (`--features-disabled=scim-api`).

No secrets live in this repo. The image is pushed to GHCR (GitHub Container Registry) using the workflow's auto-provisioned `${{ secrets.GITHUB_TOKEN }}` and `${{ github.actor }}` — no PAT, robot account, or repo-level secret is configured.

## Email code login

The "Email Code Login" authenticator (`email-code-authenticator`) asks for an email address, with the realm's social login buttons below it, and then for the code sent to that address. It only runs in realms where an admin adds it to a browser flow.

Known, unknown, disabled and locked addresses see the same screens and messages. The one exception is the password login role below. Only an address that may log in is sent a mail.

### Settings

Set them on the execution in the flow. A number outside its range is ignored and the default is used.

| Setting | Config key | Default | Range |
| --- | --- | --- | --- |
| Create accounts | `createAccounts` | `false` | |
| Code length | `codeLength` | `6` | 6 to 10 |
| Code lifetime (seconds) | `codeLifetimeSeconds` | `300` | 30 to 3600 |
| Tries per code | `maxTries` | `5` | 1 to 10 |
| Codes per email per day | `codesPerDay` | `10` | 1 to 100 |
| Wrong guesses per email per day | `failuresPerDay` | `10` | 1 to 100 |
| Wrong guesses before longer codes | `failuresBeforeLongCodes` | `30` | 1 to 100 |
| Resend wait (seconds) | `resendWaitSeconds` | `60` | 1 to 3600 |
| Password login role | `passwordRole` | empty (off) | |

- **Create accounts** is independent of the realm's "User registration" switch, so you can turn password sign-up off and still let new people in by email. The account is created after the code is verified, with the email as username, a verified email, and the realm's default roles, groups and required actions. If the user profile requires a name, Keycloak asks for it right after.
- **Password login role** is for accounts that should not depend on a mailbox, such as admins. Holders of the role (directly, through a group or through a composite role) get a password screen and never a code; everybody else never gets a password screen, even with a password stored. If the role does not exist, the authenticator refuses to run for everybody, so update this setting before you rename or delete the role.
- **Wrong guesses per email per day** counts across all codes and logins for an address, in any 24 hours. When it is reached, the address gets no new codes and its current ones stop working, even with the right code. Each guess is forgotten after 24 hours.
- **Wrong guesses before longer codes** counts the same guesses over any 30 days. When it is reached, new codes for the address have 10 digits and shorter ones sent before stop working. Somebody whose address is under attack may therefore get 10-digit codes for up to 30 days after the last wrong guess.
- A right code costs nothing, but nothing resets the two counts: not a login, a new code or a new attempt. Wrong guesses only expire. Both counts work the same for addresses without an account, so they do not show which addresses are known. They are shared by everybody who uses an address, though, so an attacker who reaches a limit early can tell that somebody else has been using or trying it.

### Requirements

- Working SMTP settings on the realm. Without them everybody except password-role users gets an error. Nothing in the authenticator limits how many mails a realm sends in total; only the limits at your proxy or CDN and your mail provider's quota do. With "Create accounts" on, an attacker can have codes sent to any number of strangers' addresses, which hurts your sender reputation, and using up the provider's quota stops code logins for everybody.
- **Required before launch:** a challenge at your proxy or CDN that every POST to `/realms/<realm>/login-actions/authenticate` has to pass. Limits per IP address do not stop an attacker who has many of them. With Cloudflare, add a WAF custom rule with the action Managed Challenge:

  ```
  http.request.method eq "POST" and http.request.uri.path contains "/login-actions/authenticate"
  ```

  Keep `contains`: with `eq` or `ends_with`, a slash added to the path could get around the rule. A visitor who passes gets a `cf_clearance` cookie and is not challenged again while it is valid, 30 minutes by default. There are two ways to get that cookie:
  - **The rule alone.** The visitor is challenged on submitting the first form. Cloudflare warns that a challenge on a POST can break the form submission, so check that the email still arrives afterwards.
  - **The rule plus a [Turnstile](https://developers.cloudflare.com/cloudflare-challenges/concepts/clearance/) widget with pre-clearance** on the login page, which gets the cookie before the form is sent. Set the clearance level to managed or interactive, because non-interactive does not satisfy a Managed Challenge, and use a widget hostname in the same zone as the rule. You have to add the widget to your login theme and allow `https://challenges.cloudflare.com` in `frame-src` of the realm's Content-Security-Policy, which only allows `'self'` by default.

  The Turnstile widget alone protects nothing here: this authenticator does not validate its token, so a script can leave it out. The WAF rule is what protects the login. It only works if Keycloak cannot be reached around Cloudflare, and it does not replace the rate limit below, because one passed challenge covers many requests.

  Test with your real clients before launch, including apps that open the login in an embedded browser. Do not extend the rule to all of `/realms/<realm>/protocol/openid-connect/auth`: background session checks (`prompt=none`) load it in a hidden iframe and cannot solve a challenge. If Keycloak is served under `/auth`, a rule on that prefix has the same problem and also hits the token endpoint.
- A rate limit per IP address on the realm's login pages at your proxy or CDN. The authenticator has none, because behind a proxy a wrongly detected address could block everybody. It is also the only thing that limits how much memory a flood of made-up addresses takes up (see below). A starting point, per IPv4 address or IPv6 /64:
  - POST `/realms/<realm>/login-actions/authenticate`: 10 per minute with a burst of 60.
  - The other login pages (`/realms/<realm>/protocol/openid-connect/auth` and the rest of `/realms/<realm>/login-actions/`): 300 per minute.

  With these, one IP address can request about 14,400 codes a day at most. The first path also takes the submitted codes, one-time passwords and password forms, so a limit that is too low blocks people halfway through a login. Offices and mobile carriers put many users behind one address: compare the numbers with your busiest shared address, and only log at first. The ceilings given here and below (codes and blocked addresses per day, memory) hold only if the limit blocks: Cloudflare [resets a visitor's request counter](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/) when they pass a challenge, so a challenge is gentler on shared addresses but is not a hard cap.
- Alerts on unusual numbers of `LOGIN_ERROR` events with `invalid_code` (someone may be guessing codes) and `slow_down` (addresses are reaching their limits or the resend wait). With user-event metrics on, `keycloak_user_events_total` counts them by `event` and `error`. A code that is sent normally leaves no event, so watch the number of mails at your provider as well.
- "Duplicate emails" must be off. Otherwise the authenticator refuses to run.
- Brute-force detection turned on if you use the password login role.
- A login theme based on `keycloak.v2`, the default. Other themes must bring their own `email-code-email.ftl` and `email-code-code.ftl`. Any theme can override these, the mails (`html/email-code.ftl`, `text/email-code.ftl`) and the messages by using the same names. Only English messages ship with the image.

### Flow layout

Keycloak ignores ALTERNATIVE steps that sit next to REQUIRED ones, so remember-me has to go inside the subflow, after the login step:

```
Cookie                          ALTERNATIVE
Identity Provider Redirector    ALTERNATIVE
Email login (subflow)           ALTERNATIVE
  Email Code Login              REQUIRED
  Remember Me Authenticator     REQUIRED
```

Social logins do not pass through this subflow and still need remember-me in their Post Broker Login flow.

A code replaces the password, not a second factor: an account with an authenticator app is not asked for it unless the flow says so. To ask users who have one set up, add this between the two steps:

```
  Second factor (subflow)       CONDITIONAL
    Condition - user configured REQUIRED
    OTP Form                    REQUIRED
```

This step only controls the browser flow it is in. Two other ways in stay as they are:

- **Direct grant**: clients with "Direct access grants" on can still exchange a password for tokens. Turn it off on the clients, or change the realm's direct grant flow.
- **Reset credentials**: with "Forgot password" on, users can still set a password by email and get past the code step. Turn it off if you do not want that.

### Accounts with an unverified email

Anyone could have typed the address in, so the first code login to such an account treats everything already on it as a stranger's. It removes all credentials (second factors too), identity provider links, consents, sessions, offline sessions and pending email changes, and then marks the email verified. Clients with an OpenID Connect back-channel logout URL are told about the removed sessions in the background, as a best effort. SAML clients, clients that only have an admin URL and upstream identity providers are not told. Profile data, roles and groups stay. If that is not possible, for example for an LDAP user, the login is refused. Accounts with a verified email are never touched.

The cleanup runs twice before the login finishes, to catch what a stranger's request that was already running adds in between. A request that starts before the first run and is only saved after the second can still leave a password, link or consent behind. In the same way, a login already in progress can leave a session behind, possibly an offline one, which stays valid for long. That window is normally well under a second, but users who claimed such an account should still look through their account's sign-in settings and signed-in devices. If the second run fails, it is retried once. After that the login is refused, the email stays unverified so that the next code login repeats the cleanup, and the server logs an error with the ID of the user to check.

Before you switch a realm over, mark the emails you already trust as verified, or those users lose their passwords and links on their first code login.

### Failed mails

Mails are sent in the background, because waiting for the mail server would reveal which addresses are known. If sending fails, the visitor sees the normal code screen and can request a new code after the resend wait. The failed code still counts towards the limits, because giving it back would reveal that the address is known. If the mail server is slow, at most 100 mails wait per server; further ones fail at once, and a mail whose code has expired is not sent. Failures show up in the server log and as `LOGIN_ERROR` events with `email_send_failed`, so alert on those.

### Limits to know about

- Guessing, with the defaults: an account can be guessed at no more than 30 times with 6 digits in any 30 days, however often its owner logs in. For every 1,000 accounts attacked that way the whole time, 1,000 × 30 / 1,000,000 = 0.03 are expected to be broken into per 30 days. After that 10 guesses a day at 10-digit codes remain, at most 300 per account in 30 days, which adds 1,000 × 300 / 10,000,000,000 = 0.00003. This assumes that no full restart clears the counts (see below). "Code length" 8 makes the 0.03 a hundred times smaller.
- Anyone can keep the owner of an address from logging in with a code for a day, and again the next day: with 10 code requests, or with 2 codes and 10 wrong guesses, which also stop a code the owner has just received. Sessions that exist already, social logins and password-role logins keep working. No single limit stops code logins for the whole realm, but an attacker who knows the addresses can block them one by one. With the rate limit above, one IP address can block about 1,400 a day. Only a challenge helps against that.
- The limits are counted in memory, in Keycloak's `actionTokens` cache, and need up to 30 days to expire. In a cluster every entry is kept on at least two nodes, so restarting or losing one node at a time loses nothing. Losing two nodes at once, or the next one before the cluster has rebalanced, can reset some of the counts. Restarting a single-node deployment or all nodes together resets all of them: every address gets a full set of 6-digit guesses again and blocked ones are free. It also ends every login in progress, so codes sent before cannot be used any more. With an external Infinispan the entries are kept there instead.
- That cache has no size limit, and made-up addresses fill it too. A code request adds an entry that lives a day; a wrong guess adds one that lives a day and one that lives 30 days. One address never has more than about 50 of these at a time, but there is no limit to the number of addresses. At an estimated 300 bytes per entry, one IP address that uses the rate limit above to the full for 30 days builds up about 375,000 entries, or 110 MB on each node that keeps a copy. Keep the limit at your proxy or CDN in place, and watch the heap.
- The password screen shows that an address has an account with the password login role, so those accounts can be found by trying addresses. Their passwords can then be guessed, which is why brute-force detection should be on.
- If another account already has somebody's email address as its username, that person cannot get an account through a code. They see the general refusal message after entering the code. Rename the other account to fix it.
- Emailed codes do not stop live phishing: a fake site can ask for the code and use it at once. Passkeys do.
- NIST SP 800-63B does not accept email for out-of-band authentication, so do not count this as a compliant factor.
- Codes have their own limits and do not count towards Keycloak's brute-force detection. Accounts it has locked cannot use codes either. Failed passwords of password-role users do count.

### Roll back

Bind the realm's previous browser flow again (Authentication, then the flow's "Bind flow"). It takes effect at once, and accounts created by email stay. Do this before you deploy an image without the authenticator: a bound flow that refers to a missing provider breaks login for the whole realm.

## Build locally

### Prerequisites

- Docker with BuildKit (Buildx) enabled.
- Optional, only if you want to run `mvn package` against `src/` outside Docker: JDK 21 and Maven 3.9+.

### Build

```bash
docker build \
  --build-arg KC_VERSION=26.8.4 \
  --build-arg PLUGIN_GIT_SHA=de35b36 \
  --build-arg VCS_REF=$(git rev-parse HEAD) \
  --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  --build-arg IMAGE_SOURCE=https://github.com/<owner>/keycloak-bundled \
  -t keycloak-bundled:dev \
  .
```

Build args (all declared in the `Dockerfile`):

| Arg | Default | Purpose |
| --- | --- | --- |
| `KC_VERSION` | `26.8.4` | Keycloak base image tag. Must match the Keycloak Operator version deployed by the consuming Kubernetes manifest. |
| `PLUGIN_GIT_SHA` | `de35b36` | Upstream Herdo commit, surfaced as an OCI label for traceability. |
| `VCS_REF` | `local` | Git SHA of this repo. CI sets it; local builds may leave the default. |
| `BUILD_DATE` | `unknown` | RFC3339 timestamp. CI sets it. |
| `IMAGE_SOURCE` | `https://github.com/REPLACE-ME/keycloak-bundled` | Source URL for the OCI `image.source` label. CI injects the real value. |

## Run locally

```bash
docker run --rm -p 8080:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  keycloak-bundled:dev \
  start-dev
```

The container inherits the upstream Keycloak entrypoint, so any flags or environment variables documented at <https://www.keycloak.org/server/all-config> apply unchanged. The `start-dev` argument above is for smoke testing only — production deployments invoke `start` and rely on the pre-built optimized server.

Note: `kc.sh start-dev` re-augments the Quarkus image at boot, which bypasses the baked-in build done in stage 2 of the Dockerfile. To exercise the actual image as it runs in production, use `kc.sh start --optimized` (requires `KEYCLOAK_ADMIN`/`KEYCLOAK_ADMIN_PASSWORD` env + a real DB, or `--hostname-strict=false` for quick checks).

## CI / publishing

`.github/workflows/build.yml` runs on push to `main`, on `v*` tag pushes, and on manual `workflow_dispatch` (with optional `kc_version` / `plugin_git_sha` overrides). It builds the image with Buildx and pushes three tags to GHCR:

- `ghcr.io/<owner>/keycloak-bundled:<KC_VERSION>-<YYYY.MM.DD>-<sha7>` — immutable, one per build, suitable for pinning.
- `ghcr.io/<owner>/keycloak-bundled:<KC_VERSION>-<YYYY.MM.DD>` — overwritten on same-day rebuilds.
- `ghcr.io/<owner>/keycloak-bundled:latest` — moving pointer to the most recent build.

GHCR push uses the workflow's auto-provisioned `${{ secrets.GITHUB_TOKEN }}` plus `${{ github.actor }}` for auth (the workflow declares `permissions.packages: write`). No PAT or repo-level secret needs to be configured.

`.github/workflows/scan.yml` runs nightly (and on manual `workflow_dispatch`) to re-scan the already-published `:latest` and newest release tags for newly-disclosed CVEs, since the build-time scan only catches what's known at release time. A red run there means a HIGH/CRITICAL was found post-release — check the Security tab.

## Downstream coordination

The image is intended to be consumed by a Kubernetes deployment that runs Keycloak via the Keycloak Operator and points the Keycloak CR's `spec.image` at `ghcr.io/<owner>/keycloak-bundled:<tag>`. Two things must stay in lockstep between this repo and the consuming project:

- **Keycloak version.** When the Keycloak Operator is bumped in the consuming deployment, `KC_VERSION` here must be bumped in the same release window so the StatefulSet and the bundled extension share an ABI. Recommended order: bump and publish here first, then bump the Operator downstream. (For instance, the original consumer is `anki-mcp-infrastructure`, which tracks the same Keycloak version this repo builds against.)
- **Realm-level `rememberMe`.** Starting with Keycloak 26.4.1, the authenticator alone is insufficient — the realm must also have `rememberMe: true`, otherwise sessions get invalidated. See [keycloak#43328](https://github.com/keycloak/keycloak/issues/43328). The flag and the two flow executions (Browser post-auth, Post Broker Login) are managed in the consuming project's realm configuration (typically a realm JSON reconciled by `keycloak-config-cli`).

## Deployment topology

This image is a single build, but it's consumed by more than one product's Keycloak deployment — today, `anki-mcp-infrastructure` (ankimcp) and mcpwarp, each running its **own** Keycloak instance rather than sharing one.

That separation matters for the `resource-audience` mapper and `resource-audience-scope` client-registration policy (see `docs/design/2026-08-25-resource-audience-mapper.md`): both are **per-realm configuration**, not per-image behavior. Shipping the provider classes in this image does nothing on their own — a consumer's Keycloak instance only exercises them if its own realm config attaches the client scope, the mapper, and the policy. ankimcp's instance runs this same image but never configures either, so both stay inert there.

If these (or any other two products built on this image) ever end up sharing one Keycloak instance, the only requirement is a **dedicated realm per product** — realm separation is what keeps one product's client-scope/mapper/policy config from ever touching another product's clients. Two costs come with sharing an instance that separate instances don't have: users become per-realm (no shared accounts without setting up identity brokering between the realms), and upgrade/outage blast radius is shared — a bad Keycloak upgrade or an outage on the shared instance affects every product on it at once.

## Plugin attribution

The SPI plugin is vendored from [Herdo/keycloak-remember-me-authenticator](https://github.com/Herdo/keycloak-remember-me-authenticator) at commit [`de35b3603de348c44a532c011079d3e687ab10b6`](https://github.com/Herdo/keycloak-remember-me-authenticator/commit/de35b3603de348c44a532c011079d3e687ab10b6), copyright (c) 2023 Stefan Over, MIT-licensed. The Java sources under `src/src/main/java/com/herdo` are verbatim; `pom.xml` has been rewritten to target the current Keycloak BOM, and the authenticator services file also registers this repo's own authenticator. See `src/NOTICE` for the full provenance record and `src/LICENSE` for the MIT terms.

## License

This repository's wrapper code (Dockerfile, GitHub Actions workflow, README, vendored `pom.xml`) is MIT-licensed — see top-level `LICENSE`. The vendored plugin source under `src/` is also MIT-licensed by Herdo (Stefan Over) — see `src/LICENSE`. Both are MIT, no conflict.
