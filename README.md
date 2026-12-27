<p align="center">
  <img src="docs/logo.svg" alt="MetalBear" width="420">
</p>

<p align="center">
  <a href="https://github.com/ewanc26/metalbear/actions/workflows/ci.yml"><img src="https://github.com/ewanc26/metalbear/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ewanc26/metalbear/releases/latest"><img src="https://img.shields.io/github/v/release/ewanc26/metalbear?sort=semver" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ewanc26/metalbear?label=licence" alt="Licence"></a>
  <a href="https://github.com/sponsors/ewanc26"><img src="https://img.shields.io/github/sponsors/ewanc26?logo=githubsponsors&logoColor=white&label=sponsors" alt="Sponsor"></a>
  <a href="https://github.com/ewanc26/metalbear/pkgs/container/metalbear"><img src="https://img.shields.io/badge/ghcr.io-ewanc26%2Fmetalbear-blue?logo=docker&logoColor=white" alt="Container image"></a>
</p>

# MetalBear

MetalBear is an AT Protocol Personal Data Server written in C23 and built on [Wolfram](https://github.com/ewanc26/wolfram); it hosts multiple accounts and federates with Bluesky's relays and AppView.

## Core Features

- `com.atproto.server.describeServer`, `createSession`, `getSession`,
  `refreshSession`, and `deleteSession`
- restart-persistent, HS256-signed AT Protocol access/refresh JWTs with refresh
  rotation, a bounded reuse grace period, and revocation
- durable standard and privileged app passwords with one-time password display,
  scope-preserving sessions, listing, and revocation of associated refresh chains
- repository-key-signed `com.atproto.server.getServiceAuth` JWT issuance with
  audience, method, protected-method, and expiration validation
- authenticated `com.atproto.repo` record creation, update, deletion, batch
  writes, and CAR import
- experimental personal [Spaces](docs/spaces.md): private records for the
  account itself, by main-password session or OAuth `space:` permissions
- public record reads, collection listing, repo description, and latest commit
- full or revision-filtered CAR repository export and CID-selected block export
- public repository status, multi-account repository enumeration, and
  `com.atproto.sync.listBlobs` enumeration (backed by MetalBear's file-backed
  blob store, with limit/cursor pagination)
- durable `com.atproto.sync.subscribeRepos` sequencing with live commit events,
  cursor replay across restarts, import sync events, and `FutureCursor` errors
- `com.atproto.identity.resolveHandle`, `/.well-known/atproto-did` handle
  resolution, and a `did:web` service document
- `com.atproto.identity.updateHandle` (constrained to the configured user
  domain) and
  `com.atproto.identity.getRecommendedDidCredentials` exposing the account's
  signing key, rotation keys, alsoKnownAs, and PDS service endpoint
- durable account deactivation/reactivation with repository availability,
  session/status reporting, and account/identity/sync firehose events
- `com.atproto.server.checkAccountStatus` with activation, DID validity, and
  repository head reporting
- `com.atproto.server.reserveSigningKey` returning a fresh `did:key` without
  disrupting the active repository signing key
- `com.atproto.server.createInviteCode` and `createInviteCodes` generating real
  single-account invite codes
- session/account responses carrying the lexicon `emailAuthFactor` flag
- durable SQLite-backed signed repositories and file-backed blob upload/serving
- legacy and current `app.bsky.video` upload flows, including durable,
  per-account multipart sessions with bounded-memory 5 MB parts when Wolfram's
  streaming-procedure API is available, restart recovery, quota reservations,
  idempotent finish/abort, and the lexicon's 300,000,000-byte file limit. Older
  Wolfram checkouts remain source-compatible through a buffered adapter.

## Status

MetalBear federates. A running instance is consumed by Bluesky's relays and by
several third-party ones, its commits verify against the key published in the
PLC directory, and its posts, profile and media appear on the Bluesky AppView.

Per-route request accounting grows on demand up to a 4096-route cap — enough
for the protocol surface and a host proxying the whole AppView surface — with
requests beyond the cap still counted under `other` so the totals stay honest.

Chat (`chat.bsky.convo.*`), labeler and Ozone (`tools.ozone.*`) clients send an
`atproto-proxy` header naming their destination service. MetalBear validates
the session, mints a destination-scoped service-auth token and forwards the
call to an allowlisted destination; `appview.proxy_destinations` adds extra
DIDs, and unknown ones are refused with a counted 403 rather than relayed. See
[`docs/atproto-proxy.md`](docs/atproto-proxy.md) for the allowlist and the
buffered-response limitation.

## Release stage

MetalBear reports where a given build sits on the [software release life
cycle](https://en.wikipedia.org/wiki/Software_release_life_cycle) —
`pre-alpha`, `alpha`, `beta`, `rc`, or `stable` — as a single source of truth
set at build time, not inferred from the `0.x` version number. It's exposed
publicly on `/operator.json` (`software.releaseStage`) and the SvelteKit
frontend's landing page, and on the admin-gated `/_debug/health`
(`build.releaseStage`), so an operator, a client deciding how much to trust
an instance, or anyone reading a bug report can see it without guessing.

The project's own current stage is set by `METALBEAR_RELEASE_STAGE` in
`CMakeLists.txt` (default `beta`). Override it per build with
`-DMETALBEAR_RELEASE_STAGE=<stage>`, or via `--build-arg
METALBEAR_RELEASE_STAGE=<stage>` / docker-compose's `build.args` for a
Docker build — useful for a self-hosted deployment that wants to declare a
different stage than the upstream project's own.

The same `/operator.json` document advertises the running binary's multipart
video capability and exact file/part limits. The landing page reads those
values rather than carrying a second, potentially stale copy.

## Install

### Container

```sh
docker run -d --name metalbear -p 2583:2583 -v metalbear-data:/data \
  -e METALBEAR_SERVICE_DID=did:web:pds.example.com \
  -e METALBEAR_USER_DOMAIN=.pds.example.com \
  ghcr.io/ewanc26/metalbear:latest
```

Mount a config file (TOML or YAML) and set `METALBEAR_CONFIG` to configure it
as a file instead; environment variables override whatever the file says.

The image serves the built frontend at `/`, with the C landing page at
`/landing`, so the run command above gives a working site with no host-side
build. The frontend is described under [Frontend](#frontend).

Three variants are published, each under three kinds of tag: the exact
version (`0.68.2`), the minor (`0.68`, which follows its latest patch), and
`latest`, which only ever points at the newest stable release:

| Tag | Base | Size | Platforms |
| --- | --- | --- | --- |
| `latest`, `0.68`, `0.68.2` | Debian bookworm-slim | ~168 MB | `amd64`, `arm64` |
| `latest-alpine`, `0.68-alpine`, `0.68.2-alpine` | Alpine 3.21 (musl) | ~40 MB | `amd64`, `arm64`, `arm/v7` |
| `latest-dev`, `0.68-dev`, `0.68.2-dev` | Debian + toolchain | ~1.2 GB | `amd64`, `arm64` |

A version tag is never moved once it is published, so pinning `0.68.2` gets
you the same image every time; each release's notes list the digests. There
is no ARMv6 image, so a Raspberry Pi 1B or Zero builds from source (see
[docs/pi1-hardware-validation.md](docs/pi1-hardware-validation.md)). The
`arm/v7` Alpine image is for 32-bit ARMv7 boards.

To upgrade, pull the new tag and recreate the container with the same volume;
the data lives in `/data`, not in the image:

```sh
docker pull ghcr.io/ewanc26/metalbear:0.68
docker stop metalbear && docker rm metalbear
docker run -d --name metalbear -p 2583:2583 -v metalbear-data:/data \
  -e METALBEAR_SERVICE_DID=did:web:pds.example.com \
  -e METALBEAR_USER_DOMAIN=.pds.example.com \
  ghcr.io/ewanc26/metalbear:0.68
```

The databases are migrated in place on startup, and an older image is not
guaranteed to read them afterwards
([#56](https://github.com/ewanc26/metalbear/issues/56)), so use the script
rather than the manual steps above. `scripts/container-update.sh` snapshots
the volume, upgrades, checks `/xrpc/_health`, and restores the snapshot and
the old image if the check fails:

```sh
scripts/container-update.sh snapshot
scripts/container-update.sh upgrade ghcr.io/ewanc26/metalbear:0.68
scripts/container-update.sh rollback   # back to the image before the last upgrade
```

A rollback replaces `/data` with the snapshot taken before the upgrade, so it
discards every write made since then. The script asks first, unless you pass
`--yes`, and it keeps the discarded data as an archive in `BACKUP_DIR` before it
restores. See [docs/updating.md](docs/updating.md#container-installs).

Set `CONTAINER`, `VOLUME` and `RUN_OPTS` (the ports and environment you pass to
`docker run`) if yours differ from the defaults. The script refuses a rollback
to an image that cannot read the snapshot's schema. Its docs are in
[docs/updating.md](docs/updating.md#container-installs).

The Alpine image is the same server built against musl. Use it to try
MetalBear out or where image size matters; prefer the Debian one where you
would rather have glibc, since musl's resolver and its smaller default thread
stacks differ in ways that are occasionally load-bearing.

The dev image carries the sources, the toolchain and the test suite, for poking
at the server without setting up a build host:

```sh
docker run --rm -it ghcr.io/ewanc26/metalbear:latest-dev
docker run --rm ghcr.io/ewanc26/metalbear:latest-dev \
  ctest --test-dir build --output-on-failure
```

Each is also buildable locally from a directory holding both checkouts:

```sh
docker build -f MetalBear/Dockerfile        -t metalbear .
docker build -f MetalBear/Dockerfile.alpine -t metalbear:alpine .
docker build -f MetalBear/Dockerfile --target dev -t metalbear:dev .
```

### Prebuilt binaries

Each [release](https://github.com/ewanc26/metalbear/releases) carries archives
for Linux (x86_64, aarch64) and macOS (arm64), containing the binary, the
lexicon corpus, and an example configuration. There is no Intel macOS build —
GitHub's last x86_64 macOS runner is being retired, and Rosetta 2 does not run
arm64 binaries on Intel — so build from source there. The archives link the
system's TLS, HTTP, SQLite and crypto libraries, so those must be installed:

```sh
apt install libsqlite3-0 libcurl4 libssl3 libsecp256k1-1 libmicrohttpd12 \
            libzstd1 zlib1g                                    # Debian/Ubuntu
brew install openssl@3 sqlite libmicrohttpd secp256k1 zstd     # macOS
```

MetalBear does not terminate TLS. Bind it to loopback and put a reverse proxy
in front, forwarding WebSocket upgrades — without those the firehose will not
serve and the host will never federate. [`docs/reverse-proxy.md`](docs/reverse-proxy.md)
has a Caddy and an nginx configuration, with the TLS settings and how to check them.

### Updating

A prebuilt install can update itself from these releases, only when you run
it: `pdsadmin/metalbear-update.sh check` reports, `apply` checks the SHA-256
and the release signature, snapshots the databases, installs,
and rolls back if the health check fails. How it works, and what has and has
not been tested, is in [docs/updating.md](docs/updating.md).

## Configuration

Settings live in a config file — TOML or YAML, chosen by extension — read
from `./config.toml`, `./config.yaml`, `./config.yml`, or the path in
`METALBEAR_CONFIG` (any filename; the dialect is still chosen by its
`.yml`/`.yaml`/other extension). Every value can also be given as an
environment variable, and **the environment overrides the file**, so a
checked-in config can describe the shape of a deployment while secrets and
per-host overrides stay outside it.

```toml
[server]
service_did = "did:web:pds.example.com"
user_domain = ".pds.example.com"
port        = 2583
# single_user = true   # one account only; off by default (see below)

[accounts]
admin_password  = "..."
invite_required = true

[admission]                        # per-domain signup policy
default         = "invite"         # open | invite | closed
open_domains    = [".open.example.com"]
closed_domains  = [".closed.example.com"]

[handles]                          # opt-in custom-domain handles
allow_custom_domains  = false      # verify DNS/well-known before any PLC write
# allowed_custom_domains = [".example.net"]

[limits]
rate_limit                = 3000   # per client, per window
rate_limit_window_seconds = 60
repo_bytes                = 0      # per-account quota; 0 = unlimited
blob_bytes                = 0      # per-account quota; 0 = unlimited
blob_temp_seconds         = 86400  # unreferenced uploads expire after this window

[firehose]
crawlers     = ["https://bsky.network"]
ping_seconds = 20                  # keepalive; must beat the proxy idle timeout
```

`admission` overrides the global `invite_required` for handles under a listed
domain. Domains are dotted suffixes, the longest match wins, and a closed
domain is refused with `400 UnsupportedDomain`. When no domain matches, the
`default` applies; if `default` is also unset, `invite_required` is used. The
bundled frontend advertises the effective mode in `/operator.json` and shapes
its `/signup` form from it; `createAccount` remains the authority.

The same settings in YAML — a deliberate subset (2-space indent, no block
sequences or multi-line scalars; see `config_file.h`), not the full spec:

```yaml
server:
  service_did: "did:web:pds.example.com"
  user_domain: ".pds.example.com"
  port: 2583
  # single_user: true   # one account only; off by default (see below)

accounts:
  admin_password: "..."
  invite_required: true

limits:
  rate_limit: 3000   # per client, per window
  rate_limit_window_seconds: 60
  repo_bytes: 0      # per-account quota; 0 = unlimited
  blob_bytes: 0      # per-account quota; 0 = unlimited

firehose:
  crawlers: ["https://bsky.network"]
  ping_seconds: 20   # keepalive; must beat the proxy idle timeout
```

`config.example.toml` and `config.example.yaml` each document every setting,
and describe the identical deployment — the two dialects share one field
table in `config_file.cpp` so they cannot silently drift apart. Unknown keys
are an error with a line number rather than a silent no-op — a configuration
file that is half-read is worse than one that refuses to load.

`limits.repo_bytes` and `limits.blob_bytes` are per-account byte quotas. Both
default to 0 (unlimited). When set, they are defaults for accounts that have no
quota recorded yet: a quota set directly on an account wins over the global
value. Repo writes that would add durable block bytes past the quota and blob
uploads that would add bytes past it are refused, while re-uploading an
identical CID costs nothing. Deleting a record does not reclaim repo bytes
until repo GC runs; a completed GC reconciles the counter. Operators can also
set `METALBEAR_REPO_BYTES` and `METALBEAR_BLOB_BYTES` in the environment.

### Single-user mode (issue #264)

`[server] single_user = true` (`single_user: true` in YAML), or
`METALBEAR_SINGLE_USER=1`, restricts a host to exactly one account. It is off
by default: with it off, this is the ordinary multi-account server described
throughout this README. It is a config-gated restriction in the same binary,
not a fork or a separate build. Federation, firehose, OAuth, blobs and the
account frontend behave identically; only the multi-account surfaces are
closed. The single `createAccount` that bootstraps the host bypasses
admission — no invite code — and every later `createAccount`, invite-code
route, `com.atproto.admin.*` call and bundled `/admin` or `/signup` page
returns 404.

The deterministic structural reductions are: one resident account context
instead of the 256-context cap, one request worker unless `server.threads` is
explicitly configured, the 22 named admin/invite/temp XRPC routes replaced by
six catch-all 404 route prefixes, and the admin/signup frontend assets skipped
when the built frontend is served. The daemon also chooses smaller DID-cache
and firehose-retention floors when those settings are left out. These target
the small-host profile in [#34](https://github.com/ewanc26/metalbear/issues/34);
they are code-level reductions, **not measured Raspberry Pi or emulator
results**, and they claim no hardware gate. The on-device gates remain in
[docs/pi1-hardware-validation.md](docs/pi1-hardware-validation.md).

`scripts/setup.sh --single-user` generates that config and prompts for the one
account's handle, email and a hidden, confirmed password. The password goes
only into a 0600 temporary file, is inserted into the request with `jq
--rawfile`, and is posted once to `createAccount` over loopback; it is never
printed or passed in argv or the environment. No invite code or admin CLI is
used. A rerun verifies the handle through public reads and reports "already
provisioned" instead of attempting a second account. See
[docs/multi-account.md](docs/multi-account.md) for the design this restricts.

### Handle resolution

A handle is verified either over HTTPS at
`https://<handle>/.well-known/atproto-did`, or by a DNS TXT record at
`_atproto.<handle>` holding `did=<did>`.

Handle labels are limited to 3–18 characters under the configured user domain
and may not use the reference PDS's reserved names. With `[handles]
allow_custom_domains = true` a handle outside that domain is accepted when it
already resolves to the account's DID; the domain owner publishes that record
and MetalBear verifies it before any PLC write. See
[docs/handles.md](docs/handles.md).

A wildcard certificate covers **one** label. A host minting
`alice.pds.example.com` under `*.example.com` therefore has no certificate for
the handle, and the HTTPS route cannot work for it at all — which leaves DNS as
the only mechanism, and one record per account to write by hand.

Give MetalBear a DNS credential and it writes them itself: on account creation,
moved on a handle change, removed on deletion.

```toml
[dns]
provider  = "cloudflare"
api_token = "..."   # Zone.DNS:Edit on the zone below
zone_id   = "..."
ttl       = 300
```

Four providers are supported. `zone_id` is whatever each uses to name the
zone, and `api_token` a credential that may edit its records:

| `provider` | `zone_id` | `api_token` | Minimum TTL |
| --- | --- | --- | --- |
| `cloudflare` | the zone id from the dashboard | API token with `Zone.DNS:Edit` | 60 |
| `digitalocean` | the domain, e.g. `example.com` | personal access token, write scope | 30 |
| `desec` | the domain, e.g. `example.com` | account token | 3600 |
| `rfc2136` | the zone, e.g. `example.com` | TSIG key as `<name>:<base64 secret>` | 1 |

`rfc2136` is the one that is not a vendor. It speaks the dynamic-update
protocol (RFC 2136, signed per RFC 8945) that the nameservers themselves
implement, so it covers BIND, Knot, PowerDNS, NSD and anything else
standards-compliant — including a nameserver you run. It needs one extra
setting, the server to send updates to:

```toml
[dns]
provider  = "rfc2136"
server    = "ns1.example.com"   # or "ns1.example.com:5353"
zone_id   = "example.com"
api_token = "metalbear-key:c2VjcmV0..."
```

The credential is the same key name and base64 secret that `nsupdate -y`,
certbot's rfc2136 plugin and a BIND `key` stanza all take. Updates go over TCP
and are TSIG-signed; the corresponding grant in BIND looks like

```
update-policy { grant metalbear-key name _atproto.*.example.com. TXT; };
```

A `ttl` below the provider's floor is raised to it rather than refused: failing
every write over a number the provider dislikes would take handle resolution
down for the whole host.

Omit the section and handle resolution stays entirely the operator's business.
A provider named without credentials is refused at startup rather than accepted:
a host that mints accounts and silently writes no records is only discovered
when every handle shows as `handle.invalid`, long after the accounts exist. So
is a provider name that is not one of the four, for the same reason.

## Run

No account is configured. A host exists before its first user, and accounts
arrive through `com.atproto.server.createAccount`.

```sh
export METALBEAR_SERVICE_DID='did:web:pds.example.com'
export METALBEAR_USER_DOMAIN='.example.com'
export METALBEAR_ADMIN_PASSWORD='replace-with-a-strong-password'
./build/metalbear
```

`metalbear --version` prints the version and `metalbear --help` summarises how
the server is configured; both work without any environment set. There are no
other flags — configuration is the file and the environment.

Optional variables are `METALBEAR_LISTEN` (default `127.0.0.1`),
`METALBEAR_PORT` (default `2583`), `METALBEAR_DATA` (default `data`), and
`METALBEAR_PUBLIC_URL`. The public URL is derived from a `did:web` service DID
when omitted and is published as the DID document's PDS service endpoint.

`METALBEAR_PLC_ROTATION_KEY` is a hex-encoded secp256k1 private key that signs
the genesis PLC operation for every DID this host mints. It is generated and
persisted on first start when unset; supply it to keep the same identity
authority across rebuilds. A configured key that cannot be parsed is fatal
rather than silently replaced, because every DID minted with a substitute key
would be unrecoverable.

`METALBEAR_MAX_RESIDENT_ACCOUNTS` bounds how many idle (fully released) account
contexts the server keeps open at once; the least-recently-used idle accounts
are closed past this limit and reopened on demand, so memory no longer grows
with the total number of accounts ever touched. The default (256) is safe for a
general host; on a 256 MB Raspberry Pi 1B, where each context carries a SQLite
repo and blob store, lower it to something like 16–32 and watch the
`metalbear_account_cache_resident` gauge on `GET /metrics`.

`METALBEAR_INVITE_REQUIRED` defaults to true. Mint a code with admin HTTP Basic
auth, then create the first account with it:

```sh
curl -sS -u "admin:$METALBEAR_ADMIN_PASSWORD" -X POST \
  -H 'Content-Type: application/json' --data '{"useCount":1}' \
  http://127.0.0.1:2583/xrpc/com.atproto.server.createInviteCode

curl -sS -X POST -H 'Content-Type: application/json' \
  --data '{"handle":"alice.example.com","email":"alice@example.com",
           "password":"...","inviteCode":"..."}' \
  http://127.0.0.1:2583/xrpc/com.atproto.server.createAccount
```

Set `METALBEAR_CRAWLERS='https://bsky.network'` to announce new data to a relay;
the PDS sends `requestCrawl` on write, throttled to once every 20 minutes.

### Email Configuration (Optional)

```sh
export METALBEAR_SMTP_HOST='smtp.example.com'
export METALBEAR_SMTP_PORT=587
export METALBEAR_SMTP_USERNAME='user@example.com'
export METALBEAR_SMTP_PASSWORD='your-smtp-password'
export METALBEAR_FROM_ADDRESS='pds@example.com'
export METALBEAR_FROM_NAME='My PDS'
export METALBEAR_ACCOUNT_EMAIL='alice@example.com'
```

MetalBear generates its session-signing secret on first start and stores it in
`auth.sqlite3` with the refresh-token registry. Tokens therefore survive daemon
restarts and are returned only by the session endpoints. Firehose frames and
their monotonic sequence numbers are stored separately in `sequencer.sqlite3`.
Account availability is persisted in `account.sqlite3`.
Open and terminal multipart video sessions are persisted in
`video_uploads.sqlite3`; raw parts remain private to the account under
`video_uploads/` until completion or cleanup.
Account passwords are stored only as random-salted scrypt verifiers, as are app
passwords.

Login through XRPC and use the returned access token for writes:

```sh
curl -sS http://127.0.0.1:2583/xrpc/com.atproto.server.describeServer
curl -sS -X POST -H 'Content-Type: application/json' \
  --data '{"identifier":"alice.example.com","password":"..."}' \
  http://127.0.0.1:2583/xrpc/com.atproto.server.createSession
```

## Admin Endpoints

Admin-gated `com.atproto.admin.*` procedures require HTTP Basic auth with the
configured admin password. None of them exist on a host with
[single-user mode](#single-user-mode-issue-264) enabled: the whole family,
invite codes and the frontend admin page return 404 there. `scripts/setup.sh`
writes the password to a 0600 `metalbear.env` for the admin CLI instead of
printing it, but that CLI has no admin endpoints to call in single-user mode.

- `com.atproto.admin.getAccountInfo` — resolve DID to handle/email/active state
- `com.atproto.admin.searchAccounts` — search accounts by `term` (DID, handle or
  email) or by the lexicon's `email` parameter, with `limit`/`cursor` paging
- `com.atproto.admin.sendEmail` — send templated email to an account
- `com.atproto.admin.getInviteCodes` — list invite codes with account/use metadata
- `com.atproto.admin.disableInviteCodes` — disable invite codes by exact code or
  by account
- `com.atproto.admin.deleteAccount` — permanently remove an account, its data
  directory, and its registry entry
- `com.atproto.admin.updateSubjectStatus` — apply takedown, deactivation, or
  reactivation status to a repo, record, or blob subject
- `com.atproto.admin.getSubjectStatus` — read the takedown and deactivation
  status of a repo, record, or blob subject
- `com.atproto.admin.updateAccountPassword` — reset an account password (admin)
- `com.atproto.admin.enableAccountInvites` / `disableAccountInvites` — toggle
  whether an account may create invite codes
- `com.atproto.temp.exportAccountBundle` — write a one-shot migration tar with
  the repo CAR, blobs, and account metadata; see
  [docs/account-migration.md](docs/account-migration.md)

## Moderation

`com.atproto.admin.updateSubjectStatus` takes down an **account**, a single
**record**, or a single **blob**, and lifts the takedown again. A blob is named
by the DID that holds it as well as by its CID: a CID names content, so two
accounts uploading identical bytes share one, and a takedown keyed on the CID
alone would remove the wrong copy.

```sh
curl -sS -u "admin:$METALBEAR_ADMIN_PASSWORD" -X POST \
  -H 'Content-Type: application/json' \
  --data '{"subject":{"$type":"com.atproto.admin.defs#repoRef",
                      "did":"did:plc:..."},
           "takedown":{"applied":true,"ref":"report-123"}}' \
  http://127.0.0.1:2583/xrpc/com.atproto.admin.updateSubjectStatus
```

Taking an account down revokes every session it holds, refuses new logins with
`AccountTakedown`, stops its handle resolving, and announces `takendown` on the
firehose. Its repository answers `RepoTakendown` — deliberately distinct from
`RepoDeactivated`, since one is this host refusing to serve and the other the
account holder's own choice, and a relay decides whether to come back on that
difference. A taken-down record or blob reads as absent, and the blob cannot be
re-uploaded to undo the takedown. Nothing is erased: a record stays in the
repository, because removing it would rewrite history and break the commit
chain, and it is withheld at the point it would be served. The `/admin` page
offers the same record and blob subjects alongside account takedowns.

A takedown outranks a deactivation, so an account that is both reports
`takendown`. Applying a takedown and a reactivation in one call is refused
rather than resolved arbitrarily.

## OAuth Authorization Server

Full OAuth 2.0 authorization server endpoints for AT Protocol OAuth flows:

- `GET /.well-known/oauth-authorization-server` - RFC 8414 server metadata
  with AT Protocol-specific extensions (DPoP, PKCE S256, PAR required)
- `GET /.well-known/oauth-protected-resource` - RFC 9728 resource metadata
- `GET /oauth/jwks` - ES256 public JSON Web Key Set
- `POST /oauth/par` - Pushed Authorization Request (RFC 9126)
- `GET /oauth/authorize` - Authorization endpoint with auto-approval
- `POST /oauth/token` - Token endpoint (authorization code + refresh grants)
- `POST /oauth/revoke` - Token revocation (RFC 7009)

### OAuth Auth Scopes

Permissions for OAuth-issued tokens follow the AT Protocol OAuth scope
specification and the reference PDS:

- `atproto` identifies the account. It grants no write access by itself.
- `repo:<collection>?action=<action>` writes records. Actions are `create`,
  `update` and `delete` (default: all); `repo:*` matches any collection, and
  `repo?collection=a&collection=b` names several. `putRecord` needs both
  `create` and `update`.
- `blob:<mime>` uploads files of that type, such as `blob:image/*`.
- `rpc:<method>?aud=<service>` calls a method on a service.
- `identity:handle` and `identity:*` manage the handle and the DID.
- `account:email` shows the email address, `account:email?action=manage`
  confirms it, and `account:repo?action=manage` imports a repository.
- `transition:generic` writes records, uploads files and calls any method
  outside `chat.bsky.*`; `transition:chat.bsky` calls chat; `transition:email`
  shows the email address. Methods MetalBear only forwards aren't covered yet
  (see the gaps in `docs/oauth-scopes.md`).
- `space:` permissions are described in `docs/spaces.md`.

Permission sets (`include:`) aren't resolved, so they grant nothing. The
transitional scopes are being phased out upstream: see
`docs/oauth-scopes.md` for what that means here.

A pushed authorisation request must name a `redirect_uri` listed in the
client's metadata document, which is fetched from its `client_id` and must be
served directly with status 200. `http://localhost` development clients follow
the specification's loopback rules instead.

Chat (`chat.bsky.*`) methods need a privileged app password.

## Account Management

- `com.atproto.server.requestAccountDelete` - Request account deletion with
  email confirmation (when SMTP configured)
- `com.atproto.server.deleteAccount` - Delete account: revokes all sessions,
  removes credentials, deactivates account, emits firehose deletion event
- Account registry for multi-account hosting (database-backed)

## Email Integration

SMTP-based email delivery for account operations:

- Account deletion confirmation emails
- Password reset emails (when configured)
- Email verification emails (when configured)
- Configurable SMTP host, port, authentication, and STARTTLS

## Backups

Repository backup and restore tooling:

- Create compressed backups of all SQLite databases and blob storage
- Verify backup integrity with CRC32 checksums
- Restore from backup to a new data directory
- Automatic directory creation during restore

## Firehose Retention

Automatic pruning of old firehose events:

- Configurable maximum event age (default: 30 days)
- Minimum event count guarantee (default: 1000 events)
- Retention applied on server startup

## Key Rotation

- Persistent signing key store with P-256 key generation
- `metalbear_key_rotation_rotate()` for safe key rotation
- Keys survive daemon restarts

## Admin CLI

The `pdsadmin/metalbear-admin.sh` script mirrors the reference PDS admin tooling:

```sh
./pdsadmin/metalbear-admin.sh account list
./pdsadmin/metalbear-admin.sh account create alice@example.com alice.example.com
./pdsadmin/metalbear-admin.sh account delete did:plc:...
./pdsadmin/metalbear-admin.sh account takedown did:plc:...
./pdsadmin/metalbear-admin.sh account untakedown did:plc:...
./pdsadmin/metalbear-admin.sh account reset-password did:plc:...
./pdsadmin/metalbear-admin.sh create-invite-code [useCount]
./pdsadmin/metalbear-admin.sh request-crawl [RELAY HOST,...]
./pdsadmin/metalbear-admin.sh export-account <DID> <FILE.tar>
```

For repairs that must touch a stopped instance's data directory,
`metalbear-admin` also dispatches `rotate-keys`, `rebuild-repo`,
`sequencer-recover` and `publish-identity`; see
[docs/operator-commands.md](docs/operator-commands.md).

## Operational

- Per-IP token-bucket rate limiting (100 requests/60 seconds default)
- Configurable listen address and port
- Optional notifications for account operations through a channel interface (email and a JSON webhook); see [docs/notifications.md](docs/notifications.md)
- Optional operator branding for the web UI and transactional email, published to the static frontend at runtime through `/operator.json`; see [docs/branding.md](docs/branding.md)
- A labeler for its own account takedowns, served from `com.atproto.label.queryLabels`; see [docs/labeler.md](docs/labeler.md) for what it does not do
- Automatic firehose event retention
- Dynamic landing page listing hosted accounts and version: at `/`, or at `/landing` when the built frontend is served at `/` (see [Frontend](#frontend))

### Metrics

`GET /metrics` serves the Prometheus text format, behind the same HTTP Basic
admin credential as the `com.atproto.admin` endpoints — an open endpoint would
publish a private host's account count and write rate to anyone who asked.

```yaml
scrape_configs:
  - job_name: metalbear
    basic_auth: { username: admin, password: "..." }
    static_configs:
      - targets: ["127.0.0.1:2583"]
```

Counters cover requests and refusals, accounts created and deleted, sessions
and login failures, commits sequenced, blobs stored, takedowns applied,
firehose subscribes and disconnects, and DNS and `requestCrawl` failures.
Gauges report account counts by status, uptime, and the current firehose
sequence number.

`metalbear_firehose_seq` is the one worth alerting on. A PDS whose sequence has
stopped advancing while accounts are still writing is indistinguishable, from
outside, from a PDS that is down.

An optional Prometheus + Grafana stack lives in `deploy/monitoring/`; see
[docs/monitoring.md](docs/monitoring.md) for setup.

An operator can also opt into a small public panel on the landing page with
`[server] public_status = true` or `METALBEAR_PUBLIC_STATUS=1`. That adds an
aggregate-only `publicStatus` object to `/operator.json`: uptime, worker count,
resident memory, descriptors, load, disk and storage totals, firehose age and
request totals. It is absent by default rather than zeroed, contains no account
identifiers, and does not replace the fuller admin-gated `/metrics` view. See
[docs/monitoring.md](docs/monitoring.md) for the exact fields.

### Logging

`METALBEAR_LOG_LEVEL` is `debug`, `info` (default), `warn` or `error`, and
`METALBEAR_LOG_FILE` a path to append to instead of stderr.

`METALBEAR_LOG_FORMAT=json` emits one JSON object per line — `time`, `level`,
`service`, `message` — for a collector to parse. Anything else keeps the
human-readable form, which is what a person watching a terminal wants. The
daemon's own startup and shutdown messages go through the same path, so a JSON
stream stays parseable even when the server refuses to start.

## Performance

Measured on the development host (Apple M-series, 10 cores, Docker), one
account, reads over loopback at 8 concurrent connections:

| | |
|---|---|
| sustained reads | ~1,000 req/s over 30s (`listRecords`, limit 50) |
| write throughput | ~200 signed commits/s at 4 concurrent |
| write latency | p50 19 ms, p99 27 ms |
| CPU under sustained read load | ~1 core of 10 (94% peak of one core) |
| RSS under load | 29.5 MiB peak, 21 MiB mean |
| RSS idle | 12.7 MiB |
| binary | 79 KB |
| container image | 176 MB |
| disk, 1 account with ~30 records and media | ~1 MB |

Writes are bounded by secp256k1 commit signing and the SQLite transaction, not
by request handling, which is why they sit two orders of magnitude below reads.

The default per-client budget is 3000 requests per 5 minutes (10/sec),
matching the reference PDS's "global-ip" bucket; `sync.getRepo` carries its
own separate budget and does not draw from it. Raise `limits.rate_limit` on a
host serving unusually high real traffic. Each response carries the
`RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` and `RateLimit-Policy`
headers for its budget, so a client can pace itself before it is refused.

Behind a reverse proxy every client arrives from the proxy's address, so they
all share one budget. `limits.trusted_client_ip_header` (or
`METALBEAR_TRUSTED_CLIENT_IP_HEADER`) names a header the proxy sets to the real
address, and rate limits then count each client separately. It is off by
default, and only safe when the proxy overwrites that header on every request and
clients cannot reach MetalBear except through the proxy. The `-p 2583:2583` in
the container examples publishes on every interface, so change it before turning
this on.
See [`docs/reverse-proxy.md`](docs/reverse-proxy.md).

## Security boundary

Session JWTs match the upstream legacy PDS claim structure and are signed with
a per-installation HS256 secret. MetalBear does not terminate TLS: bind it to
loopback and put a reverse proxy in front. [`docs/reverse-proxy.md`](docs/reverse-proxy.md)
has a tested configuration with a TLS 1.2 minimum.

## Frontend

`frontend/` holds the browser-facing landing and account UI: SvelteKit,
prerendered to static files alongside the C23 server and its isolated C++
modules. It reads the server's own XRPC and operator endpoints in the browser,
so it reports live state rather than build-time state.

The server serves a built frontend when `METALBEAR_FRONTEND_DIR` points at one:
each file is served at its path, `index.html` at `/`, and an `.html` page also
at its path without the extension. The container images build the frontend and
set that variable to `/usr/local/share/metalbear/frontend`, so the frontend is
at `/` and the C landing page is at `/landing`. Without the variable, the C
landing page stays at `/` and no frontend is served. A directory that does not
exist stops startup.

### Admin UI

`/admin` is the browser counterpart to `pdsadmin/metalbear-admin.sh`. It signs
in with the same Basic admin password, held in `sessionStorage` for the tab,
and adds invite creation, password reset, account bundle export and crawl
requests to the existing account lookup, takedown, deactivation and invite
controls. Record and blob takedowns use the same subject shapes as the XRPC
route: a record is named by its `at://` URI and a blob by both its CID and the
DID holding it. Leaving relay hosts blank asks this PDS to use its configured
crawlers; naming hosts mirrors the CLI's direct requests and depends on each
relay allowing browser requests. The lookup panel links into `/repo` so a
moderator can inspect records before acting.

### Signup

`/signup` is a prerendered page that reads the public registration policy from
`/operator.json` and the user domains from `describeServer` in the browser. It
offers `open`, `invite` and `closed` modes from `[admission]`: closed servers
show no form, invite-only servers ask for a code, and open servers do not. The
handle field calls `checkHandleAvailability` for local rules and suggestions,
then `resolveHandle` to catch a handle claimed elsewhere; `HandleNotFound`
means available. The server remains authoritative at `createAccount`.

A successful signup signs the browser in and links to `/account`. Verification
mail is only requested when `/operator.json` reports
`capabilities.emailVerificationAvailable`; otherwise the account page offers to
confirm the address later. The landing and admin pages link to `/signup` while
registration is available.

### Repo browser

`/repo` is a read-only browser for public repositories on this instance. It is
a prerendered page driven by query parameters (`/repo?did=…`), so it works when
the frontend is served as static files. Search by handle or DID, then open a
collection to page through its records, click a record for its raw JSON, CID
and URI, or switch to the blob tab for CID, size, type and download links.
Handle resolution uses the public `resolveHandle` endpoint; taken-down and
deactivated accounts are reported by `getRepoStatus` without exposing their
withheld records. Collection counts are a lower bound sampled from the first
100 records because `describeRepo` does not publish totals. The admin lookup
page and the landing page's hosted-repository list link straight into it.

## Build and test

C is the default language. C++ is used where C is not enough: RAII for
resources such as sqlite3 handles, performance-critical code, and third-party
library integrations. The public boundary stays a C ABI via `extern "C"`, so
building MetalBear needs both a C and a C++ compiler, and the shipped Linux
binary carries its C++ runtime support statically. The server mints `did:plc`
identities and serves the firehose.

Wolfram's server dependencies are required (`libmicrohttpd`, SQLite,
libsecp256k1, OpenSSL, and libcurl).

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Wolfram is fetched pinned to the released `v0.59.0` tag via CMake's
FetchContent on the first configure, so no sibling checkout is needed.

To check a running instance against the core protocol flows, use
`tools/conformance.sh` (or `ctest -R metalbear_conformance` for the local
harness); see [docs/conformance.md](docs/conformance.md).

Two of its behaviours are worth knowing before writing code against it,
because both differ from the `v0.22.0` pin this tree was last green against:

- A rejected credential comes back as `WF_ERR_AUTH`, not `WF_ERR_HTTP` — a
  401, or an `ExpiredToken`/`InvalidToken` error name, when no refresh fixed
  it. Callers that only care that the call was refused have to accept either;
  `response.status` is still what says which refusal it was.
- Clients follow HTTP redirects by default, bounded to five hops. Anything
  that needs the redirect rather than its destination has to say so: the
  OAuth browser flow, where `/oauth/authorize` answers with a 302 and a
  `Location`, calls `wf_xrpc_client_set_max_redirects(client, 0)` first.

Or provision a host end to end — dependencies, build, secrets, a config file,
and a running daemon:

```sh
scripts/setup.sh --hostname pds.example.com
```

Writes `config.yaml` by default; pass `--format toml` for `config.toml`
instead, or `--config <path>` for a specific filename (e.g. `--config
bear.yml`) — the dialect is still chosen by its extension.

Re-running is safe: existing secrets are carried over, so a rebuild never
changes the identity authority that signed DIDs already minted. The admin
password is written to `metalbear.env` with mode 0600 for the admin CLI rather
than printed; the file keeps any other settings already in it.

For a one-account host, add `--single-user`:

```sh
scripts/setup.sh --hostname pds.example.com --single-user
```

That writes `threads: 1` (`threads = 1` in TOML) and `single_user: true`
(`single_user = true`) under `server`, then prompts for the one account's
handle, email and a hidden, confirmed password. It provisions that account
through `createAccount` on `http://127.0.0.1:<port>` with no invite code or
admin CLI; a rerun verifies the handle through public reads and stops if it
does not match. `--open` and `--no-start` are rejected with this flag because
neither fits a host where the only account is provisioned during setup. See
[Single-user mode](#single-user-mode-issue-264) for what the flag closes.

Pass `--local` instead of `--hostname` for a local dev instance on
`http://localhost:2583` — no TLS, DNS, or federation, and accounts mint
`did:key` instead of `did:plc` so nothing reaches the live PLC directory.
See [CONTRIBUTING.md](CONTRIBUTING.md#running-a-local-instance).

## Star History

<a href="https://www.star-history.com/?repos=ewanc26%2Fmetalbear&type=date&legend=bottom-right">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=ewanc26/metalbear&type=date&theme=dark&legend=bottom-right" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=ewanc26/metalbear&type=date&legend=bottom-right" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=ewanc26/metalbear&type=date&legend=bottom-right" />
 </picture>
</a>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the build, test, and commit
conventions, and [SECURITY.md](SECURITY.md) for how to report a vulnerability
privately. Bug reports and feature requests go through the
[issue templates](https://github.com/ewanc26/metalbear/issues/new/choose).

[`docs/multi-account.md`](docs/multi-account.md) is the design record for the
per-account data layout and the request-scoped resolvers — history rather than
current documentation, but it explains why accounts are arranged as they are.

## Sponsor

MetalBear is developed in spare time and given away under the AGPL. If it saved
you the trouble of running a PDS the hard way, or you would like the missing
pieces under **Status** to arrive sooner, you can fund the work:

**→ [github.com/sponsors/ewanc26](https://github.com/sponsors/ewanc26)**
**→ [ko-fi.com/ewancroft](https://ko-fi.com/ewancroft)**
**→ [liberapay.com/ewanc26/](https://liberapay.com/ewanc26/)**

Sponsorship supports MetalBear and its sibling SDK
[Wolfram](https://github.com/ewanc26/wolfram) together — the two are developed
in lockstep, and most of the protocol work lands in Wolfram first.

## Licence
[GNU AGPL-3.0](LICENSE). Running a modified MetalBear as a public PDS obliges
you to offer its users the corresponding source.

Copyright (C) 2026 Ewan Croft (ewanc26).
