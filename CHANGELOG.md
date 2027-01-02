# Changelog

Every pull request that changes something a user or operator would notice adds
a line under `[Unreleased]`, and `tools/release.sh prepare` turns that section
into the next version's. Releases made before it existed are described only by their
[GitHub release notes](https://github.com/ewanc26/metalbear/releases).

## [Unreleased]

### Changed

- OAuth scopes now follow the reference PDS. An app asking only for `atproto` can sign in but not write, `transition:generic`, `transition:email` and `transition:chat.bsky` grant what the reference grants, and permission sets (`include:`) aren't supported. Existing sessions are read the same way, so an app may need to ask for more. See `docs/oauth-scopes.md`. ([#386](https://github.com/ewanc26/metalbear/issues/386))

### Fixed

- Blobs copied to this server after the records that name them (as when migrating an account) are no longer deleted by the blob sweep, and neither are blobs uploaded before an `importRepo` that brings in their records. Blobs already deleted have to be uploaded again: `listMissingBlobs` lists them. Upgrade first; see [operator commands](docs/operator-commands.md#rebuild-repo-did) for a repository that also has a short index. ([#416](https://github.com/ewanc26/metalbear/pull/416))
- Importing a repository no longer leaves some of its records out of `listRecords`: rebuilding the record index skipped any record whose tree entry had a subtree after it. To repair a repository imported before this, run `metalbear-admin rebuild-repo <DID>` (see [operator commands](docs/operator-commands.md#rebuild-repo-did)). ([#414](https://github.com/ewanc26/metalbear/pull/414))

- `getProfile` reads `actor`, as the lexicon says, so without an AppView it now answers for local accounts by DID or handle. With one, it always asks the AppView. The non-standard `did` parameter is gone. ([#404](https://github.com/ewanc26/metalbear/issues/404))
- Push registration for a notification service other than the AppView now goes to that service, with a token it will accept. It has to be an allowed destination. ([#405](https://github.com/ewanc26/metalbear/issues/405))
- Signed-in reads are now sent to the AppView as you, so threads, profiles and custom feeds can show your own view of them. If your AppView can't resolve your accounts' DIDs, those reads will now fail there. ([#398](https://github.com/ewanc26/metalbear/issues/398))
- New posts are no longer slipped into other people's author feeds or your likes while the AppView catches up, and always carry an author. ([#398](https://github.com/ewanc26/metalbear/issues/398))
- OAuth apps can now use `getServiceAuth`, and see the account's email only with permission to. `blob:` and `rpc:` permissions are checked against the file type and the `atproto-proxy` destination. ([#386](https://github.com/ewanc26/metalbear/issues/386))

- `metalbear-maintenance.sh` now works on macOS, which has no `flock` command, and no longer says another command holds the lock when the lock tool is missing. ([#394](https://github.com/ewanc26/metalbear/issues/394))
- `metalbear-admin account delete`, `takedown`, `untakedown` and `reset-password` accept a DID again. They always reported it as missing. ([#392](https://github.com/ewanc26/metalbear/issues/392))
- `metalbear-admin account list` shows every account, not just the first 100 with a repository, and works on macOS. ([#392](https://github.com/ewanc26/metalbear/issues/392))
- `metalbear-admin` strips control characters from account details and refusals before printing them, keeps each value in its own column, and refuses to delete, take down or reset a DID it does not host. On Linux, redirecting its errors to a file no longer keeps only the last line. ([#392](https://github.com/ewanc26/metalbear/issues/392))
- Saving preferences with an app password no longer erases the birth date it can't see. ([#402](https://github.com/ewanc26/metalbear/issues/402))
- `com.atproto.admin.searchAccounts` honours `limit`. ([#403](https://github.com/ewanc26/metalbear/issues/403))

### Security

- The admin mobile app's `minimatch` dependency is updated to 11.0.25, which fixes a moderate advisory ([Dependabot alert #110](https://github.com/ewanc26/metalbear/security/dependabot/110)).

## [0.69.0] - 2026-12-26

### Changed

- The sign-in and account pages now use British spelling, so it's "Authorise" and "cancelled". ([#384](https://github.com/ewanc26/metalbear/pull/384))
- Pushed authorisation requests are now checked against the `client_id` and `redirect_uris` in the client's metadata document, and chat methods need a privileged app password, as on the reference PDS. ([#391](https://github.com/ewanc26/metalbear/pull/391))
- Wolfram is pinned to v0.59.0, which makes `wf_xrpc_client_set_proxy` refuse a bare DID. The one test that relied on that is kept by sending the header by hand. ([#367](https://github.com/ewanc26/metalbear/pull/367))
- The sign-in, sign-out and passkey routes that use a device session cookie now expect requests to come from the server's public origin. Requests without the browser's origin headers are unchanged. ([#344](https://github.com/ewanc26/metalbear/issues/344), [#362](https://github.com/ewanc26/metalbear/pull/362), [#363](https://github.com/ewanc26/metalbear/pull/363))
- Updated dependencies in the admin app and web frontend. ([#381](https://github.com/ewanc26/metalbear/pull/381), [#383](https://github.com/ewanc26/metalbear/pull/383))

### Added

- Every response that passes a rate limit now says what is left: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` and `RateLimit-Policy` come on admitted responses as well as on a 429, so a client can slow down before it is refused. Needs the Wolfram release that adds them. ([#256](https://github.com/ewanc26/metalbear/issues/256))

- MetalBear can now count each client separately behind a reverse proxy. Set `limits.trusted_client_ip_header` (or `METALBEAR_TRUSTED_CLIENT_IP_HEADER`) to the header your proxy overwrites with the real address, and rate limits use it instead of the proxy's address. It is off by default. See `docs/reverse-proxy.md`. ([#330](https://github.com/ewanc26/metalbear/issues/330))

### Fixed

- Firehose `#commit` events now carry what Sync 1.1 operation inversion needs: `applyWrites` sends `prev` on updates and deletes and one op per record, and every commit includes the tree nodes and records its ops touch. ([#388](https://github.com/ewanc26/metalbear/issues/388))

- A relay answering `requestCrawl` with HTTP 429 is now logged as rate limiting, with any retry time it gave, rather than as a plain failure, and a refused forwarded `requestCrawl` is now logged too. ([#388](https://github.com/ewanc26/metalbear/issues/388))

- The web sign-in page now follows only same-origin `redirect` paths, and the consent page's external client link sets `noopener`. ([#342](https://github.com/ewanc26/metalbear/pull/342))

## [0.68.2] - 2026-12-04

### Fixed

- I re-released 0.68.1 as 0.68.2. The 0.68.1 release pipeline hung while building the Debian and dev images, so 0.68.1 has no release page. 0.68.2 carries the same code: the device sign-in password limit from #339, and the login redirect and consent link fixes from #342. ([#345](https://github.com/ewanc26/metalbear/pull/345))

## [0.68.1] - 2026-12-04

### Security

- I closed a gap in device sign-in: `/oauth/signin` checked passwords with no rate limit, so a password could be guessed at full speed. Each password attempt there now draws on the same budget as `createSession`, and once it is spent the route answers 429 without checking the password. See `docs/totp.md`. ([#339](https://github.com/ewanc26/metalbear/pull/339))

## [0.68.0] - 2026-12-04

### Added

- The account pages now cover everything the server can do for you, without the API: two-factor login (turn it on, back up codes, turn it off, trusted browsers), handle and DID with verification and your own domain, your repository, media and app preferences as downloads, importing a repository, and personal spaces. The sign-in form asks for a two-factor code when the account needs one. See `docs/totp.md` and `docs/spaces.md`. ([#327](https://github.com/ewanc26/metalbear/pull/327))

### Fixed

- A two-factor sign-in through `createSession` used up the sign-in rate budget twice per attempt, so an account could be locked out after half as many attempts as it should be. Each attempt now costs one point. ([#333](https://github.com/ewanc26/metalbear/pull/333))
- The sign-in page now sends your two-factor code to the OAuth device sign-in as well, so two-factor accounts can finish an OAuth approval from the browser. ([#327](https://github.com/ewanc26/metalbear/pull/327))

### Changed

- A rate-limited request now says how many requests the limit allows and when the next one is allowed, and when the full allowance is back, instead of only a wait time that could be read as the full lockout. The status code and error name are unchanged. ([#334](https://github.com/ewanc26/metalbear/pull/334))
- The account pages share one layout and one set of styles, so they look the same and load less code. Handle changes moved from Security to Handle & identity. ([#327](https://github.com/ewanc26/metalbear/pull/327))

### Security

- I closed a gap in device sign-in: an account with two-factor login on could get a device session from its password alone, through `/oauth/signin`. That route now checks the second factor as `createSession` does. Accounts without two-factor login are unaffected. ([#331](https://github.com/ewanc26/metalbear/pull/331))
- I stopped using a clock value as the DNS query ID for RFC 2136 handle updates and lookups. The ID now comes from the same random source as everything else, and if that fails the query is refused rather than sent with a guessable ID. ([#317](https://github.com/ewanc26/metalbear/issues/317))

## [0.67.0] - 2026-12-01

### Added

- OAuth apps can now use Spaces, through `space:` permissions, and the consent screen says what each one reaches. `atproto`, `transition:*` and `repo:` grants still give no access to private data. See `docs/spaces.md`. ([#315](https://github.com/ewanc26/metalbear/pull/315))

## [0.66.0] - 2026-12-01

### Added

- I added the first part of AT Protocol Spaces, as an experiment: personal spaces and your own private records in them, in a per-account `spaces.sqlite3`. Only a main-password session can reach them; OAuth and app passwords are refused, and there is no sharing, sync or blobs yet. Leave it out with `-DMETALBEAR_MODULE_SPACES=OFF` (the minimal profile does). See `docs/spaces.md`. ([#313](https://github.com/ewanc26/metalbear/pull/313))

## [0.65.1] - 2026-12-01

### Security

- I stopped forwarding Spaces methods to the AppView. MetalBear passes on methods it does not implement, so a Spaces client writing a private record would have sent it, with a service token for the account, to the AppView. `com.atproto.space.*`, `memberspace.*`, `managedspace.*` and `personalspace.*` now answer 501. ([#311](https://github.com/ewanc26/metalbear/pull/311))

## [0.65.0] - 2026-12-01

### Changed

- I moved to Wolfram v0.51.0. It brings the AT Protocol Spaces beta lexicons, and record validation now accepts `at:space/` URIs wherever a lexicon asks for an `at-uri`, as upstream does. MetalBear does not serve Spaces yet. ([#309](https://github.com/ewanc26/metalbear/pull/309))

## [0.64.1] - 2026-11-25

### Changed

- I refreshed the pinned CI actions (`astral-sh/setup-uv` 10.3.3, `docker/build-push-action` 7 and `actions/upload-artifact` 7), the frontend `typescript-eslint` 8.73.0, and the admin-mobile Expo 58.0.25, `expo-status-bar` 58.0.5 and TypeScript 7.0.2 toolchain, with a matching fix to the mobile invite-list footer type. The browser frontend stays on TypeScript 6.0.3 because `typescript-eslint` does not support 7.x yet. ([#303](https://github.com/ewanc26/metalbear/pull/303))

## [0.64.0] - 2026-11-25

### Added

- I added optional single-user mode (`server.single_user` / `METALBEAR_SINGLE_USER`, off by default) in the same binary: `scripts/setup.sh --single-user` provisions the one bootstrap account without invite codes, admin and signup surfaces return 404, and deterministic small-host defaults apply. ([#264](https://github.com/ewanc26/metalbear/issues/264))

## [0.63.0] - 2026-11-24

### Added

- The built-in admin page now covers the operator actions that were previously only in `pdsadmin`: create invite codes with a use count, reset an account password, download an account migration tar, request a crawl from configured or named relays, and take down or lift takedowns on records and blobs as well as accounts. Account takedowns, deactivation and invite controls keep their existing behaviour, and admin credentials stay in tab-scoped session storage. ([#259](https://github.com/ewanc26/metalbear/issues/259))

## [0.62.0] - 2026-11-23

### Added

- Trusted devices for two-factor login: a successful code login returns a `trustedDeviceToken` once, and a later full-password login can present it to skip the second factor until it expires or is revoked. Accounts can list and revoke devices with `uk.ewancroft.totp.listTrustedDevices` and `uk.ewancroft.totp.revokeTrustedDevice`; changing the password or turning two-factor login off drops trust immediately. Only a keyed hash is stored, the lifetime is `totp.trusted_device_seconds` / `METALBEAR_TRUSTED_DEVICE_SECONDS` (30 days by default), and losing `totp.key` drops every device. See [docs/totp.md](docs/totp.md). ([#131](https://github.com/ewanc26/metalbear/issues/131))

## [0.61.0] - 2026-11-23

### Added

- Operator branding: optional `[branding]` settings and `METALBEAR_BRANDING_*` overrides for a service name, logo, primary/semantic colours, auth-screen backgrounds and a home link. The landing, login, consent, account and admin pages read the resolved values from `/operator.json` at runtime; defaults preserve the existing MetalBear look exactly, transactional emails carry the same name and logo, and `describeServer` keeps advertising the operator's policy links. ([#260](https://github.com/ewanc26/metalbear/issues/260))

## [0.60.0] - 2026-11-23

### Added

- Per-scope OAuth consent: the consent page lists each requested scope token with a plain-language description, lets users deselect optional permissions, and marks permissions that are new since the last grant. Required grants (`atproto`, `transition:*`, `identity:*` and their `include:` references) stay locked, the server rejects any approval that widens or drops a required scope, denial returns a real `error=access_denied` redirect built from the pushed request, and token responses report the narrowed `scope`. ([#261](https://github.com/ewanc26/metalbear/issues/261))
- Opt-in public instance status: `[server] public_status` / `METALBEAR_PUBLIC_STATUS` publishes aggregate uptime, worker, memory, descriptor, load, disk, storage, firehose and request figures on `/operator.json` and the landing page. Disabled by default with the field absent rather than zeroed; only NSID route labels are included, and the fuller `/metrics` view stays admin-gated. ([#267](https://github.com/ewanc26/metalbear/issues/267))

## [0.59.0] - 2026-11-23

### Added

- Read-only repo browser at `/repo` in the frontend: search by handle or DID, browse collections and paginated records, inspect raw record JSON, and list blobs with size/type and download links. Taken-down and deactivated repositories are reported without exposing withheld records, and admin/landing pages link directly into the browser. ([#262](https://github.com/ewanc26/metalbear/issues/262))
- Self-serve signup at `/signup`: the form reads the public registration mode from `/operator.json`, checks handle conflicts with `checkHandleAvailability` and `resolveHandle`, supports invite codes and verification email where configured, and links from the landing and admin pages. `describeServer.inviteCodeRequired` now reflects the effective `[admission]` mode instead of only the legacy flag. ([#258](https://github.com/ewanc26/metalbear/issues/258))

## [0.58.0] - 2026-11-23

### Added

- Authenticated `atproto-proxy` forwarding for chat, labeler and Ozone routes: the destination DID and service id are resolved and validated against a default allowlist (Bluesky chat and labeler, the configured AppView and moderator service) plus `appview.proxy_destinations`, unknown destinations are refused with a counted 403, and `atproto-accept-labelers` is forwarded. Responses are relayed with the buffered adapter; true chunked/SSE streaming waits on an upstream Wolfram response-streaming primitive. ([#251](https://github.com/ewanc26/metalbear/issues/251))
- Blob lifecycle: uploads stay temporary until a record references them, unreferenced copies are removed by an expiry sweep, and revision-aware references survive repo GC, with host-wide state in `blob_lifecycle.sqlite3` (schema version 7). `limits.blob_temp_seconds` / `METALBEAR_BLOB_TEMP_SECONDS` sets the window (default 86400), `pdsadmin/metalbear-maintenance.sh blob-sweep --dry-run` previews deletions, and `/metrics` exposes temporary, expiring and unreferenced-durable gauges. ([#253](https://github.com/ewanc26/metalbear/issues/253))
- Opt-in custom-domain handles: `[handles] allow_custom_domains` accepts a handle outside `user_domain` only when it resolves to the account's DID before any PLC write; an optional `allowed_custom_domains` suffix allowlist restricts which domains, custom DNS records stay with their owner, and host-only reserved labels and signup label lengths do not apply. ([#250](https://github.com/ewanc26/metalbear/issues/250))
- Nightly advisory community compatibility run of pinned `atproto-smoke` against a throwaway local-mode instance, with results and triage published in `docs/conformance.md`. ([#249](https://github.com/ewanc26/metalbear/issues/249))
- Notification channel interface with email and JSON webhook channels, configured by `notify.webhook_url` / `notify.webhook_secret`; every configured channel receives account notifications and secrets are never logged. ([#132](https://github.com/ewanc26/metalbear/issues/132))

## [0.57.0] - 2026-11-23

### Added

- Per-account repo and blob byte quotas, configurable with `limits.repo_bytes` / `limits.blob_bytes`, with usage tracked in the account store (schema version 6). ([#152](https://github.com/ewanc26/metalbear/issues/152))

## [0.56.2] - 2026-11-23

### Fixed

- The browser frontend builds again after the SvelteKit 3 bump, using its `#lib` subpath imports and `$app/state` page object. ([#255](https://github.com/ewanc26/metalbear/pull/255))

## [0.56.1] - 2026-11-22

### Fixed

- Account export bundles now format the ustar checksum as an `unsigned long`, matching its type on 64-bit hosts and removing a compiler warning without changing archive bytes. ([#219](https://github.com/ewanc26/metalbear/pull/219))

## [0.56.0] - 2026-11-22

### Added

- Operator-visible admin audit log: every `com.atproto.admin.*` call records its time, admin identity, action, target DID and outcome, readable through the admin-gated `GET /_ops/audit` route with `limit`/`cursor` pagination. Database schema version 5. ([#160](https://github.com/ewanc26/metalbear/issues/160))

## [0.55.0] - 2026-11-22

### Added

- Periodic repository garbage collection: `repo.gc_interval_seconds` / `METALBEAR_REPO_GC_INTERVAL_SECONDS` (default off) drops MST and record blocks unreachable from an account's current head commit, keeping `getRepo` and CAR exports consistent. ([#167](https://github.com/ewanc26/metalbear/issues/167))

## [0.54.0] - 2026-11-22

### Added

- Graceful shutdown drain: on SIGTERM/SIGINT the server refuses new writes with `503 ServiceUnavailable`, waits up to `server.drain_timeout_seconds` / `METALBEAR_DRAIN_TIMEOUT_SECONDS` (default 5s, `0` keeps immediate stop) for in-flight writes to commit, then checkpoints the firehose WAL before exiting. ([#164](https://github.com/ewanc26/metalbear/issues/164))

## [0.53.0] - 2026-11-22

### Added

- Per-domain signup admission: an `[admission]`/`admission:` block with `default` (`open`, `invite` or `closed`) and dotted-suffix `open_domains`, `invite_domains` and `closed_domains` lists; longest suffix wins and closed domains get `400 UnsupportedDomain`. Falls back to `accounts.invite_required` when unset. ([#163](https://github.com/ewanc26/metalbear/issues/163))

## [0.52.0] - 2026-11-22

### Added

- Four offline operator commands — `rotate-keys`, `rebuild-repo`, `sequencer-recover` and `publish-identity` — repair a stopped instance's keys, indexes and firehose tail from its data directory, refusing to run against a live server. `docs/operator-commands.md` explains what each one does and does not change. ([#162](https://github.com/ewanc26/metalbear/issues/162))

## [0.51.0] - 2026-11-22

### Added

- `metalbear-admin export-account <DID> <FILE.tar>` and the admin-only `com.atproto.temp.exportAccountBundle` route write a one-shot migration archive holding the repo CAR, every blob, and the account metadata an importer needs. `docs/account-migration.md` describes the round-trip. ([#154](https://github.com/ewanc26/metalbear/issues/154))

## [0.50.0] - 2026-11-22

### Added

- A background sweep hard-deletes deactivated accounts after a configurable hold (`accounts.deletion_hold_seconds`, or `METALBEAR_DELETION_HOLD_SECONDS`), emitting the same takedown and purge events as `deleteAccount` so relays learn the account is gone. The hold is off by default. ([#159](https://github.com/ewanc26/metalbear/issues/159))

### Changed

- Account databases use schema version 4 and gain idempotent `deactivated_at`/`delete_after` migrations for older files; the deactivation timestamp is what the deletion hold is measured from. ([#159](https://github.com/ewanc26/metalbear/issues/159))

## [0.49.0] - 2026-11-22

### Added

- `com.atproto.temp.checkHandleAvailability` answers signup clients with the lexicon's tagged available/unavailable result, including suggestions; the admin-only `com.atproto.temp.addReservedHandle` holds a handle for 24 hours. Dynamic reservations are enforced at signup, `com.atproto.identity.updateHandle` and the admin handle override. ([#155](https://github.com/ewanc26/metalbear/issues/155))

### Changed

- Account databases gain a `reserved_handle` table and use schema version 3. Expired reservations are pruned when availability is next checked, so no timer is needed. ([#155](https://github.com/ewanc26/metalbear/issues/155))

### Fixed

- `metalbear-update.sh apply` now sizes the data snapshot on macOS as well as Linux: the old `xargs -a` flag is GNU-only, and the replacement also handles SQLite filenames containing spaces. ([#197](https://github.com/ewanc26/metalbear/issues/197))

## [0.48.0] - 2026-11-22

### Added

- `com.atproto.admin.updateAccountSigningKey` lets an operator publish a new `did:key` verification method for an account. The PLC operation lands before the local write, so a directory failure leaves the DID document unchanged; the new key is persisted and served from the account's DID document. ([#150](https://github.com/ewanc26/metalbear/issues/150))

### Changed

- Account databases gain a `signing_key_didkey` column and use schema version 2; existing files are migrated on open, and an older binary now refuses to open a database written by this release. ([#150](https://github.com/ewanc26/metalbear/issues/150))

## [0.47.0] - 2026-11-22

### Added

- Reserved handle labels from the reference PDS — service names such as `admin`, `api` and `atp`, plus well-known account names — are now rejected with `HandleNotAvailable` at signup, `com.atproto.identity.updateHandle` and the admin handle override. The list is generated from the reference's `reserved.ts`, so it stays traceable to upstream. ([#156](https://github.com/ewanc26/metalbear/issues/156))

## [0.46.1] - 2026-11-22

### Fixed

- `com.atproto.admin.searchAccounts` now finds accounts whose login email is stored only in their account store, such as registrations made before the registry tracked email or addresses changed later. Both `term` and the `email` filter consult the same source the account view reports. ([#149](https://github.com/ewanc26/metalbear/issues/149))

## [0.46.0] - 2026-11-22

### Added

- `com.atproto.lexicon.resolveLexicon` is now served from Wolfram's vendored lexicon corpus: a known NSID returns the exact lexicon document as `application/json`, an unknown NSID is a 400 `InvalidRequest`. Covered by `test/test_lexicon_resolve.c` through the `wf_xrpc_set_handler` seam. ([#153](https://github.com/ewanc26/metalbear/issues/153))
- `com.atproto.admin.searchAccounts` lets an operator search accounts by DID, handle or email (`term`), or with the lexicon's `email` filter, with keyset `cursor` pagination and a `limit` clamped to 1-100. It returns the same account view as `getAccountInfos` and stays behind the HTTP Basic admin guard. ([#149](https://github.com/ewanc26/metalbear/issues/149))

### Changed

- MetalBear builds against Wolfram v0.45.0 (was v0.41.0), picking up the chat-group helpers, typed agent views and header newline fix from Wolfram v0.42.0-v0.44.2, and the registry document lookup that `resolveLexicon` needs. ([#148](https://github.com/ewanc26/metalbear/pull/148), [#153](https://github.com/ewanc26/metalbear/issues/153))
- The release workflow uses Wolfram's shared release check instead of its own copy of the tag, CMake-version, changelog, main-ancestry and `CI gate` rules. A read-only `plan` job resolves the tag, the shared check validates it, and only then does `verify` create the tag on a dispatch, so a refused release never leaves a tag behind. ([wolfram#100](https://github.com/ewanc26/wolfram/issues/100))

## [0.45.0] - 2026-10-18

### Fixed

- `scripts/container-update.sh` records the running image by its ID. Before, it used the tag, so a tag moved by a pull (such as `:latest`) could make a failed upgrade restore the new build instead of the previous one. ([#116](https://github.com/ewanc26/metalbear/issues/116))

### Changed

- `scripts/container-update.sh rollback` now asks before it replaces `/data`, and refuses without a terminal unless `--yes` is given. It archives the current data first, as `pre-rollback-<time>.tar` in the backup directory. ([#116](https://github.com/ewanc26/metalbear/issues/116))
- The container images serve the built SvelteKit frontend at `/`, so `docker run` gives a working landing page with no host-side build. The C landing page moves to `/landing` in those images. Set `METALBEAR_FRONTEND_DIR` to an empty value to keep the C landing page at `/`. Native builds are unchanged unless `METALBEAR_FRONTEND_DIR` is set. ([#115](https://github.com/ewanc26/metalbear/issues/115))
- The container images serve the built SvelteKit frontend at `/`, so `docker run` gives a working landing page with no host-side build. The C landing page moves to `/landing` in those images. Set `METALBEAR_FRONTEND_DIR` to an empty value to keep the C landing page at `/`. Native builds are unchanged unless `METALBEAR_FRONTEND_DIR` is set. ([#115](https://github.com/ewanc26/metalbear/issues/115))

### Added

- Two-factor login with TOTP and backup codes, turned on and off by the account over `uk.ewancroft.totp.*`. Accounts with it on need `authFactorToken` at login; app passwords skip it. The server key is `METALBEAR_TOTP_KEY_FILE`, which defaults to `totp.key` in the data directory. See [docs/totp.md](docs/totp.md). ([#130](https://github.com/ewanc26/metalbear/issues/130))
- Scheduled backups of the data directory, off until `backup.interval_seconds` (or `METALBEAR_BACKUP_INTERVAL_SECONDS`) is set. Each run takes a consistent copy of every database, verifies the archive, and keeps the newest `backup.retain` archives. The backup directory must be set explicitly (`backup.dir`); there is no default. See [docs/backups.md](docs/backups.md). ([#129](https://github.com/ewanc26/metalbear/issues/129))
- `com.atproto.label.queryLabels` answers from the server's own label store instead of returning 501. An account takedown writes a `!takedown` label, and lifting it writes the same label negated. Queries take `uriPatterns`, `sources`, `limit` and `cursor`. Labels are stored unsigned, and labels from other labelers are not subscribed to; see [docs/labeler.md](docs/labeler.md). ([#117](https://github.com/ewanc26/metalbear/issues/117))
- `scripts/container-update.sh` snapshots, upgrades and rolls back a Docker install. It takes a verified snapshot before any change, checks `/xrpc/_health` after it, restores the snapshot and the old image if that check fails, and refuses a rollback to a build that cannot read the snapshot's schema. ([#116](https://github.com/ewanc26/metalbear/issues/116))
- `metalbear --version` prints the database schema number on a second line (`schema N`), and `metalbear-update.sh apply` logs whether a release changes it. The snapshot is still taken for every update. ([#56](https://github.com/ewanc26/metalbear/issues/56))

## [0.44.2] - 2026-10-16

### Fixed

- 0.44.1 did not publish. Its image step refused to overwrite the 0.44.1 images that an earlier, withdrawn 0.44.1 build left in the registry, so there is no release for it. The 0.44.1 entries below are carried by 0.44.2. ([#105](https://github.com/ewanc26/metalbear/pull/105))

## [0.44.1] - 2026-10-16

### Changed

- MetalBear builds against Wolfram v0.40.0 (was v0.36.2), which fixes reply gates (ewanc26/wolfram#203). ([#103](https://github.com/ewanc26/metalbear/pull/103))
- MetalBear builds against Wolfram v0.35.0 (was v0.34.0). ([#94](https://github.com/ewanc26/metalbear/pull/94))
- MetalBear builds against Wolfram v0.34.0 (was v0.28.0). ([#92](https://github.com/ewanc26/metalbear/pull/92))

## [0.44.0] - 2026-10-06

This is the first signed release. An earlier tag and release of this number, and a 0.44.1, were withdrawn: the release workflow had a mistake of mine that stopped it publishing, and the repaired one is what built this.

### Changed

- Wolfram is pinned to v0.28.0 (was v0.26.0). ([#82](https://github.com/ewanc26/metalbear/pull/82))

- Releases are signed, and the updater refuses an unsigned one or one signed by any other key. The private key is only the `RELEASE_SIGNING_KEY` secret; the public half is in `pdsadmin/release-signers` and built into `metalbear-update.sh`. The release workflow now fails rather than publish unsigned, and checks its own signature first. Releases up to v0.43.0 are unsigned, so installing one needs `ALLOW_UNSIGNED=1`. ([#55](https://github.com/ewanc26/metalbear/issues/55))

### Added

- Every database now records a schema version, and MetalBear refuses to open one written by a newer build instead of migrating it blindly. Existing databases are stamped as version 1 on first start. It only protects a rollback to a build that has this check, so it starts helping with the release after this one. ([#79](https://github.com/ewanc26/metalbear/pull/79))

## [0.43.0] - 2026-10-06

### Added

- I can update a prebuilt install from these releases with `pdsadmin/metalbear-update.sh`: it checks the SHA-256 (and a signature, once I have a signing key), snapshots the databases, installs, and rolls back if the health check fails. It does nothing unless asked. See [docs/updating.md](docs/updating.md). ([#57](https://github.com/ewanc26/metalbear/pull/57))
- Releases now carry a `SHA256SUMS` file, which is what the updater reads. ([#57](https://github.com/ewanc26/metalbear/pull/57))

### Changed

- The admin app's icons were Expo's placeholder. They are the bear now, drawn from `docs/logo.svg` by `tools/gen_icons.py` in the house green, and the web favicon uses the same green. ([#65](https://github.com/ewanc26/metalbear/pull/67))
- Container images are tagged with the exact version, the minor and, for the newest stable release only, `latest`. A published version tag is never moved, and each release's notes list the image digests and lead with its CHANGELOG section. The README says how to upgrade a container. ([#63](https://github.com/ewanc26/metalbear/pull/63))
- Wolfram is pinned to v0.26.0. ([#49](https://github.com/ewanc26/metalbear/pull/49))
- OAuth scopes are stricter: an `rpc:` method or a `repo:` collection has to be a real NSID now, checked by Wolfram's validator, so `rpc:foo.bar` no longer parses. AT-URIs given to the admin takedown routes are parsed by Wolfram too. ([#59](https://github.com/ewanc26/metalbear/pull/59))
- A release tag is refused unless it matches the version in `CMakeLists.txt`, sits on `main` and passed CI. Releases are cut with `tools/release.sh`. ([#52](https://github.com/ewanc26/metalbear/pull/52))

### Fixed

- The minimal build profile, the one meant for a Raspberry Pi 1B or Zero, did not compile. It does now, and CI builds it, runs the Pi checklist's tests against it and checks that the 64-bit atomics compile for ARMv6Z without libatomic. None of that has run on a Pi yet. ([#66](https://github.com/ewanc26/metalbear/pull/66))
- The README said there were four DNS providers in one place and three in another. There are four. ([#50](https://github.com/ewanc26/metalbear/pull/50))

## [0.42.3] - 2026-10-04

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.42.3).

## [0.42.2] - 2026-09-23

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.42.2).

## [0.42.1] - 2026-08-28

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.42.1).

## [0.42.0] - 2026-08-28

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.42.0).

## [0.41.0] - 2026-08-26

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.41.0).

## [0.40.0] - 2026-08-24

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.40.0).

## [0.39.1] - 2026-08-13

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.39.1).

## [0.39.0] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.39.0).

## [0.38.2] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.38.2).

## [0.38.1] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.38.1).

## [0.38.0] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.38.0).

## [0.37.0] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.37.0).

## [0.36.0] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.36.0).

## [0.35.1] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.35.1).

## [0.35.0] - 2026-08-12

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.35.0).

## [0.34.0] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.34.0).

## [0.33.0] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.33.0).

## [0.32.1] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.32.1).

## [0.32.0] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.32.0).

## [0.31.1] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.31.1).

## [0.31.0] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.31.0).

## [0.30.0] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.30.0).

## [0.29.0] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.29.0).

## [0.28.2] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.28.2).

## [0.28.1] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.28.1).

## [0.28.0] - 2026-08-11

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.28.0).

## [0.27.5] - 2026-08-10

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.27.5).

## [0.27.4] - 2026-08-10

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.27.4).

## [0.27.3] - 2026-08-10

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.27.3).

## [0.27.2] - 2026-08-10

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.27.2).

## [0.27.1] - 2026-08-10

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.27.1).

## [0.27.0] - 2026-08-10

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.27.0).

## [0.26.2] - 2026-08-09

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.26.2).

## [0.26.1] - 2026-08-09

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.26.1).

## [0.26.0] - 2026-08-09

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.26.0).

## [0.25.2] - 2026-08-09

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.25.2).

## [0.25.1] - 2026-08-09

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.25.1).

## [0.25.0] - 2026-08-08

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.25.0).

## [0.24.1] - 2026-08-08

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.24.1).

## [0.24.0] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.24.0).

## [0.23.0] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.23.0).

## [0.22.0] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.22.0).

## [0.21.1] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.21.1).

## [0.21.0] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.21.0).

## [0.20.14] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.14).

## [0.20.13] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.13).

## [0.20.12] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.12).

## [0.20.11] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.11).

## [0.20.10] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.10).

## [0.20.9] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.9).

## [0.20.8] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.8).

## [0.20.7] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.7).

## [0.20.6] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.6).

## [0.20.5] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.5).

## [0.20.4] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.4).

## [0.20.3] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.3).

## [0.20.2] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.2).

## [0.20.1] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.1).

## [0.20.0] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.20.0).

## [0.19.0] - 2026-08-07

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.19.0).

## [0.18.1] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.18.1).

## [0.18.0] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.18.0).

## [0.17.1] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.17.1).

## [0.17.0] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.17.0).

## [0.16.0] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.16.0).

## [0.15.0] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.15.0).

## [0.14.2] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.14.2).

## [0.14.1] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.14.1).

## [0.14.0] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.14.0).

## [0.13.26] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.26).

## [0.13.25] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.25).

## [0.13.24] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.24).

## [0.13.23] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.23).

## [0.13.22] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.22).

## [0.13.21] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.21).

## [0.13.20] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.20).

## [0.13.19] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.19).

## [0.13.18] - 2026-08-06

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.18).

## [0.13.17] - 2026-08-05

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.17).

## [0.13.16] - 2026-08-05

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.16).

## [0.13.15] - 2026-08-05

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.15).

## [0.13.14] - 2026-08-05

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.14).

## [0.13.13] - 2026-08-05

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.13).

## [0.13.12] - 2026-08-05

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.12).

## [0.13.11] - 2026-08-05

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.11).

## [0.13.10] - 2026-08-04

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.10).

## [0.13.9] - 2026-08-04

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.9).

## [0.13.8] - 2026-08-04

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.8).

## [0.13.7] - 2026-08-04

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.7).

## [0.13.6] - 2026-08-04

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.6).

## [0.13.5] - 2026-08-04

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.5).

## [0.13.4] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.4).

## [0.13.3] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.3).

## [0.13.2] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.2).

## [0.13.1] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.1).

## [0.13.0] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.13.0).

## [0.12.0] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.12.0).

## [0.11.0] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.11.0).

## [0.10.0] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.10.0).

## [0.9.0] - 2026-08-01

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.9.0).

## [0.8.3] - 2026-07-31

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.8.3).

## [0.8.2] - 2026-07-31

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.8.2).

## [0.8.1] - 2026-07-31

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.8.1).

## [0.8.0] - 2026-07-31

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.8.0).

## [0.7.0] - 2026-07-28

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.7.0).

## [0.6.1] - 2026-07-27

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.6.1).

## [0.6.0] - 2026-07-27

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.6.0).

## [0.5.0] - 2026-07-27

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.5.0).

## [0.4.1] - 2026-07-27

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.4.1).

## [0.4.0] - 2026-07-27

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.4.0).

## [0.3.1] - 2026-07-27

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.3.1).

## [0.3.0] - 2026-07-26

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.3.0).

## [0.2.7] - 2026-07-25

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.7).

## [0.2.6] - 2026-07-23

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.6).

## [0.2.5] - 2026-07-23

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.5).

## [0.2.4] - 2026-07-23

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.4).

## [0.2.3] - 2026-07-23

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.3).

## [0.2.2] - 2026-07-23

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.2).

## [0.2.1] - 2026-07-23

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.1).

## [0.2.0] - 2026-07-22

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.2.0).

## [0.1.0] - 2026-07-21

Released before this changelog existed. The notes are on the [release page](https://github.com/ewanc26/metalbear/releases/tag/v0.1.0).
