# Two-factor login with TOTP and backup codes

Status: implemented in parts, for [#130](https://github.com/ewanc26/metalbear/issues/130). The primitives, the storage, the three endpoints and the login check are in; the endpoint names are `uk.ewancroft.totp.enrol`, `uk.ewancroft.totp.confirm` and `uk.ewancroft.totp.disable`.

## Where it fits

Login goes through `create_session` in `src/session/session_routes.c`. It checks
the password, then issues a session from the auth store (`src/oauth/auth.c`).
A second factor belongs between those two steps: the password is right, but no
session is issued until the second factor is too.

The lexicon in `wolfram/lexicons/com/atproto/server/createSession.json` defines
an optional `authFactorToken` input and an `AuthFactorTokenRequired` error. Its
output carries `emailAuthFactor`, which says the account's second factor is an
emailed code. The lexicon does not describe TOTP at all.

So the protocol's own second factor is email, and the field and error are the
shape MetalBear should follow. Reusing `authFactorToken` for a TOTP code is an
extension. A client that only knows the email factor gets
`AuthFactorTokenRequired`, has nothing to enter it into, and cannot complete a
TOTP login. That is acceptable for a dev PDS, but it should be a decision,
recorded here, and not a side effect. The reference's own behaviour beyond the
lexicon is not checked here.

## Enrolment

1. An authenticated account asks for a new secret. The server generates 160
   random bits and returns them once, base32-encoded, with an `otpauth://` URI
   for an authenticator app. The secret is stored encrypted, but not yet active.
2. The account submits one current code. A correct code activates the secret and
   issues ten backup codes. The backup codes are shown once.
3. Until step 2 succeeds, nothing changes for the account.

## Login

1. The password is checked as today. A failed password is refused as today, and
   the second factor is never reached.
2. If two-factor login is on and `authFactorToken` is missing or wrong, the
   server answers `AuthFactorTokenRequired`.
3. A six-digit TOTP code is accepted for the current 30-second step and the step
   either side of it. Each step is accepted once per account: the last accepted
   step is stored, and an earlier or equal step is refused. That blocks replay of
   a code seen over the wire.
4. A backup code is accepted once. Each code is stored as a keyed hash and is
   deleted when used.
5. Failed second-factor attempts count against the same rate limit as failed
   passwords, keyed on identifier and client address, so the second factor cannot
   be guessed faster than the password could be.

## Device sign-in

`POST /oauth/signin` is the device-session route the web sign-in uses. It checks
the same factor as `createSession`: a correct password alone is refused, and it
accepts `authFactorToken` (a TOTP or backup code) and `trusted_device_token`
the same way. It answers `401 AuthFactorTokenRequired` when a code is needed or
wrong.

Every password attempt on this route is counted first, against the same
identifier-and-address budget `createSession` uses, so guessing a password is
rate-limited whether or not the account has two-factor login. When the budget is
spent, the route answers `429 RateLimitExceeded` without checking the password.
A presented code is then counted against a second limit keyed on the account's
DID and the client address, which is separate from the `createSession` limit, so
a handle and a DID for one account share one budget on this route.

## Storage

- `totp_secret(did, secret_ciphertext, active, last_step)`. The secret is
  encrypted with libsodium's secret box (already used by the blob store), under a
  server key.
- `totp_backup(did, code_hash, used)`. Codes are 80 random bits, shown once,
  and stored as HMAC-SHA-256 under the same server key.

The server key is a 32-byte file in the data directory, created with mode 0600
on first use. It is never logged or returned. Losing it means every enrolled
account must enrol again, which is an operator action, so the procedure goes
in the docs with the feature.

These are new tables in the auth database. An older binary ignores them, so
this does not need a `METALBEAR_SCHEMA_VERSION` bump. Any later change to these
columns does.

## Turning it off

Turning two-factor login off needs the password and a current code, or a backup
code. A session token alone is not enough, so a stolen session cannot remove the
second factor.

## Recovery

An operator can clear two-factor login for one account through the admin
endpoints, behind the admin password, and the action is logged. The same admin
password unlocks the reset-password form on `/admin`; resetting a password signs
out every session and trusted device but leaves the enrolment intact, so use the
separate admin action when two-factor login itself must be cleared. This is the
only way back for an account that has lost its device and its backup codes.

## App passwords

Open question. The reference PDS lets an app password skip the second factor,
because an app password is a separately scoped secret. That is convenient, but
it means a leaked app password gets around the second factor. Options:

- **A.** App passwords skip the second factor, as in the reference.
- **B.** App passwords still require it. This is stricter, and clients that
  only support app passwords would stop working.

I recommend A to match the reference, and treating an app password as its own
credential that can be revoked. Your call.

## Trusted devices

Implemented for [#131](https://github.com/ewanc26/metalbear/issues/131). After a
successful factor check at login, the session response carries a
`trustedDeviceToken` once. A later full-password login may send it back as
`trustedDeviceToken` instead of `authFactorToken`; while it is valid the server
skips the second factor. A login that uses a trusted device does not issue a
new token or extend the existing one.

Only a keyed hash of the token is stored, in the auth database beside the
session keys:

- `trusted_device(id, token_hash, created_at, expires_at)`, with an index on
  the expiry. `id` is a public 16-character handle for listing and revocation;
  the raw token is never stored or returned again.
- The lifetime is `totp.trusted_device_seconds` (or
  `METALBEAR_TRUSTED_DEVICE_SECONDS`), defaulting to 30 days. `0` selects the
  default; negative values are refused at startup.
- Expired rows are pruned on every write and before each validation, so a row
  whose expiry the server has seen cannot be used again.
- The token is hashed under `totp.key` with a domain-separating label, so it
  cannot authenticate as a backup code. Losing `totp.key` therefore drops every
  trusted device along with the enrolled secrets; every account enrols again.

A successful trusted-device login does not draw on the extra second-factor rate
limit, because no factor was attempted. A rejected or missing device token falls
back to the normal factor path and its budget.

Trust is dropped immediately, not just at expiry, when:

- the account revokes the device with `uk.ewancroft.totp.revokeTrustedDevice`;
- the account changes its password through `com.atproto.server.resetPassword`;
- an admin changes it with `com.atproto.admin.updateAccountPassword`;
- the account turns two-factor login off.

Revocation takes effect on the next login. Existing sessions are not affected.

## Threat model for the server key

The key protects the enrolled secrets and the backup codes. It is kept in the
data directory by default, which is the same directory the scheduled backups
(#129) archive. So this is what each arrangement protects against:

- **Key beside the data.** Protects against a leak of the database files alone.
  It does not protect against a leak of the whole data directory, and a backup
  archive is a copy of the whole directory, key included.
- **Key outside the data directory.** A leaked backup or database copy cannot
  decrypt the secrets. The key is then a second thing to lose: losing it means
  every enrolled account enrols again.

Recommendation: make the key path configurable (`totp.key_file`), default it
outside the data directory, and have backups exclude it, so a backup restored
without the key fails closed.

Rotation: write a new key, re-encrypt each stored secret, then retire the old
key. A failed rotation must leave every secret readable under one of the two
keys until it completes. Rotation is an operator action, documented with the
feature.

## Not in this change

- Passkeys stay as they are. They are already a second factor where the client
  uses them.
- SMS codes. Not planned.

## Tests this design needs

- Enrolment: a wrong code does not activate; the right one does, and issues ten
  backup codes.
- Login: a password without a code is refused with `AuthFactorTokenRequired`; a
  right code succeeds; the same code twice is refused.
- Backup codes: each works once.
- Rate limit: repeated wrong codes are refused like repeated wrong passwords.
- Disable: refused without a valid second factor.
- Recovery: the admin action clears the factor and is logged.
- Trusted devices: a factor login issues a token shown once; a trusted login
  skips the factor without issuing or extending a token; expiry, revocation and
  a password change each force the factor again; only a keyed hash is stored.

## Questions before code

1. **App passwords** (above): decided, option A. An app password is its own
   revocable credential and skips the second factor.
2. **Server key**: decided, a key file, configurable, outside the data directory
   by default (see the threat model). Not derived from the admin password, since
   changing that password would lock everyone out.
3. **Second factor on the wire**: TOTP reuses `authFactorToken` (see above).
   Confirm that a client without TOTP support is acceptable for this instance.

## Endpoints and settings

- `uk.ewancroft.totp.enrol` (authenticated): returns a secret and an `otpauth://` URI. Nothing changes until the next call succeeds.
- `uk.ewancroft.totp.confirm` (authenticated, `code`): turns the factor on and returns ten backup codes, shown once.
- `uk.ewancroft.totp.disable` (authenticated, `password` and `code`): turns it off. A session token alone is not enough.
- `uk.ewancroft.totp.listTrustedDevices` (authenticated, query): returns the account's trusted devices as `devices`, each with `id`, `createdAt` and `expiresAt`. The raw token is never returned.
- `uk.ewancroft.totp.revokeTrustedDevice` (authenticated, `id`): revokes one device. A missing id is a 404. Revocation takes effect on the next login.

The server key is set with `METALBEAR_TOTP_KEY_FILE` (or `totp.key_file`). It defaults to `totp.key` in the data directory. If the key cannot be loaded, two-factor logins are refused, which fails closed. Scheduled backups leave `totp.key` out.

Trusted-device lifetime is `totp.trusted_device_seconds` (or `METALBEAR_TRUSTED_DEVICE_SECONDS`), defaulting to 30 days. It is a lifetime, not a sliding window: using a device does not extend it.

## Web interface

The account pages at `/account/two-factor` turn the factor on and off, show backup codes once, and list and revoke trusted browsers. The sign-in form asks for a code when the server says `AuthFactorTokenRequired`, and offers "trust this browser", which keeps the token in this browser's local storage.

The OAuth sign-in form (`/oauth/signin`) does not yet check the second factor. That is a known gap, tracked privately, and it is separate from the web account pages.
