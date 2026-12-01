# AT Protocol Spaces

Spaces hold data that is not public: records kept under access control instead
of broadcast to the network. It is access control, not encryption, so whoever
runs the server can read them. Upstream is in beta, and what MetalBear serves
is experimental and may change in any release. Progress is tracked in
[#47](https://github.com/ewanc26/metalbear/issues/47).

## What works

Personal spaces: an account's own private data.

| Method | Notes |
| --- | --- |
| `com.atproto.space.createSpace` | `com.atproto.personalspace.policy` only; other policies are `UnsupportedPolicy` |
| `com.atproto.space.getSpace`, `listSpaces`, `deleteSpace` | Deleting a space removes its records |
| `com.atproto.space.createRecord`, `putRecord`, `getRecord`, `listRecords`, `deleteRecord` | The caller's own repo only |

## Who can reach it

Only the account itself, signed in with its main password. App passwords are
refused. **OAuth is refused too**, so apps that sign in with OAuth cannot use
spaces yet: MetalBear does not understand `space:` scopes, and a permission to
write public records must not reach private ones. Another account is told the
repo does not exist.

## What is not there

- Sharing: member and managed policies, delegation tokens and space
  credentials.
- Sync: `getRepo`, `listRepoOps`, notifications, and the response MACs. No
  account has a KEM key.
- Blobs. A record that references one is refused.
- `applyWrites`, `clearRecords` and import or export.
- A taken-down account cannot list its spaces, which the reference PDS allows.

Unimplemented methods answer `501 MethodNotImplemented` and are never forwarded
to the AppView.

## Storage

Each account has its own `spaces.sqlite3`, apart from the public repository:
no MST, no commit signature and no firehose event. Backups include the file,
and deleting the account removes it. An older MetalBear ignores it.

Deleting a record or a space does not erase every copy at once. Freed database
pages are zeroed (`PRAGMA secure_delete`), but the write-ahead log can hold
the old data until it is reused, and existing backups keep it.

Where the account has a repository byte quota, space records are limited to the
same number of bytes, counted separately. Writes share the repository write
rate limits.

## Building without it

`-DMETALBEAR_MODULE_SPACES=OFF` leaves Spaces out, and so does
`METALBEAR_PROFILE=minimal`. With it on, Wolfram is built with
`WOLFRAM_BUILD_SPACES`, which also fetches BLAKE3.

## The rule

Wolfram owns the protocol: lexicons, space URIs, the set hash, credential
verification and sync framing. MetalBear owns what a PDS has to decide and
remember: who may read and write, where the data lives, and what is served to
whom.
