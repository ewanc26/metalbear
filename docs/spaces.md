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

Only the account itself. Another account is told the repo does not exist.

- A **session** from the main password can do everything above. App passwords
  are refused.
- An **OAuth** app needs `space:` permissions, matched as the reference PDS
  matches them. `atproto`, `transition:generic` and `repo:` grants give no
  access to spaces.

| Request | Permission it needs |
| --- | --- |
| `getSpace`, `listSpaces`, `getRecord`, `listRecords` | `read` or `read_self`. Listing without a type or `spaceDid` filter needs `*` for each |
| `createRecord`, `putRecord`, `deleteRecord` | `create`, `update` or `delete` on the collection |
| `createSpace`, `deleteSpace` | `manage=create`, `manage=delete` |

For example, `space:com.example.notes?manage=create` lets an app create the
account's own note spaces, read them, and write the collections the
`com.example.notes` lexicon declares. MetalBear only knows the declarations in
its lexicon directory and does not fetch published ones, so for other space
types an app has to name its collections:
`space:com.example.notes?collection=com.example.note`. Permission sets
(`include:`) are not expanded.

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

## Web interface

`/account/spaces` lists your spaces, creates personal ones, deletes them, and reads and edits records as JSON. Sessions from an app password are refused, as the API refuses them.
