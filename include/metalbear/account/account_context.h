#ifndef METALBEAR_ACCOUNT_CONTEXT_H
#define METALBEAR_ACCOUNT_CONTEXT_H

#include "metalbear/account/account.h"
#include "metalbear/oauth/auth.h"
#include "metalbear/repo/key_rotation.h"
#include "metalbear/sequencer.h"
#include "metalbear/repo/blob_store.h"
#include "metalbear/repo/repo_store.h"
#ifdef METALBEAR_MODULE_VIDEO
#include "metalbear/video_upload.h"
#endif
#include "wolfram/xrpc.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * account_context.h — a per-account bundle of the durable stores a PDS needs
 * for one user (repository, blobs, auth, account state, sequencer, signing-key
 * rotation, and multipart video sessions). MetalBear is multi-account: each
 * account lives in its own subdirectory under the PDS data root, and a request
 * resolves the account it acts on (from auth, a did/repo param, or a handle)
 * into one of these.
 *
 * Ownership: an opened context's stores are freed by
 * metalbear_account_context_close. The bootstrap/primary account's context is
 * owned by the server and lives for the process lifetime.
 */

#ifdef METALBEAR_MODULE_SPACES
#include "metalbear/repo/space_store.h"
#endif

typedef struct metalbear_account_context {
    char *did;
    char *handle;
    char *data_directory; /* absolute path to the account's store directory */
    metalbear_repo_store *repo;
    metalbear_blob_store *blobs;
    metalbear_auth_store *auth;
#ifdef METALBEAR_MODULE_SPACES
    metalbear_space_store *spaces; /* private Spaces data */
#endif
    metalbear_account_store *account;
    /* The PDS-wide event log this account publishes into. Borrowed when the
     * server supplies one (the normal case) and owned only in the standalone
     * fallback — see `owns_sequencer`. */
    metalbear_sequencer *sequencer;
    bool owns_sequencer;
    metalbear_key_rotation *key_rotation;
#ifdef METALBEAR_MODULE_VIDEO
    metalbear_video_upload_store *video_uploads;
#endif
    bool active;
} metalbear_account_context;

/*
 * Open (creating if absent) every store for the account described by `did`,
 * `handle`, and `data_directory`. `service_did`/`public_url` come from the PDS
 * configuration and are needed to initialise the auth/OAuth stores.
 * `password` is the plaintext bootstrap password; on first creation it seeds
 * the account credential verifier (subsequent opens may pass NULL after the
 * verifier exists — but pass the password when known to be safe). On WF_OK the
 * context is fully populated with the caller owning it via
 * metalbear_account_context_close.
 */
wf_status metalbear_account_context_open(const char *service_did,
                                         const char *public_url,
                                         const char *did, const char *handle,
                                         const char *data_directory,
                                         const char *password,
                                         metalbear_account_context **out);

/*
 * As metalbear_account_context_open, but creates the repo with `signing_key`
 * rather than a freshly generated one (NULL keeps the generating behaviour).
 * Account creation publishes a signing key in the account's DID document
 * before the repo exists; the repo must then adopt exactly that key, or every
 * commit it signs is unverifiable to relays and AppViews.
 */
wf_status metalbear_account_context_open_with_key(
    const char *service_did, const char *public_url, const char *did,
    const char *handle, const char *data_directory, const char *password,
    const wf_signing_key *signing_key, metalbear_account_context **out);

/*
 * As above, but publishes repo events into `sequencer` — the PDS-wide event
 * log — instead of opening one per account.
 *
 * com.atproto.sync.subscribeRepos is a single server-wide stream: a relay
 * subscribes to the host, not to an account. With a sequencer per account only
 * one of them could ever be served, so every other account's commits were
 * invisible to the network however correctly they were recorded. Pass the
 * server's sequencer here; NULL keeps the standalone per-account behaviour,
 * which is only useful for tests that open a context on its own.
 */
wf_status metalbear_account_context_open_shared(
    const char *service_did, const char *public_url, const char *did,
    const char *handle, const char *data_directory, const char *password,
    const wf_signing_key *signing_key, metalbear_sequencer *sequencer,
    metalbear_account_context **out);

/*
 * Apply the operator's configured per-account byte quotas (0 = unlimited) to
 * this context's account store. A non-zero configured value fills in an
 * account that has no quota yet; an existing per-account setting always wins,
 * so an operator can tighten or relax one account without a global restart
 * changing it. Called by the account cache when it opens a context; standalone
 * callers can use it too, before any writes.
 */
wf_status metalbear_account_context_apply_quota_defaults(
    metalbear_account_context *ctx, uint64_t repo_bytes, uint64_t blob_bytes);

/*
 * Bind the blob store to the host-wide lifecycle database (issue #253) and
 * re-seed blob quota usage so temporary uploads are not charged. The cache
 * calls this when it opens a context; standalone callers can use it too.
 */
void metalbear_account_context_set_blob_lifecycle(
    metalbear_account_context *ctx, metalbear_blob_lifecycle *lifecycle);

/* Free every store in the context and the context itself. Safe with NULL. */
void metalbear_account_context_close(metalbear_account_context *ctx);

#ifdef __cplusplus
}
#endif

#endif /* METALBEAR_ACCOUNT_CONTEXT_H */
