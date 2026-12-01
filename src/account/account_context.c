#define _POSIX_C_SOURCE 200809L

#include "metalbear/account/account_context.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char *join_path(const char *directory, const char *name) {
    size_t dn = strlen(directory), nn = strlen(name);
    bool slash = dn > 0 && directory[dn - 1] == '/';
    char *path = malloc(dn + nn + (slash ? 1 : 2));
    if (!path) return NULL;
    snprintf(path, dn + nn + (slash ? 1 : 2), "%s%s%s", directory,
             slash ? "" : "/", name);
    return path;
}

static bool make_directory(const char *path) {
    if (mkdir(path, 0700) == 0) return true;
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

wf_status metalbear_account_context_open(const char *service_did,
                                         const char *public_url,
                                         const char *did, const char *handle,
                                         const char *data_directory,
                                         const char *password,
                                         metalbear_account_context **out) {
    return metalbear_account_context_open_with_key(service_did, public_url, did,
                                                   handle, data_directory,
                                                   password, NULL, out);
}

wf_status metalbear_account_context_open_with_key(
    const char *service_did, const char *public_url, const char *did,
    const char *handle, const char *data_directory, const char *password,
    const wf_signing_key *signing_key, metalbear_account_context **out) {
    return metalbear_account_context_open_shared(
        service_did, public_url, did, handle, data_directory, password,
        signing_key, NULL, out);
}

wf_status metalbear_account_context_open_shared(
    const char *service_did, const char *public_url, const char *did,
    const char *handle, const char *data_directory, const char *password,
    const wf_signing_key *signing_key, metalbear_sequencer *sequencer,
    metalbear_account_context **out) {
    if (!service_did || !did || !handle || !data_directory || !out)
        return WF_ERR_INVALID_ARG;
    *out = NULL;
    if (!make_directory(data_directory)) return WF_ERR_INTERNAL;

    metalbear_account_context *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return WF_ERR_ALLOC;
    ctx->did = strdup(did);
    ctx->handle = strdup(handle);
    ctx->data_directory = strdup(data_directory);
    if (!ctx->did || !ctx->handle || !ctx->data_directory) {
        metalbear_account_context_close(ctx);
        return WF_ERR_ALLOC;
    }

    char *repo_path = join_path(data_directory, "repo.sqlite3");
    char *blob_path = join_path(data_directory, "blobs");
    char *auth_path = join_path(data_directory, "auth.sqlite3");
    char *account_path = join_path(data_directory, "account.sqlite3");
    char *seq_path = join_path(data_directory, "sequencer.sqlite3");
    char *oauth_path = join_path(data_directory, "oauth.sqlite3");
    char *key_path = join_path(data_directory, "keys.sqlite3");
#ifdef METALBEAR_MODULE_VIDEO
    char *video_upload_path =
        join_path(data_directory, "video_uploads.sqlite3");
    char *video_parts_path = join_path(data_directory, "video_uploads");
#endif
#ifdef METALBEAR_MODULE_SPACES
    char *space_path = join_path(data_directory, "spaces.sqlite3");
#endif
    wf_status status = WF_ERR_ALLOC;
    if (!repo_path || !blob_path || !auth_path || !account_path || !seq_path ||
        !oauth_path || !key_path ||
#ifdef METALBEAR_MODULE_VIDEO
        !video_upload_path || !video_parts_path ||
#endif
        !make_directory(blob_path)
#ifdef METALBEAR_MODULE_VIDEO
        || !make_directory(video_parts_path)
#endif
    )
        goto cleanup;

    if (metalbear_repo_store_open_with_key(repo_path, did, handle, signing_key,
                                           &ctx->repo) != WF_OK)
        goto cleanup;
    ctx->blobs = metalbear_blob_store_new(blob_path);
    if (!ctx->blobs) goto cleanup;
    if (metalbear_auth_store_open(auth_path, service_did, did, &ctx->auth) !=
        WF_OK)
        goto cleanup;
    (void)public_url; /* OAuth moved to the server; nothing here needs it. */
    if (metalbear_account_store_open(account_path, password ? password : "",
                                     &ctx->account) != WF_OK)
        goto cleanup;
    /* One account, one usage record: both durable stores account their bytes
     * against the same store this context owns. The setters seed usage from
     * what is already on disk before any further write can happen. */
    metalbear_repo_store_set_quota_account(ctx->repo, ctx->account);
    metalbear_blob_store_set_quota_account(ctx->blobs, ctx->account);
    if (sequencer) {
        ctx->sequencer = sequencer; /* borrowed: the PDS-wide log */
        ctx->owns_sequencer = false;
    } else if (metalbear_sequencer_open(seq_path, &ctx->sequencer) == WF_OK) {
        ctx->owns_sequencer = true;
    } else {
        goto cleanup;
    }

    /*
     * Wire the repo to its own sequencer here, not at the call site.
     *
     * This used to be done by hand for the bootstrap account only, so every
     * other account — anything opened through the registry or the account
     * cache — wrote records that never reached the firehose at all. Their
     * commits existed in the repo and were served by getRepo, but no relay
     * could ever learn about them, which is indistinguishable from the account
     * not federating. Doing it where both halves are constructed makes it
     * impossible to add an account context that silently does not publish.
     */
    metalbear_repo_store_set_event_callback(
        ctx->repo, metalbear_sequencer_repo_event, ctx->sequencer);
    /* No per-account OAuth store: OAuth is a server concern, and one store
     * per account meant each held its own signing key and its own idea of who
     * tokens belong to. The host's store lives on the server. */
    if (metalbear_key_rotation_open(key_path, &ctx->key_rotation) != WF_OK)
        goto cleanup;
#ifdef METALBEAR_MODULE_VIDEO
    if (metalbear_video_upload_store_open(video_upload_path, video_parts_path,
                                          ctx->blobs,
                                          &ctx->video_uploads) != WF_OK)
        goto cleanup;
#endif

#ifdef METALBEAR_MODULE_SPACES
    if (!space_path ||
        metalbear_space_store_open(space_path, &ctx->spaces) != WF_OK)
        goto cleanup;
#endif

    ctx->active = metalbear_account_is_active(ctx->account);
    status = WF_OK;
    *out = ctx;

cleanup:
    free(repo_path);
    free(blob_path);
    free(auth_path);
    free(account_path);
    free(seq_path);
    free(oauth_path);
    free(key_path);
#ifdef METALBEAR_MODULE_SPACES
    free(space_path);
#endif
#ifdef METALBEAR_MODULE_VIDEO
    free(video_upload_path);
    free(video_parts_path);
#endif
    if (status != WF_OK) metalbear_account_context_close(ctx);
    return status;
}

wf_status metalbear_account_context_apply_quota_defaults(
    metalbear_account_context *ctx, uint64_t repo_bytes, uint64_t blob_bytes) {
    if (!ctx || !ctx->account) return WF_ERR_INVALID_ARG;
    uint64_t repo = 0, blob = 0;
    wf_status st = metalbear_account_get_quotas(ctx->account, &repo, &blob);
    if (st != WF_OK) return st;
    if (repo_bytes && !repo) repo = repo_bytes;
    if (blob_bytes && !blob) blob = blob_bytes;
    if (!repo && !blob) return WF_OK;
    return metalbear_account_set_quotas(ctx->account, repo, blob);
}

void metalbear_account_context_set_blob_lifecycle(
    metalbear_account_context *ctx, metalbear_blob_lifecycle *lifecycle) {
    if (!ctx || !ctx->blobs || !ctx->did) return;
    metalbear_blob_store_set_lifecycle(ctx->blobs, lifecycle, ctx->did);
    /* Re-seed usage: a temporary upload must not consume quota, while blobs
     * on disk before schema 7 are reconciled as durable by the sweep. */
    metalbear_blob_store_set_quota_account(ctx->blobs, ctx->account);
}

void metalbear_account_context_close(metalbear_account_context *ctx) {
    if (!ctx) return;
    if (ctx->repo) metalbear_repo_store_free(ctx->repo);
#ifdef METALBEAR_MODULE_VIDEO
    if (ctx->video_uploads)
        metalbear_video_upload_store_free(ctx->video_uploads);
#endif
    if (ctx->blobs) metalbear_blob_store_free(ctx->blobs);
    if (ctx->auth) metalbear_auth_store_free(ctx->auth);
#ifdef METALBEAR_MODULE_SPACES
    metalbear_space_store_free(ctx->spaces);
#endif
    if (ctx->account) metalbear_account_store_free(ctx->account);
    if (ctx->sequencer && ctx->owns_sequencer)
        metalbear_sequencer_free(ctx->sequencer);
    if (ctx->key_rotation) metalbear_key_rotation_free(ctx->key_rotation);
    free(ctx->did);
    free(ctx->handle);
    free(ctx->data_directory);
    free(ctx);
}
