#ifndef METALBEAR_BLOB_STORE_SERVER_H
#define METALBEAR_BLOB_STORE_SERVER_H

/* com.atproto.repo.uploadBlob XRPC handler for the full PDS server context
 * (account resolution, blob_upload_limit enforcement, takedown checks),
 * registered by server.c's metalbear_server_start against the definition in
 * blob_store_server.c. Not part of the public API — the resolver-less and
 * resolver-based single-store registrations embedders use directly are
 * declared in metalbear/repo/blob_store.h instead. */

#include "metalbear/repo/blob_store.h"
#include "metalbear/repo/repo_store.h"
#include "wolfram/xrpc_server.h"

#ifdef __cplusplus
extern "C" {
#endif

wf_status upload_blob(void *ctx, const wf_xrpc_request *request,
                      wf_xrpc_response *response);

/* Associate stored blobs with the records that already name them, for the
 * cases the write path cannot see: a blob uploaded after its record, and
 * records that arrive by import. `only_cid` limits it to one blob; NULL means
 * every blob. */
void metalbear_associate_existing_blobs(metalbear_repo_store *repo,
                                        metalbear_blob_store *blobs,
                                        const char *did, const char *only_cid);

#ifdef __cplusplus
}
#endif

#endif /* METALBEAR_BLOB_STORE_SERVER_H */
