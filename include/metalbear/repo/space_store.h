/*
 * space_store.h — one account's AT Protocol Spaces data (spaces.sqlite3).
 *
 * Space records are private. They live apart from the public repository: no
 * MST, no commit signature, no sequencer event, and nothing here is reachable
 * from com.atproto.repo.* or com.atproto.sync.*.
 *
 * `space` is a space reference, at:space/<authority>/<type>/<skey>, which the
 * caller has already validated. Every call takes the store's mutex. String and
 * cJSON outputs are caller-owned.
 */
#ifndef METALBEAR_SPACE_STORE_H
#define METALBEAR_SPACE_STORE_H

#include "wolfram/xrpc.h"

#include <cJSON.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct metalbear_space_store metalbear_space_store;

wf_status metalbear_space_store_open(const char *path,
                                     metalbear_space_store **out);
void metalbear_space_store_free(metalbear_space_store *store);

/* WF_ERR_CONFLICT when the space already exists. */
wf_status metalbear_space_store_create(metalbear_space_store *store,
                                       const char *space, const char *type);

/* WF_OK when the space exists, WF_ERR_NOT_FOUND when it does not. */
wf_status metalbear_space_store_exists(metalbear_space_store *store,
                                       const char *space);

/* Remove the space and every record in it. */
wf_status metalbear_space_store_delete(metalbear_space_store *store,
                                       const char *space);

/*
 * Spaces in reference order, after `cursor` (NULL from the start), at most
 * `limit`. *out is an array of {space, repoRev?, data?}.
 */
wf_status metalbear_space_store_list(metalbear_space_store *store,
                                     const char *type, const char *cursor,
                                     int limit, cJSON **out);

/*
 * Write one record. Replacing an existing record without `may_update` is
 * WF_ERR_CONFLICT; creating one without `may_create` is WF_ERR_PERMISSION.
 * `max_bytes` caps the stored record bytes across all spaces (0 = no cap);
 * exceeding it is WF_ERR_RATE_LIMIT. WF_ERR_NOT_FOUND when the space does not
 * exist.
 */
wf_status metalbear_space_store_put_record(
    metalbear_space_store *store, const char *space, const char *collection,
    const char *rkey, const char *cid, const char *record_json, bool may_create,
    bool may_update, uint64_t max_bytes);

/* Deleting an absent record succeeds. WF_ERR_NOT_FOUND: no such space. */
wf_status metalbear_space_store_delete_record(metalbear_space_store *store,
                                              const char *space,
                                              const char *collection,
                                              const char *rkey);

/* WF_ERR_NOT_FOUND when there is no such record. */
wf_status metalbear_space_store_get_record(metalbear_space_store *store,
                                           const char *space,
                                           const char *collection,
                                           const char *rkey, char **out_cid,
                                           char **out_record_json);

/*
 * Records ordered by collection then key, optionally from one collection,
 * after the position (after_collection, after_rkey) when both are given.
 * *out is an array of {collection, rkey, cid, value?}.
 */
wf_status metalbear_space_store_list_records(metalbear_space_store *store,
                                             const char *space,
                                             const char *collection,
                                             const char *after_collection,
                                             const char *after_rkey, int limit,
                                             bool exclude_values, cJSON **out);

#ifdef __cplusplus
}
#endif

#endif /* METALBEAR_SPACE_STORE_H */
