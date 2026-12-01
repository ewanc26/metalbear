/* Checks a record write goes through, shared by com.atproto.repo.* and
 * com.atproto.space.*. */
#ifndef METALBEAR_RECORD_CHECKS_H
#define METALBEAR_RECORD_CHECKS_H

#include "metalbear/repo/repo_store.h"

/* 1 when the request body is within the write limit, else 0 with a 413. */
int metalbear_check_record_body_size(const wf_xrpc_request *req,
                                     wf_xrpc_response *resp);

/* 1 when `rkey` is absent or acceptable, else 0 with the error set. */
int metalbear_check_rkey(const char *rkey, wf_xrpc_response *resp);

/* $type, legacy blob and lexicon checks, honouring `body`'s `validate`.
 * 1 when the record may be written, else 0 with the error set. */
int metalbear_check_record(const wf_lexicon_registry *lexicons,
                           const cJSON *body, const char *collection,
                           const char *record_json, wf_xrpc_response *resp,
                           metalbear_validation_status *out_status,
                           bool *out_report);

/* Canonical DAG-CBOR of a record object carrying $type. Caller frees. */
wf_status metalbear_record_encode(const char *record_json,
                                  unsigned char **out_cbor, size_t *out_len);

#endif /* METALBEAR_RECORD_CHECKS_H */
