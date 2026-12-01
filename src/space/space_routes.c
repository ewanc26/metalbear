/*
 * space_routes.c — com.atproto.space.* for personal spaces.
 *
 * What is served: creating, reading, listing and deleting a space whose
 * authority is the caller, and the caller's own records in it. There is no
 * sharing: no other policy, no space credential, no sync and no blobs.
 */
#define _POSIX_C_SOURCE 200809L

#include "space_routes.h"
#include "../repo/record_checks.h"

#include "metalbear/account/account.h"
#include "metalbear/account/account_context.h"
#include "metalbear/oauth/space_scope.h"
#include "metalbear/repo/blob_store.h"
#include "metalbear/repo/repo_store.h"
#include "metalbear/repo/space_store.h"
#include "wolfram/repo/cid.h"
#include "wolfram/spaces/uri.h"
#include "wolfram/syntax.h"
#include "wolfram/tid.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PERSONAL_POLICY "com.atproto.personalspace.policy"

static void fail(wf_xrpc_response *resp, int status, const char *name,
                 const char *message) {
    wf_xrpc_response_set_error(resp, status, name, message);
}

static void invalid(wf_xrpc_response *resp, const char *message) {
    fail(resp, 400, "InvalidRequest", message);
}

static wf_status internal(wf_xrpc_response *resp) {
    fail(resp, 500, "InternalServerError", "space storage failed");
    return WF_OK;
}

/* Send and free `body`. */
static wf_status reply(wf_xrpc_response *resp, cJSON *body) {
    char *json = body ? cJSON_PrintUnformatted(body) : NULL;
    cJSON_Delete(body);
    if (!json) return WF_ERR_ALLOC;
    wf_xrpc_response_set_body(resp, json, strlen(json));
    free(json);
    return WF_OK;
}

static const char *text(const wf_xrpc_request *req, const char *name) {
    const cJSON *item =
        req->params ? cJSON_GetObjectItemCaseSensitive(req->params, name)
                    : NULL;
    return cJSON_IsString(item) ? item->valuestring : NULL;
}

/* The authenticated account's store, or NULL with the error set. */
static metalbear_account_context *caller(metalbear_server *server,
                                         const wf_xrpc_request *req,
                                         wf_xrpc_response *resp) {
    metalbear_account_context *acct =
        req->authed_subject ? context_for_did(server, req->authed_subject)
                            : NULL;
    if (!acct || !acct->spaces) {
        fail(resp, 401, "AuthenticationRequired", "Authentication required");
        return NULL;
    }
    return acct;
}

/* May this request do `op` on the space? A session may do anything; an OAuth
 * token needs a matching permission. Sets no error. */
static bool permitted(metalbear_server *server, const wf_xrpc_request *req,
                      const char *type, const char *authority, const char *skey,
                      mb_space_op op, const char *collection) {
    char *scope = NULL;
    if (!request_oauth_scope(req, &scope)) return true;
    mb_space_request wanted = {.type = type,
                               .authority = authority,
                               .skey = skey,
                               .op = op,
                               .collection = collection};
    bool allowed = mb_scope_allows_space(scope, req->authed_subject,
                                         server->lexicons, &wanted);
    free(scope);
    return allowed;
}

static void denied(wf_xrpc_response *resp) {
    fail(resp, 403, "Forbidden", "Missing required space permission");
}

/* The `space` parameter as a parsed space reference. */
static const char *space_param(const wf_xrpc_request *req,
                               wf_xrpc_response *resp, wf_space_uri *out) {
    const char *space = text(req, "space");
    if (!space || wf_space_uri_parse(space, out) != WF_OK) {
        invalid(resp, "space must be a space reference");
        return NULL;
    }
    if (out->author) {
        wf_space_uri_free(out);
        invalid(resp, "space must be a space reference, not a record URI");
        return NULL;
    }
    return space;
}

static bool is_authority(const wf_space_uri *ref,
                         const metalbear_account_context *acct) {
    return strcmp(ref->authority, acct->did) == 0;
}

static bool charge_write(metalbear_server *server, const char *did,
                         unsigned int cost, wf_xrpc_response *resp) {
    return check_endpoint_rate_limit(
        server->rl_repo_write_hour, server->rl_repo_write_day, did, cost, resp);
}

static wf_status h_create_space(void *ctx, const wf_xrpc_request *req,
                                wf_xrpc_response *resp) {
    metalbear_server *server = ctx;
    metalbear_account_context *acct = caller(server, req, resp);
    if (!acct) return WF_OK;
    const char *type = text(req, "spaceType");
    const char *skey = text(req, "skey");
    const cJSON *policy =
        req->params ? cJSON_GetObjectItemCaseSensitive(req->params, "policy")
                    : NULL;
    const cJSON *kind =
        policy ? cJSON_GetObjectItemCaseSensitive(policy, "$type") : NULL;
    if (!type || !wf_syntax_nsid_is_valid(type) || !cJSON_IsString(kind)) {
        invalid(resp, "spaceType and policy are required");
        return WF_OK;
    }
    if (strcmp(kind->valuestring, PERSONAL_POLICY) != 0) {
        fail(resp, 400, "UnsupportedPolicy",
             "only " PERSONAL_POLICY " is supported");
        return WF_OK;
    }
    char generated[15];
    if (!skey) {
        if (wf_tid_now(generated) != WF_OK) return internal(resp);
        skey = generated;
    }
    char *space = NULL;
    if (!wf_syntax_record_key_is_valid(skey) ||
        wf_space_ref_format(acct->did, type, skey, &space) != WF_OK) {
        invalid(resp, "invalid space key");
        return WF_OK;
    }
    if (!permitted(server, req, type, acct->did, skey, MB_SPACE_MANAGE_CREATE,
                   NULL)) {
        denied(resp);
        free(space);
        return WF_OK;
    }
    if (!charge_write(server, acct->did, 3, resp)) {
        free(space);
        return WF_OK;
    }
    wf_status st = metalbear_space_store_create(acct->spaces, space, type);
    if (st == WF_ERR_CONFLICT) {
        fail(resp, 400, "SpaceAlreadyExists", "Space already exists");
    } else if (st != WF_OK) {
        free(space);
        return internal(resp);
    }
    cJSON *out = NULL;
    if (st == WF_OK) {
        out = cJSON_CreateObject();
        cJSON_AddStringToObject(out, "space", space);
    }
    free(space);
    return st == WF_OK ? reply(resp, out) : WF_OK;
}

/* getSpace and deleteSpace: the caller must be the authority of a space that
 * exists. Returns the space reference, or NULL with the error set. */
static const char *own_space(metalbear_server *server,
                             metalbear_account_context *acct,
                             const wf_xrpc_request *req, wf_xrpc_response *resp,
                             mb_space_op op) {
    wf_space_uri ref = {0};
    const char *space = space_param(req, resp, &ref);
    if (!space) return NULL;
    bool allowed =
        permitted(server, req, ref.type, ref.authority, ref.skey, op, NULL);
    bool authority = is_authority(&ref, acct);
    wf_space_uri_free(&ref);
    if (!allowed) {
        denied(resp);
        return NULL;
    }
    if (!authority) {
        fail(resp, 400, "NotAuthorized", "Not the space authority");
        return NULL;
    }
    wf_status st = metalbear_space_store_exists(acct->spaces, space);
    if (st == WF_ERR_NOT_FOUND)
        fail(resp, 400, "SpaceNotFound", "Space not found");
    else if (st != WF_OK)
        internal(resp);
    return st == WF_OK ? space : NULL;
}

static wf_status h_get_space(void *ctx, const wf_xrpc_request *req,
                             wf_xrpc_response *resp) {
    metalbear_account_context *acct = caller(ctx, req, resp);
    if (!acct) return WF_OK;
    const char *space = own_space(ctx, acct, req, resp, MB_SPACE_READ_SELF);
    if (!space) return WF_OK;
    cJSON *out = cJSON_CreateObject();
    cJSON_AddStringToObject(out, "space", space);
    cJSON *policy = cJSON_AddObjectToObject(out, "policy");
    cJSON_AddStringToObject(policy, "$type", PERSONAL_POLICY);
    return reply(resp, out);
}

static wf_status h_delete_space(void *ctx, const wf_xrpc_request *req,
                                wf_xrpc_response *resp) {
    metalbear_server *server = ctx;
    metalbear_account_context *acct = caller(server, req, resp);
    if (!acct) return WF_OK;
    const char *space =
        own_space(server, acct, req, resp, MB_SPACE_MANAGE_DELETE);
    if (!space || !charge_write(server, acct->did, 1, resp)) return WF_OK;
    if (metalbear_space_store_delete(acct->spaces, space) != WF_OK)
        return internal(resp);
    return reply(resp, cJSON_CreateObject());
}

/* A query integer in [1, max]; `fallback` when absent, 0 when invalid. */
static int limit_param(const wf_xrpc_request *req, int fallback, int max) {
    const cJSON *item =
        req->params ? cJSON_GetObjectItemCaseSensitive(req->params, "limit")
                    : NULL;
    if (!item) return fallback;
    long value = 0;
    if (cJSON_IsNumber(item)) {
        value = item->valueint;
    } else if (cJSON_IsString(item)) {
        char *end = NULL;
        value = strtol(item->valuestring, &end, 10);
        if (!end || *end) return 0;
    }
    return value >= 1 && value <= max ? (int)value : 0;
}

static wf_status h_list_spaces(void *ctx, const wf_xrpc_request *req,
                               wf_xrpc_response *resp) {
    metalbear_account_context *acct = caller(ctx, req, resp);
    if (!acct) return WF_OK;
    int limit = limit_param(req, 50, 100);
    if (!limit) {
        invalid(resp, "limit must be between 1 and 100");
        return WF_OK;
    }
    const char *authority = text(req, "spaceDid");
    const char *type = text(req, "spaceType");
    /* An unfiltered listing needs a wildcard grant. */
    if (!permitted(ctx, req, type ? type : "*", authority ? authority : "*",
                   "*", MB_SPACE_READ_SELF, NULL)) {
        denied(resp);
        return WF_OK;
    }
    cJSON *spaces = NULL;
    if (authority && strcmp(authority, acct->did) != 0) {
        spaces = cJSON_CreateArray();
    } else if (metalbear_space_store_list(acct->spaces, type,
                                          text(req, "cursor"), limit,
                                          &spaces) != WF_OK) {
        return internal(resp);
    }
    cJSON *out = cJSON_CreateObject();
    if (cJSON_GetArraySize(spaces) == limit) {
        const cJSON *last = cJSON_GetArrayItem(spaces, limit - 1);
        cJSON_AddStringToObject(
            out, "cursor",
            cJSON_GetObjectItemCaseSensitive(last, "space")->valuestring);
    }
    cJSON_AddItemToObject(out, "spaces", spaces);
    return reply(resp, out);
}

/* A record route's operations: any one permitted admits the request. */
#define OP(op) (1u << (op))

/* The parameters every record route shares. */
typedef struct record_target {
    metalbear_account_context *acct;
    const char *space;
    const char *collection;
    const char *rkey; /* NULL when absent */
    unsigned allowed; /* the asked-for operations this request may do */
} record_target;

/*
 * Resolve the caller, `space`, `repo` and `collection`. A write names the
 * caller's own repo or is refused; a read of any other repo answers as an
 * absent one does, so it says nothing about who holds data in a space. Only
 * spaces the caller is the authority of exist here.
 */
static bool record_request(metalbear_server *server, const wf_xrpc_request *req,
                           wf_xrpc_response *resp, unsigned ops,
                           bool need_collection, record_target *out) {
    bool write = ops != OP(MB_SPACE_READ_SELF);
    out->acct = caller(server, req, resp);
    if (!out->acct) return false;
    wf_space_uri ref = {0};
    out->space = space_param(req, resp, &ref);
    if (!out->space) return false;
    bool authority = is_authority(&ref, out->acct);
    out->allowed = 0;
    const char *wanted = text(req, "collection");
    for (int op = MB_SPACE_READ_SELF; op <= MB_SPACE_DELETE; op++) {
        if ((ops & OP(op)) && permitted(server, req, ref.type, ref.authority,
                                        ref.skey, (mb_space_op)op, wanted))
            out->allowed |= OP(op);
    }
    wf_space_uri_free(&ref);

    const char *repo = text(req, "repo");
    out->collection = text(req, "collection");
    out->rkey = text(req, "rkey");
    if (!repo || (need_collection && !out->collection) ||
        (out->collection && !wf_syntax_nsid_is_valid(out->collection))) {
        invalid(resp, "repo and a valid collection are required");
        return false;
    }
    if (strcmp(repo, out->acct->did) != 0) {
        if (write)
            fail(resp, 403, "Forbidden", "repo must match authenticated user");
        else
            fail(resp, 400, "RepoNotFound", "Could not find repo for DID");
        return false;
    }
    /* Before looking the space up, so a refusal says nothing about it. */
    if (!out->allowed) {
        denied(resp);
        return false;
    }
    if (out->rkey && !wf_syntax_record_key_is_valid(out->rkey)) {
        invalid(resp, "invalid record key");
        return false;
    }
    wf_status st =
        authority ? metalbear_space_store_exists(out->acct->spaces, out->space)
                  : WF_ERR_NOT_FOUND;
    if (st == WF_ERR_NOT_FOUND) {
        fail(resp, 400, "SpaceNotFound", "Space not found");
        return false;
    }
    if (st != WF_OK) {
        internal(resp);
        return false;
    }
    return true;
}

static void mark_blob(const char *cid, void *opaque) {
    (void)cid;
    *(bool *)opaque = true;
}

/* Records the PDS publishes from a space's configuration. */
static bool reserved_collection(const char *collection) {
    return strcmp(collection, "com.atproto.space.policy") == 0 ||
           strcmp(collection, "com.atproto.memberspace.member") == 0;
}

static wf_status write_record(metalbear_server *server,
                              const wf_xrpc_request *req,
                              wf_xrpc_response *resp, bool create_only) {
    if (!metalbear_check_record_body_size(req, resp)) return WF_OK;
    record_target t;
    unsigned ops = OP(MB_SPACE_CREATE);
    if (!create_only) ops |= OP(MB_SPACE_UPDATE);
    if (!record_request(server, req, resp, ops, true, &t)) return WF_OK;
    const cJSON *record =
        cJSON_GetObjectItemCaseSensitive(req->params, "record");
    if (!cJSON_IsObject(record) || (!create_only && !t.rkey)) {
        invalid(resp, "record and rkey are required");
        return WF_OK;
    }
    if (reserved_collection(t.collection)) {
        invalid(resp, "this collection is published by the PDS and cannot be "
                      "written directly");
        return WF_OK;
    }
    bool has_blob = false;
    metalbear_blob_walk_refs(record, mark_blob, &has_blob);
    if (has_blob) {
        invalid(resp, "blobs in space records are not supported yet");
        return WF_OK;
    }
    char generated[15];
    const char *rkey = t.rkey;
    if (!rkey) {
        if (wf_tid_now(generated) != WF_OK) return internal(resp);
        rkey = generated;
    }

    cJSON *value = cJSON_Duplicate(record, true);
    if (value && !cJSON_GetObjectItemCaseSensitive(value, "$type"))
        cJSON_AddStringToObject(value, "$type", t.collection);
    char *json = value ? cJSON_PrintUnformatted(value) : NULL;
    cJSON_Delete(value);
    if (!json) return WF_ERR_ALLOC;

    metalbear_validation_status validation;
    bool report = false;
    unsigned char *cbor = NULL;
    size_t cbor_len = 0;
    wf_cid cid;
    char *cid_text = NULL, *uri = NULL;
    uint64_t quota = 0, blob_quota = 0;
    wf_status result = WF_OK;
    if (!metalbear_check_rkey(rkey, resp) ||
        !metalbear_check_record(server->lexicons, req->params, t.collection,
                                json, resp, &validation, &report))
        goto done;
    if (metalbear_record_encode(json, &cbor, &cbor_len) != WF_OK) {
        invalid(resp, "record cannot be encoded");
        goto done;
    }
    if (wf_cid_of_block(cbor, cbor_len, &cid) != WF_OK ||
        !(cid_text = wf_cid_to_string(&cid)) ||
        wf_space_record_uri_format(t.space, t.acct->did, t.collection, rkey,
                                   &uri) != WF_OK ||
        metalbear_account_get_quotas(t.acct->account, &quota, &blob_quota) !=
            WF_OK) {
        result = internal(resp);
        goto done;
    }
    if (!charge_write(server, t.acct->did, create_only ? 3 : 2, resp))
        goto done;
    wf_status st = metalbear_space_store_put_record(
        t.acct->spaces, t.space, t.collection, rkey, cid_text, json,
        (t.allowed & OP(MB_SPACE_CREATE)) != 0,
        (t.allowed & OP(MB_SPACE_UPDATE)) != 0, quota);
    if (st == WF_ERR_PERMISSION || (st == WF_ERR_CONFLICT && !create_only)) {
        denied(resp);
    } else if (st == WF_ERR_CONFLICT) {
        fail(resp, 400, "RecordAlreadyExists", "Record already exists");
    } else if (st == WF_ERR_RATE_LIMIT) {
        invalid(resp, "account storage quota exceeded");
    } else if (st == WF_ERR_NOT_FOUND) {
        fail(resp, 400, "SpaceNotFound", "Space not found");
    } else if (st != WF_OK) {
        result = internal(resp);
    } else {
        cJSON *out = cJSON_CreateObject();
        cJSON_AddStringToObject(out, "uri", uri);
        cJSON_AddStringToObject(out, "cid", cid_text);
        if (report)
            cJSON_AddStringToObject(
                out, "validationStatus",
                validation == METALBEAR_VALIDATION_VALID ? "valid" : "unknown");
        result = reply(resp, out);
    }
done:
    free(json);
    free(cbor);
    free(cid_text);
    free(uri);
    return result;
}

static wf_status h_create_record(void *ctx, const wf_xrpc_request *req,
                                 wf_xrpc_response *resp) {
    return write_record(ctx, req, resp, true);
}

static wf_status h_put_record(void *ctx, const wf_xrpc_request *req,
                              wf_xrpc_response *resp) {
    return write_record(ctx, req, resp, false);
}

static wf_status h_delete_record(void *ctx, const wf_xrpc_request *req,
                                 wf_xrpc_response *resp) {
    metalbear_server *server = ctx;
    record_target t;
    if (!record_request(server, req, resp, OP(MB_SPACE_DELETE), true, &t))
        return WF_OK;
    if (!t.rkey) {
        invalid(resp, "rkey is required");
        return WF_OK;
    }
    if (reserved_collection(t.collection)) {
        invalid(resp, "this collection is published by the PDS and cannot be "
                      "written directly");
        return WF_OK;
    }
    if (!charge_write(server, t.acct->did, 1, resp)) return WF_OK;
    if (metalbear_space_store_delete_record(t.acct->spaces, t.space,
                                            t.collection, t.rkey) != WF_OK)
        return internal(resp);
    return reply(resp, cJSON_CreateObject());
}

static wf_status h_get_record(void *ctx, const wf_xrpc_request *req,
                              wf_xrpc_response *resp) {
    record_target t;
    if (!record_request(ctx, req, resp, OP(MB_SPACE_READ_SELF), true, &t))
        return WF_OK;
    if (!t.rkey) {
        invalid(resp, "rkey is required");
        return WF_OK;
    }
    char *cid = NULL, *json = NULL, *uri = NULL;
    wf_status st = metalbear_space_store_get_record(
        t.acct->spaces, t.space, t.collection, t.rkey, &cid, &json);
    if (st == WF_ERR_NOT_FOUND) {
        fail(resp, 400, "RecordNotFound", "Could not locate record");
        return WF_OK;
    }
    if (st != WF_OK ||
        wf_space_record_uri_format(t.space, t.acct->did, t.collection, t.rkey,
                                   &uri) != WF_OK) {
        free(cid);
        free(json);
        return internal(resp);
    }
    cJSON *out = cJSON_CreateObject();
    cJSON_AddStringToObject(out, "uri", uri);
    cJSON_AddStringToObject(out, "cid", cid);
    cJSON_AddItemToObject(out, "value", cJSON_Parse(json));
    free(cid);
    free(json);
    free(uri);
    return reply(resp, out);
}

static bool flag_param(const wf_xrpc_request *req, const char *name) {
    const cJSON *item =
        req->params ? cJSON_GetObjectItemCaseSensitive(req->params, name)
                    : NULL;
    return cJSON_IsTrue(item) ||
           (cJSON_IsString(item) && strcmp(item->valuestring, "true") == 0);
}

static wf_status h_list_records(void *ctx, const wf_xrpc_request *req,
                                wf_xrpc_response *resp) {
    record_target t;
    if (!record_request(ctx, req, resp, OP(MB_SPACE_READ_SELF), false, &t))
        return WF_OK;
    int limit = limit_param(req, 50, 1000);
    if (!limit) {
        invalid(resp, "limit must be between 1 and 1000");
        return WF_OK;
    }
    /* A cursor is "<collection>/<rkey>" of the last record returned. */
    char *after = NULL, *after_rkey = NULL;
    const char *cursor = text(req, "cursor");
    if (cursor) {
        after = strdup(cursor);
        if (!after) return WF_ERR_ALLOC;
        after_rkey = strchr(after, '/');
        if (!after_rkey) {
            free(after);
            fail(resp, 400, "InvalidCursor", "Invalid cursor");
            return WF_OK;
        }
        *after_rkey++ = '\0';
    }
    cJSON *records = NULL;
    wf_status st = metalbear_space_store_list_records(
        t.acct->spaces, t.space, t.collection, after, after_rkey, limit,
        flag_param(req, "excludeValues"), &records);
    free(after);
    if (st != WF_OK) return internal(resp);
    cJSON *out = cJSON_CreateObject();
    if (cJSON_GetArraySize(records) == limit) {
        const cJSON *last = cJSON_GetArrayItem(records, limit - 1);
        const char *collection =
            cJSON_GetObjectItemCaseSensitive(last, "collection")->valuestring;
        const char *rkey =
            cJSON_GetObjectItemCaseSensitive(last, "rkey")->valuestring;
        size_t size = strlen(collection) + strlen(rkey) + 2;
        char *next = malloc(size);
        if (next) {
            snprintf(next, size, "%s/%s", collection, rkey);
            cJSON_AddStringToObject(out, "cursor", next);
            free(next);
        }
    }
    cJSON_AddItemToObject(out, "records", records);
    return reply(resp, out);
}

wf_status metalbear_space_routes_register(metalbear_server *server) {
    static const struct {
        const char *nsid;
        wf_xrpc_procedure_handler handler;
    } writes[] = {
        {"com.atproto.space.createSpace", h_create_space},
        {"com.atproto.space.deleteSpace", h_delete_space},
        {"com.atproto.space.createRecord", h_create_record},
        {"com.atproto.space.putRecord", h_put_record},
        {"com.atproto.space.deleteRecord", h_delete_record},
    };
    for (size_t i = 0; i < sizeof(writes) / sizeof(writes[0]); i++) {
        wf_status st = metalbear_register_write_procedure(
            server->xrpc, writes[i].nsid, writes[i].handler, server);
        if (st != WF_OK) return st;
    }
    wf_status st = wf_xrpc_server_register_query(
        server->xrpc, "com.atproto.space.getSpace", h_get_space, server);
    if (st == WF_OK)
        st = wf_xrpc_server_register_query(server->xrpc,
                                           "com.atproto.space.listSpaces",
                                           h_list_spaces, server);
    if (st == WF_OK)
        st = wf_xrpc_server_register_query(
            server->xrpc, "com.atproto.space.getRecord", h_get_record, server);
    if (st == WF_OK)
        st = wf_xrpc_server_register_query(server->xrpc,
                                           "com.atproto.space.listRecords",
                                           h_list_records, server);
    return st;
}
