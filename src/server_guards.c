/* Per-request guards: takedown and deactivation checks, rate limits and the
 * repo access guard. */

#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "server_internal.h"

#include "server/includes.h"

#include "metalbear/handle/reserved.h"
#include "wolfram/identity.h"

/* Logging lives in log.c so the daemon shares it: see metalbear/log.h. */

/* ---- admin / refpds config (mirrors refpds PDS_* env) ---- */

/* struct metalbear_server is defined in server_internal.h, shared with the
 * route-handler modules this file delegates to (src/admin/, etc.). */

wf_status set_json(wf_xrpc_response *response, cJSON *root) {
    if (!root) return WF_ERR_ALLOC;
    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json) return WF_ERR_ALLOC;
    wf_xrpc_response_set_content_type(response, "application/json");
    wf_xrpc_response_set_body(response, json, strlen(json));
    free(json);
    return WF_OK;
}

/* Parse an integer query parameter. XRPC query params always arrive as
 * strings (wf_server_qs_iter), so cJSON_IsNumber checks silently drop
 * them; accept both string and number forms. Returns `fallback` when
 * absent or unparsable, clamped to [min, max]. */
int query_param_int(const cJSON *params, const char *name, int fallback,
                    int min, int max) {
    const cJSON *p =
        params ? cJSON_GetObjectItemCaseSensitive(params, name) : NULL;
    long v = fallback;
    if (cJSON_IsNumber(p)) {
        v = (long)p->valuedouble;
    } else if (cJSON_IsString(p) && p->valuestring[0]) {
        char *end = NULL;
        long parsed = strtol(p->valuestring, &end, 10);
        if (*end != '\0') return fallback;
        v = parsed;
    }
    if (v < min) v = min;
    if (v > max) v = max;
    return (int)v;
}

bool query_param_bool(const cJSON *params, const char *name, bool fallback) {
    const cJSON *p =
        params ? cJSON_GetObjectItemCaseSensitive(params, name) : NULL;
    if (cJSON_IsBool(p)) return cJSON_IsTrue(p);
    if (cJSON_IsString(p) && p->valuestring[0]) {
        if (strcmp(p->valuestring, "true") == 0 ||
            strcmp(p->valuestring, "1") == 0)
            return true;
        if (strcmp(p->valuestring, "false") == 0 ||
            strcmp(p->valuestring, "0") == 0)
            return false;
    }
    return fallback;
}

/* ---- Custom-domain handle policy (issue #250) -------------------------- */

/* Walk a comma-separated dotted-suffix list, trimming blanks exactly as the
 * admission lists do. The list is configuration, not account state. */
static const char *next_custom_domain(const char *list, size_t *out_len) {
    if (!list) {
        *out_len = 0;
        return NULL;
    }
    const char *p = list;
    while (*p == ' ' || *p == '\t' || *p == ',') p++;
    if (!*p) {
        *out_len = 0;
        return NULL;
    }
    const char *start = p;
    while (*p && *p != ',') p++;
    size_t len = (size_t)(p - start);
    while (len && (start[len - 1] == ' ' || start[len - 1] == '\t')) len--;
    if (!len) return next_custom_domain(p, out_len);
    *out_len = len;
    return start;
}

bool metalbear_custom_domain_config_valid(const char *domains, char *err,
                                          size_t err_len) {
    size_t len = 0;
    const char *item = domains;
    while ((item = next_custom_domain(item, &len)) != NULL) {
        if (len < 2 || item[0] != '.') {
            if (err && err_len)
                snprintf(err, err_len,
                         "handles.allowed_custom_domains entries must be "
                         "domain suffixes starting with '.'");
            return false;
        }
        for (size_t i = 0; i < len; i++) {
            if (item[i] == ' ' || item[i] == '\t') {
                if (err && err_len)
                    snprintf(err, err_len,
                             "handles.allowed_custom_domains entries must "
                             "not contain whitespace");
                return false;
            }
        }
        item += len;
    }
    return true;
}

bool metalbear_handle_is_host_domain(const metalbear_server *server,
                                     const char *handle) {
    if (!server || !handle || !*handle) return false;
    size_t handle_length = strlen(handle);
    size_t domain_length =
        server->user_domain ? strlen(server->user_domain) : 0;
    return domain_length != 0 && handle_length > domain_length &&
           strcmp(handle + handle_length - domain_length,
                  server->user_domain) == 0;
}

bool metalbear_handle_is_allowed_custom_domain(const metalbear_server *server,
                                               const char *handle) {
    if (!server || !server->allow_custom_domains || !handle || !*handle)
        return false;
    if (wf_syntax_handle_validate(handle) != WF_OK) return false;
    if (metalbear_handle_is_host_domain(server, handle)) return false;

    const char *list = server->allowed_custom_domains;
    if (!list || !*list) return true;
    size_t handle_length = strlen(handle);
    size_t len = 0;
    const char *item = list;
    while ((item = next_custom_domain(item, &len)) != NULL) {
        /* The leading dot also prevents a bare suffix from matching the tail
         * of a label (".example.com" cannot accept "notexample.com"). */
        if (handle_length > len &&
            strcmp(handle + handle_length - len, item) == 0)
            return true;
        item += len;
    }
    return false;
}

bool metalbear_handle_domain_supported(const metalbear_server *server,
                                       const char *handle) {
    return metalbear_handle_is_host_domain(server, handle) ||
           metalbear_handle_is_allowed_custom_domain(server, handle);
}

bool metalbear_handle_requires_ownership_verification(
    const metalbear_server *server, const char *handle) {
    return metalbear_handle_is_allowed_custom_domain(server, handle);
}

/* Test-only seam: production always resolves through Wolfram. */
metalbear_handle_resolver_fn metalbear_test_handle_resolver = NULL;

wf_status metalbear_verify_handle_ownership(const metalbear_server *server,
                                            const char *handle,
                                            const char *expected_did) {
    if (!server || !handle || !*handle || !expected_did || !*expected_did)
        return WF_ERR_INVALID_ARG;
    if (!metalbear_handle_requires_ownership_verification(server, handle))
        return WF_OK;

    char *resolved_did = NULL;
    wf_status status = WF_OK;
    if (metalbear_test_handle_resolver) {
        status =
            metalbear_test_handle_resolver(handle, expected_did, &resolved_did);
    } else {
        /* Handle resolution builds absolute DNS/well-known URLs, so only a
         * live client object is needed; its base URL is never used here. */
        wf_xrpc_client *client = wf_xrpc_client_new("https://localhost");
        if (!client) return WF_ERR_ALLOC;
        status = wf_handle_resolve(client, handle, &resolved_did);
        wf_xrpc_client_free(client);
    }
    if (status != WF_OK) {
        free(resolved_did);
        return status;
    }
    if (!resolved_did || strcmp(resolved_did, expected_did) != 0) {
        free(resolved_did);
        return WF_ERR_VALIDATION;
    }
    free(resolved_did);
    return WF_OK;
}

bool metalbear_verify_handle_ownership_or_respond(metalbear_server *server,
                                                  wf_xrpc_response *response,
                                                  const char *handle,
                                                  const char *expected_did) {
    if (!metalbear_handle_requires_ownership_verification(server, handle))
        return true;
    if (metalbear_verify_handle_ownership(server, handle, expected_did) ==
        WF_OK)
        return true;
    wf_xrpc_response_set_error(
        response, 400, "InvalidRequest",
        "custom-domain handle did not resolve to this account's DID");
    return false;
}

/* ---- Handle availability (com.atproto.temp.* and signup) --------------- */

bool handle_syntax_and_domain_valid(metalbear_server *server,
                                    const char *handle) {
    if (!server || !handle || !*handle) return false;
    if (wf_syntax_handle_validate(handle) != WF_OK) return false;
    if (metalbear_handle_is_host_domain(server, handle)) {
        /* The 3–18 label rule is a host-minted signup constraint, not an AT
         * Protocol handle rule: custom domains can have any valid label. */
        size_t handle_length = strlen(handle);
        size_t label_length = handle_length - strlen(server->user_domain);
        return label_length >= 3 && label_length <= 18;
    }
    return metalbear_handle_is_allowed_custom_domain(server, handle);
}

bool handle_is_reserved_now(metalbear_server *server, const char *handle) {
    if (!server || !handle || !*handle) return false;
    /* Static service labels protect the host's own zone only. A label such as
     * `admin.example.net` is the domain owner's choice; it must prove control
     * of the domain instead. Dynamic operator reservations stay global. */
    if (metalbear_handle_is_host_domain(server, handle) &&
        metalbear_handle_is_reserved(handle, server->user_domain))
        return true;
    bool reserved = false;
    if (server->registry && metalbear_account_registry_is_handle_reserved(
                                server->registry, handle, &reserved) == WF_OK)
        return reserved;
    return false;
}

bool handle_is_available_for_signup(metalbear_server *server,
                                    const char *handle,
                                    const char *except_did) {
    if (!handle_syntax_and_domain_valid(server, handle)) return false;
    if (handle_is_reserved_now(server, handle)) return false;
    metalbear_account_entry *existing = NULL;
    wf_status status = server->registry
                           ? metalbear_account_registry_find_by_handle(
                                 server->registry, handle, &existing)
                           : WF_ERR_NOT_FOUND;
    if (status != WF_OK) return true;
    bool taken = existing && (!except_did || !existing->did ||
                              strcmp(existing->did, except_did) != 0);
    metalbear_account_entry_free(existing);
    return !taken;
}

/* The takedown ref recorded against an account, or NULL. Caller frees. */
char *account_takedown_ref(metalbear_server *server, const char *did) {
    char *ref = NULL;
    if (!did || !did[0]) return NULL;
    metalbear_account_registry_get_takedown(server->registry, did, NULL, NULL,
                                            &ref);
    return ref;
}

/*
 * The account status the lexicons report, mirroring the reference PDS's
 * formatAccountStatus: a takedown outranks a deactivation, and an active
 * account carries no `status` at all. Returns NULL when active, and writes
 * the accompanying `active` boolean through `out_active`.
 */
const char *account_status_string(metalbear_server *server,
                                  metalbear_account_context *acct,
                                  bool *out_active) {
    char *ref = account_takedown_ref(server, acct->did);
    bool taken_down = ref != NULL;
    free(ref);
    bool active = !taken_down && metalbear_account_is_active(acct->account);
    if (out_active) *out_active = active;
    if (taken_down) return "takendown";
    return active ? NULL : "deactivated";
}

/* Whether the account is taken down, which no bearer token may act through. */
bool account_is_taken_down(metalbear_server *server, const char *did) {
    char *ref = account_takedown_ref(server, did);
    bool taken_down = ref != NULL;
    free(ref);
    return taken_down;
}

/*
 * The reference PDS's assertRepoAvailability, which every sync read runs
 * before touching the repository. A taken-down repository reports a different
 * error from a deactivated one because the two mean opposite things to a
 * consumer: one is a moderation action by this host, the other the account
 * holder's own choice, and a relay backfilling decides whether to retry on
 * exactly that distinction. Returns false with the response already filled in.
 */
bool assert_repo_available(metalbear_server *server,
                           metalbear_account_context *acct,
                           const wf_xrpc_request *request,
                           wf_xrpc_response *response) {
    if (!acct) {
        wf_xrpc_response_set_error(response, 400, "RepoNotFound",
                                   "Could not find repo");
        return false;
    }
    /* The account itself always sees its own repository. */
    if (request->authed_subject && acct->did &&
        strcmp(request->authed_subject, acct->did) == 0)
        return true;
    char *ref = account_takedown_ref(server, acct->did);
    if (ref) {
        free(ref);
        wf_xrpc_response_set_error(response, 400, "RepoTakendown",
                                   "Repo has been takendown");
        return false;
    }
    if (!metalbear_account_is_active(acct->account)) {
        wf_xrpc_response_set_error(response, 400, "RepoDeactivated",
                                   "Repo has been deactivated");
        return false;
    }
    return true;
}

/* Sum of per-operation costs for an applyWrites batch, matching
 * rate-limits.ts's ratelimitPoints exactly: 3 per create, 2 per update, 1
 * per delete (and, matching its own `else` fallthrough, 1 for anything else
 * too — an unrecognized op is still one write attempt). Returns 0 (no extra
 * charge) when `params` carries no `writes` array at all; applyWrites'
 * handler rejects that shape on its own regardless of rate limiting. */
static unsigned int apply_writes_rate_limit_cost(const cJSON *params) {
    const cJSON *writes =
        params ? cJSON_GetObjectItemCaseSensitive(params, "writes") : NULL;
    if (!cJSON_IsArray(writes)) return 0;
    unsigned int cost = 0;
    const cJSON *op = NULL;
    cJSON_ArrayForEach(op, writes) {
        const cJSON *type = cJSON_GetObjectItemCaseSensitive(op, "$type");
        const char *t = cJSON_IsString(type) ? type->valuestring : "";
        if (strcmp(t, "com.atproto.repo.applyWrites#create") == 0) {
            cost += 3;
        } else if (strcmp(t, "com.atproto.repo.applyWrites#update") == 0) {
            cost += 2;
        } else {
            cost += 1;
        }
    }
    return cost;
}

/* The repo-write cost this request charges against the shared
 * repo-write-hour/-day buckets (rate-limits.ts): 3/2/1 for a single
 * createRecord/putRecord/deleteRecord, the summed per-operation cost for an
 * applyWrites batch, or 0 for every other route this guard also covers
 * (reads, describeRepo, etc.), which this rate limit does not apply to. */
static unsigned int repo_write_rate_limit_cost(const wf_xrpc_request *req) {
    const char *nsid = req->nsid ? req->nsid : "";
    if (strcmp(nsid, "com.atproto.repo.createRecord") == 0) return 3;
    if (strcmp(nsid, "com.atproto.repo.putRecord") == 0) return 2;
    if (strcmp(nsid, "com.atproto.repo.deleteRecord") == 0) return 1;
    if (strcmp(nsid, "com.atproto.repo.applyWrites") == 0)
        return apply_writes_rate_limit_cost(req->params);
    return 0;
}

/*
 * The repository layer's access guard, consulted by every route registered
 * through metalbear_xrpc_server_register_pds_repo_resolver_ex. A read of the
 * repository as a whole reports the availability errors; a single record
 * reads as absent, which is both what the reference answers and the only
 * thing `com.atproto.repo.getRecord` can say about a moderated record.
 */
bool metalbear_repo_access_guard(void *ctx, const wf_xrpc_request *req,
                                 const char *record_uri,
                                 wf_xrpc_response *resp) {
    metalbear_server *server = ctx;
    if (record_uri) {
        char *ref = NULL;
        metalbear_account_registry_get_takedown(server->registry, NULL,
                                                record_uri, NULL, &ref);
        if (!ref) return true;
        free(ref);
        wf_xrpc_response_set_error(resp, 400, "RecordNotFound",
                                   "Could not locate record");
        return false;
    }
    metalbear_account_context *acct = resolve_request_context(server, req);
    /* An unresolvable account is the handler's own error to report, in the
     * terms its lexicon uses. */
    if (!acct) return true;
    if (!assert_repo_available(server, acct, req, resp)) return false;

    unsigned int write_cost = repo_write_rate_limit_cost(req);
    if (write_cost > 0 &&
        !check_endpoint_rate_limit(server->rl_repo_write_hour,
                                   server->rl_repo_write_day, acct->did,
                                   write_cost, resp)) {
        return false;
    }
    return true;
}

/*
 * Consume from up to two rate-limiter tiers under the same key, matching the
 * reference PDS's MethodRateLimit[] semantics for multi-tier endpoints
 * (createSession, requestPasswordReset, requestAccountDelete,
 * requestEmailConfirmation, requestEmailUpdate): every tier is always
 * charged — never short-circuited on the first hit — and the request is
 * rejected if any tier is empty, reporting whichever tier's retry-after is
 * longest. `tier_b` may be NULL for a single-tier check.
 *
 * Always sets RateLimit-Limit/Remaining/Reset/Policy on `response` — success
 * or rejection — reporting whichever tier has fewer points remaining,
 * matching the reference's CombinedRateLimiter ("lowest wins";
 * rate-limiter.ts). On rejection also fills the same
 * {"error":"RateLimitExceeded",...} body and Retry-After header Wolfram's
 * own built-in limiter uses, and returns false; returns true otherwise.
 */
bool check_endpoint_rate_limit(wf_rate_limiter *tier_a, wf_rate_limiter *tier_b,
                               const char *key, unsigned int cost,
                               wf_xrpc_response *response) {
    if (!key) key = "unknown";
    if (cost == 0) cost = 1;
    wf_rate_limiter *tiers[2] = {tier_a, tier_b};
    wf_rate_limit_status statuses[2] = {0};
    wf_status results[2] = {WF_OK, WF_OK};
    bool limited = false;
    int reported = -1;

    for (int i = 0; i < 2; i++) {
        if (!tiers[i]) continue;
        results[i] =
            wf_rate_limiter_consume_status(tiers[i], key, cost, &statuses[i]);
        if (results[i] != WF_OK) limited = true;
        if (reported < 0 ||
            statuses[i].remaining < statuses[reported].remaining) {
            reported = i;
        }
    }

    if (reported >= 0) {
        char num[16];
        snprintf(num, sizeof(num), "%u", statuses[reported].limit);
        wf_xrpc_response_add_header(response, "RateLimit-Limit", num);
        snprintf(num, sizeof(num), "%u", statuses[reported].reset_at);
        wf_xrpc_response_add_header(response, "RateLimit-Reset", num);
        snprintf(num, sizeof(num), "%u", statuses[reported].remaining);
        wf_xrpc_response_add_header(response, "RateLimit-Remaining", num);
        snprintf(num, sizeof(num), "%u;w=%u", statuses[reported].limit,
                 statuses[reported].duration_seconds);
        wf_xrpc_response_add_header(response, "RateLimit-Policy", num);
    }

    if (!limited) return true;

    /* Retry-After: the furthest-out reset among the tiers that actually
     * rejected this request. */
    time_t now = time(NULL);
    unsigned int retry_after = 0;
    int limiting = -1;
    for (int i = 0; i < 2; i++) {
        if (!tiers[i] || results[i] == WF_OK) continue;
        unsigned int ra = statuses[i].reset_at > (unsigned int)now
                              ? statuses[i].reset_at - (unsigned int)now
                              : 1;
        if (ra > retry_after) {
            retry_after = ra;
            limiting = i;
        }
    }
    /* Say both the next allowed time and the full allowance. Retry-After is
     * the next allowed time: the bucket refills one point at a time, so a
     * request after that is accepted, and a longer wait is not required. The
     * full allowance is back within duration_seconds of an empty bucket. */
    char message[256];
    snprintf(message, sizeof(message),
             "Rate limit exceeded: %u requests per %u seconds. The next "
             "request is allowed in %u seconds, and the full allowance is back "
             "within %u seconds.",
             statuses[limiting].limit, statuses[limiting].duration_seconds,
             retry_after, statuses[limiting].duration_seconds);
    wf_xrpc_response_set_error(response, 429, "RateLimitExceeded", message);
    char ra_str[16];
    snprintf(ra_str, sizeof(ra_str), "%u", retry_after);
    wf_xrpc_response_add_header(response, "Retry-After", ra_str);
    return false;
}
