/*
 * oauth_scope.c — OAuth scope parsing and matching for AT Protocol
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "metalbear/oauth/oauth_scope.h"
#include "metalbear/log.h"
#include "wolfram/syntax.h"
#include "wolfram/xrpc.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---- Static scope values ---- */

static const char *const STATIC_SCOPES[] = {
    MB_SCOPE_ATPROTO,
    MB_SCOPE_TRANSITION_EMAIL,
    MB_SCOPE_TRANSITION_GENERIC,
    MB_SCOPE_TRANSITION_CHAT,
};

static const size_t STATIC_SCOPE_COUNT =
    sizeof(STATIC_SCOPES) / sizeof(STATIC_SCOPES[0]);

/* ---- Helpers ---- */

static char *strdup_safe(const char *s) {
    return s ? strdup(s) : NULL;
}

static bool starts_with(const char *str, const char *prefix) {
    return str && prefix && strncmp(str, prefix, strlen(prefix)) == 0;
}

/* NSID syntax is Wolfram's (wf_syntax_nsid_is_valid): at least three
 * segments, a letters-only name segment, the length limits. */
static bool is_valid_nsid(const char *str) {
    return str && wf_syntax_nsid_is_valid(str) != 0;
}

/* "*" or a valid NSID -- an rpc: lxm entry. */
static bool is_valid_lxm(const char *str) {
    return str && (strcmp(str, "*") == 0 || is_valid_nsid(str));
}

/* "*" or an atproto DID reference: a bare DID, or "did...#fragment" with a
 * non-empty fragment and no second '#'. Matches AtprotoDidRefAbsolute /
 * isAtprotoDid from the reference closely enough for scope matching
 * purposes (mirrors server.c's own valid_service_audience). */
static bool is_valid_aud(const char *str) {
    if (!str) return false;
    if (strcmp(str, "*") == 0) return true;
    const char *fragment = strchr(str, '#');
    if (!fragment) return wf_syntax_did_is_valid(str);
    if (fragment == str || !fragment[1] || strchr(fragment + 1, '#'))
        return false;
    size_t len = (size_t)(fragment - str);
    char *did = malloc(len + 1);
    if (!did) return false;
    memcpy(did, str, len);
    did[len] = '\0';
    bool valid = wf_syntax_did_is_valid(did);
    free(did);
    return valid;
}

static bool is_identity_attr(const char *str) {
    return str && (strcmp(str, "handle") == 0 || strcmp(str, "*") == 0);
}

static bool is_account_attr(const char *str) {
    return str && (strcmp(str, "email") == 0 || strcmp(str, "repo") == 0 ||
                   strcmp(str, "status") == 0);
}

/* Accepts "type/subtype", "type/wildcard", or "wildcard/wildcard" -- no
 * embedded '*' except as the whole subtype, no spaces, exactly one '/'.
 * Mirrors oauth-scopes/lib/mime.ts's isAccept(). */
static bool is_valid_accept(const char *str) {
    if (!str || !*str) return false;
    if (strcmp(str, "*/*") == 0) return true;
    const char *slash = strchr(str, '/');
    if (!slash || slash == str || !slash[1]) return false;
    if (strchr(slash + 1, '/')) return false; /* more than one slash */
    if (strchr(str, ' ')) return false;
    const char *star = strchr(str, '*');
    if (!star) return true;
    /* A '*' is only allowed as the entire subtype (type/wildcard). */
    return slash[1] == '*' && slash[2] == '\0';
}

/* ---- Generic query-string parsing (shared by identity/account/blob/rpc) --
 *
 * Each dynamic scope type has exactly one "positional" param (the text
 * between ':' and '?', e.g. the attr in "identity:handle") plus zero or more
 * named params after '?' (e.g. "action" in "account:email?action=manage").
 * A param may be given positionally OR by name, never both -- mirrors the
 * reference parser's own rule ("Positional parameter cannot be used with
 * named parameters", lib/parser.ts). */

typedef struct qparam {
    char *key;
    char *value;
} qparam;

static void query_free(qparam *params, size_t count) {
    if (!params) return;
    for (size_t i = 0; i < count; i++) {
        free(params[i].key);
        free(params[i].value);
    }
    free(params);
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decodes `len` bytes into an owned string. `plus_is_space` follows
 * the form encoding used by query parameters. NULL on a malformed escape, an
 * encoded NUL or allocation failure. */
static char *percent_decode(const char *s, size_t len, bool plus_is_space) {
    char *out = malloc(len + 1);
    if (!out) return NULL;
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '%') {
            int hi = i + 2 < len ? hex_value(s[i + 1]) : -1;
            int lo = i + 2 < len ? hex_value(s[i + 2]) : -1;
            if (hi < 0 || lo < 0 || (hi == 0 && lo == 0)) {
                free(out);
                return NULL;
            }
            c = (char)(hi * 16 + lo);
            i += 2;
        } else if (c == '+' && plus_is_space) {
            c = ' ';
        }
        out[n++] = c;
    }
    out[n] = '\0';
    return out;
}

/* Parses `query` (text after '?', not including it -- may be empty). Returns
 * false on a malformed escape or allocation failure. */
static bool query_parse(const char *query, qparam **out, size_t *out_count) {
    *out = NULL;
    *out_count = 0;
    if (!query || !*query) return true;

    size_t cap = 1;
    for (const char *p = query; *p; p++)
        if (*p == '&') cap++;
    qparam *params = calloc(cap, sizeof(*params));
    if (!params) return false;

    size_t count = 0;
    const char *p = query;
    while (p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        if (seg_len) {
            const char *eq = memchr(p, '=', seg_len);
            size_t key_len = eq ? (size_t)(eq - p) : seg_len;
            char *key = percent_decode(p, key_len, true);
            char *value =
                eq ? percent_decode(eq + 1, seg_len - key_len - 1, true)
                   : strdup("");
            if (!key || !value) {
                free(key);
                free(value);
                query_free(params, count);
                return false;
            }
            params[count].key = key;
            params[count].value = value;
            count++;
        }
        p = amp ? amp + 1 : NULL;
    }

    *out = params;
    *out_count = count;
    return true;
}

/* Rejects a query string carrying any key outside `allowed` -- an unknown
 * parameter makes the whole scope unparseable (mirrors the reference: "for
 * (const key of syntax.keys()) if (!schemaKeys.has(key)) return null"). */
static bool query_keys_allowed(const qparam *qp, size_t qp_count,
                               const char *const *allowed,
                               size_t allowed_count) {
    for (size_t i = 0; i < qp_count; i++) {
        bool ok = false;
        for (size_t j = 0; j < allowed_count; j++) {
            if (strcmp(qp[i].key, allowed[j]) == 0) {
                ok = true;
                break;
            }
        }
        if (!ok) return false;
    }
    return true;
}

/* Collects every named occurrence of `key`, or the one positional value when
 * `positional_len` is non-zero (never both -- the same positional-vs-named
 * exclusivity rule as the reference parser), into a caller-owned array.
 * *out_count is 0 when legitimately absent. Returns false on conflict or
 * allocation failure. */
static bool extract_multi(const char *positional, size_t positional_len,
                          const qparam *qp, size_t qp_count, const char *key,
                          char ***out_values, size_t *out_count) {
    *out_values = NULL;
    *out_count = 0;
    size_t named_count = 0;
    for (size_t i = 0; i < qp_count; i++) {
        if (strcmp(qp[i].key, key) == 0) named_count++;
    }
    if (positional_len > 0 && named_count > 0) return false;
    if (positional_len > 0) {
        char *v = strndup(positional, positional_len);
        if (!v) return false;
        char **arr = malloc(sizeof(char *));
        if (!arr) {
            free(v);
            return false;
        }
        arr[0] = v;
        *out_values = arr;
        *out_count = 1;
        return true;
    }
    if (named_count > 0) {
        char **arr = malloc(named_count * sizeof(char *));
        if (!arr) return false;
        size_t n = 0;
        for (size_t i = 0; i < qp_count; i++) {
            if (strcmp(qp[i].key, key) == 0) {
                arr[n] = strdup(qp[i].value);
                if (!arr[n]) {
                    for (size_t j = 0; j < n; j++) free(arr[j]);
                    free(arr);
                    return false;
                }
                n++;
            }
        }
        *out_values = arr;
        *out_count = n;
        return true;
    }
    return true; /* absent */
}

static void free_string_array(char **values, size_t count) {
    if (!values) return;
    for (size_t i = 0; i < count; i++) free(values[i]);
    free(values);
}

/* ---- Scope permission parsing ----
 *
 * The grammar is the reference's (oauth-scopes/src/lib/syntax-string.ts):
 * `<type>[:<positional>][?<key>=<value>&...]`, percent-encoded. */

static bool take_single(const char *positional, const qparam *qp,
                        size_t qp_count, const char *key, char **out) {
    char **values = NULL;
    size_t count = 0;
    *out = NULL;
    if (!extract_multi(positional, positional ? strlen(positional) : 0, qp,
                       qp_count, key, &values, &count))
        return false;
    if (count != 1) {
        free_string_array(values, count);
        return false;
    }
    *out = values[0];
    free(values);
    return true;
}

static bool parse_repo(mb_scope_permission *perm, const char *positional,
                       const qparam *qp, size_t qp_count) {
    static const char *const allowed[] = {"collection", "action"};
    if (!query_keys_allowed(qp, qp_count, allowed, 2)) return false;

    char **collections = NULL;
    size_t count = 0;
    if (!extract_multi(positional, positional ? strlen(positional) : 0, qp,
                       qp_count, "collection", &collections, &count))
        return false;
    bool valid = count > 0;
    for (size_t i = 0; i < count && valid; i++)
        valid = is_valid_lxm(collections[i]); /* "*" or an NSID */

    mb_repo_action actions = MB_REPO_ACTION_NONE;
    bool named_action = false;
    for (size_t i = 0; i < qp_count && valid; i++) {
        if (strcmp(qp[i].key, "action") != 0) continue;
        named_action = true;
        if (strcmp(qp[i].value, "create") == 0)
            actions |= MB_REPO_ACTION_CREATE;
        else if (strcmp(qp[i].value, "update") == 0)
            actions |= MB_REPO_ACTION_UPDATE;
        else if (strcmp(qp[i].value, "delete") == 0)
            actions |= MB_REPO_ACTION_DELETE;
        else
            valid = false;
    }
    if (!valid) {
        free_string_array(collections, count);
        return false;
    }
    perm->u.repo.collections = collections;
    perm->u.repo.collection_count = count;
    perm->u.repo.actions = named_action ? actions : MB_REPO_ACTION_ALL;
    return true;
}

static bool parse_blob(mb_scope_permission *perm, const char *positional,
                       const qparam *qp, size_t qp_count) {
    static const char *const allowed[] = {"accept"};
    if (!query_keys_allowed(qp, qp_count, allowed, 1)) return false;

    char **accept = NULL;
    size_t count = 0;
    if (!extract_multi(positional, positional ? strlen(positional) : 0, qp,
                       qp_count, "accept", &accept, &count))
        return false;
    bool valid = count > 0;
    for (size_t i = 0; i < count && valid; i++)
        valid = is_valid_accept(accept[i]);
    if (!valid) {
        free_string_array(accept, count);
        return false;
    }
    perm->u.blob.accept = accept;
    perm->u.blob.accept_count = count;
    return true;
}

static bool parse_identity(mb_scope_permission *perm, const char *positional,
                           const qparam *qp, size_t qp_count) {
    static const char *const allowed[] = {"attr"};
    char *attr = NULL;
    if (!query_keys_allowed(qp, qp_count, allowed, 1) ||
        !take_single(positional, qp, qp_count, "attr", &attr))
        return false;
    if (!is_identity_attr(attr)) {
        free(attr);
        return false;
    }
    perm->u.identity.attr = attr;
    return true;
}

/* action defaults to "read", and "manage" implies "read". */
static bool parse_account(mb_scope_permission *perm, const char *positional,
                          const qparam *qp, size_t qp_count) {
    static const char *const allowed[] = {"attr", "action"};
    if (!query_keys_allowed(qp, qp_count, allowed, 2)) return false;

    mb_account_action bits = MB_ACCOUNT_ACTION_NONE;
    for (size_t i = 0; i < qp_count; i++) {
        if (strcmp(qp[i].key, "action") != 0) continue;
        if (strcmp(qp[i].value, "read") == 0)
            bits |= MB_ACCOUNT_ACTION_READ;
        else if (strcmp(qp[i].value, "manage") == 0)
            bits |= MB_ACCOUNT_ACTION_MANAGE;
        else
            return false;
    }

    char *attr = NULL;
    if (!take_single(positional, qp, qp_count, "attr", &attr)) return false;
    if (!is_account_attr(attr)) {
        free(attr);
        return false;
    }
    perm->u.account.attr = attr;
    perm->u.account.actions = bits ? bits : MB_ACCOUNT_ACTION_READ;
    return true;
}

/* aud is always named and required, and "rpc:*?aud=*" is forbidden. */
static bool parse_rpc(mb_scope_permission *perm, const char *positional,
                      const qparam *qp, size_t qp_count) {
    static const char *const allowed[] = {"lxm", "aud"};
    if (!query_keys_allowed(qp, qp_count, allowed, 2)) return false;

    char **lxm = NULL;
    size_t count = 0;
    if (!extract_multi(positional, positional ? strlen(positional) : 0, qp,
                       qp_count, "lxm", &lxm, &count))
        return false;
    bool valid = count > 0;
    bool wildcard = false;
    for (size_t i = 0; i < count && valid; i++) {
        valid = is_valid_lxm(lxm[i]);
        if (valid && strcmp(lxm[i], "*") == 0) wildcard = true;
    }

    char *aud = NULL;
    valid = valid && take_single(NULL, qp, qp_count, "aud", &aud) &&
            is_valid_aud(aud) && !(wildcard && strcmp(aud, "*") == 0);
    if (!valid) {
        free(aud);
        free_string_array(lxm, count);
        return false;
    }
    perm->u.rpc.lxm = lxm;
    perm->u.rpc.lxm_count = count;
    perm->u.rpc.lxm_wildcard = wildcard;
    perm->u.rpc.aud = aud;
    return true;
}

mb_scope_permission *mb_scope_permission_parse(const char *str) {
    if (!str || !*str) return NULL;

    /* Check for static scope */
    for (size_t i = 0; i < STATIC_SCOPE_COUNT; i++) {
        if (strcmp(str, STATIC_SCOPES[i]) == 0) {
            mb_scope_permission *perm = calloc(1, sizeof(*perm));
            if (!perm) return NULL;
            perm->type = MB_SCOPE_TYPE_STATIC;
            perm->u.static_scope.value = strdup(str);
            if (!perm->u.static_scope.value) {
                free(perm);
                return NULL;
            }
            return perm;
        }
    }

    static const struct {
        const char *name;
        mb_scope_type type;
    } types[] = {
        {"repo", MB_SCOPE_TYPE_REPO},
        {"blob", MB_SCOPE_TYPE_BLOB},
        {"identity", MB_SCOPE_TYPE_IDENTITY},
        {"account", MB_SCOPE_TYPE_ACCOUNT},
        {"rpc", MB_SCOPE_TYPE_RPC},
        {"include", MB_SCOPE_TYPE_INCLUDE},
    };
    size_t type_len = strcspn(str, ":?");
    if (!str[type_len]) return NULL;
    size_t t = 0, type_count = sizeof(types) / sizeof(types[0]);
    while (t < type_count && !(strlen(types[t].name) == type_len &&
                               strncmp(str, types[t].name, type_len) == 0))
        t++;
    if (t == type_count) return NULL;

    mb_scope_permission *perm = calloc(1, sizeof(*perm));
    if (!perm) return NULL;
    perm->type = types[t].type;

    if (perm->type == MB_SCOPE_TYPE_INCLUDE) {
        /* include:<scope> - reference to another scope */
        if (str[type_len] == ':')
            perm->u.static_scope.value = strdup_safe(str + type_len + 1);
        if (!perm->u.static_scope.value) {
            free(perm);
            return NULL;
        }
        return perm;
    }

    const char *query = strchr(str + type_len, '?');
    char *positional = NULL;
    if (str[type_len] == ':') {
        const char *start = str + type_len + 1;
        size_t len = query ? (size_t)(query - start) : strlen(start);
        if (len) {
            positional = percent_decode(start, len, false);
            if (!positional) {
                free(perm);
                return NULL;
            }
        }
    }

    qparam *qp = NULL;
    size_t qp_count = 0;
    bool ok = query_parse(query ? query + 1 : NULL, &qp, &qp_count);
    if (ok) {
        switch (perm->type) {
            case MB_SCOPE_TYPE_REPO:
                ok = parse_repo(perm, positional, qp, qp_count);
                break;
            case MB_SCOPE_TYPE_BLOB:
                ok = parse_blob(perm, positional, qp, qp_count);
                break;
            case MB_SCOPE_TYPE_IDENTITY:
                ok = parse_identity(perm, positional, qp, qp_count);
                break;
            case MB_SCOPE_TYPE_ACCOUNT:
                ok = parse_account(perm, positional, qp, qp_count);
                break;
            case MB_SCOPE_TYPE_RPC:
                ok = parse_rpc(perm, positional, qp, qp_count);
                break;
            default:
                ok = false;
                break;
        }
    }
    query_free(qp, qp_count);
    free(positional);
    if (!ok) {
        free(perm);
        return NULL;
    }
    return perm;
}

void mb_scope_permission_free(mb_scope_permission *perm) {
    if (!perm) return;

    switch (perm->type) {
        case MB_SCOPE_TYPE_STATIC:
        case MB_SCOPE_TYPE_INCLUDE:
            free(perm->u.static_scope.value);
            break;
        case MB_SCOPE_TYPE_REPO:
            free_string_array(perm->u.repo.collections,
                              perm->u.repo.collection_count);
            break;
        case MB_SCOPE_TYPE_BLOB:
            free_string_array(perm->u.blob.accept, perm->u.blob.accept_count);
            break;
        case MB_SCOPE_TYPE_IDENTITY:
            free(perm->u.identity.attr);
            break;
        case MB_SCOPE_TYPE_ACCOUNT:
            free(perm->u.account.attr);
            break;
        case MB_SCOPE_TYPE_RPC:
            free_string_array(perm->u.rpc.lxm, perm->u.rpc.lxm_count);
            free(perm->u.rpc.aud);
            break;
    }
}

/* ---- Scope set operations ---- */

int mb_scope_set_parse(const char *scope_str, mb_scope_set *out) {
    if (!out) return WF_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));

    if (!scope_str || !*scope_str) return WF_OK;

    /* Count scopes (space-separated) */
    size_t count = 1;
    for (const char *p = scope_str; *p; p++) {
        if (*p == ' ') count++;
    }

    out->permissions = calloc(count, sizeof(*out->permissions));
    if (!out->permissions) return WF_ERR_ALLOC;
    out->capacity = count;

    /* Parse each scope */
    char *str = strdup(scope_str);
    if (!str) {
        free(out->permissions);
        memset(out, 0, sizeof(*out));
        return WF_ERR_ALLOC;
    }

    char *saveptr;
    char *token = strtok_r(str, " ", &saveptr);
    while (token) {
        /* Skip empty tokens */
        while (*token == ' ') token++;
        if (!*token) {
            token = strtok_r(NULL, " ", &saveptr);
            continue;
        }

        mb_scope_permission *perm = mb_scope_permission_parse(token);
        if (perm) {
            /* Transfer ownership */
            out->permissions[out->count++] = *perm;
            free(perm);
        } else {
            LOG_DEBUG("mb_scope_set_parse: ignoring invalid scope '%s'", token);
        }

        token = strtok_r(NULL, " ", &saveptr);
    }

    free(str);
    return WF_OK;
}

void mb_scope_set_free(mb_scope_set *set) {
    if (!set) return;

    for (size_t i = 0; i < set->count; i++) {
        mb_scope_permission_free(&set->permissions[i]);
    }
    free(set->permissions);
    memset(set, 0, sizeof(*set));
}

/* ---- Matching ----
 *
 * `atproto` identifies the account and grants nothing by itself. The
 * transitional scopes widen the granular ones exactly as the reference's
 * ScopePermissionsTransition does. */

static bool has_static_scope(const mb_scope_set *set, const char *value) {
    for (size_t i = 0; i < set->count; i++) {
        const mb_scope_permission *perm = &set->permissions[i];
        if (perm->type == MB_SCOPE_TYPE_STATIC &&
            strcmp(perm->u.static_scope.value, value) == 0)
            return true;
    }
    return false;
}

bool mb_scope_set_allows_repo(const mb_scope_set *set, const char *collection,
                              mb_repo_action action) {
    if (!set || !collection) return false;
    if (has_static_scope(set, MB_SCOPE_TRANSITION_GENERIC)) return true;

    for (size_t i = 0; i < set->count; i++) {
        const mb_scope_permission *perm = &set->permissions[i];
        if (perm->type != MB_SCOPE_TYPE_REPO ||
            !(perm->u.repo.actions & action))
            continue;
        for (size_t j = 0; j < perm->u.repo.collection_count; j++) {
            if (strcmp(perm->u.repo.collections[j], "*") == 0 ||
                strcmp(perm->u.repo.collections[j], collection) == 0)
                return true;
        }
    }
    return false;
}

bool mb_scope_set_allows_identity(const mb_scope_set *set, const char *attr) {
    if (!set || !attr) return false;

    for (size_t i = 0; i < set->count; i++) {
        const mb_scope_permission *perm = &set->permissions[i];
        if (perm->type != MB_SCOPE_TYPE_IDENTITY) continue;
        if (strcmp(perm->u.identity.attr, "*") == 0 ||
            strcmp(perm->u.identity.attr, attr) == 0) {
            return true;
        }
    }
    return false;
}

bool mb_scope_set_allows_account(const mb_scope_set *set, const char *attr,
                                 mb_account_action action) {
    if (!set || !attr) return false;
    if (action == MB_ACCOUNT_ACTION_READ && strcmp(attr, "email") == 0 &&
        has_static_scope(set, MB_SCOPE_TRANSITION_EMAIL))
        return true;

    for (size_t i = 0; i < set->count; i++) {
        const mb_scope_permission *perm = &set->permissions[i];
        if (perm->type != MB_SCOPE_TYPE_ACCOUNT) continue;
        if (strcmp(perm->u.account.attr, attr) != 0) continue;
        if ((perm->u.account.actions & MB_ACCOUNT_ACTION_MANAGE) ||
            (perm->u.account.actions & action)) {
            return true;
        }
    }
    return false;
}

bool mb_scope_set_allows_blob(const mb_scope_set *set, const char *mime) {
    if (!set || !mime || !strchr(mime, '/')) return false;
    if (has_static_scope(set, MB_SCOPE_TRANSITION_GENERIC)) return true;

    /* A Content-Type may carry parameters, and types ignore case. */
    size_t len = strcspn(mime, "; \t");
    for (size_t i = 0; i < set->count; i++) {
        const mb_scope_permission *perm = &set->permissions[i];
        if (perm->type != MB_SCOPE_TYPE_BLOB) continue;
        for (size_t j = 0; j < perm->u.blob.accept_count; j++) {
            const char *accept = perm->u.blob.accept[j];
            if (strcmp(accept, "*/*") == 0) return true;
            size_t alen = strlen(accept);
            if (alen > 1 && accept[alen - 1] == '*' && len >= alen - 1 &&
                strncasecmp(accept, mime, alen - 1) == 0) {
                return true; /* type-wildcard, e.g. image/wildcard */
            }
            if (alen == len && strncasecmp(accept, mime, len) == 0) return true;
        }
    }
    return false;
}

bool mb_scope_set_allows_rpc(const mb_scope_set *set, const char *lxm,
                             const char *aud) {
    if (!set || !lxm || !aud) return false;
    bool chat = strncmp(lxm, "chat.bsky.", 10) == 0;
    if (has_static_scope(set, chat ? MB_SCOPE_TRANSITION_CHAT
                                   : MB_SCOPE_TRANSITION_GENERIC))
        return true;

    for (size_t i = 0; i < set->count; i++) {
        const mb_scope_permission *perm = &set->permissions[i];
        if (perm->type != MB_SCOPE_TYPE_RPC) continue;
        bool aud_match = strcmp(perm->u.rpc.aud, "*") == 0 ||
                         strcmp(perm->u.rpc.aud, aud) == 0;
        if (!aud_match) continue;
        if (perm->u.rpc.lxm_wildcard) return true;
        for (size_t j = 0; j < perm->u.rpc.lxm_count; j++) {
            if (strcmp(perm->u.rpc.lxm[j], lxm) == 0) return true;
        }
    }
    return false;
}

bool mb_scope_set_allows_any_blob(const mb_scope_set *set) {
    if (!set) return false;
    if (has_static_scope(set, MB_SCOPE_TRANSITION_GENERIC)) return true;
    for (size_t i = 0; i < set->count; i++)
        if (set->permissions[i].type == MB_SCOPE_TYPE_BLOB) return true;
    return false;
}

bool mb_scope_set_allows_any_audience(const mb_scope_set *set,
                                      const char *lxm) {
    if (!set || !lxm) return false;
    for (size_t i = 0; i < set->count; i++) {
        const mb_scope_permission *perm = &set->permissions[i];
        if (perm->type == MB_SCOPE_TYPE_RPC &&
            mb_scope_set_allows_rpc(set, lxm, perm->u.rpc.aud))
            return true;
    }
    /* No rpc: permission names it: only a transitional scope can. */
    return mb_scope_set_allows_rpc(set, lxm, "");
}

/* ---- Consent narrowing validation ----
 *
 * The consent screen sends back the exact scope tokens the user left
 * checked. These helpers decide whether that round-trip is a legal
 * narrowing of what the client asked for in its PAR. Comparing raw tokens
 * (not parsed permissions) is deliberate: a parsed `mb_scope_set` drops
 * invalid tokens and reshapes query parameters, which would let a crafted
 * approved scope smuggle in something the client never requested. */

/* Split a space-delimited scope into owned NUL-terminated tokens. Returns
 * false only on allocation failure. Caller frees with free_scope_tokens. */
static bool split_scope_tokens(const char *scope, char ***out_tokens,
                               size_t *out_count) {
    *out_tokens = NULL;
    *out_count = 0;
    if (!scope || !*scope) return true;

    size_t capacity = 8, count = 0;
    char **tokens = malloc(capacity * sizeof(*tokens));
    if (!tokens) return false;
    char *copy = strdup(scope);
    if (!copy) {
        free(tokens);
        return false;
    }
    char *saveptr = NULL;
    for (char *token = strtok_r(copy, " \t\r\n", &saveptr); token;
         token = strtok_r(NULL, " \t\r\n", &saveptr)) {
        if (count == capacity) {
            size_t next = capacity * 2;
            char **grown = realloc(tokens, next * sizeof(*grown));
            if (!grown) {
                free(copy);
                free(tokens);
                return false;
            }
            tokens = grown;
            capacity = next;
        }
        tokens[count++] = strdup(token);
        if (!tokens[count - 1]) {
            for (size_t i = 0; i < count - 1; i++) free(tokens[i]);
            free(copy);
            free(tokens);
            return false;
        }
    }
    free(copy);
    *out_tokens = tokens;
    *out_count = count;
    return true;
}

static void free_scope_tokens(char **tokens, size_t count) {
    if (!tokens) return;
    for (size_t i = 0; i < count; i++) free(tokens[i]);
    free(tokens);
}

static bool contains_token(char *const *tokens, size_t count,
                           const char *needle) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(tokens[i], needle) == 0) return true;
    }
    return false;
}

bool mb_scope_is_subset(const char *approved, const char *requested) {
    if (!approved || !*approved || !requested) return false;

    char **approved_tokens = NULL, **requested_tokens = NULL;
    size_t approved_count = 0, requested_count = 0;
    if (!split_scope_tokens(approved, &approved_tokens, &approved_count) ||
        !split_scope_tokens(requested, &requested_tokens, &requested_count)) {
        free_scope_tokens(approved_tokens, approved_count);
        free_scope_tokens(requested_tokens, requested_count);
        return false;
    }
    if (approved_count == 0) {
        free_scope_tokens(approved_tokens, approved_count);
        free_scope_tokens(requested_tokens, requested_count);
        return false;
    }

    bool valid = true;
    for (size_t i = 0; i < approved_count && valid; i++) {
        /* Duplicate approval tokens are ambiguous and never produced by the
         * UI; refuse them rather than silently collapsing them. */
        for (size_t j = 0; j < i; j++) {
            if (strcmp(approved_tokens[i], approved_tokens[j]) == 0) {
                valid = false;
                break;
            }
        }
        if (valid && !contains_token(requested_tokens, requested_count,
                                     approved_tokens[i]))
            valid = false;
    }

    free_scope_tokens(approved_tokens, approved_count);
    free_scope_tokens(requested_tokens, requested_count);
    return valid;
}

bool mb_scope_is_required(const char *token) {
    if (!token || !*token) return false;
    const char *value = token;
    if (strncmp(value, "include:", 8) == 0) value += 8;
    if (strcmp(value, MB_SCOPE_ATPROTO) == 0) return true;
    return starts_with(value, "transition:") || starts_with(value, "identity:");
}

bool mb_scope_is_valid_narrowing(const char *approved, const char *requested) {
    if (!mb_scope_is_subset(approved, requested)) return false;

    char **approved_tokens = NULL, **requested_tokens = NULL;
    size_t approved_count = 0, requested_count = 0;
    if (!split_scope_tokens(approved, &approved_tokens, &approved_count) ||
        !split_scope_tokens(requested, &requested_tokens, &requested_count)) {
        free_scope_tokens(approved_tokens, approved_count);
        free_scope_tokens(requested_tokens, requested_count);
        return false;
    }

    bool valid = true;
    for (size_t i = 0; i < requested_count && valid; i++) {
        if (mb_scope_is_required(requested_tokens[i]) &&
            !contains_token(approved_tokens, approved_count,
                            requested_tokens[i]))
            valid = false;
    }

    free_scope_tokens(approved_tokens, approved_count);
    free_scope_tokens(requested_tokens, requested_count);
    return valid;
}

/* ---- Utility functions ---- */

bool mb_is_static_scope(const char *value) {
    if (!value) return false;

    for (size_t i = 0; i < STATIC_SCOPE_COUNT; i++) {
        if (strcmp(value, STATIC_SCOPES[i]) == 0) {
            return true;
        }
    }

    return false;
}

char *mb_scope_normalize(const char *scope_str) {
    mb_scope_set set;
    if (mb_scope_set_parse(scope_str, &set) != WF_OK) {
        return NULL;
    }

    /* Build normalized string */
    char *result = NULL;
    size_t len = 0;

    for (size_t i = 0; i < set.count; i++) {
        const mb_scope_permission *perm = &set.permissions[i];
        char *buf = NULL;
        int buf_len_signed;

        switch (perm->type) {
            case MB_SCOPE_TYPE_STATIC:
                buf_len_signed =
                    asprintf(&buf, "%s", perm->u.static_scope.value);
                break;
            case MB_SCOPE_TYPE_REPO: {
                const char *actions_str = "";
                char action_buf[64] = "";
                if (perm->u.repo.actions != MB_REPO_ACTION_ALL) {
                    int first = 1;
                    if (perm->u.repo.actions & MB_REPO_ACTION_CREATE) {
                        strcat(action_buf,
                               first ? "?action=create" : "&action=create");
                        first = 0;
                    }
                    if (perm->u.repo.actions & MB_REPO_ACTION_UPDATE) {
                        strcat(action_buf,
                               first ? "?action=update" : "&action=update");
                        first = 0;
                    }
                    if (perm->u.repo.actions & MB_REPO_ACTION_DELETE) {
                        strcat(action_buf,
                               first ? "?action=delete" : "&action=delete");
                        first = 0;
                    }
                    actions_str = action_buf;
                }
                buf_len_signed =
                    asprintf(&buf, "repo:%s%s", perm->u.repo.collections[0],
                             actions_str);
                break;
            }
            case MB_SCOPE_TYPE_BLOB:
                buf_len_signed =
                    asprintf(&buf, "blob:%s", perm->u.blob.accept[0]);
                break;
            case MB_SCOPE_TYPE_IDENTITY:
                buf_len_signed =
                    asprintf(&buf, "identity:%s", perm->u.identity.attr);
                break;
            case MB_SCOPE_TYPE_ACCOUNT: {
                const char *action_str =
                    (perm->u.account.actions & MB_ACCOUNT_ACTION_MANAGE)
                        ? "?action=manage"
                        : "";
                buf_len_signed = asprintf(&buf, "account:%s%s",
                                          perm->u.account.attr, action_str);
                break;
            }
            case MB_SCOPE_TYPE_RPC:
                buf_len_signed = asprintf(&buf, "rpc:%s?aud=%s",
                                          perm->u.rpc.lxm[0], perm->u.rpc.aud);
                break;
            case MB_SCOPE_TYPE_INCLUDE:
                buf_len_signed =
                    asprintf(&buf, "include:%s", perm->u.static_scope.value);
                break;
            default:
                continue;
        }

        if (buf_len_signed < 0) {
            free(buf);
            continue;
        }
        size_t buf_len = (size_t)buf_len_signed;

        /* Append to result */
        size_t new_len = len + (len > 0 ? 1 : 0) + buf_len;
        char *new_result = realloc(result, new_len + 1);
        if (!new_result) {
            free(buf);
            free(result);
            mb_scope_set_free(&set);
            return NULL;
        }
        result = new_result;

        if (len > 0) {
            result[len++] = ' ';
        }
        memcpy(result + len, buf, buf_len);
        len = new_len;
        result[len] = '\0';
        free(buf);
    }

    mb_scope_set_free(&set);
    return result ? result : strdup("");
}
