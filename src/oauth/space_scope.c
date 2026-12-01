#define _POSIX_C_SOURCE 200809L

#include "metalbear/oauth/space_scope.h"

#include "wolfram/syntax.h"

#include <cJSON.h>
#include <stdlib.h>
#include <string.h>

#define BIT(op) (1u << (op))
#define MAX_PARAMS 64

/* One parsed token. Strings point into the token's own decoded buffer. */
typedef struct space_permission {
    const char *type;
    const char *authority;
    const char *skey;
    const char *collections[MAX_PARAMS];
    size_t collection_count;
    unsigned actions; /* bits of mb_space_op, plus ACTION_READ */
    unsigned manage;
} space_permission;

#define ACTION_READ BIT(16)

static int hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decode in place. False on a malformed escape or an encoded NUL. */
static bool decode(char *s) {
    char *out = s;
    while (*s) {
        if (*s == '%') {
            int high = hex(s[1]);
            int low = high < 0 ? -1 : hex(s[2]);
            if (low < 0 || (!high && !low)) return false;
            *out++ = (char)(high * 16 + low);
            s += 3;
        } else {
            *out++ = *s++;
        }
    }
    *out = '\0';
    return true;
}

static bool set_once(const char **slot, const char *value) {
    if (*slot) return false;
    *slot = value;
    return true;
}

/* Apply one named parameter. An unknown name or value voids the token. */
static bool apply(space_permission *p, const char *key, const char *value) {
    if (strcmp(key, "spaceType") == 0) return set_once(&p->type, value);
    if (strcmp(key, "authority") == 0) return set_once(&p->authority, value);
    if (strcmp(key, "skey") == 0) return set_once(&p->skey, value);
    if (strcmp(key, "collection") == 0) {
        if (strcmp(value, "*") != 0 && !wf_syntax_nsid_is_valid(value))
            return false;
        if (p->collection_count == MAX_PARAMS) return false;
        p->collections[p->collection_count++] = value;
        return true;
    }
    if (strcmp(key, "action") == 0) {
        if (strcmp(value, "read") == 0)
            p->actions |= ACTION_READ;
        else if (strcmp(value, "read_self") == 0)
            p->actions |= BIT(MB_SPACE_READ_SELF);
        else if (strcmp(value, "create") == 0)
            p->actions |= BIT(MB_SPACE_CREATE);
        else if (strcmp(value, "update") == 0)
            p->actions |= BIT(MB_SPACE_UPDATE);
        else if (strcmp(value, "delete") == 0)
            p->actions |= BIT(MB_SPACE_DELETE);
        else
            return false;
        return true;
    }
    if (strcmp(key, "manage") == 0) {
        if (strcmp(value, "create") == 0)
            p->manage |= BIT(MB_SPACE_MANAGE_CREATE);
        else if (strcmp(value, "delete") == 0)
            p->manage |= BIT(MB_SPACE_MANAGE_DELETE);
        else if (strcmp(value, "update") != 0)
            return false; /* update is valid; nothing here needs it */
        return true;
    }
    return false;
}

/* Parse `token`, writing into it. False unless it is a well-formed space
 * permission. */
static bool parse(char *token, space_permission *p) {
    memset(p, 0, sizeof(*p));
    if (strncmp(token, "space", 5) != 0 || (token[5] != ':' && token[5] != '?'))
        return false;
    char *query = strchr(token + 5, '?');
    if (query) *query++ = '\0';
    if (token[5] == ':') {
        if (!decode(token + 6) || !token[6]) return false;
        p->type = token + 6;
    }
    while (query && *query) {
        char *next = strchr(query, '&');
        if (next) *next++ = '\0';
        char *value = strchr(query, '=');
        if (!value) return false;
        *value++ = '\0';
        if (!decode(query) || !decode(value) || !apply(p, query, value))
            return false;
        query = next;
    }
    if (!p->type ||
        (strcmp(p->type, "*") != 0 && !wf_syntax_nsid_is_valid(p->type)))
        return false;
    if (!p->authority) p->authority = "self";
    if (strcmp(p->authority, "self") != 0 && strcmp(p->authority, "*") != 0 &&
        !wf_syntax_did_is_valid(p->authority))
        return false;
    if (!p->skey) p->skey = "*";
    if (strcmp(p->skey, "*") != 0 && !wf_syntax_record_key_is_valid(p->skey))
        return false;
    if (!p->actions)
        p->actions = ACTION_READ | BIT(MB_SPACE_CREATE) | BIT(MB_SPACE_UPDATE) |
                     BIT(MB_SPACE_DELETE);
    return true;
}

/* Does the space type's lexicon declare `collection`? */
static bool declared(const wf_lexicon_registry *lexicons, const char *type,
                     const char *collection) {
    const char *json = NULL;
    size_t length = 0;
    if (!lexicons ||
        wf_lexicon_registry_document(lexicons, type, &json, &length) != WF_OK)
        return false;
    cJSON *document = cJSON_ParseWithLength(json, length);
    const cJSON *defs = cJSON_GetObjectItemCaseSensitive(document, "defs");
    const cJSON *main = cJSON_GetObjectItemCaseSensitive(defs, "main");
    const cJSON *kind = cJSON_GetObjectItemCaseSensitive(main, "type");
    bool found = false;
    if (cJSON_IsString(kind) && strcmp(kind->valuestring, "space") == 0) {
        const cJSON *item = NULL;
        cJSON_ArrayForEach(
            item, cJSON_GetObjectItemCaseSensitive(main, "collections")) {
            if (cJSON_IsString(item) &&
                strcmp(item->valuestring, collection) == 0)
                found = true;
        }
    }
    cJSON_Delete(document);
    return found;
}

static bool covers(const char *granted, const char *wanted) {
    return strcmp(granted, "*") == 0 || strcmp(granted, wanted) == 0;
}

static bool matches(const space_permission *p, const char *subject,
                    const wf_lexicon_registry *lexicons,
                    const mb_space_request *r) {
    const char *authority =
        strcmp(p->authority, "self") == 0 ? subject : p->authority;
    if (!covers(p->type, r->type) || !covers(authority, r->authority) ||
        !covers(p->skey, r->skey))
        return false;
    if (r->op == MB_SPACE_MANAGE_CREATE || r->op == MB_SPACE_MANAGE_DELETE)
        return (p->manage & BIT(r->op)) != 0;
    if (r->op == MB_SPACE_READ_SELF)
        return (p->actions & (ACTION_READ | BIT(MB_SPACE_READ_SELF))) != 0;
    if (!(p->actions & BIT(r->op)) || !r->collection) return false;
    if (!p->collection_count)
        return strcmp(p->type, "*") != 0 &&
               declared(lexicons, p->type, r->collection);
    for (size_t i = 0; i < p->collection_count; i++)
        if (covers(p->collections[i], r->collection)) return true;
    return false;
}

/* Run the request (or, when NULL, a mere presence test) over every token. */
static bool scan(const char *scope, const char *subject,
                 const wf_lexicon_registry *lexicons,
                 const mb_space_request *request) {
    char *copy = scope ? strdup(scope) : NULL;
    if (!copy) return false;
    bool found = false;
    char *save = NULL;
    for (char *token = strtok_r(copy, " ", &save); token && !found;
         token = strtok_r(NULL, " ", &save)) {
        space_permission permission;
        if (!parse(token, &permission)) continue;
        found = !request || matches(&permission, subject, lexicons, request);
    }
    free(copy);
    return found;
}

bool mb_scope_has_space(const char *scope) {
    return scan(scope, NULL, NULL, NULL);
}

bool mb_scope_allows_space(const char *scope, const char *subject,
                           const wf_lexicon_registry *lexicons,
                           const mb_space_request *request) {
    if (!subject || !request || !request->type || !request->authority ||
        !request->skey)
        return false;
    return scan(scope, subject, lexicons, request);
}
