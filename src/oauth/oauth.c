#define _POSIX_C_SOURCE 200809L

#include "metalbear/schema_version.h"
#include "metalbear/oauth/oauth.h"
#include "metalbear/oauth/oauth_scope.h"
#include "metalbear/oauth/signing.h"

#include "wolfram/crypto.h"

#include <cJSON.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define PAR_LIFETIME_SECONDS 300
#define CODE_LIFETIME_SECONDS 300
#define ACCESS_LIFETIME_SECONDS 3600
#define REFRESH_LIFETIME_SECONDS (90 * 24 * 60 * 60)

struct metalbear_oauth_store {
    sqlite3 *db;
    pthread_mutex_t mutex;
    wf_signing_key key;
    char *issuer;
    wf_oauth_trusted_keys *trusted_keys;
    wf_oauth_dpop_replay_cache *replay;
};

static wf_status execute(sqlite3 *db, const char *sql) {
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK
               ? WF_OK
               : WF_ERR_INTERNAL;
}

static wf_status random_value(size_t bytes, char **out) {
    unsigned char *raw = malloc(bytes);
    if (!raw) return WF_ERR_ALLOC;
    wf_status status = RAND_bytes(raw, (int)bytes) == 1
                           ? wf_crypto_base64url_encode(raw, bytes, out)
                           : WF_ERR_CRYPTO;
    OPENSSL_cleanse(raw, bytes);
    free(raw);
    return status;
}

static wf_status token_hash(const char *token, unsigned char out[32]) {
    return token ? wf_crypto_sha256((const unsigned char *)token, strlen(token),
                                    out)
                 : WF_ERR_INVALID_ARG;
}

static void prune(metalbear_oauth_store *store, int64_t now) {
    sqlite3_stmt *stmt = NULL;
    static const char *const tables[] = {"oauth_par", "oauth_code",
                                         "oauth_refresh", "device_session",
                                         "passkey_challenge"};
    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        char sql[96];
        int length = snprintf(sql, sizeof(sql),
                              "DELETE FROM %s WHERE expires_at<=?;", tables[i]);
        if (length <= 0 || (size_t)length >= sizeof(sql) ||
            sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL) != SQLITE_OK)
            continue;
        sqlite3_bind_int64(stmt, 1, now);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
}

static wf_status load_or_create_key(metalbear_oauth_store *store) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            store->db, "SELECT value FROM oauth_meta WHERE key='signing_key';",
            -1, &stmt, NULL) != SQLITE_OK)
        return WF_ERR_INTERNAL;
    int result = sqlite3_step(stmt);
    if (result == SQLITE_ROW) {
        const void *bytes = sqlite3_column_blob(stmt, 0);
        int length = sqlite3_column_bytes(stmt, 0);
        if (bytes && length == 32) memcpy(store->key.bytes, bytes, 32);
        sqlite3_finalize(stmt);
        store->key.type = WF_KEY_TYPE_P256;
        return bytes && length == 32 ? WF_OK : WF_ERR_CONFIG;
    }
    sqlite3_finalize(stmt);
    if (result != SQLITE_DONE ||
        wf_signing_key_generate(WF_KEY_TYPE_P256, &store->key) != WF_OK)
        return WF_ERR_CRYPTO;
    if (sqlite3_prepare_v2(
            store->db,
            "INSERT INTO oauth_meta(key,value) VALUES('signing_key',?);", -1,
            &stmt, NULL) != SQLITE_OK)
        return WF_ERR_INTERNAL;
    sqlite3_bind_blob(stmt, 1, store->key.bytes, 32, SQLITE_TRANSIENT);
    result = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return result == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
}

wf_status metalbear_oauth_public_jwk(metalbear_oauth_store *store,
                                     char **out_jwk) {
    if (!store || !out_jwk) return WF_ERR_INVALID_ARG;
    *out_jwk = NULL;
    /* EC_GROUP/EC_POINT are the still-current OpenSSL group-arithmetic API;
     * only the legacy EC_KEY object wrapper (EC_KEY_new_by_curve_name and
     * friends) is deprecated as of OpenSSL 3.0, and nothing here needs it --
     * the group is all EC_POINT_mul requires to turn the raw private scalar
     * into the public point. */
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *private_key = BN_bin2bn(store->key.bytes, 32, NULL);
    EC_POINT *public_key = group ? EC_POINT_new(group) : NULL;
    BIGNUM *x = BN_new(), *y = BN_new();
    unsigned char x_raw[32], y_raw[32];
    char *x_b64 = NULL, *y_b64 = NULL, *json = NULL;
    cJSON *root = NULL;
    wf_status status = WF_ERR_CRYPTO;
    if (!group || !private_key || !public_key || !x || !y ||
        EC_POINT_mul(group, public_key, private_key, NULL, NULL, NULL) != 1 ||
        EC_POINT_get_affine_coordinates(group, public_key, x, y, NULL) != 1 ||
        BN_bn2binpad(x, x_raw, sizeof(x_raw)) != (int)sizeof(x_raw) ||
        BN_bn2binpad(y, y_raw, sizeof(y_raw)) != (int)sizeof(y_raw))
        goto done;
    status = wf_crypto_base64url_encode(x_raw, sizeof(x_raw), &x_b64);
    if (status == WF_OK)
        status = wf_crypto_base64url_encode(y_raw, sizeof(y_raw), &y_b64);
    root = cJSON_CreateObject();
    if (status != WF_OK || !root ||
        !cJSON_AddStringToObject(root, "kty", "EC") ||
        !cJSON_AddStringToObject(root, "crv", METALBEAR_OAUTH_JWK_CRV) ||
        !cJSON_AddStringToObject(root, "x", x_b64) ||
        !cJSON_AddStringToObject(root, "y", y_b64) ||
        !cJSON_AddStringToObject(root, "use", "sig") ||
        !cJSON_AddStringToObject(root, "alg", METALBEAR_OAUTH_JWT_ALG) ||
        !cJSON_AddStringToObject(root, "kid", "metalbear-oauth")) {
        status = status == WF_OK ? WF_ERR_ALLOC : status;
        goto done;
    }
    json = cJSON_PrintUnformatted(root);
    if (!json) {
        status = WF_ERR_ALLOC;
        goto done;
    }
    *out_jwk = json;
    json = NULL;
    status = WF_OK;
done:
    cJSON_Delete(root);
    free(json);
    free(x_b64);
    free(y_b64);
    BN_clear_free(private_key);
    BN_free(x);
    BN_free(y);
    EC_POINT_free(public_key);
    EC_GROUP_free(group);
    return status;
}

wf_status metalbear_oauth_jwks(metalbear_oauth_store *store, char **out_jwks) {
    if (!store || !out_jwks) return WF_ERR_INVALID_ARG;
    *out_jwks = NULL;
    char *jwk_json = NULL;
    wf_status status = metalbear_oauth_public_jwk(store, &jwk_json);
    cJSON *jwk = status == WF_OK ? cJSON_Parse(jwk_json) : NULL;
    cJSON *root = cJSON_CreateObject(), *keys = cJSON_CreateArray();
    if (status != WF_OK || !jwk || !root || !keys) {
        status = status == WF_OK ? WF_ERR_ALLOC : status;
        cJSON_Delete(jwk);
        cJSON_Delete(root);
        cJSON_Delete(keys);
        free(jwk_json);
        return status;
    }
    cJSON_AddItemToArray(keys, jwk);
    cJSON_AddItemToObject(root, "keys", keys);
    *out_jwks = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    free(jwk_json);
    return *out_jwks ? WF_OK : WF_ERR_ALLOC;
}

wf_status metalbear_oauth_store_open(const char *path, const char *issuer,
                                     metalbear_oauth_store **out) {
    if (!path || !issuer || !out) return WF_ERR_INVALID_ARG;
    *out = NULL;
    metalbear_oauth_store *store = calloc(1, sizeof(*store));
    if (!store) return WF_ERR_ALLOC;
    if (pthread_mutex_init(&store->mutex, NULL) != 0) {
        free(store);
        return WF_ERR_INTERNAL;
    }
    store->issuer = strdup(issuer);
    if (!store->issuer ||
        sqlite3_open_v2(path, &store->db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                            SQLITE_OPEN_FULLMUTEX,
                        NULL) != SQLITE_OK)
        goto fail;
    chmod(path, 0600);
    if (metalbear_schema_open(store->db, path) != WF_OK) goto fail;
    if (execute(store->db, "PRAGMA journal_mode=WAL;") != WF_OK ||
        execute(store->db, "CREATE TABLE IF NOT EXISTS oauth_meta(key TEXT "
                           "PRIMARY KEY,value BLOB NOT NULL);"
                           "CREATE TABLE IF NOT EXISTS oauth_par("
                           "request_uri TEXT PRIMARY KEY,client_id TEXT NOT "
                           "NULL,redirect_uri TEXT NOT NULL,"
                           "scope TEXT NOT NULL,state TEXT,code_challenge TEXT "
                           "NOT NULL,dpop_jkt TEXT,"
                           "expires_at INTEGER NOT NULL);"
                           "CREATE TABLE IF NOT EXISTS oauth_code("
                           "code_hash BLOB PRIMARY KEY,client_id TEXT NOT "
                           "NULL,redirect_uri TEXT NOT NULL,"
                           "scope TEXT NOT NULL,code_challenge TEXT NOT "
                           "NULL,dpop_jkt TEXT,"
                           "subject TEXT NOT NULL,expires_at INTEGER NOT NULL);"
                           "CREATE TABLE IF NOT EXISTS oauth_refresh("
                           "token_hash BLOB PRIMARY KEY,client_id TEXT NOT "
                           "NULL,scope TEXT NOT NULL,"
                           "dpop_jkt TEXT,subject TEXT NOT "
                           "NULL,expires_at INTEGER NOT NULL);"
                           "CREATE TABLE IF NOT EXISTS device_session("
                           "token_hash BLOB PRIMARY KEY,subject TEXT NOT NULL,"
                           "expires_at INTEGER NOT NULL);"
                           "CREATE TABLE IF NOT EXISTS passkey("
                           "credential_id BLOB PRIMARY KEY,subject TEXT NOT "
                           "NULL,public_key_x BLOB NOT NULL,public_key_y BLOB "
                           "NOT NULL,sign_count INTEGER NOT NULL DEFAULT 0,"
                           "name TEXT,created_at INTEGER NOT NULL,"
                           "last_used_at INTEGER);"
                           "CREATE TABLE IF NOT EXISTS passkey_challenge("
                           "challenge TEXT PRIMARY KEY,ceremony INTEGER NOT "
                           "NULL,subject TEXT NOT NULL,"
                           "expires_at INTEGER NOT NULL);"
                           "CREATE INDEX IF NOT EXISTS oauth_par_expiry ON "
                           "oauth_par(expires_at);"
                           "CREATE INDEX IF NOT EXISTS oauth_code_expiry ON "
                           "oauth_code(expires_at);"
                           "CREATE INDEX IF NOT EXISTS oauth_refresh_expiry ON "
                           "oauth_refresh(expires_at);"
                           "CREATE INDEX IF NOT EXISTS device_session_expiry "
                           "ON device_session(expires_at);"
                           "CREATE INDEX IF NOT EXISTS passkey_subject ON "
                           "passkey(subject);"
                           "CREATE INDEX IF NOT EXISTS "
                           "passkey_challenge_expiry ON "
                           "passkey_challenge(expires_at);") != WF_OK ||
        load_or_create_key(store) != WF_OK ||
        wf_oauth_trusted_keys_new(&store->trusted_keys) != WF_OK ||
        wf_oauth_dpop_replay_cache_new(&store->replay) != WF_OK)
        goto fail;
    char *jwk = NULL;
    if (metalbear_oauth_public_jwk(store, &jwk) != WF_OK ||
        wf_oauth_trusted_keys_add_jwk(store->trusted_keys, jwk) != WF_OK) {
        free(jwk);
        goto fail;
    }
    free(jwk);
    *out = store;
    return WF_OK;
fail:
    metalbear_oauth_store_free(store);
    return WF_ERR_INTERNAL;
}

void metalbear_oauth_store_free(metalbear_oauth_store *store) {
    if (!store) return;
    sqlite3_close(store->db);
    wf_oauth_trusted_keys_free(store->trusted_keys);
    wf_oauth_dpop_replay_cache_free(store->replay);
    OPENSSL_cleanse(store->key.bytes, sizeof(store->key.bytes));
    free(store->issuer);
    pthread_mutex_destroy(&store->mutex);
    free(store);
}

void metalbear_oauth_grant_free(metalbear_oauth_grant *grant) {
    if (!grant) return;
    free(grant->access_token);
    free(grant->refresh_token);
    free(grant->scope);
    memset(grant, 0, sizeof(*grant));
}

static bool valid_request(const metalbear_oauth_request *request) {
    if (!request || !request->client_id || !request->client_id[0] ||
        !request->redirect_uri || !request->redirect_uri[0] ||
        !request->scope || !request->scope[0] || !request->code_challenge ||
        strlen(request->code_challenge) != 43)
        return false;

    /* atproto's OAuth profile mandates DPoP for every client with no
     * exemptions (atproto.com/specs/oauth) -- dpop_jkt must always be
     * present. Failing fast here, rather than only at token exchange
     * (which independently requires and verifies it too -- see
     * verified_token_endpoint_jkt in oauth_routes.c), gives a caller an
     * honest error at the point the omission actually happened. */
    if (!request->dpop_jkt || strlen(request->dpop_jkt) != 43) return false;

    /* The "atproto" scope token is required for all OAuth flows.
     * Check for it as a space-separated token, not a substring. */
    const char *scope = request->scope;
    bool has_atproto = false;
    const char *p = scope;
    while (*p) {
        const char *end = strchr(p, ' ');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len == 7 && strncmp(p, "atproto", 7) == 0) {
            has_atproto = true;
            break;
        }
        p = end ? end + 1 : p + len;
    }

    return has_atproto;
}

wf_status metalbear_oauth_create_par(metalbear_oauth_store *store,
                                     const metalbear_oauth_request *request,
                                     char **out_request_uri,
                                     int64_t *out_expires_in) {
    if (!store || !valid_request(request) || !out_request_uri ||
        !out_expires_in)
        return WF_ERR_INVALID_ARG;
    *out_request_uri = NULL;
    char *random = NULL;
    wf_status status = random_value(32, &random);
    if (status != WF_OK) return status;
    static const char prefix[] = "urn:ietf:params:oauth:request_uri:";
    size_t size = sizeof(prefix) + strlen(random);
    char *uri = malloc(size);
    if (!uri) {
        free(random);
        return WF_ERR_ALLOC;
    }
    snprintf(uri, size, "%s%s", prefix, random);
    free(random);
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&store->mutex);
    prune(store, now);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            store->db,
            "INSERT INTO "
            "oauth_par(request_uri,client_id,redirect_uri,scope,state,"
            "code_challenge,dpop_jkt,expires_at) VALUES(?,?,?,?,?,?,?,?);",
            -1, &stmt, NULL) != SQLITE_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK) {
        sqlite3_bind_text(stmt, 1, uri, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, request->client_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, request->redirect_uri, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, request->scope, -1, SQLITE_TRANSIENT);
        if (request->state)
            sqlite3_bind_text(stmt, 5, request->state, -1, SQLITE_TRANSIENT);
        else
            sqlite3_bind_null(stmt, 5);
        sqlite3_bind_text(stmt, 6, request->code_challenge, -1,
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, request->dpop_jkt, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 8, now + PAR_LIFETIME_SECONDS);
        if (sqlite3_step(stmt) != SQLITE_DONE) status = WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    if (status != WF_OK) {
        free(uri);
        return status;
    }
    *out_request_uri = uri;
    *out_expires_in = PAR_LIFETIME_SECONDS;
    return WF_OK;
}

static char *column_copy(sqlite3_stmt *stmt, int column) {
    const char *value = (const char *)sqlite3_column_text(stmt, column);
    return value ? strdup(value) : NULL;
}

wf_status metalbear_oauth_par_peek(metalbear_oauth_store *store,
                                   const char *request_uri,
                                   const char *client_id, char **out_scope,
                                   char **out_redirect_uri) {
    if (!store || !request_uri || !client_id || !out_scope || !out_redirect_uri)
        return WF_ERR_INVALID_ARG;
    *out_scope = NULL;
    *out_redirect_uri = NULL;

    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&store->mutex);
    /* No prune() here: this is a read, and pruning under a shared lock for
     * every consent-page load would serialize reads behind writes for no
     * benefit -- expired rows are still excluded by the WHERE clause below,
     * and metalbear_oauth_create_par/metalbear_oauth_authorize already prune
     * on every write. */
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_OK;
    char *stored_client = NULL, *scope = NULL, *redirect = NULL;
    if (sqlite3_prepare_v2(
            store->db,
            "SELECT client_id,scope,redirect_uri FROM oauth_par WHERE "
            "request_uri=? AND expires_at>?;",
            -1, &stmt, NULL) != SQLITE_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK) {
        sqlite3_bind_text(stmt, 1, request_uri, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, now);
        if (sqlite3_step(stmt) != SQLITE_ROW) status = WF_ERR_NOT_FOUND;
    }
    if (status == WF_OK) {
        stored_client = column_copy(stmt, 0);
        scope = column_copy(stmt, 1);
        redirect = column_copy(stmt, 2);
        if (!stored_client || !scope || !redirect)
            status = WF_ERR_ALLOC;
        else if (strcmp(stored_client, client_id) != 0)
            status = WF_ERR_PERMISSION;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    free(stored_client);
    if (status != WF_OK) {
        free(scope);
        free(redirect);
        return status;
    }
    *out_scope = scope;
    *out_redirect_uri = redirect;
    return WF_OK;
}

/* `approved_scope` NULL means "grant the whole PAR scope" (the historical
 * all-or-nothing flow); non-NULL is the consent screen's narrowed subset. */
static wf_status authorize_impl(metalbear_oauth_store *store,
                                const char *request_uri, const char *client_id,
                                const char *subject, const char *approved_scope,
                                char **out_code, char **out_redirect_uri,
                                char **out_state) {
    if (!store || !request_uri || !client_id || !subject || !out_code ||
        !out_redirect_uri || !out_state)
        return WF_ERR_INVALID_ARG;
    *out_code = NULL;
    *out_redirect_uri = NULL;
    *out_state = NULL;
    char *code = NULL;
    wf_status status = random_value(32, &code);
    if (status != WF_OK) return status;
    unsigned char hash[32];
    token_hash(code, hash);
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&store->mutex);
    prune(store, now);
    sqlite3_stmt *stmt = NULL;
    char *stored_client = NULL, *redirect = NULL, *scope = NULL;
    char *state = NULL, *challenge = NULL, *jkt = NULL;
    if (sqlite3_prepare_v2(
            store->db,
            "SELECT client_id,redirect_uri,scope,state,code_challenge,dpop_jkt "
            "FROM oauth_par WHERE request_uri=? AND expires_at>?;",
            -1, &stmt, NULL) != SQLITE_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK) {
        sqlite3_bind_text(stmt, 1, request_uri, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, now);
        if (sqlite3_step(stmt) != SQLITE_ROW) status = WF_ERR_NOT_FOUND;
    }
    if (status == WF_OK) {
        stored_client = column_copy(stmt, 0);
        redirect = column_copy(stmt, 1);
        scope = column_copy(stmt, 2);
        state = column_copy(stmt, 3);
        challenge = column_copy(stmt, 4);
        jkt = column_copy(stmt, 5);
        if (!stored_client || !redirect || !scope || !challenge)
            status = WF_ERR_ALLOC;
        else if (strcmp(stored_client, client_id) != 0)
            status = WF_ERR_PERMISSION;
        /* Validate the consent choice while still holding the PAR row. A
         * rejected narrowing must leave it unconsumed so the user can go
         * back, and must never bind a widened or required-dropped scope. */
        else if (approved_scope &&
                 !mb_scope_is_valid_narrowing(approved_scope, scope))
            status = WF_ERR_VALIDATION;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (status == WF_OK && execute(store->db, "BEGIN IMMEDIATE;") != WF_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK &&
        sqlite3_prepare_v2(store->db,
                           "DELETE FROM oauth_par WHERE request_uri=?;", -1,
                           &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, request_uri, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE ||
            sqlite3_changes(store->db) != 1)
            status = WF_ERR_CONFLICT;
    } else if (status == WF_OK)
        status = WF_ERR_INTERNAL;
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (status == WF_OK &&
        sqlite3_prepare_v2(
            store->db,
            "INSERT INTO oauth_code(code_hash,client_id,redirect_uri,scope,"
            "code_challenge,dpop_jkt,subject,expires_at) "
            "VALUES(?,?,?,?,?,?,?,?);",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, stored_client, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, redirect, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, approved_scope ? approved_scope : scope, -1,
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, challenge, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, jkt, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 8, now + CODE_LIFETIME_SECONDS);
        if (sqlite3_step(stmt) != SQLITE_DONE) status = WF_ERR_INTERNAL;
    } else if (status == WF_OK)
        status = WF_ERR_INTERNAL;
    sqlite3_finalize(stmt);
    if (status == WF_OK && execute(store->db, "COMMIT;") != WF_OK)
        status = WF_ERR_INTERNAL;
    if (status != WF_OK) execute(store->db, "ROLLBACK;");
    pthread_mutex_unlock(&store->mutex);
    free(stored_client);
    free(scope);
    free(challenge);
    free(jkt);
    OPENSSL_cleanse(hash, sizeof(hash));
    if (status != WF_OK) {
        free(code);
        free(redirect);
        free(state);
        return status;
    }
    *out_code = code;
    *out_redirect_uri = redirect;
    *out_state = state;
    return WF_OK;
}

wf_status metalbear_oauth_authorize(metalbear_oauth_store *store,
                                    const char *request_uri,
                                    const char *client_id, const char *subject,
                                    char **out_code, char **out_redirect_uri,
                                    char **out_state) {
    return authorize_impl(store, request_uri, client_id, subject, NULL,
                          out_code, out_redirect_uri, out_state);
}

wf_status metalbear_oauth_authorize_scoped(
    metalbear_oauth_store *store, const char *request_uri,
    const char *client_id, const char *subject, const char *approved_scope,
    char **out_code, char **out_redirect_uri, char **out_state) {
    if (!approved_scope || !*approved_scope) return WF_ERR_INVALID_ARG;
    return authorize_impl(store, request_uri, client_id, subject,
                          approved_scope, out_code, out_redirect_uri,
                          out_state);
}

wf_status metalbear_oauth_granted_scope(metalbear_oauth_store *store,
                                        const char *subject,
                                        const char *client_id,
                                        char **out_scope) {
    if (!store || !subject || !client_id || !out_scope)
        return WF_ERR_INVALID_ARG;
    *out_scope = NULL;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_OK;
    char *scope = NULL;
    if (sqlite3_prepare_v2(
            store->db,
            "SELECT scope FROM oauth_refresh WHERE subject=? AND client_id=? "
            "AND expires_at>? ORDER BY expires_at DESC LIMIT 1;",
            -1, &stmt, NULL) != SQLITE_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK) {
        sqlite3_bind_text(stmt, 1, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, client_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, now);
        if (sqlite3_step(stmt) != SQLITE_ROW)
            status = WF_ERR_NOT_FOUND;
        else {
            scope = column_copy(stmt, 0);
            if (!scope) status = WF_ERR_ALLOC;
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    if (status != WF_OK) {
        free(scope);
        return status;
    }
    *out_scope = scope;
    return WF_OK;
}

wf_status metalbear_oauth_deny(metalbear_oauth_store *store,
                               const char *request_uri, const char *client_id,
                               char **out_redirect_uri, char **out_state) {
    if (!store || !request_uri || !client_id || !out_redirect_uri || !out_state)
        return WF_ERR_INVALID_ARG;
    *out_redirect_uri = NULL;
    *out_state = NULL;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&store->mutex);
    prune(store, now);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_OK;
    char *stored_client = NULL, *redirect = NULL, *state = NULL;
    if (sqlite3_prepare_v2(store->db,
                           "SELECT client_id,redirect_uri,state FROM oauth_par "
                           "WHERE request_uri=? AND expires_at>?;",
                           -1, &stmt, NULL) != SQLITE_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK) {
        sqlite3_bind_text(stmt, 1, request_uri, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, now);
        if (sqlite3_step(stmt) != SQLITE_ROW) status = WF_ERR_NOT_FOUND;
    }
    if (status == WF_OK) {
        stored_client = column_copy(stmt, 0);
        redirect = column_copy(stmt, 1);
        state = column_copy(stmt, 2);
        if (!stored_client || !redirect) status = WF_ERR_ALLOC;
        /* Never let a mismatch consume someone else's PAR just to learn its
         * redirect_uri -- same client binding authorize enforces. */
        else if (strcmp(stored_client, client_id) != 0)
            status = WF_ERR_PERMISSION;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (status == WF_OK && execute(store->db, "BEGIN IMMEDIATE;") != WF_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK &&
        sqlite3_prepare_v2(store->db,
                           "DELETE FROM oauth_par WHERE request_uri=?;", -1,
                           &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, request_uri, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE ||
            sqlite3_changes(store->db) != 1)
            status = WF_ERR_CONFLICT;
    } else if (status == WF_OK)
        status = WF_ERR_INTERNAL;
    sqlite3_finalize(stmt);
    if (status == WF_OK && execute(store->db, "COMMIT;") != WF_OK)
        status = WF_ERR_INTERNAL;
    if (status != WF_OK) execute(store->db, "ROLLBACK;");
    pthread_mutex_unlock(&store->mutex);
    free(stored_client);
    if (status != WF_OK) {
        free(redirect);
        free(state);
        return status;
    }
    *out_redirect_uri = redirect;
    *out_state = state;
    return WF_OK;
}

static char *create_access_jwt(metalbear_oauth_store *store,
                               const char *client_id, const char *scope,
                               const char *dpop_jkt, const char *subject,
                               int64_t expires_at) {
    cJSON *header = cJSON_CreateObject(), *payload = cJSON_CreateObject();
    cJSON *cnf = cJSON_CreateObject();
    char *header_json = NULL, *payload_json = NULL, *header_b64 = NULL;
    char *payload_b64 = NULL, *signature_b64 = NULL, *input = NULL, *jwt = NULL;
    unsigned char signature[METALBEAR_OAUTH_SIG_BYTES];
    char *jti = NULL;
    int64_t now = (int64_t)time(NULL);
    if (!header || !payload || !cnf || random_value(16, &jti) != WF_OK)
        goto done;
    cJSON_AddStringToObject(header, "typ", "at+jwt");
    cJSON_AddStringToObject(header, "alg", METALBEAR_OAUTH_JWT_ALG);
    cJSON_AddStringToObject(header, "kid", "metalbear-oauth");
    cJSON_AddStringToObject(payload, "iss", store->issuer);
    cJSON_AddStringToObject(payload, "sub", subject);
    cJSON_AddStringToObject(payload, "aud", store->issuer);
    cJSON_AddStringToObject(payload, "scope", scope);
    cJSON_AddStringToObject(payload, "client_id", client_id);
    cJSON_AddStringToObject(payload, "jti", jti);
    cJSON_AddNumberToObject(payload, "iat", (double)now);
    cJSON_AddNumberToObject(payload, "exp", (double)expires_at);
    cJSON_AddStringToObject(cnf, "jkt", dpop_jkt);
    cJSON_AddItemToObject(payload, "cnf", cnf);
    cnf = NULL;
    header_json = cJSON_PrintUnformatted(header);
    payload_json = cJSON_PrintUnformatted(payload);
    if (!header_json || !payload_json ||
        wf_crypto_base64url_encode((const unsigned char *)header_json,
                                   strlen(header_json), &header_b64) != WF_OK ||
        wf_crypto_base64url_encode((const unsigned char *)payload_json,
                                   strlen(payload_json), &payload_b64) != WF_OK)
        goto done;
    size_t input_len = strlen(header_b64) + strlen(payload_b64) + 1;
    input = malloc(input_len + 1);
    if (!input) goto done;
    snprintf(input, input_len + 1, "%s.%s", header_b64, payload_b64);
    if (wf_sign(&store->key, (const unsigned char *)input, input_len, signature,
                sizeof(signature)) != WF_OK ||
        wf_crypto_base64url_encode(signature, sizeof(signature),
                                   &signature_b64) != WF_OK)
        goto done;
    size_t jwt_len = input_len + strlen(signature_b64) + 1;
    jwt = malloc(jwt_len + 1);
    if (jwt) snprintf(jwt, jwt_len + 1, "%s.%s", input, signature_b64);
done:
    OPENSSL_cleanse(signature, sizeof(signature));
    cJSON_Delete(header);
    cJSON_Delete(payload);
    cJSON_Delete(cnf);
    free(header_json);
    free(payload_json);
    free(header_b64);
    free(payload_b64);
    free(signature_b64);
    free(input);
    free(jti);
    return jwt;
}

static wf_status persist_refresh(metalbear_oauth_store *store,
                                 const char *token, const char *client_id,
                                 const char *scope, const char *jkt,
                                 const char *subject, int64_t expires_at) {
    unsigned char hash[32];
    if (token_hash(token, hash) != WF_OK) return WF_ERR_CRYPTO;
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(
            store->db,
            "INSERT INTO oauth_refresh(token_hash,client_id,scope,dpop_jkt,"
            "subject,expires_at) VALUES(?,?,?,?,?,?);",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, client_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, scope, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, jkt, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 6, expires_at);
        status = sqlite3_step(stmt) == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    OPENSSL_cleanse(hash, sizeof(hash));
    return status;
}

static wf_status issue_grant(metalbear_oauth_store *store,
                             const char *client_id, const char *scope,
                             const char *jkt, const char *subject,
                             metalbear_oauth_grant *out) {
    memset(out, 0, sizeof(*out));
    int64_t now = (int64_t)time(NULL);
    out->access_token = create_access_jwt(store, client_id, scope, jkt, subject,
                                          now + ACCESS_LIFETIME_SECONDS);
    wf_status status = out->access_token ? random_value(32, &out->refresh_token)
                                         : WF_ERR_CRYPTO;
    if (status == WF_OK)
        status = persist_refresh(store, out->refresh_token, client_id, scope,
                                 jkt, subject, now + REFRESH_LIFETIME_SECONDS);
    if (status == WF_OK) out->scope = strdup(scope);
    if (!out->scope) status = WF_ERR_ALLOC;
    if (status != WF_OK) {
        metalbear_oauth_grant_free(out);
        return status;
    }
    out->expires_in = ACCESS_LIFETIME_SECONDS;
    return WF_OK;
}

wf_status metalbear_oauth_exchange_code(metalbear_oauth_store *store,
                                        const char *code, const char *client_id,
                                        const char *redirect_uri,
                                        const char *code_verifier,
                                        const char *dpop_jkt,
                                        metalbear_oauth_grant *out) {
    if (!store || !code || !client_id || !redirect_uri || !code_verifier ||
        !dpop_jkt || !dpop_jkt[0] || !out)
        return WF_ERR_INVALID_ARG;
    unsigned char hash[32];
    token_hash(code, hash);
    wf_oauth_pkce pkce;
    wf_status status = wf_oauth_pkce_from_verifier(code_verifier, &pkce);
    char *stored_client = NULL, *stored_redirect = NULL, *scope = NULL;
    char *challenge = NULL, *jkt = NULL, *subject = NULL;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&store->mutex);
    prune(store, now);
    sqlite3_stmt *stmt = NULL;
    if (status == WF_OK &&
        sqlite3_prepare_v2(
            store->db,
            "SELECT client_id,redirect_uri,scope,code_challenge,dpop_jkt,"
            "subject FROM oauth_code WHERE code_hash=? AND expires_at>?;",
            -1, &stmt, NULL) != SQLITE_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, now);
        if (sqlite3_step(stmt) != SQLITE_ROW) status = WF_ERR_PERMISSION;
    }
    if (status == WF_OK) {
        stored_client = column_copy(stmt, 0);
        stored_redirect = column_copy(stmt, 1);
        scope = column_copy(stmt, 2);
        challenge = column_copy(stmt, 3);
        jkt = column_copy(stmt, 4);
        subject = column_copy(stmt, 5);
        if (!stored_client || !stored_redirect || !scope || !challenge ||
            !subject)
            status = WF_ERR_ALLOC;
        else if (strcmp(stored_client, client_id) ||
                 strcmp(stored_redirect, redirect_uri) ||
                 strcmp(challenge, pkce.challenge) ||
                 /* dpop_jkt is always non-NULL here (checked above); a
                  * NULL/mismatched stored jkt means either PAR never
                  * established one or the client is presenting a
                  * different key now -- reject either way. */
                 !jkt || strcmp(jkt, dpop_jkt) != 0)
            status = WF_ERR_PERMISSION;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (status == WF_OK &&
        sqlite3_prepare_v2(store->db,
                           "DELETE FROM oauth_code WHERE code_hash=?;", -1,
                           &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE ||
            sqlite3_changes(store->db) != 1)
            status = WF_ERR_PERMISSION;
    } else if (status == WF_OK)
        status = WF_ERR_INTERNAL;
    sqlite3_finalize(stmt);
    if (status == WF_OK)
        status = issue_grant(store, client_id, scope, jkt, subject, out);
    pthread_mutex_unlock(&store->mutex);
    OPENSSL_cleanse(hash, sizeof(hash));
    free(stored_client);
    free(stored_redirect);
    free(scope);
    free(challenge);
    free(jkt);
    free(subject);
    return status;
}

wf_status metalbear_oauth_refresh(metalbear_oauth_store *store,
                                  const char *refresh_token,
                                  const char *client_id, const char *dpop_jkt,
                                  metalbear_oauth_grant *out) {
    if (!store || !refresh_token || !client_id || !dpop_jkt || !dpop_jkt[0] ||
        !out)
        return WF_ERR_INVALID_ARG;
    unsigned char hash[32];
    token_hash(refresh_token, hash);
    int64_t now = (int64_t)time(NULL);
    char *stored_client = NULL, *scope = NULL, *jkt = NULL, *subject = NULL;
    wf_status status = WF_OK;
    pthread_mutex_lock(&store->mutex);
    prune(store, now);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            store->db,
            "SELECT client_id,scope,dpop_jkt,subject FROM oauth_refresh WHERE "
            "token_hash=? AND expires_at>?;",
            -1, &stmt, NULL) != SQLITE_OK)
        status = WF_ERR_INTERNAL;
    if (status == WF_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, now);
        if (sqlite3_step(stmt) != SQLITE_ROW) status = WF_ERR_PERMISSION;
    }
    if (status == WF_OK) {
        stored_client = column_copy(stmt, 0);
        scope = column_copy(stmt, 1);
        jkt = column_copy(stmt, 2);
        subject = column_copy(stmt, 3);
        if (!stored_client || !scope || !subject)
            status = WF_ERR_ALLOC;
        else if (strcmp(stored_client, client_id) || !jkt ||
                 strcmp(jkt, dpop_jkt) != 0)
            status = WF_ERR_PERMISSION;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (status == WF_OK &&
        sqlite3_prepare_v2(store->db,
                           "DELETE FROM oauth_refresh WHERE token_hash=?;", -1,
                           &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE ||
            sqlite3_changes(store->db) != 1)
            status = WF_ERR_PERMISSION;
    } else if (status == WF_OK)
        status = WF_ERR_INTERNAL;
    sqlite3_finalize(stmt);
    if (status == WF_OK)
        status = issue_grant(store, client_id, scope, jkt, subject, out);
    pthread_mutex_unlock(&store->mutex);
    OPENSSL_cleanse(hash, sizeof(hash));
    free(stored_client);
    free(scope);
    free(jkt);
    free(subject);
    return status;
}

wf_status metalbear_oauth_revoke(metalbear_oauth_store *store,
                                 const char *token) {
    if (!store || !token) return WF_ERR_INVALID_ARG;
    unsigned char hash[32];
    token_hash(token, hash);
    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(store->db,
                           "DELETE FROM oauth_refresh WHERE token_hash=?;", -1,
                           &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        status = sqlite3_step(stmt) == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    OPENSSL_cleanse(hash, sizeof(hash));
    return status;
}

wf_status metalbear_oauth_verify_request(metalbear_oauth_store *store,
                                         const char *authorization,
                                         const char *dpop_proof,
                                         const char *method, const char *uri,
                                         wf_oauth_verified_token **out) {
    if (!store) return WF_ERR_INVALID_ARG;
    pthread_mutex_lock(&store->mutex);
    wf_status status =
        wf_oauth_verify_request(authorization, dpop_proof, method, uri,
                                store->trusted_keys, store->replay, out);
    pthread_mutex_unlock(&store->mutex);
    if (status != WF_OK) return status;
    /* The account is whatever the token says; the caller resolves it and
     * decides whether that account may do what is being asked. A single
     * subject baked into the store could only ever admit one account. */
    if (!(*out)->sub || !(*out)->sub[0] || !(*out)->iss ||
        strcmp((*out)->iss, store->issuer) || !(*out)->aud ||
        strcmp((*out)->aud, store->issuer) || !(*out)->scope ||
        !strstr((*out)->scope, "atproto") || !(*out)->dpop_bound) {
        wf_oauth_verified_token_free(*out);
        *out = NULL;
        return WF_ERR_PERMISSION;
    }
    return WF_OK;
}

/* ── Device sessions ──────────────────────────────────────────────────── */

wf_status metalbear_oauth_device_session_create(metalbear_oauth_store *store,
                                                const char *subject,
                                                char **out_token) {
    if (!store || !subject || !subject[0] || !out_token)
        return WF_ERR_INVALID_ARG;
    *out_token = NULL;
    char *token = NULL;
    wf_status status = random_value(32, &token);
    if (status != WF_OK) return status;
    unsigned char hash[32];
    if (token_hash(token, hash) != WF_OK) {
        free(token);
        return WF_ERR_CRYPTO;
    }
    int64_t expires_at =
        (int64_t)time(NULL) + METALBEAR_DEVICE_SESSION_LIFETIME_SECONDS;

    pthread_mutex_lock(&store->mutex);
    prune(store, (int64_t)time(NULL));
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            store->db,
            "INSERT INTO device_session(token_hash,subject,expires_at) "
            "VALUES(?,?,?);",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, expires_at);
        status = sqlite3_step(stmt) == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    } else {
        status = WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);

    if (status != WF_OK) {
        free(token);
        return status;
    }
    *out_token = token;
    return WF_OK;
}

wf_status metalbear_oauth_device_session_verify(metalbear_oauth_store *store,
                                                const char *token, char *out,
                                                size_t out_len) {
    if (!store || !out || out_len == 0) return WF_ERR_INVALID_ARG;
    out[0] = '\0';
    if (!token || !token[0]) return WF_ERR_NOT_FOUND;
    unsigned char hash[32];
    if (token_hash(token, hash) != WF_OK) return WF_ERR_CRYPTO;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_NOT_FOUND;
    if (sqlite3_prepare_v2(store->db,
                           "SELECT subject FROM device_session "
                           "WHERE token_hash=? AND expires_at>?;",
                           -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, (int64_t)time(NULL));
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *subject = (const char *)sqlite3_column_text(stmt, 0);
            if (subject) {
                snprintf(out, out_len, "%s", subject);
                status = WF_OK;
            }
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

wf_status metalbear_oauth_device_session_revoke(metalbear_oauth_store *store,
                                                const char *token) {
    if (!store) return WF_ERR_INVALID_ARG;
    if (!token || !token[0]) return WF_OK; /* nothing to revoke */
    unsigned char hash[32];
    if (token_hash(token, hash) != WF_OK) return WF_ERR_CRYPTO;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(store->db,
                           "DELETE FROM device_session WHERE token_hash=?;", -1,
                           &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, sizeof(hash), SQLITE_TRANSIENT);
        status = sqlite3_step(stmt) == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

/* ── Account-management listings (connected apps, active devices) ─────── */

wf_status metalbear_oauth_device_session_list(
    metalbear_oauth_store *store, const char *subject,
    metalbear_oauth_device_session_info **out_items, size_t *out_count) {
    if (!store || !subject || !subject[0] || !out_items || !out_count)
        return WF_ERR_INVALID_ARG;
    *out_items = NULL;
    *out_count = 0;

    pthread_mutex_lock(&store->mutex);
    prune(store, (int64_t)time(NULL));
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(store->db,
                           "SELECT token_hash, expires_at FROM device_session "
                           "WHERE subject=? AND expires_at>? "
                           "ORDER BY expires_at DESC;",
                           -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, (int64_t)time(NULL));
        size_t cap = 0, n = 0;
        metalbear_oauth_device_session_info *items = NULL;
        status = WF_OK;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (n == cap) {
                cap = cap ? cap * 2 : 8;
                metalbear_oauth_device_session_info *grown =
                    realloc(items, cap * sizeof(*items));
                if (!grown) {
                    status = WF_ERR_ALLOC;
                    break;
                }
                items = grown;
            }
            const void *hash = sqlite3_column_blob(stmt, 0);
            int hash_len = sqlite3_column_bytes(stmt, 0);
            char *session_id = NULL;
            if (!hash || hash_len <= 0 ||
                wf_crypto_base64url_encode(hash, (size_t)hash_len,
                                           &session_id) != WF_OK) {
                status = WF_ERR_INTERNAL;
                break;
            }
            items[n].session_id = session_id;
            items[n].expires_at = sqlite3_column_int64(stmt, 1);
            n++;
        }
        if (status == WF_OK) {
            *out_items = items;
            *out_count = n;
        } else {
            for (size_t i = 0; i < n; i++) free(items[i].session_id);
            free(items);
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

void metalbear_oauth_device_session_info_list_free(
    metalbear_oauth_device_session_info *items, size_t count) {
    if (!items) return;
    for (size_t i = 0; i < count; i++) free(items[i].session_id);
    free(items);
}

wf_status metalbear_oauth_device_session_revoke_by_id(
    metalbear_oauth_store *store, const char *subject, const char *session_id) {
    if (!store || !subject || !subject[0] || !session_id || !session_id[0])
        return WF_ERR_INVALID_ARG;
    unsigned char *hash = NULL;
    size_t hash_len = 0;
    if (wf_crypto_base64url_decode(session_id, &hash, &hash_len) != WF_OK)
        return WF_ERR_INVALID_ARG;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(
            store->db,
            "DELETE FROM device_session WHERE token_hash=? AND subject=?;", -1,
            &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, (int)hash_len, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, subject, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_DONE) {
            status = sqlite3_changes(store->db) > 0 ? WF_OK : WF_ERR_NOT_FOUND;
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    free(hash);
    return status;
}

wf_status metalbear_oauth_grants_list(metalbear_oauth_store *store,
                                      const char *subject,
                                      metalbear_oauth_grant_info **out_items,
                                      size_t *out_count) {
    if (!store || !subject || !subject[0] || !out_items || !out_count)
        return WF_ERR_INVALID_ARG;
    *out_items = NULL;
    *out_count = 0;

    pthread_mutex_lock(&store->mutex);
    prune(store, (int64_t)time(NULL));
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    /* One row per distinct client_id: a client that re-authorized more than
     * once (minting a second refresh token before the first expired) is
     * still one connection to list, not several -- scope/expiry are taken
     * from whichever of its rows expires latest, the one that actually
     * governs how long the connection still has left. */
    if (sqlite3_prepare_v2(
            store->db,
            "SELECT client_id, scope, MAX(expires_at) FROM oauth_refresh "
            "WHERE subject=? AND expires_at>? "
            "GROUP BY client_id ORDER BY MAX(expires_at) DESC;",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, (int64_t)time(NULL));
        size_t cap = 0, n = 0;
        metalbear_oauth_grant_info *items = NULL;
        status = WF_OK;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (n == cap) {
                cap = cap ? cap * 2 : 8;
                metalbear_oauth_grant_info *grown =
                    realloc(items, cap * sizeof(*items));
                if (!grown) {
                    status = WF_ERR_ALLOC;
                    break;
                }
                items = grown;
            }
            const char *client_id = (const char *)sqlite3_column_text(stmt, 0);
            const char *scope = (const char *)sqlite3_column_text(stmt, 1);
            items[n].client_id = client_id ? strdup(client_id) : NULL;
            items[n].scope = scope ? strdup(scope) : NULL;
            if (!items[n].client_id || !items[n].scope) {
                free(items[n].client_id);
                free(items[n].scope);
                status = WF_ERR_ALLOC;
                break;
            }
            items[n].expires_at = sqlite3_column_int64(stmt, 2);
            n++;
        }
        if (status == WF_OK) {
            *out_items = items;
            *out_count = n;
        } else {
            for (size_t i = 0; i < n; i++) {
                free(items[i].client_id);
                free(items[i].scope);
            }
            free(items);
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

void metalbear_oauth_grant_info_list_free(metalbear_oauth_grant_info *items,
                                          size_t count) {
    if (!items) return;
    for (size_t i = 0; i < count; i++) {
        free(items[i].client_id);
        free(items[i].scope);
    }
    free(items);
}

wf_status metalbear_oauth_grants_revoke(metalbear_oauth_store *store,
                                        const char *subject,
                                        const char *client_id) {
    if (!store || !subject || !subject[0] || !client_id || !client_id[0])
        return WF_ERR_INVALID_ARG;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(
            store->db,
            "DELETE FROM oauth_refresh WHERE subject=? AND client_id=?;", -1,
            &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, client_id, -1, SQLITE_TRANSIENT);
        status = sqlite3_step(stmt) == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

/* ── Passkeys (WebAuthn) ────────────────────────────────────────────── */

wf_status metalbear_oauth_passkey_challenge_create(
    metalbear_oauth_store *store, metalbear_webauthn_ceremony ceremony,
    const char *subject, char **out_challenge) {
    if (!store || !subject || !subject[0] || !out_challenge)
        return WF_ERR_INVALID_ARG;
    *out_challenge = NULL;
    char *challenge = NULL;
    wf_status status = random_value(32, &challenge);
    if (status != WF_OK) return status;
    int64_t expires_at =
        (int64_t)time(NULL) + METALBEAR_WEBAUTHN_CHALLENGE_LIFETIME_SECONDS;

    pthread_mutex_lock(&store->mutex);
    prune(store, (int64_t)time(NULL));
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            store->db,
            "INSERT INTO passkey_challenge(challenge,ceremony,subject,"
            "expires_at) VALUES(?,?,?,?);",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, challenge, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, (int)ceremony);
        sqlite3_bind_text(stmt, 3, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, expires_at);
        status = sqlite3_step(stmt) == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    } else {
        status = WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);

    if (status != WF_OK) {
        free(challenge);
        return status;
    }
    *out_challenge = challenge;
    return WF_OK;
}

wf_status metalbear_oauth_passkey_challenge_consume(
    metalbear_oauth_store *store, const char *challenge,
    metalbear_webauthn_ceremony ceremony, char *out, size_t out_len) {
    if (!store || !out || out_len == 0) return WF_ERR_INVALID_ARG;
    out[0] = '\0';
    if (!challenge || !challenge[0]) return WF_ERR_NOT_FOUND;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_NOT_FOUND;
    if (sqlite3_prepare_v2(store->db,
                           "SELECT subject FROM passkey_challenge WHERE "
                           "challenge=? AND ceremony=? AND expires_at>?;",
                           -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, challenge, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, (int)ceremony);
        sqlite3_bind_int64(stmt, 3, (int64_t)time(NULL));
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *subject = (const char *)sqlite3_column_text(stmt, 0);
            if (subject) {
                snprintf(out, out_len, "%s", subject);
                status = WF_OK;
            }
        }
    }
    sqlite3_finalize(stmt);
    if (status == WF_OK) {
        /* Single-use: delete now. No TOCTOU risk from splitting SELECT and
         * DELETE across statements -- store->mutex is held for this whole
         * call, so no other thread can observe the row between them. */
        sqlite3_stmt *del = NULL;
        if (sqlite3_prepare_v2(
                store->db, "DELETE FROM passkey_challenge WHERE challenge=?;",
                -1, &del, NULL) == SQLITE_OK) {
            sqlite3_bind_text(del, 1, challenge, -1, SQLITE_TRANSIENT);
            sqlite3_step(del);
        }
        sqlite3_finalize(del);
    }
    pthread_mutex_unlock(&store->mutex);
    return status;
}

wf_status metalbear_oauth_passkey_add(metalbear_oauth_store *store,
                                      const char *subject,
                                      const unsigned char *credential_id,
                                      size_t credential_id_len,
                                      const unsigned char public_key_x[32],
                                      const unsigned char public_key_y[32],
                                      const char *name) {
    if (!store || !subject || !subject[0] || !credential_id ||
        credential_id_len == 0 || !public_key_x || !public_key_y)
        return WF_ERR_INVALID_ARG;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(
            store->db,
            "INSERT INTO passkey(credential_id,subject,public_key_x,"
            "public_key_y,sign_count,name,created_at) "
            "VALUES(?,?,?,?,0,?,?);",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, credential_id, (int)credential_id_len,
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, subject, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt, 3, public_key_x, 32, SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt, 4, public_key_y, 32, SQLITE_TRANSIENT);
        if (name && name[0])
            sqlite3_bind_text(stmt, 5, name, -1, SQLITE_TRANSIENT);
        else
            sqlite3_bind_null(stmt, 5);
        sqlite3_bind_int64(stmt, 6, (int64_t)time(NULL));
        int result = sqlite3_step(stmt);
        if (result == SQLITE_DONE)
            status = WF_OK;
        else if (result == SQLITE_CONSTRAINT)
            status = WF_ERR_DUPLICATE;
        else
            status = WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

wf_status metalbear_oauth_passkey_lookup(
    metalbear_oauth_store *store, const unsigned char *credential_id,
    size_t credential_id_len, char *out_subject, size_t out_subject_len,
    unsigned char public_key_x[32], unsigned char public_key_y[32],
    uint32_t *out_sign_count) {
    if (!store || !credential_id || credential_id_len == 0 || !out_subject ||
        out_subject_len == 0 || !public_key_x || !public_key_y ||
        !out_sign_count)
        return WF_ERR_INVALID_ARG;
    out_subject[0] = '\0';

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_NOT_FOUND;
    if (sqlite3_prepare_v2(store->db,
                           "SELECT subject,public_key_x,public_key_y,"
                           "sign_count FROM passkey WHERE credential_id=?;",
                           -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, credential_id, (int)credential_id_len,
                          SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *subject = (const char *)sqlite3_column_text(stmt, 0);
            const void *x = sqlite3_column_blob(stmt, 1);
            const void *y = sqlite3_column_blob(stmt, 2);
            if (subject && x && sqlite3_column_bytes(stmt, 1) == 32 && y &&
                sqlite3_column_bytes(stmt, 2) == 32) {
                snprintf(out_subject, out_subject_len, "%s", subject);
                memcpy(public_key_x, x, 32);
                memcpy(public_key_y, y, 32);
                *out_sign_count = (uint32_t)sqlite3_column_int64(stmt, 3);
                status = WF_OK;
            }
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

wf_status metalbear_oauth_passkey_touch(metalbear_oauth_store *store,
                                        const unsigned char *credential_id,
                                        size_t credential_id_len,
                                        uint32_t new_sign_count) {
    if (!store || !credential_id || credential_id_len == 0)
        return WF_ERR_INVALID_ARG;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(store->db,
                           "UPDATE passkey SET sign_count=?,last_used_at=? "
                           "WHERE credential_id=?;",
                           -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, (int64_t)new_sign_count);
        sqlite3_bind_int64(stmt, 2, (int64_t)time(NULL));
        sqlite3_bind_blob(stmt, 3, credential_id, (int)credential_id_len,
                          SQLITE_TRANSIENT);
        status = sqlite3_step(stmt) == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

wf_status metalbear_oauth_passkey_list(metalbear_oauth_store *store,
                                       const char *subject,
                                       metalbear_oauth_passkey_info **out_items,
                                       size_t *out_count) {
    if (!store || !subject || !subject[0] || !out_items || !out_count)
        return WF_ERR_INVALID_ARG;
    *out_items = NULL;
    *out_count = 0;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(
            store->db,
            "SELECT credential_id,name,created_at,last_used_at FROM passkey "
            "WHERE subject=? ORDER BY created_at DESC;",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, subject, -1, SQLITE_TRANSIENT);
        size_t cap = 0, n = 0;
        metalbear_oauth_passkey_info *items = NULL;
        status = WF_OK;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (n == cap) {
                cap = cap ? cap * 2 : 8;
                metalbear_oauth_passkey_info *grown =
                    realloc(items, cap * sizeof(*items));
                if (!grown) {
                    status = WF_ERR_ALLOC;
                    break;
                }
                items = grown;
            }
            const void *cred_id = sqlite3_column_blob(stmt, 0);
            int cred_id_len = sqlite3_column_bytes(stmt, 0);
            const char *name = (const char *)sqlite3_column_text(stmt, 1);
            char *id_b64 = NULL;
            if (!cred_id || cred_id_len <= 0 ||
                wf_crypto_base64url_encode(cred_id, (size_t)cred_id_len,
                                           &id_b64) != WF_OK) {
                status = WF_ERR_INTERNAL;
                break;
            }
            items[n].id = id_b64;
            items[n].name = name ? strdup(name) : NULL;
            items[n].created_at = sqlite3_column_int64(stmt, 2);
            items[n].last_used_at = sqlite3_column_type(stmt, 3) == SQLITE_NULL
                                        ? 0
                                        : sqlite3_column_int64(stmt, 3);
            n++;
        }
        if (status == WF_OK) {
            *out_items = items;
            *out_count = n;
        } else {
            for (size_t i = 0; i < n; i++) {
                free(items[i].id);
                free(items[i].name);
            }
            free(items);
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}

void metalbear_oauth_passkey_info_list_free(metalbear_oauth_passkey_info *items,
                                            size_t count) {
    if (!items) return;
    for (size_t i = 0; i < count; i++) {
        free(items[i].id);
        free(items[i].name);
    }
    free(items);
}

wf_status metalbear_oauth_passkey_remove(metalbear_oauth_store *store,
                                         const char *subject, const char *id) {
    if (!store || !subject || !subject[0] || !id || !id[0])
        return WF_ERR_INVALID_ARG;
    unsigned char *credential_id = NULL;
    size_t credential_id_len = 0;
    if (wf_crypto_base64url_decode(id, &credential_id, &credential_id_len) !=
        WF_OK)
        return WF_ERR_INVALID_ARG;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(
            store->db,
            "DELETE FROM passkey WHERE credential_id=? AND subject=?;", -1,
            &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, credential_id, (int)credential_id_len,
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, subject, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_DONE) {
            status = sqlite3_changes(store->db) > 0 ? WF_OK : WF_ERR_NOT_FOUND;
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    free(credential_id);
    return status;
}

wf_status metalbear_oauth_passkey_exists(metalbear_oauth_store *store,
                                         const char *subject, int *out_exists) {
    if (!store || !subject || !subject[0] || !out_exists)
        return WF_ERR_INVALID_ARG;
    *out_exists = 0;

    pthread_mutex_lock(&store->mutex);
    sqlite3_stmt *stmt = NULL;
    wf_status status = WF_ERR_INTERNAL;
    if (sqlite3_prepare_v2(store->db,
                           "SELECT 1 FROM passkey WHERE subject=? LIMIT 1;", -1,
                           &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, subject, -1, SQLITE_TRANSIENT);
        *out_exists = sqlite3_step(stmt) == SQLITE_ROW ? 1 : 0;
        status = WF_OK;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&store->mutex);
    return status;
}
