#define _POSIX_C_SOURCE 200809L
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
/*
 * test_spaces.c — personal spaces over real XRPC: the owner can manage a space
 * and its records; nobody and nothing else can reach them; and none of it
 * shows through the public repository or the firehose.
 */

#include "metalbear/oauth/oauth.h"
#include "metalbear/server.h"
#include "wolfram/oauth/dpop.h"
#include "wolfram/oauth/pkce.h"
#include "wolfram/xrpc.h"

#include <cJSON.h>
#include <ftw.h>
#include <openssl/evp.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PUBLIC_URL "https://pds.example.com"

/* Recursively remove a directory tree (used for test cleanup). */
static int rmtree_remove_cb(const char *path, const struct stat *sb, int type,
                            struct FTW *ftwbuf) {
    (void)sb;
    (void)type;
    (void)ftwbuf;
    return remove(path);
}
static void rmtree(const char *path) {
    nftw(path, rmtree_remove_cb, 64, FTW_DEPTH | FTW_PHYS);
}

static int failures;
#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);    \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static cJSON *json_response(wf_response *response) {
    return cJSON_ParseWithLength(response->body ? response->body : "",
                                 response->body_len);
}

/* Create an account and return its access token (caller frees).
 * Server-minted DID is written to out_did (out_did_len bytes). */
static char *create_account(wf_xrpc_client *client, const char *handle,
                            const char *password, char *out_did,
                            size_t out_did_len) {
    char body[512];
    snprintf(body, sizeof(body),
             "{\"handle\":\"%s\",\"password\":\"%s\",\"email\":"
             "\"%s@example.com\"}",
             handle, password, handle);
    wf_response response = {0};
    if (wf_xrpc_procedure(client, "com.atproto.server.createAccount", body,
                          &response) != WF_OK ||
        response.status != 200) {
        wf_response_free(&response);
        return NULL;
    }
    cJSON *json = json_response(&response);
    cJSON *access = cJSON_GetObjectItemCaseSensitive(json, "accessJwt");
    char *token = cJSON_IsString(access) ? strdup(access->valuestring) : NULL;
    cJSON *did = cJSON_GetObjectItemCaseSensitive(json, "did");
    if (cJSON_IsString(did) && out_did && out_did_len > 0) {
        snprintf(out_did, out_did_len, "%s", did->valuestring);
    }
    cJSON_Delete(json);
    wf_response_free(&response);
    return token;
}

/* One call: returns the HTTP status and, when asked, the parsed body. */
static int call(wf_xrpc_client *client, const char *token, bool post,
                const char *nsid, const char *input, cJSON **out) {
    wf_xrpc_client_set_auth(client, token);
    wf_response response = {0};
    if (post)
        wf_xrpc_procedure(client, nsid, input, &response);
    else
        wf_xrpc_query(client, nsid, input, &response);
    int status = (int)response.status;
    if (out) *out = json_response(&response);
    wf_response_free(&response);
    return status;
}

/* The call fails with exactly this status and XRPC error name. */
static bool refused(wf_xrpc_client *client, const char *token, bool post,
                    const char *nsid, const char *input, int status,
                    const char *error) {
    cJSON *out = NULL;
    int got = call(client, token, post, nsid, input, &out);
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(out, "error");
    bool ok = got == status &&
              (!error ||
               (cJSON_IsString(name) && strcmp(name->valuestring, error) == 0));
    if (!ok)
        fprintf(stderr, "%s: got %d %s\n", nsid, got,
                cJSON_IsString(name) ? name->valuestring : "-");
    cJSON_Delete(out);
    return ok;
}

static const char *string_at(const cJSON *object, const char *key) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsString(item) ? item->valuestring : "";
}

static int array_size(const cJSON *object, const char *key) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsArray(item) ? cJSON_GetArraySize(item) : -1;
}

static int count_events(const char *directory) {
    char path[512];
    snprintf(path, sizeof(path), "%s/sequencer.sqlite3", directory);
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int count = -1;
    /* The event table's name is the sequencer's business: sum every row. */
    if (sqlite3_open(path, &db) == SQLITE_OK &&
        sqlite3_prepare_v2(db,
                           "SELECT name FROM sqlite_master WHERE type='table' "
                           "AND name NOT LIKE 'sqlite_%'",
                           -1, &stmt, NULL) == SQLITE_OK) {
        count = 0;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char sql[256];
            sqlite3_stmt *rows = NULL;
            snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"",
                     (const char *)sqlite3_column_text(stmt, 0));
            if (sqlite3_prepare_v2(db, sql, -1, &rows, NULL) == SQLITE_OK &&
                sqlite3_step(rows) == SQLITE_ROW)
                count += sqlite3_column_int(rows, 0);
            sqlite3_finalize(rows);
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return count;
}

/* POST with a DPoP-bound OAuth token; the HTTP status. */
static int oauth_post(wf_xrpc_client *client, const char *base,
                      const wf_oauth_dpop_key *key, const char *token,
                      const char *nsid, const char *input) {
    char htu[256], url[256], authorization[4096];
    snprintf(htu, sizeof(htu), PUBLIC_URL "/xrpc/%s", nsid);
    snprintf(url, sizeof(url), "%s/xrpc/%s", base, nsid);
    snprintf(authorization, sizeof(authorization), "DPoP %s", token);
    wf_oauth_dpop_proof_options options = {
        .http_method = "POST", .http_uri = htu, .access_token = token};
    char *proof = NULL;
    if (wf_oauth_dpop_proof_create(key, &options, &proof) != WF_OK) return -1;
    wf_http_header headers[] = {{"Authorization", authorization},
                                {"DPoP", proof}};
    wf_response response = {0};
    wf_xrpc_client_set_auth(client, NULL);
    wf_http_post(client, url, "application/json", input, headers, 2, &response);
    int status = (int)response.status;
    wf_response_free(&response);
    free(proof);
    return status;
}

/* Grant `scope` to `did` through the server's own OAuth store. */
static char *oauth_token(const char *directory, const wf_oauth_dpop_key *key,
                         const char *did, const char *scope) {
    char path[512];
    snprintf(path, sizeof(path), "%s/server_oauth.sqlite3", directory);
    metalbear_oauth_store *store = NULL;
    wf_oauth_pkce pkce = {0};
    char thumbprint[44] = "";
    char *request_uri = NULL, *code = NULL;
    char *redirect = NULL, *state = NULL, *token = NULL;
    int64_t expires = 0;
    metalbear_oauth_grant grant = {0};
    if (metalbear_oauth_store_open(path, PUBLIC_URL, &store) == WF_OK &&
        wf_oauth_pkce_from_verifier(
            "v3ry-long-test-verifier-with-enough-entropy-0123456789", &pkce) ==
            WF_OK &&
        wf_oauth_dpop_key_thumbprint(key, thumbprint) == WF_OK) {
        metalbear_oauth_request request = {
            .client_id = "https://client.example/metadata.json",
            .redirect_uri = "https://client.example/callback",
            .scope = scope,
            .state = "state",
            .code_challenge = pkce.challenge,
            .dpop_jkt = thumbprint,
        };
        if (metalbear_oauth_create_par(store, &request, &request_uri,
                                       &expires) == WF_OK &&
            metalbear_oauth_authorize(store, request_uri, request.client_id,
                                      did, &code, &redirect, &state) == WF_OK &&
            metalbear_oauth_exchange_code(store, code, request.client_id,
                                          request.redirect_uri, pkce.verifier,
                                          thumbprint, &grant) == WF_OK)
            token = strdup(grant.access_token);
    }
    metalbear_oauth_grant_free(&grant);
    free(request_uri);
    free(code);
    free(redirect);
    free(state);
    metalbear_oauth_store_free(store);
    return token;
}

static int space_files;
static int count_space_file(const char *path, const struct stat *sb, int type,
                            struct FTW *ftwbuf) {
    (void)sb;
    if (type == FTW_F && strcmp(path + ftwbuf->base, "spaces.sqlite3") == 0)
        space_files++;
    return 0;
}
static int count_space_files(const char *directory) {
    space_files = 0;
    nftw(directory, count_space_file, 64, FTW_PHYS);
    return space_files;
}

#define SECRET "private-marker-7f3a"
#define TYPE "com.example.notes"
#define COLL "com.example.note"
#define POLICY "{\"$type\":\"com.atproto.personalspace.policy\"}"

int main(void) {
    char directory[] = "/tmp/metalbear-spaces-test-XXXXXX";
    CHECK(mkdtemp(directory) != NULL);
    metalbear_config config = {
        .listen_address = "127.0.0.1",
        .port = 0,
        .thread_count = 2,
        .data_directory = directory,
        .service_did = "did:web:pds.example.com",
        .user_domain = ".example.com",
        .admin_password = "secret-admin",
        .invite_required = false,
        .rate_limit = 10000,
        .public_url = PUBLIC_URL,
    };
    metalbear_server *server = metalbear_server_start(&config);
    CHECK(server != NULL);
    if (!server) return 1;
    char base[80];
    snprintf(base, sizeof(base), "http://127.0.0.1:%u",
             (unsigned)metalbear_server_port(server));
    wf_xrpc_client *client = wf_xrpc_client_new(base);

    char alice_did[128] = "", bob_did[128] = "";
    char *alice = create_account(client, "alice.example.com", "alice-password",
                                 alice_did, sizeof(alice_did));
    char *bob = create_account(client, "bob.example.com", "bob-password",
                               bob_did, sizeof(bob_did));
    CHECK(alice && bob);
    if (!alice || !bob) return 1;
    int events = count_events(directory);
    CHECK(events > 0);

    char space[300], body[1024], query[1024];
    snprintf(space, sizeof(space), "at:space/%s/" TYPE "/self", alice_did);
    cJSON *out = NULL;

    /* Creating a space. */
    CHECK(refused(client, alice, true, "com.atproto.space.createSpace",
                  "{\"spaceType\":\"" TYPE "\",\"policy\":{\"$type\":"
                  "\"com.atproto.memberspace.policy\"}}",
                  400, "UnsupportedPolicy"));
    const char *create_space = "{\"spaceType\":\"" TYPE "\",\"skey\":\"self\","
                               "\"policy\":" POLICY "}";
    CHECK(call(client, alice, true, "com.atproto.space.createSpace",
               create_space, &out) == 200);
    CHECK(strcmp(string_at(out, "space"), space) == 0);
    cJSON_Delete(out);
    CHECK(refused(client, alice, true, "com.atproto.space.createSpace",
                  create_space, 400, "SpaceAlreadyExists"));

    /* Writing and reading records. */
    snprintf(body, sizeof(body),
             "{\"space\":\"%s\",\"repo\":\"%s\",\"collection\":\"" COLL "\","
             "\"rkey\":\"a\",\"record\":{\"text\":\"" SECRET "\"}}",
             space, alice_did);
    CHECK(call(client, alice, true, "com.atproto.space.createRecord", body,
               &out) == 200);
    char first_cid[128];
    snprintf(first_cid, sizeof(first_cid), "%s", string_at(out, "cid"));
    CHECK(strncmp(first_cid, "bafy", 4) == 0);
    CHECK(strncmp(string_at(out, "uri"), space, strlen(space)) == 0);
    cJSON_Delete(out);
    CHECK(refused(client, alice, true, "com.atproto.space.createRecord", body,
                  400, "RecordAlreadyExists"));
    char write_body[1024];
    snprintf(write_body, sizeof(write_body), "%s", body);

    char one[1024];
    snprintf(one, sizeof(one), "space=%s&repo=%s&collection=" COLL "&rkey=a",
             space, alice_did);
    CHECK(call(client, alice, false, "com.atproto.space.getRecord", one,
               &out) == 200);
    CHECK(strcmp(
              string_at(cJSON_GetObjectItemCaseSensitive(out, "value"), "text"),
              SECRET) == 0);
    cJSON_Delete(out);

    snprintf(body, sizeof(body),
             "{\"space\":\"%s\",\"repo\":\"%s\",\"collection\":\"" COLL "\","
             "\"rkey\":\"b\",\"record\":{\"text\":\"two\"}}",
             space, alice_did);
    CHECK(call(client, alice, true, "com.atproto.space.putRecord", body,
               NULL) == 200);
    snprintf(query, sizeof(query), "space=%s&repo=%s&limit=1", space,
             alice_did);
    CHECK(call(client, alice, false, "com.atproto.space.listRecords", query,
               &out) == 200);
    CHECK(array_size(out, "records") == 1);
    CHECK(strcmp(string_at(out, "cursor"), COLL "/a") == 0);
    cJSON_Delete(out);
    snprintf(query, sizeof(query), "space=%s&repo=%s&cursor=" COLL "/a", space,
             alice_did);
    CHECK(call(client, alice, false, "com.atproto.space.listRecords", query,
               &out) == 200);
    CHECK(array_size(out, "records") == 1);
    cJSON_Delete(out);
    CHECK(call(client, alice, false, "com.atproto.space.listSpaces", NULL,
               &out) == 200);
    CHECK(array_size(out, "spaces") == 1);
    cJSON_Delete(out);
    snprintf(query, sizeof(query), "space=%s", space);
    CHECK(call(client, alice, false, "com.atproto.space.getSpace", query,
               &out) == 200);
    CHECK(strcmp(string_at(cJSON_GetObjectItemCaseSensitive(out, "policy"),
                           "$type"),
                 "com.atproto.personalspace.policy") == 0);
    cJSON_Delete(out);

    /* Refused writes. */
    static const struct {
        const char *collection;
        const char *record;
    } bad[] = {
        {"com.atproto.space.policy", "{\"text\":\"x\"}"},
        {"com.atproto.memberspace.member", "{\"text\":\"x\"}"},
        {COLL, "{\"$type\":\"com.example.other\"}"},
        {COLL, "{\"file\":{\"$type\":\"blob\",\"ref\":{\"$link\":"
               "\"bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"
               "\"},\"mimeType\":\"image/png\",\"size\":1}}"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(body, sizeof(body),
                 "{\"space\":\"%s\",\"repo\":\"%s\",\"collection\":\"%s\","
                 "\"rkey\":\"bad\",\"record\":%s}",
                 space, alice_did, bad[i].collection, bad[i].record);
        CHECK(refused(client, alice, true, "com.atproto.space.createRecord",
                      body, 400, "InvalidRequest"));
    }
    snprintf(body, sizeof(body),
             "{\"space\":\"at:space/%s/" TYPE "/missing\",\"repo\":\"%s\","
             "\"collection\":\"" COLL "\",\"record\":{}}",
             alice_did, alice_did);
    CHECK(refused(client, alice, true, "com.atproto.space.createRecord", body,
                  400, "SpaceNotFound"));

    /* Another account sees and changes nothing. */
    CHECK(refused(client, bob, false, "com.atproto.space.getRecord", one, 400,
                  "RepoNotFound"));
    snprintf(query, sizeof(query), "space=%s&repo=%s", space, alice_did);
    CHECK(refused(client, bob, false, "com.atproto.space.listRecords", query,
                  400, "RepoNotFound"));
    snprintf(query, sizeof(query), "space=%s&repo=%s", space, bob_did);
    CHECK(refused(client, bob, false, "com.atproto.space.listRecords", query,
                  400, "SpaceNotFound"));
    CHECK(refused(client, bob, true, "com.atproto.space.createRecord",
                  write_body, 403, "Forbidden"));
    snprintf(query, sizeof(query), "space=%s", space);
    CHECK(refused(client, bob, false, "com.atproto.space.getSpace", query, 400,
                  "NotAuthorized"));
    snprintf(body, sizeof(body), "{\"space\":\"%s\"}", space);
    CHECK(refused(client, bob, true, "com.atproto.space.deleteSpace", body, 400,
                  "NotAuthorized"));
    CHECK(call(client, bob, false, "com.atproto.space.listSpaces", NULL,
               &out) == 200);
    CHECK(array_size(out, "spaces") == 0);
    cJSON_Delete(out);

    /* Neither does an anonymous caller or an app password. */
    CHECK(refused(client, NULL, false, "com.atproto.space.getRecord", one, 401,
                  NULL));
    CHECK(refused(client, NULL, true, "com.atproto.space.createRecord",
                  write_body, 401, NULL));
    for (int privileged = 0; privileged < 2; privileged++) {
        snprintf(body, sizeof(body), "{\"name\":\"app%d\",\"privileged\":%s}",
                 privileged, privileged ? "true" : "false");
        CHECK(call(client, alice, true, "com.atproto.server.createAppPassword",
                   body, &out) == 200);
        snprintf(body, sizeof(body),
                 "{\"identifier\":\"%s\",\"password\":\"%s\"}", alice_did,
                 string_at(out, "password"));
        cJSON_Delete(out);
        CHECK(call(client, NULL, true, "com.atproto.server.createSession", body,
                   &out) == 200);
        char *limited = strdup(string_at(out, "accessJwt"));
        cJSON_Delete(out);
        CHECK(refused(client, limited, false, "com.atproto.space.getRecord",
                      one, 401, NULL));
        CHECK(refused(client, limited, false, "com.atproto.space.listSpaces",
                      NULL, 401, NULL));
        CHECK(refused(client, limited, true, "com.atproto.space.createRecord",
                      write_body, 401, NULL));
        free(limited);
    }

    /* An OAuth grant for public data reaches nothing here, however broad. The
     * same token writes a public record, so the space gate refuses it. */
    static const char *const public_only[] = {
        "atproto", "atproto transition:generic", "atproto repo:" COLL};
    for (size_t i = 0; i < sizeof(public_only) / sizeof(public_only[0]); i++) {
        wf_oauth_dpop_key *key = NULL;
        CHECK(wf_oauth_dpop_key_generate(&key) == WF_OK);
        char *token = oauth_token(directory, key, alice_did, public_only[i]);
        CHECK(token != NULL);
        if (token) {
            CHECK(oauth_post(client, base, key, token,
                             "com.atproto.space.createRecord",
                             write_body) == 401);
            CHECK(oauth_post(client, base, key, token,
                             "com.atproto.space.createSpace",
                             create_space) == 401);
        }
        if (token && i == 2) {
            snprintf(body, sizeof(body),
                     "{\"repo\":\"%s\",\"collection\":\"" COLL "\","
                     "\"record\":{\"$type\":\"" COLL "\"}}",
                     bob_did);
            char *bobs = oauth_token(directory, key, bob_did, public_only[i]);
            CHECK(bobs &&
                  oauth_post(client, base, key, bobs,
                             "com.atproto.repo.createRecord", body) == 200);
            free(bobs);
            /* That public write is bob's; take it into the baseline. */
            events = count_events(directory);
        }
        free(token);
        wf_oauth_dpop_key_free(key);
    }

    /* A `space:` permission reaches exactly what it names. */
    wf_oauth_dpop_key *key = NULL;
    CHECK(wf_oauth_dpop_key_generate(&key) == WF_OK);
    char *creator =
        oauth_token(directory, key, alice_did,
                    "atproto space:" TYPE "?collection=" COLL "&action=create");
    CHECK(creator != NULL);
    char scoped[1024], elsewhere[1024];
    snprintf(scoped, sizeof(scoped),
             "{\"space\":\"%s\",\"repo\":\"%s\",\"collection\":\"" COLL "\","
             "\"rkey\":\"o\",\"record\":{\"text\":\"oauth\"}}",
             space, alice_did);
    snprintf(elsewhere, sizeof(elsewhere),
             "{\"space\":\"%s\",\"repo\":\"%s\",\"collection\":"
             "\"com.example.other\",\"rkey\":\"o\",\"record\":{}}",
             space, alice_did);
    if (creator) {
        const char *put = "com.atproto.space.putRecord";
        /* put may create, but not then replace. */
        CHECK(oauth_post(client, base, key, creator, put, scoped) == 200);
        CHECK(oauth_post(client, base, key, creator, put, scoped) == 403);
        CHECK(oauth_post(client, base, key, creator,
                         "com.atproto.space.createRecord", elsewhere) == 403);
        CHECK(oauth_post(client, base, key, creator,
                         "com.atproto.space.deleteRecord", scoped) == 403);
        CHECK(oauth_post(client, base, key, creator,
                         "com.atproto.space.deleteSpace", write_body) == 403);
        CHECK(oauth_post(client, base, key, creator,
                         "com.atproto.space.createSpace", create_space) == 403);
    }
    char *manager = oauth_token(directory, key, alice_did,
                                "atproto space:" TYPE "?manage=create");
    snprintf(body, sizeof(body),
             "{\"spaceType\":\"" TYPE "\",\"skey\":\"granted\","
             "\"policy\":" POLICY "}");
    CHECK(manager && oauth_post(client, base, key, manager,
                                "com.atproto.space.createSpace", body) == 200);
    snprintf(body, sizeof(body),
             "{\"spaceType\":\"com.example.other\",\"policy\":" POLICY "}");
    CHECK(manager && oauth_post(client, base, key, manager,
                                "com.atproto.space.createSpace", body) == 403);
    /* A grant from one account says nothing about another's data. */
    char *foreign = oauth_token(directory, key, bob_did,
                                "atproto space:" TYPE "?authority=*"
                                "&collection=*");
    CHECK(foreign &&
          oauth_post(client, base, key, foreign,
                     "com.atproto.space.createRecord", scoped) == 403);
    free(creator);
    free(manager);
    free(foreign);
    wf_oauth_dpop_key_free(key);

    /* Nothing shows in public: no event, no record, not in the export. */
    CHECK(count_events(directory) == events);
    snprintf(query, sizeof(query), "repo=%s&collection=" COLL "&rkey=a",
             alice_did);
    CHECK(call(client, NULL, false, "com.atproto.repo.getRecord", query,
               NULL) != 200);
    snprintf(query, sizeof(query), "repo=%s&collection=" COLL, alice_did);
    CHECK(call(client, NULL, false, "com.atproto.repo.listRecords", query,
               &out) == 200);
    CHECK(array_size(out, "records") == 0);
    cJSON_Delete(out);
    snprintf(query, sizeof(query), "did=%s", alice_did);
    wf_xrpc_client_set_auth(client, NULL);
    wf_response car = {0};
    wf_xrpc_query(client, "com.atproto.sync.getRepo", query, &car);
    bool leaked = false;
    for (size_t i = 0; i + strlen(SECRET) <= car.body_len; i++)
        if (memcmp(car.body + i, SECRET, strlen(SECRET)) == 0) leaked = true;
    CHECK(!leaked);
    wf_response_free(&car);

    /* Deleting a record is idempotent; deleting the space removes it all. */
    snprintf(body, sizeof(body),
             "{\"space\":\"%s\",\"repo\":\"%s\",\"collection\":\"" COLL "\","
             "\"rkey\":\"a\"}",
             space, alice_did);
    for (int i = 0; i < 2; i++)
        CHECK(call(client, alice, true, "com.atproto.space.deleteRecord", body,
                   NULL) == 200);
    CHECK(refused(client, alice, false, "com.atproto.space.getRecord", one, 400,
                  "RecordNotFound"));
    snprintf(body, sizeof(body), "{\"space\":\"%s\"}", space);
    CHECK(call(client, alice, true, "com.atproto.space.deleteSpace", body,
               NULL) == 200);
    CHECK(refused(client, alice, false, "com.atproto.space.getRecord", one, 400,
                  "SpaceNotFound"));
    CHECK(call(client, alice, true, "com.atproto.space.createSpace",
               create_space, NULL) == 200);
    snprintf(query, sizeof(query), "space=%s&repo=%s", space, alice_did);
    CHECK(call(client, alice, false, "com.atproto.space.listRecords", query,
               &out) == 200);
    CHECK(array_size(out, "records") == 0);
    cJSON_Delete(out);

    /* A deactivated account's spaces are closed, and deleting an account
     * takes its space data with it. */
    CHECK(call(client, bob, true, "com.atproto.server.deactivateAccount", "{}",
               NULL) == 200);
    CHECK(call(client, bob, false, "com.atproto.space.listSpaces", NULL,
               NULL) != 200);
    char cred[] = "admin:secret-admin", b64[64], authorization[96];
    EVP_EncodeBlock((unsigned char *)b64, (const unsigned char *)cred,
                    (int)strlen(cred));
    snprintf(authorization, sizeof(authorization), "Basic %s", b64);
    wf_http_header header = {"Authorization", authorization};
    char url[256];
    snprintf(url, sizeof(url), "%s/xrpc/com.atproto.admin.deleteAccount", base);
    CHECK(count_space_files(directory) == 2);
    snprintf(body, sizeof(body), "{\"did\":\"%s\"}", alice_did);
    wf_response deleted = {0};
    wf_xrpc_client_set_auth(client, NULL);
    CHECK(wf_http_post(client, url, "application/json", body, &header, 1,
                       &deleted) == WF_OK);
    wf_response_free(&deleted);
    CHECK(count_space_files(directory) == 1);

    free(alice);
    free(bob);
    wf_xrpc_client_free(client);
    metalbear_server_free(server);
    rmtree(directory);
    if (failures) fprintf(stderr, "%d test(s) failed\n", failures);
    return failures ? 1 : 0;
}
