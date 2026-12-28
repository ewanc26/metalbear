#define _POSIX_C_SOURCE 200809L
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
/*
 * test_oauth_permissions.c — what an OAuth grant may do, over real XRPC with
 * DPoP-bound tokens: each scope against the methods it allows and refuses.
 */

#include "metalbear/oauth/oauth.h"
#include "metalbear/server.h"
#include "wolfram/oauth/dpop.h"
#include "wolfram/oauth/pkce.h"
#include "wolfram/xrpc.h"

#include <cJSON.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PUBLIC_URL "https://pds.example.com"
#define APPVIEW_DID "did:web:appview.example.com"
#define APPVIEW_AUD APPVIEW_DID "#bsky_appview"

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

static const char *string_at(const cJSON *object, const char *key) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsString(item) ? item->valuestring : "";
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

static wf_xrpc_client *client;
static const char *base;
static const char *directory;
static const char *alice_did;
static wf_oauth_dpop_key *key;

/* Sent as atproto-proxy when set. */
static const char *proxy_to;

/* One DPoP-bound request; the HTTP status. `body` NULL sends a GET. */
static int request(const char *token, const char *nsid, const char *query,
                   const char *content_type, const char *body, cJSON **out) {
    char htu[256], url[1024], authorization[4096];
    snprintf(htu, sizeof(htu), PUBLIC_URL "/xrpc/%s", nsid);
    snprintf(url, sizeof(url), "%s/xrpc/%s%s%s", base, nsid, query ? "?" : "",
             query ? query : "");
    snprintf(authorization, sizeof(authorization), "DPoP %s", token);
    wf_oauth_dpop_proof_options options = {.http_method = body ? "POST" : "GET",
                                           .http_uri = htu,
                                           .access_token = token};
    char *proof = NULL;
    if (wf_oauth_dpop_proof_create(key, &options, &proof) != WF_OK) return -1;
    wf_http_header headers[] = {{"Authorization", authorization},
                                {"DPoP", proof},
                                {"atproto-proxy", proxy_to}};
    size_t header_count = proxy_to ? 3 : 2;
    wf_response response = {0};
    wf_xrpc_client_set_auth(client, NULL);
    if (body)
        wf_http_post(client, url, content_type, body, headers, header_count,
                     &response);
    else
        wf_http_get_with_headers(client, url, headers, header_count, &response);
    int status = (int)response.status;
    if (out) *out = json_response(&response);
    wf_response_free(&response);
    free(proof);
    return status;
}

static int post(const char *token, const char *nsid, const char *body) {
    return request(token, nsid, NULL, "application/json", body, NULL);
}

static int get(const char *token, const char *nsid, const char *query) {
    return request(token, nsid, query, NULL, NULL, NULL);
}

static char *grant(const char *scope) {
    char *token = oauth_token(directory, key, alice_did, scope);
    CHECK(token != NULL);
    return token ? token : strdup("");
}

static int create(const char *token, const char *collection, const char *rkey) {
    char body[512];
    snprintf(body, sizeof(body),
             "{\"repo\":\"%s\",\"collection\":\"%s\",\"rkey\":\"%s\","
             "\"record\":{\"$type\":\"%s\"}}",
             alice_did, collection, rkey, collection);
    return post(token, "com.atproto.repo.createRecord", body);
}

static int put(const char *token, const char *collection, const char *rkey) {
    char body[512];
    snprintf(body, sizeof(body),
             "{\"repo\":\"%s\",\"collection\":\"%s\",\"rkey\":\"%s\","
             "\"record\":{\"$type\":\"%s\"}}",
             alice_did, collection, rkey, collection);
    return post(token, "com.atproto.repo.putRecord", body);
}

static int delete(const char *token, const char *collection, const char *rkey) {
    char body[512];
    snprintf(body, sizeof(body),
             "{\"repo\":\"%s\",\"collection\":\"%s\",\"rkey\":\"%s\"}",
             alice_did, collection, rkey);
    return post(token, "com.atproto.repo.deleteRecord", body);
}

/* Creates one record in each collection in a single applyWrites. */
static int apply(const char *token, const char *first, const char *second) {
    char body[1024];
    snprintf(body, sizeof(body),
             "{\"repo\":\"%s\",\"writes\":["
             "{\"$type\":\"com.atproto.repo.applyWrites#create\","
             "\"collection\":\"%s\",\"value\":{\"$type\":\"%s\"}},"
             "{\"$type\":\"com.atproto.repo.applyWrites#create\","
             "\"collection\":\"%s\",\"value\":{\"$type\":\"%s\"}}]}",
             alice_did, first, first, second, second);
    return post(token, "com.atproto.repo.applyWrites", body);
}

static int upload(const char *token, const char *mime) {
    return request(token, "com.atproto.repo.uploadBlob", NULL, mime, "bytes",
                   NULL);
}

static int preferences(const char *token) {
    return get(token, "app.bsky.actor.getPreferences", NULL);
}

/* Whether getSession shows the account's email. */
static bool shows_email(const char *token) {
    cJSON *out = NULL;
    CHECK(request(token, "com.atproto.server.getSession", NULL, NULL, NULL,
                  &out) == 200);
    bool shown = cJSON_GetObjectItemCaseSensitive(out, "email") != NULL;
    CHECK(string_at(out, "did")[0] != '\0');
    cJSON_Delete(out);
    return shown;
}

static int service_auth(const char *token, const char *lxm) {
    char query[256];
    snprintf(query, sizeof(query), "aud=did:web:other.example.com&lxm=%s", lxm);
    return get(token, "com.atproto.server.getServiceAuth", query);
}

#define A "com.example.allowed"
#define B "com.example.other"
#define HANDLE "{\"handle\":\"renamed.example.com\"}"

/* Methods no scope short of an explicit permission reaches. */
static void check_no_account_management(const char *token) {
    CHECK(post(token, "com.atproto.identity.updateHandle", HANDLE) == 401);
    CHECK(post(token, "com.atproto.identity.requestPlcOperationSignature",
               "{}") == 401);
    CHECK(post(token, "com.atproto.identity.signPlcOperation", "{}") == 401);
    CHECK(post(token, "com.atproto.identity.submitPlcOperation", "{}") == 401);
    CHECK(post(token, "com.atproto.repo.importRepo", "x") == 401);
    CHECK(post(token, "com.atproto.server.requestEmailConfirmation", "{}") ==
          401);
    CHECK(post(token, "com.atproto.server.updateEmail", "{}") == 401);
    CHECK(post(token, "com.atproto.server.createAppPassword",
               "{\"name\":\"x\"}") == 401);
    CHECK(get(token, "com.atproto.server.listAppPasswords", NULL) == 401);
    CHECK(post(token, "com.atproto.server.revokeAppPassword",
               "{\"name\":\"x\"}") == 401);
}

int main(void) {
    char data[] = "/tmp/metalbear-permissions-test-XXXXXX";
    CHECK(mkdtemp(data) != NULL);
    directory = data;
    metalbear_config config = {
        .listen_address = "127.0.0.1",
        .port = 0,
        .thread_count = 2,
        .data_directory = data,
        .service_did = "did:web:pds.example.com",
        .user_domain = ".example.com",
        .admin_password = "secret-admin",
        .invite_required = false,
        .rate_limit = 10000,
        .public_url = PUBLIC_URL,
        /* Nothing listens here: a request the grant allows fails upstream. */
        .appview_url = "http://127.0.0.1:1",
        .appview_did = APPVIEW_DID,
    };
    metalbear_server *server = metalbear_server_start(&config);
    CHECK(server != NULL);
    if (!server) return 1;
    char url[80];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u",
             (unsigned)metalbear_server_port(server));
    base = url;
    client = wf_xrpc_client_new(base);
    char did[128] = "";
    char *session = create_account(client, "alice.example.com",
                                   "alice-password", did, sizeof(did));
    CHECK(session != NULL);
    if (!session) return 1;
    alice_did = did;
    CHECK(wf_oauth_dpop_key_generate(&key) == WF_OK);

    /* `atproto` alone identifies the account and nothing more. */
    char *token = grant("atproto");
    CHECK(!shows_email(token));
    CHECK(get(token, "com.atproto.server.checkAccountStatus", NULL) == 200);
    CHECK(create(token, A, "one") == 401);
    CHECK(put(token, A, "one") == 401);
    CHECK(delete (token, A, "one") == 401);
    CHECK(apply(token, A, A) == 401);
    CHECK(upload(token, "image/png") == 401);
    CHECK(preferences(token) == 401);
    CHECK(get(token, "app.bsky.feed.getTimeline", NULL) == 401);
    CHECK(service_auth(token, "app.bsky.feed.getTimeline") == 401);
    check_no_account_management(token);
    free(token);

    /* A repo permission writes the collection and actions it names. */
    token = grant("atproto repo:" A "?action=create");
    CHECK(create(token, A, "one") == 200);
    CHECK(create(token, B, "one") == 401);
    CHECK(put(token, A, "two") == 401);
    CHECK(delete (token, A, "one") == 401);
    CHECK(apply(token, A, A) == 200);
    CHECK(apply(token, A, B) == 401);
    CHECK(upload(token, "image/png") == 401);
    check_no_account_management(token);
    free(token);

    token = grant("atproto repo:" A "?action=update");
    CHECK(put(token, A, "one") == 401);
    free(token);
    token = grant("atproto repo?collection=" A "&collection=" B);
    CHECK(put(token, A, "one") == 200);
    CHECK(apply(token, A, B) == 200);
    CHECK(delete (token, B, "nothing") != 401);
    free(token);

    /* Every collection is still only the repository. */
    token = grant("atproto repo:*");
    CHECK(create(token, B, "two") == 200);
    CHECK(upload(token, "image/png") == 401);
    CHECK(preferences(token) == 401);
    check_no_account_management(token);
    free(token);

    /* A prefix of a scope type or action is not that type or action. */
    token = grant("atproto r:* rep:* repo:" B "?action=c repo:" B "?action=");
    CHECK(create(token, B, "three") == 401);
    free(token);

    token = grant("atproto transition:generic");
    CHECK(!shows_email(token));
    CHECK(create(token, B, "three") == 200);
    CHECK(put(token, B, "three") == 200);
    CHECK(delete (token, B, "three") == 200);
    CHECK(apply(token, A, B) == 200);
    CHECK(upload(token, "image/png") == 200);
    CHECK(preferences(token) == 200);
    CHECK(post(token, "app.bsky.actor.putPreferences",
               "{\"preferences\":[]}") == 200);
    CHECK(get(token, "app.bsky.feed.getTimeline", NULL) != 401);
    CHECK(get(token, "chat.bsky.convo.listConvos", NULL) == 401);
    CHECK(service_auth(token, "app.bsky.feed.getTimeline") == 200);
    CHECK(service_auth(token, "chat.bsky.convo.listConvos") == 401);
    check_no_account_management(token);
    free(token);

    token = grant("atproto transition:chat.bsky");
    CHECK(get(token, "chat.bsky.convo.listConvos", NULL) != 401);
    CHECK(get(token, "app.bsky.feed.getTimeline", NULL) == 401);
    CHECK(create(token, A, "chat") == 401);
    free(token);

    token = grant("atproto transition:email");
    CHECK(shows_email(token));
    CHECK(create(token, A, "email") == 401);
    CHECK(post(token, "com.atproto.server.requestEmailConfirmation", "{}") ==
          401);
    free(token);

    token = grant("atproto account:email");
    CHECK(shows_email(token));
    free(token);
    token = grant("atproto account:email?action=manage");
    CHECK(post(token, "com.atproto.server.requestEmailConfirmation", "{}") !=
          401);
    free(token);

    token = grant("atproto identity:handle");
    CHECK(post(token, "com.atproto.identity.updateHandle",
               "{\"handle\":\"x\"}") == 400);
    CHECK(post(token, "com.atproto.identity.submitPlcOperation", "{}") == 401);
    free(token);

    token = grant("atproto blob:image/*");
    CHECK(upload(token, "image/png") == 200);
    CHECK(upload(token, "Image/PNG; q=1") == 200);
    CHECK(upload(token, "video/mp4") == 403);
    free(token);

    /* An rpc audience is written percent-encoded. */
    token = grant("atproto rpc:app.bsky.feed.getTimeline?aud=" APPVIEW_DID
                  "%23bsky_appview");
    CHECK(get(token, "app.bsky.feed.getTimeline", NULL) != 401);
    CHECK(get(token, "app.bsky.notification.listNotifications", NULL) == 401);
    free(token);

    /* Naming another service needs a grant for that audience. */
    proxy_to = APPVIEW_DID "#atproto_bsky_app";
    token = grant("atproto rpc:app.bsky.feed.getTimeline?aud=" APPVIEW_DID
                  "%23bsky_appview");
    CHECK(get(token, "app.bsky.feed.getTimeline", NULL) == 403);
    free(token);
    token = grant("atproto rpc:app.bsky.feed.getTimeline?"
                  "aud=" APPVIEW_DID "%23atproto_bsky_app");
    int named = get(token, "app.bsky.feed.getTimeline", NULL);
    CHECK(named != 401 && named != 403);
    proxy_to = NULL;
    CHECK(get(token, "app.bsky.feed.getTimeline", NULL) == 403);
    free(token);

    /* getFeed needs both itself and getFeedSkeleton. */
    static const char feed[] =
        "feed=at://did:plc:maker/app.bsky.feed.generator/news";
    token = grant("atproto rpc:app.bsky.feed.getFeed?aud=" APPVIEW_DID
                  "%23bsky_appview");
    CHECK(get(token, "app.bsky.feed.getFeed", feed) == 403);
    free(token);
    token = grant("atproto rpc?lxm=app.bsky.feed.getFeed"
                  "&lxm=app.bsky.feed.getFeedSkeleton&aud=" APPVIEW_DID
                  "%23bsky_appview");
    int fed = get(token, "app.bsky.feed.getFeed", feed);
    CHECK(fed != 401 && fed != 403);
    free(token);

    /* Video is stored as a blob, so it needs that permission too. */
    token = grant("atproto rpc:app.bsky.video.uploadVideo?aud=" APPVIEW_DID
                  "%23bsky_appview");
    CHECK(request(token, "app.bsky.video.uploadVideo", NULL, "video/mp4",
                  "bytes", NULL) == 403);
    free(token);
    token = grant("atproto transition:generic");
    CHECK(request(token, "app.bsky.video.uploadVideo", NULL, "video/mp4",
                  "bytes", NULL) == 200);
    free(token);

    /* A report may name any moderation service the grant allows. */
    token = grant("atproto rpc:com.atproto.moderation.createReport?"
                  "aud=did:plc:labeller%23atproto_labeler");
    int report = post(token, "com.atproto.moderation.createReport", "{}");
    CHECK(report != 401 && report != 403);
    free(token);

    /* Preferences accept the AppView's audience, as the reference expects. */
    token = grant("atproto rpc?lxm=app.bsky.actor.getPreferences"
                  "&aud=" APPVIEW_DID "%23bsky_appview");
    CHECK(preferences(token) == 200);
    CHECK(post(token, "app.bsky.actor.putPreferences",
               "{\"preferences\":[]}") == 401);
    free(token);

    /* A grant without `atproto` is never issued. */
    CHECK(oauth_token(directory, key, alice_did, "transition:generic") == NULL);

    wf_oauth_dpop_key_free(key);
    free(session);
    wf_xrpc_client_free(client);
    metalbear_server_free(server);
    rmtree(data);
    if (failures) fprintf(stderr, "%d test(s) failed\n", failures);
    return failures ? 1 : 0;
}
