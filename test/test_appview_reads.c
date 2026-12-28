#define _POSIX_C_SOURCE 200809L
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
/*
 * test_appview_reads.c — what read-after-write adds to the AppView's answers
 * for a signed-in read.
 */

#include "metalbear/server.h"
#include "wolfram/xrpc.h"

#include <arpa/inet.h>
#include <cJSON.h>
#include <errno.h>
#include <ftw.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define APPVIEW_DID "did:web:appview.example.com"
#define OTHER_DID "did:plc:someoneelse"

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

static int write_all(int fd, const void *data, size_t length) {
    const unsigned char *cursor = data;
    while (length > 0) {
        ssize_t written = write(fd, cursor, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return 0;
        cursor += written;
        length -= (size_t)written;
    }
    return 1;
}

/* The mock AppView, answering by path. `rev` and `author` are set before the
 * requests that read them. */
static int listen_fd;
static char rev[64];
static char author[128];

static void respond(int fd, const char *body) {
    char head[512];
    int n = snprintf(head, sizeof(head),
                     "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                     "%s%s%sContent-Length: %zu\r\nConnection: close\r\n\r\n",
                     rev[0] ? "atproto-repo-rev: " : "", rev,
                     rev[0] ? "\r\n" : "", strlen(body));
    CHECK(write_all(fd, head, (size_t)n));
    CHECK(write_all(fd, body, strlen(body)));
}

/* A one-post feed whose author view is `did`'s. */
static void feed_by(char *out, size_t cap, const char *did) {
    snprintf(out, cap,
             "{\"feed\":[{\"post\":{\"uri\":\"at://%s/app.bsky.feed.post/old\","
             "\"author\":{\"did\":\"%s\",\"handle\":\"a.example.com\"},"
             "\"indexedAt\":\"2000-01-01T00:00:00Z\"}}]}",
             did, did);
}

static void *serve(void *arg) {
    (void)arg;
    for (;;) {
        int fd = accept(listen_fd, NULL, NULL);
        if (fd < 0) return NULL;
        size_t total = 0;
        char request[8192] = "";
        while (total < sizeof(request) - 1 && !strstr(request, "\r\n\r\n")) {
            ssize_t n = read(fd, request + total, sizeof(request) - total - 1);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            total += (size_t)n;
            request[total] = '\0';
        }
        char line[1024];
        snprintf(line, sizeof(line), "%.*s", (int)strcspn(request, "\r"),
                 request);
        char body[1024] = "{}";
        if (strstr(line, "app.bsky.actor.getProfiles")) {
            snprintf(body, sizeof(body),
                     "{\"profiles\":[{\"did\":\"%s\",\"displayName\":"
                     "\"old\"},{\"did\":\"" OTHER_DID "\","
                     "\"displayName\":\"theirs\"}]}",
                     author);
        } else if (strstr(line, "app.bsky.actor.getProfile?actor=other")) {
            snprintf(body, sizeof(body),
                     "{\"did\":\"" OTHER_DID "\",\"displayName\":"
                     "\"theirs\"}");
        } else if (strstr(line, "app.bsky.actor.getProfile")) {
            snprintf(body, sizeof(body),
                     "{\"did\":\"%s\",\"displayName\":\"old\"}", author);
        } else if (strstr(line, "getAuthorFeed?actor=other")) {
            /* Someone else's feed, with a post of the reader's further down so
             * that their author view is there to be borrowed. */
            snprintf(body, sizeof(body),
                     "{\"feed\":[{\"post\":{\"uri\":\"at://x/y/z\",\"author\":"
                     "{\"did\":\"" OTHER_DID "\",\"handle\":\"o.example.com\"},"
                     "\"indexedAt\":\"2001-01-01T00:00:00Z\"}},{\"post\":{"
                     "\"uri\":\"at://x/y/w\",\"author\":{\"did\":\"%s\","
                     "\"handle\":\"a.example.com\"},"
                     "\"indexedAt\":\"2000-01-01T00:00:00Z\"}}]}",
                     author);
        } else if (strstr(line, "limit=1")) {
            snprintf(body, sizeof(body), "{\"feed\":[]}");
        } else if (strstr(line, "includePins=true")) {
            snprintf(body, sizeof(body),
                     "{\"feed\":[{\"post\":{\"uri\":\"at://x/y/pin\","
                     "\"author\":{\"did\":\"%s\",\"handle\":"
                     "\"a.example.com\"},\"indexedAt\":"
                     "\"2000-01-01T00:00:00Z\"},\"reason\":{\"$type\":"
                     "\"app.bsky.feed.defs#reasonPin\"}}]}",
                     author);
        } else if (strstr(line, "getTimeline?limit=2")) {
            /* Someone else's post, whose record imitates an author view. */
            snprintf(body, sizeof(body),
                     "{\"feed\":[{\"post\":{\"uri\":\"at://x/y/z\","
                     "\"record\":{\"did\":\"%s\",\"handle\":"
                     "\"forged.example.com\"},\"author\":{\"did\":"
                     "\"" OTHER_DID "\",\"handle\":\"o.example.com\"},"
                     "\"indexedAt\":\"2000-01-01T00:00:00Z\"}}]}",
                     author);
        } else if (strstr(line, "app.bsky.feed.")) {
            feed_by(body, sizeof(body), author);
        }
        respond(fd, body);
        close(fd);
    }
}

static wf_xrpc_client *client;

/* A call that returns its parsed body, expecting 200. */
static cJSON *ok(bool post, const char *nsid, const char *input) {
    wf_response response = {0};
    if (post)
        wf_xrpc_procedure(client, nsid, input, &response);
    else
        wf_xrpc_query(client, nsid, input, &response);
    CHECK(response.status == 200);
    cJSON *json = cJSON_ParseWithLength(response.body ? response.body : "",
                                        response.body_len);
    wf_response_free(&response);
    return json;
}

/* How many posts the feed answered with. */
static int feed_length(const char *nsid, const char *params) {
    cJSON *out = ok(false, nsid, params);
    int n = cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "feed"));
    cJSON_Delete(out);
    return n;
}

static const char *string_at(const cJSON *object, const char *name) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, name);
    return cJSON_IsString(item) ? item->valuestring : "";
}

static void create_record(const char *collection, const char *rkey,
                          const char *fields) {
    char body[768];
    snprintf(body, sizeof(body),
             "{\"repo\":\"%s\",\"collection\":\"%s\",\"rkey\":\"%s\","
             "\"record\":{\"$type\":\"%s\",%s}}",
             author, collection, rkey, collection, fields);
    cJSON_Delete(ok(true, "com.atproto.repo.createRecord", body));
}

static void copy_string(const cJSON *json, const char *name, char *out,
                        size_t cap) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json, name);
    CHECK(cJSON_IsString(item));
    snprintf(out, cap, "%s", cJSON_IsString(item) ? item->valuestring : "");
}

int main(void) {
    char directory[] = "/tmp/metalbear-reads-test-XXXXXX";
    CHECK(mkdtemp(directory) != NULL);

    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    socklen_t alen = sizeof(addr);
    pthread_t thread;
    if (listen_fd < 0 ||
        bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        getsockname(listen_fd, (struct sockaddr *)&addr, &alen) != 0 ||
        listen(listen_fd, 4) != 0 ||
        pthread_create(&thread, NULL, serve, NULL) != 0) {
        fprintf(stderr, "could not start the mock AppView\n");
        return 1;
    }
    char appview_url[64];
    snprintf(appview_url, sizeof(appview_url), "http://127.0.0.1:%u",
             (unsigned)ntohs(addr.sin_port));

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
        .appview_url = appview_url,
        .appview_did = APPVIEW_DID,
    };
    metalbear_server *server = metalbear_server_start(&config);
    CHECK(server != NULL);
    if (!server) return 1;
    char base[80];
    snprintf(base, sizeof(base), "http://127.0.0.1:%u",
             (unsigned)metalbear_server_port(server));
    client = wf_xrpc_client_new(base);

    cJSON *account =
        ok(true, "com.atproto.server.createAccount",
           "{\"handle\":\"alice.example.com\",\"password\":"
           "\"correct horse battery staple\",\"email\":\"alice@example.com\"}");
    char token[2048];
    copy_string(account, "did", author, sizeof(author));
    copy_string(account, "accessJwt", token, sizeof(token));
    cJSON_Delete(account);
    wf_xrpc_client_set_auth(client, token);

    static const char post[] =
        "\"text\":\"hi\",\"createdAt\":\"2026-01-01T00:00:00Z\"";
    create_record("app.bsky.feed.post", "3aaaaaaaaaa22", post);

    /* The AppView has seen everything up to here. */
    char params[160];
    snprintf(params, sizeof(params), "did=%s", author);
    cJSON *head = ok(false, "com.atproto.sync.getLatestCommit", params);
    char seen[64];
    copy_string(head, "rev", seen, sizeof(seen));
    cJSON_Delete(head);
    create_record("app.bsky.feed.post", "3aaaaaaaaaa23", post);
    create_record("app.bsky.actor.profile", "self",
                  "\"displayName\":\"new name\"");
    memcpy(rev, seen, sizeof(rev));

    /* The newer post joins the timeline and the reader's own author feed. The
     * first post is missing from the mock's feeds too, but the rev says the
     * AppView has seen it, so only one is added. */
    CHECK(feed_length("app.bsky.feed.getTimeline", NULL) == 2);
    char mine[192];
    snprintf(mine, sizeof(mine), "actor=%s", author);
    CHECK(feed_length("app.bsky.feed.getAuthorFeed", mine) == 2);
    CHECK(feed_length("app.bsky.feed.getAuthorFeed",
                      "actor=Alice.Example.Com") == 2);
    /* Not someone else's author feed, nor the reader's likes. */
    CHECK(feed_length("app.bsky.feed.getAuthorFeed", "actor=other") == 2);
    CHECK(feed_length("app.bsky.feed.getActorLikes", mine) == 1);
    /* An empty first page is filled; a later page is left alone. */
    snprintf(params, sizeof(params), "limit=1&actor=%s", author);
    CHECK(feed_length("app.bsky.feed.getAuthorFeed", params) == 1);
    CHECK(feed_length("app.bsky.feed.getTimeline", "cursor=x") == 1);

    /* A pinned post stays on top. */
    snprintf(params, sizeof(params), "includePins=true&actor=%s", author);
    cJSON *pinned = ok(false, "app.bsky.feed.getAuthorFeed", params);
    const cJSON *items = cJSON_GetObjectItemCaseSensitive(pinned, "feed");
    CHECK(cJSON_GetArraySize(items) == 2);
    CHECK(strcmp(string_at(cJSON_GetObjectItemCaseSensitive(
                               cJSON_GetArrayItem(items, 0), "post"),
                           "uri"),
                 "at://x/y/pin") == 0);
    cJSON_Delete(pinned);

    /* A page with none of the reader's posts still gets a whole author. */
    cJSON *out = ok(false, "app.bsky.feed.getTimeline", "limit=2");
    const cJSON *feed = cJSON_GetObjectItemCaseSensitive(out, "feed");
    CHECK(cJSON_GetArraySize(feed) == 2);
    const cJSON *added =
        cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(feed, 0), "post");
    const cJSON *by = cJSON_GetObjectItemCaseSensitive(added, "author");
    CHECK(strcmp(string_at(by, "did"), author) == 0);
    CHECK(strcmp(string_at(by, "handle"), "alice.example.com") == 0);
    CHECK(strcmp(string_at(by, "displayName"), "new name") == 0);
    cJSON_Delete(out);

    /* The profile edit shows on the reader's own views and no one else's. */
    out = ok(false, "app.bsky.actor.getProfile", "actor=me");
    CHECK(strcmp(string_at(out, "displayName"), "new name") == 0);
    cJSON_Delete(out);
    out = ok(false, "app.bsky.actor.getProfile", "actor=other");
    CHECK(strcmp(string_at(out, "displayName"), "theirs") == 0);
    cJSON_Delete(out);
    out = ok(false, "app.bsky.actor.getProfiles", "actors=me&actors=other");
    const cJSON *profiles = cJSON_GetObjectItemCaseSensitive(out, "profiles");
    CHECK(strcmp(string_at(cJSON_GetArrayItem(profiles, 0), "displayName"),
                 "new name") == 0);
    CHECK(strcmp(string_at(cJSON_GetArrayItem(profiles, 1), "displayName"),
                 "theirs") == 0);
    cJSON_Delete(out);

    wf_xrpc_client_free(client);
    metalbear_server_free(server);
    shutdown(listen_fd, SHUT_RDWR);
    close(listen_fd);
    pthread_join(thread, NULL);
    rmtree(directory);
    if (failures) fprintf(stderr, "%d test(s) failed\n", failures);
    return failures ? 1 : 0;
}
