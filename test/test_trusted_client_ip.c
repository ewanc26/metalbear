#define _POSIX_C_SOURCE 200809L
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
/*
 * test_trusted_client_ip.c — limits.trusted_client_ip_header keys the rate
 * limiter by the proxy-supplied client address, not the socket peer.
 *
 * Every request here comes from 127.0.0.1, as it would behind a reverse proxy.
 * With the header configured, each forwarded address gets its own budget, and
 * an address that spends its budget is refused without affecting another one.
 * A header name that is not an HTTP token is refused at start.
 */

#include "metalbear/server.h"
#include "wolfram/xrpc.h"

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

/* Returns 1 when the request was allowed (200), 0 when it was rate limited
 * (429), and -1 for anything else. */
static int get_with_forwarded(wf_xrpc_client *client, const char *base,
                              const char *header_name, const char *address) {
    char url[256];
    snprintf(url, sizeof(url), "%s/xrpc/com.atproto.server.describeServer",
             base);
    wf_http_header hdr = {header_name, address};
    wf_response response = {0};
    wf_status s = wf_http_get_with_headers(client, url, &hdr, 1, &response);
    int result = -1;
    if (s == WF_OK && response.status == 200)
        result = 1;
    else if (s == WF_ERR_HTTP && response.status == 429)
        result = 0;
    wf_response_free(&response);
    return result;
}

static void test_header_keys_the_budget(void) {
    char directory[] = "/tmp/metalbear-trusted-ip-XXXXXX";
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
        .rate_limit = 2,
        .rate_limit_window = 3600,
        .trusted_client_ip_header = "X-Real-IP",
    };
    metalbear_server *server = metalbear_server_start(&config);
    CHECK(server != NULL);
    if (!server) {
        rmtree(directory);
        failures++;
        return;
    }

    char base[80];
    snprintf(base, sizeof(base), "http://127.0.0.1:%u",
             (unsigned)metalbear_server_port(server));
    wf_xrpc_client *client = wf_xrpc_client_new(base);
    CHECK(client != NULL);

    /* Client A spends its two requests; a third is refused. */
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.1") == 1);
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.1") == 1);
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.1") == 0);
    /* Client B, from the same socket peer, still has its full budget. */
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.2") == 1);
    /* A list value keys on its first entry, as Wolfram documents. */
    CHECK(get_with_forwarded(client, base, "X-Real-IP",
                             "198.51.100.2, 10.0.0.9") == 1);
    /* That spent B's second request, so B on its own is now refused. */
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.2") == 0);
    /* Without the configured header the socket peer is charged. */
    CHECK(get_with_forwarded(client, base, "X-Other", "198.51.100.3") == 1);
    CHECK(get_with_forwarded(client, base, "X-Other", "198.51.100.4") == 1);
    CHECK(get_with_forwarded(client, base, "X-Other", "198.51.100.5") == 0);

    wf_xrpc_client_free(client);
    metalbear_server_free(server);
    rmtree(directory);
}

static void test_unset_header_shares_one_budget(void) {
    char directory[] = "/tmp/metalbear-trusted-ip-off-XXXXXX";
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
        .rate_limit = 2,
        .rate_limit_window = 3600,
    };
    metalbear_server *server = metalbear_server_start(&config);
    CHECK(server != NULL);
    if (!server) {
        rmtree(directory);
        failures++;
        return;
    }

    char base[80];
    snprintf(base, sizeof(base), "http://127.0.0.1:%u",
             (unsigned)metalbear_server_port(server));
    wf_xrpc_client *client = wf_xrpc_client_new(base);
    CHECK(client != NULL);

    /* With no header configured the forwarded address is ignored, so both
     * clients draw on the socket peer's single budget. */
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.1") == 1);
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.2") == 1);
    CHECK(get_with_forwarded(client, base, "X-Real-IP", "198.51.100.3") == 0);

    wf_xrpc_client_free(client);
    metalbear_server_free(server);
    rmtree(directory);
}

static void test_invalid_header_name_refused(void) {
    char directory[] = "/tmp/metalbear-trusted-ip-bad-XXXXXX";
    CHECK(mkdtemp(directory) != NULL);

    metalbear_config config = {
        .listen_address = "127.0.0.1",
        .port = 0,
        .thread_count = 1,
        .data_directory = directory,
        .service_did = "did:web:pds.example.com",
        .user_domain = ".example.com",
        .admin_password = "secret-admin",
        .invite_required = false,
        .trusted_client_ip_header = "X-Real IP",
    };
    CHECK(metalbear_server_start(&config) == NULL);

    config.trusted_client_ip_header = "X-Real:IP";
    CHECK(metalbear_server_start(&config) == NULL);

    rmtree(directory);
}

int main(void) {
    test_header_keys_the_budget();
    test_unset_header_shares_one_budget();
    test_invalid_header_name_refused();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("test_trusted_client_ip: OK\n");
    return 0;
}
