/*
 * A relay that answers requestCrawl with 429 is logged as rate limiting, apart
 * from any other refusal, on both paths that call a relay: the forwarded
 * requestCrawl and the announcement after a commit.
 */

#define _POSIX_C_SOURCE 200809L
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif

#include "metalbear/log.h"
#include "server_internal.h"
#include "sync/sync_routes.h"

#include "test.h"

#include <cJSON.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int relay_status;
static const char *relay_retry_after;

static wf_status relay_request_crawl(void *ctx, const wf_xrpc_request *req,
                                     wf_xrpc_response *resp) {
    (void)ctx;
    (void)req;
    wf_xrpc_response_set_error(resp, relay_status, "Refused", "no");
    if (relay_retry_after)
        (void)wf_xrpc_response_add_header(resp, "Retry-After",
                                          relay_retry_after);
    return WF_OK;
}

static char log_path[] = "/tmp/metalbear_crawl_log_XXXXXX";

/* Wait up to five seconds for `text`: the announcement runs on its own
 * thread. */
static int logged(const char *text) {
    static char buf[8192];
    for (int attempt = 0; attempt < 500; attempt++) {
        FILE *f = fopen(log_path, "r");
        if (f) {
            size_t n = fread(buf, 1, sizeof(buf) - 1, f);
            buf[n] = '\0';
            fclose(f);
            if (strstr(buf, text)) return 1;
        }
        usleep(10000);
    }
    return 0;
}

static int forward(metalbear_server *server) {
    wf_xrpc_request req;
    memset(&req, 0, sizeof(req));
    static char body[] = "{\"hostname\":\"pds.example.com\"}";
    req.params = cJSON_Parse(body);
    req.body = (void *)body;
    req.body_len = sizeof(body) - 1;
    wf_xrpc_response resp;
    memset(&resp, 0, sizeof(resp));
    request_crawl(server, &req, &resp);
    cJSON_Delete(req.params);
    free(resp.body);
    return resp.http_status;
}

int main(void) {
    int failures = 0;
    int fd = mkstemp(log_path);
    if (fd < 0) return 1;
    close(fd);
    setenv("METALBEAR_LOG_FILE", log_path, 1);
    metalbear_log_configure();

    wf_xrpc_server *relay = wf_xrpc_server_start("127.0.0.1", 0, 1);
    WF_CHECK(relay != NULL);
    if (!relay) return 1;
    WF_CHECK(wf_xrpc_server_register_procedure(
                 relay, "com.atproto.sync.requestCrawl", relay_request_crawl,
                 NULL) == WF_OK);
    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u",
             (unsigned)wf_xrpc_server_port(relay));

    metalbear_server *server = calloc(1, sizeof(*server));
    if (!server) return 1;
    server->crawlers = url;
    server->public_url = "https://pds.example.com";

    relay_status = 429;
    relay_retry_after = "120";
    WF_CHECK(forward(server) == 502);
    WF_CHECK(logged("rate limited (HTTP 429, Retry-After: 120); not retried, "
                    "the caller gets 502"));

    relay_retry_after = NULL;
    WF_CHECK(forward(server) == 502);
    WF_CHECK(logged("rate limited (HTTP 429, no retry time given)"));

    relay_status = 500;
    WF_CHECK(forward(server) == 502);
    WF_CHECK(logged("failed (status 500)"));

    relay_status = 429;
    relay_retry_after = "30";
    notify_crawlers(server);
    WF_CHECK(logged("Retry-After: 30); not retried, a later commit"));

    wf_xrpc_server_free(relay);
    free(server);
    metalbear_log_close();
    unlink(log_path);
    WF_TEST_SUMMARY();
}
