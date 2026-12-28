#include "appview_routes.h"
#include "appview_proxy_http.h"
#include "appview_raw.h"
#include "appview_resolve.h"
#include "../server_internal.h"

#include "metalbear/account/account.h"
#include "metalbear/account/account_context.h"
#include "metalbear/log.h"
#include "metalbear/oauth/auth.h"

#include "wolfram/server.h"

#include <curl/curl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* The upstream URL for a request: the resolved AppView host plus the request
 * path and query. False when the target could not be built, with resp already
 * set to the error to send. */
static bool appview_prepare_target(metalbear_server *server,
                                   const wf_xrpc_request *req,
                                   wf_xrpc_response *resp,
                                   const char **audience, char *audience_buf,
                                   char *target, size_t target_len) {
    char *upstream =
        appview_resolve_upstream(server, req, resp, audience, audience_buf);
    if (!upstream) return false;
    return appview_target_url(target, target_len, upstream, req, resp);
}

/* Service-auth for the upstream, signed by the account's own repo key and
 * valid for five minutes. Leaves *token NULL when the account has no repo. */
static void mint_service_auth(metalbear_account_context *acct,
                              const char *audience, const char *nsid,
                              char **token) {
    if (acct && acct->repo &&
        metalbear_repo_store_create_service_auth(acct->repo, audience,
                                                 (int64_t)time(NULL) + 300,
                                                 nsid, token) != WF_OK)
        LOG_WARN("appview: could not sign for nsid=%s did=%s; forwarding "
                 "without service auth",
                 nsid ? nsid : "-", acct->did);
}

/* Proxy an app.bsky.* request to the AppView, minting service-auth from the
 * requester's own account (iss=requester DID, aud=AppView DID). Returns 502
 * on network failure, otherwise mirrors the upstream status/body. */
static wf_status proxy_appview(metalbear_server *server,
                               const char *requester_did,
                               const wf_xrpc_request *req,
                               wf_xrpc_response *resp, const char *token_aud,
                               const char *token_lxm) {
    if (!server->appview_url || !server->appview_url[0] ||
        !server->appview_did || !server->appview_did[0]) {
        wf_xrpc_response_set_error(resp, 501, "MethodNotImplemented",
                                   "No AppView configured");
        return WF_OK;
    }

    if (!oauth_permits_proxy(server, req)) {
        wf_xrpc_response_set_error(resp, 403, "ScopeMissingError",
                                   "Missing permission to call this service");
        return WF_OK;
    }

    const char *audience = NULL;
    char audience_buf[256];
    char target[8192];
    if (!appview_prepare_target(server, req, resp, &audience, audience_buf,
                                target, sizeof(target)))
        return WF_OK;

    char *service_token = NULL;
    if (requester_did && requester_did[0])
        mint_service_auth(context_for_did(server, requester_did),
                          token_aud ? token_aud : audience,
                          token_lxm ? token_lxm : req->nsid, &service_token);

    appview_proxy_reply reply;
    bool sent =
        appview_proxy_exchange(req, target, service_token, resp, &reply);
    free(service_token);
    if (!sent) return WF_OK;

    /* Read-after-write: splice in the requester's own records that the
     * upstream has not indexed yet, so a just-written post is visible to its
     * author immediately rather than only once the AppView catches up. */
    char *munged = NULL;
    if (reply.status == 200 && reply.body.data && reply.body.len > 0 &&
        reply.headers.repo_rev && reply.headers.repo_rev[0] && requester_did &&
        (!reply.headers.content_type ||
         strstr(reply.headers.content_type, "application/json") != NULL)) {
        munged = read_after_write_munge(
            server, requester_did, req->nsid ? req->nsid : "", req->params,
            reply.headers.repo_rev, reply.body.data, reply.body.len, resp);
    }
    appview_proxy_reply_send(resp, &reply, munged);
    free(munged);
    appview_proxy_reply_free(&reply);
    return WF_OK;
}

/* Spaces methods carry private records and member lists. One this server does
 * not implement is refused here: forwarding it would hand that data, and a
 * service-auth token for the account, to the AppView. */
static bool private_data_nsid(const char *nsid) {
    static const char *const namespaces[] = {
        "com.atproto.space.",
        "com.atproto.memberspace.",
        "com.atproto.managedspace.",
        "com.atproto.personalspace.",
    };
    for (size_t i = 0; i < sizeof(namespaces) / sizeof(namespaces[0]); i++)
        if (nsid &&
            strncasecmp(nsid, namespaces[i], strlen(namespaces[i])) == 0)
            return true;
    return false;
}

/* Generic fallback for unmatched NSIDs. Runs before MetalBear's own auth
 * callback (the framework invokes it in place of route dispatch, not
 * alongside it -- see xrpc_server.c's dispatch), so a Bearer token offered
 * here has never been checked by anything: verify it the same way
 * authenticate_request does for a registered route (decode the unverified
 * `sub` claim to find which account's store should check the signature,
 * then verify against that store), then mint the same kind of
 * self-signed service-auth JWT proxy_appview mints for explicitly
 * registered routes. Without this, every unregistered app.bsky./chat.bsky.
 * route reached the AppView with no credential at all and any endpoint
 * needing the caller's identity failed -- this function's own doc comment
 * already promised "signed by the account the request resolves to" before
 * this fix, it just never actually happened. */
wf_status proxy_fallback(void *ctx, const wf_xrpc_request *req,
                         wf_xrpc_response *resp) {
    metalbear_server *server = ctx;
    if (private_data_nsid(req->nsid)) {
        wf_xrpc_response_set_error(resp, 501, "MethodNotImplemented",
                                   "Spaces are not supported by this server");
        return WF_OK;
    }
    if (!server->appview_url || !server->appview_url[0]) {
        wf_xrpc_response_set_error(resp, 501, "MethodNotImplemented",
                                   "No AppView configured");
        return WF_OK;
    }

    const char *audience = NULL;
    char audience_buf[256];
    char target[8192];
    if (!appview_prepare_target(server, req, resp, &audience, audience_buf,
                                target, sizeof(target)))
        return WF_OK;

    /* A token was offered but has never been checked by anything at this
     * point -- verify it now, or refuse outright. Silently falling back to
     * an anonymous proxy on a bad token would let a client downgrade its
     * own auth requirement just by sending garbage, which registered
     * routes never allow. */
    char *service_token = NULL;
    const char *provided = bearer_token(req->auth_header);
    if (provided) {
        char *sub = jwt_subject(provided);
        metalbear_account_context *acct =
            sub ? context_for_did(server, sub) : NULL;
        metalbear_access_scope scope = METALBEAR_ACCESS_FULL;
        if (!acct || metalbear_auth_verify_access_scope(acct->auth, provided,
                                                        &scope) != WF_OK) {
            free(sub);
            wf_xrpc_response_set_error(resp, 401, "InvalidToken",
                                       "Token could not be verified");
            return WF_OK;
        }
        free(sub);
        /* The same rule authenticate_request applies to registered routes. */
        if (scope == METALBEAR_ACCESS_APP_PASSWORD &&
            strncmp(req->nsid, "chat.bsky.", 10) == 0) {
            wf_xrpc_response_set_error(
                resp, 400, "InvalidRequest",
                "Insufficient access for privileged service method");
            return WF_OK;
        }
        mint_service_auth(acct, audience, req->nsid, &service_token);
    }

    appview_proxy_reply reply;
    bool sent =
        appview_proxy_exchange(req, target, service_token, resp, &reply);
    free(service_token);
    if (!sent) return WF_OK;
    appview_proxy_reply_send(resp, &reply, NULL);
    appview_proxy_reply_free(&reply);
    return WF_OK;
}

/* ---- app.bsky.* AppView proxy handlers ----------------------------------
 *
 * Other PDS implementations (rsky-pds, ref-pds) implement these endpoints
 * as first-class handlers and proxy them to an AppView with service-auth
 * minted from the requester's account. The auth callback runs first, so
 * req->authed_subject contains the requester DID.
 */

/* Every registered read is signed as the requester, as the reference PDS does,
 * so the AppView can answer with their viewer state. */
static wf_status appview_signed(void *ctx, const wf_xrpc_request *req,
                                wf_xrpc_response *resp) {
    return proxy_appview(ctx, req->authed_subject, req, resp, NULL, NULL);
}

#define FEED_GENERATOR_COLLECTION "app.bsky.feed.generator"
#define FEED_SKELETON_NSID "app.bsky.feed.getFeedSkeleton"

/* The DID of the service behind a feed, read from its generator record on the
 * AppView. NULL with the error already set on `resp`. */
static char *feed_generator_did(metalbear_server *server,
                                const wf_xrpc_request *req,
                                wf_xrpc_response *resp) {
    const cJSON *feed =
        req->params ? cJSON_GetObjectItemCaseSensitive(req->params, "feed")
                    : NULL;
    const char *uri = cJSON_IsString(feed) ? feed->valuestring : "";
    static const char separator[] = "/" FEED_GENERATOR_COLLECTION "/";
    const char *repo = strncmp(uri, "at://", 5) == 0 ? uri + 5 : NULL;
    const char *mid = repo ? strstr(repo, separator) : NULL;
    const char *rkey = mid ? mid + sizeof(separator) - 1 : NULL;
    if (!mid || mid == repo || !rkey[0] || strpbrk(rkey, "/?#")) {
        wf_xrpc_response_set_error(resp, 400, "InvalidRequest",
                                   "feed must be a feed generator URI");
        return NULL;
    }

    char *repo_q = curl_easy_escape(NULL, repo, (int)(mid - repo));
    char *rkey_q = curl_easy_escape(NULL, rkey, 0);
    char url[2048];
    int n = -1;
    if (repo_q && rkey_q && server->appview_url && server->appview_url[0])
        n = snprintf(url, sizeof(url),
                     "%s/xrpc/com.atproto.repo.getRecord?repo=%s"
                     "&collection=" FEED_GENERATOR_COLLECTION "&rkey=%s",
                     server->appview_url, repo_q, rkey_q);
    curl_free(repo_q);
    curl_free(rkey_q);
    if (n < 0 || (size_t)n >= sizeof(url)) {
        wf_xrpc_response_set_error(resp, 400, "UnknownFeed",
                                   "Could not resolve the feed");
        return NULL;
    }

    /* An anonymous GET: nothing of the caller's request goes with it. */
    const wf_xrpc_request lookup = {.method = "GET"};
    appview_proxy_reply reply;
    if (!appview_proxy_exchange(&lookup, url, NULL, resp, &reply)) return NULL;

    char *did = NULL;
    if (reply.status == 200 && reply.body.data) {
        cJSON *record = cJSON_ParseWithLength(reply.body.data, reply.body.len);
        const cJSON *value = cJSON_GetObjectItemCaseSensitive(record, "value");
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(value, "did");
        if (cJSON_IsString(id) && strncmp(id->valuestring, "did:", 4) == 0)
            did = strdup(id->valuestring);
        cJSON_Delete(record);
    }
    long status = reply.status;
    /* Keeps Retry-After with a throttled answer. */
    if (status == 429 || status >= 500)
        appview_proxy_forward_response_headers(resp, &reply.headers);
    appview_proxy_reply_free(&reply);
    if (did) return did;
    /* Throttling and outages are not a bad feed. */
    if (status == 429)
        wf_xrpc_response_set_error(resp, 429, "RateLimitExceeded",
                                   "The AppView is rate limiting requests");
    else if (status >= 500)
        wf_xrpc_response_set_error(resp, 502, "BadGateway",
                                   "Upstream request failed");
    else
        wf_xrpc_response_set_error(resp, 400, "UnknownFeed",
                                   "Could not resolve the feed");
    return did;
}

/* Feed endpoints */
/* getFeed is answered by the AppView, which passes the caller's token on to
 * the feed generator. So the token is addressed to the generator and names
 * getFeedSkeleton. As on the reference PDS, an OAuth grant is checked against
 * the AppView's audience and the record is read from the configured AppView. */
wf_status appview_get_feed(void *ctx, const wf_xrpc_request *req,
                           wf_xrpc_response *resp) {
    metalbear_server *server = ctx;
    wf_xrpc_request skeleton = *req;
    skeleton.nsid = FEED_SKELETON_NSID;
    if (!oauth_permits_proxy(server, req) ||
        !oauth_permits_proxy(server, &skeleton)) {
        wf_xrpc_response_set_error(resp, 403, "ScopeMissingError",
                                   "Missing permission to call this service");
        return WF_OK;
    }
    if (!server->appview_url || !server->appview_url[0] ||
        !server->appview_did || !server->appview_did[0]) {
        wf_xrpc_response_set_error(resp, 501, "MethodNotImplemented",
                                   "No AppView configured");
        return WF_OK;
    }
    /* A refused atproto-proxy destination is refused before anything is
     * asked of the AppView. */
    const char *audience = NULL;
    char audience_buf[256];
    char *upstream =
        appview_resolve_upstream(server, req, resp, &audience, audience_buf);
    if (!upstream) return WF_OK;
    free(upstream);
    char *feed_did = feed_generator_did(server, req, resp);
    if (!feed_did) return WF_OK;
    wf_status status = proxy_appview(server, req->authed_subject, req, resp,
                                     feed_did, FEED_SKELETON_NSID);
    free(feed_did);
    return status;
}
wf_status appview_get_feed_skeleton(void *ctx, const wf_xrpc_request *req,
                                    wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_author_feed(void *ctx, const wf_xrpc_request *req,
                                  wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_actor_feeds(void *ctx, const wf_xrpc_request *req,
                                  wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_feed_generators(void *ctx, const wf_xrpc_request *req,
                                      wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_feed_generator(void *ctx, const wf_xrpc_request *req,
                                     wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_posts(void *ctx, const wf_xrpc_request *req,
                            wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

/* Actor endpoints */
wf_status appview_get_profile(void *ctx, const wf_xrpc_request *req,
                              wf_xrpc_response *resp) {
    metalbear_server *server = ctx;

    /* With an AppView, it answers for everyone: it has the counts and viewer
     * state a local view lacks, and read-after-write adds the requester's own
     * unindexed edit. Without one, a local account still has a basic view. */
    const cJSON *actor =
        req->params ? cJSON_GetObjectItemCaseSensitive(req->params, "actor")
                    : NULL;
    if ((!server->appview_url || !server->appview_url[0]) &&
        cJSON_IsString(actor) && actor->valuestring[0]) {
        metalbear_account_context *acct =
            context_for_identifier(server, actor->valuestring);
        if (acct && metalbear_account_is_active(acct->account)) {
            LOG_DEBUG("Handling local profile for %s", acct->did);

            cJSON *root = cJSON_CreateObject();
            if (!root) {
                wf_xrpc_response_set_error(resp, 500, "InternalError",
                                           "Failed to create local profile");
                return WF_OK;
            }

            cJSON_AddStringToObject(root, "did", acct->did);
            cJSON_AddStringToObject(root, "handle",
                                    acct->handle ? acct->handle : "unknown");
            // Enrich from the account's app.bsky.actor.profile record
            // (literal key "self" per profile.json). An account with no
            // profile record still gets a valid bare {did, handle} view.
            char *record_json = NULL, *record_cid = NULL;
            if (acct->repo &&
                metalbear_repo_store_get_record(
                    acct->repo, "app.bsky.actor.profile", "self", &record_json,
                    &record_cid) == WF_OK &&
                record_json) {
                cJSON *record = cJSON_Parse(record_json);
                if (record) {
                    append_profile_record_fields(root, record);
                    cJSON_Delete(record);
                }
                free(record_json);
            }
            free(record_cid);

            return set_json(resp, root);
        }
    }

    /* Otherwise the AppView's, or its "not configured" error. */
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_profiles(void *ctx, const wf_xrpc_request *req,
                               wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_actor_likes(void *ctx, const wf_xrpc_request *req,
                                  wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

wf_status appview_get_timeline(void *ctx, const wf_xrpc_request *req,
                               wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

wf_status appview_get_post_thread(void *ctx, const wf_xrpc_request *req,
                                  wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

/* registerPush and unregisterPush name the notification service in
 * `serviceDid`. As on the reference PDS, the token is addressed to it and an
 * OAuth grant is checked against its `#bsky_notif`. The AppView's DID goes to
 * the AppView; any other must be an allowed proxy destination. */
static wf_status appview_push(void *ctx, const wf_xrpc_request *req,
                              wf_xrpc_response *resp) {
    const cJSON *did =
        req->params
            ? cJSON_GetObjectItemCaseSensitive(req->params, "serviceDid")
            : NULL;
    /* Nothing to route by: the AppView rejects the request. */
    if (!cJSON_IsString(did) || strncmp(did->valuestring, "did:", 4) != 0)
        return appview_signed(ctx, req, resp);

    char destination[256];
    int n = snprintf(destination, sizeof(destination), "%s#bsky_notif",
                     did->valuestring);
    if (strchr(did->valuestring, '#') || n < 0 ||
        (size_t)n >= sizeof(destination)) {
        wf_xrpc_response_set_error(resp, 400, "InvalidRequest",
                                   "serviceDid must be a DID");
        return WF_OK;
    }

    wf_xrpc_request to_service = *req;
    to_service.atproto_proxy = destination;
    return appview_signed(ctx, &to_service, resp);
}

wf_status appview_register_push(void *ctx, const wf_xrpc_request *req,
                                wf_xrpc_response *resp) {
    return appview_push(ctx, req, resp);
}

wf_status appview_unregister_push(void *ctx, const wf_xrpc_request *req,
                                  wf_xrpc_response *resp) {
    return appview_push(ctx, req, resp);
}
wf_status appview_get_actor_statistics(void *ctx, const wf_xrpc_request *req,
                                       wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_actor_rankings(void *ctx, const wf_xrpc_request *req,
                                     wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

/* Graph endpoints */
wf_status appview_get_follows(void *ctx, const wf_xrpc_request *req,
                              wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_followers(void *ctx, const wf_xrpc_request *req,
                                wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_blocks(void *ctx, const wf_xrpc_request *req,
                             wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_list(void *ctx, const wf_xrpc_request *req,
                           wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_lists(void *ctx, const wf_xrpc_request *req,
                            wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_list_items(void *ctx, const wf_xrpc_request *req,
                                 wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_starter_pack(void *ctx, const wf_xrpc_request *req,
                                   wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_starter_packs(void *ctx, const wf_xrpc_request *req,
                                    wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

/* Notification endpoints */
wf_status appview_get_unread_notifications(void *ctx,
                                           const wf_xrpc_request *req,
                                           wf_xrpc_response *resp) {
    /* Notification state lives entirely on the AppView (it's computed from
     * the firehose, not stored as a PDS record), so this has to proxy like
     * listNotifications does -- there is no local answer to "return". A
     * hardcoded {"count":0} used to sit here: a real client polling this for
     * an unread badge would see a permanent, silent "0" regardless of actual
     * state, which is exactly the fabricated-success AGENTS.md forbids for a
     * stub, just without the honesty of an error. */
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_notifications(void *ctx, const wf_xrpc_request *req,
                                    wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

/* Chat/Convo endpoints */
wf_status appview_get_convo(void *ctx, const wf_xrpc_request *req,
                            wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_convos(void *ctx, const wf_xrpc_request *req,
                             wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
/* The entry point current chat clients call for the conversation list. It is
 * registered explicitly (rather than left to proxy_fallback) so the normal
 * auth callback and per-route rate limiter apply to it. */
wf_status appview_list_convos(void *ctx, const wf_xrpc_request *req,
                              wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_get_messages(void *ctx, const wf_xrpc_request *req,
                               wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

/* Labeler endpoints */
wf_status appview_get_labeler_info(void *ctx, const wf_xrpc_request *req,
                                   wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}

/* Unsafe/unspecced endpoints */
wf_status appview_unspecced_get_age_assurance_state(void *ctx,
                                                    const wf_xrpc_request *req,
                                                    wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_unspecced_get_age_assurance_config(void *ctx,
                                                     const wf_xrpc_request *req,
                                                     wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
wf_status appview_unspecced_get_age_assurance(void *ctx,
                                              const wf_xrpc_request *req,
                                              wf_xrpc_response *resp) {
    return appview_signed(ctx, req, resp);
}
