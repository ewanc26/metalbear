#ifndef METALBEAR_SERVER_INTERNAL_H
#define METALBEAR_SERVER_INTERNAL_H

/* The full metalbear_server layout and the handful of cross-cutting helpers
 * route-handler modules need (account/context resolution, response
 * serialization, DNS publish/retract), shared between server.c and the
 * per-domain route files it delegates to (src/admin/, and more as server.c's
 * remaining handlers get split out the same way). Not part of the public
 * API -- include/metalbear/server.h keeps the opaque metalbear_server
 * typedef for external consumers; this header is the real definition,
 * visible only within this module. */

#include "metalbear/account/account.h"
#include "metalbear/account/account_cache.h"
#include "metalbear/account/account_context.h"
#include "metalbear/account/deletion_sweep.h"
#include "metalbear/account/account_registry.h"
#ifdef METALBEAR_MODULE_DNS
#include "metalbear/dns/handle_dns.h"
#endif
#ifdef METALBEAR_MODULE_EMAIL
#include "metalbear/email.h"
#endif
#include "metalbear/notify.h"
#include "metalbear/admission.h"
#include "metalbear/admin/audit.h"
#include "metalbear/label/label_store.h"
#include "metalbear/moderation/report.h"
#ifdef METALBEAR_MODULE_UPDATE_WATCHER
#include "metalbear/ops/update_watcher.h"
#endif
#include "metalbear/oauth/oauth.h"
#include "metalbear/repo/key_rotation.h"
#include "metalbear/repo/blob_lifecycle.h"
#include "metalbear/repo/blob_sweep.h"
#include "metalbear/repo/backup_schedule.h"
#include "metalbear/repo/repo_gc_schedule.h"
#include "metalbear/twofactor/totp.h"
#include "metalbear/repo/repo_store.h"
#include "metalbear/sequencer.h"
#include "metalbear/server.h"
#include "metalbear/server_drain.h"
#include "wolfram/xrpc_server.h"

#include <cJSON.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

struct metalbear_server {
    wf_xrpc_server *xrpc;
    /* Graceful drain timeout (issue #164). The gate itself lives in
     * server_drain.c so write handlers without a direct server pointer can
     * consult it; this copy is kept for diagnostics and tests. */
    int64_t drain_timeout_seconds;
    /* When this process began serving, for the uptime gauge at /metrics. */
    time_t started_at;
    /* Configured XRPC worker count, reported by the opt-in public status. */
    unsigned int thread_count;
    /*
     * The server's own PLC rotation key and OAuth store.
     *
     * Both used to be reached through a configured "bootstrap" account, which
     * made that one account structurally privileged: the host could not exist
     * before its first user, and anything server-wide that reached through it
     * acted on the wrong account for everybody else. They belong to the host.
     */
    metalbear_key_rotation *plc_rotation;
    metalbear_oauth_store *oauth;
    metalbear_account_registry *registry;
    wf_rate_limiter *rate_limiter;
    /* The general per-client budget that `rate_limiter` was created with,
     * kept so /_debug/health can report what it is rather than just that it
     * exists. */
    int64_t rate_limit_budget;
    int64_t rate_limit_window;
    /*
     * The reference PDS rate-limits a handful of account-security-sensitive
     * endpoints more tightly than the general per-IP budget above, some with
     * two simultaneous tiers (both always charged; either can reject) and
     * some keyed by identifier or DID rather than IP. See createSession.ts,
     * requestPasswordReset.ts, requestAccountDelete.ts,
     * requestEmailConfirmation.ts and requestEmailUpdate.ts upstream for the
     * exact points/durationMs this mirrors.
     */
    wf_rate_limiter *rl_create_session_day;
    wf_rate_limiter *rl_create_session_5min;
    wf_rate_limiter *rl_request_password_reset_day;
    wf_rate_limiter *rl_request_password_reset_hour;
    wf_rate_limiter *rl_request_account_delete_day;
    wf_rate_limiter *rl_request_account_delete_hour;
    wf_rate_limiter *rl_request_email_confirmation_day;
    wf_rate_limiter *rl_request_email_confirmation_hour;
    wf_rate_limiter *rl_request_email_update_day;
    wf_rate_limiter *rl_request_email_update_hour;
    /* Shared across createRecord/putRecord/deleteRecord/applyWrites, keyed
     * by DID, weighted by write cost (create=3, update=2, delete=1) --
     * mirrors rate-limits.ts's "repo-write-hour"/"repo-write-day" shared
     * buckets exactly, including the weighting comment ("creates=3,
     * puts=2, deletes=1"). Shared because a client alternating write kinds
     * should not get a bigger effective budget than one that only creates. */
    wf_rate_limiter *rl_repo_write_hour;
    wf_rate_limiter *rl_repo_write_day;
    /* updateHandle.ts: 10/5min + 50/day, keyed by DID. */
    wf_rate_limiter *rl_update_handle_5min;
    wf_rate_limiter *rl_update_handle_day;
    /* sync/getRepo.ts: 6000/5min, keyed by IP, and (per rate-limits.ts's
     * "global" bucket calcKey) deliberately excluded from the global-ip
     * bucket -- a high-volume relay sync path with its own budget, not
     * sharing the general per-IP allowance every other route draws from.
     * The general allowance is `rate_limiter` above (default 3000/5min,
     * matching rate-limits.ts's "global-ip" bucket); getRepo's own
     * route-specific limiter here replaces it rather than stacking, since
     * a route-specific limiter always takes precedence (see
     * wf_server_find_route_rate_limiter in xrpc_server.c). */
    wf_rate_limiter *rl_get_repo_5min;
    /* Notification channels. Owned by the server; the email channel borrows
     * `email` below and the webhook channel owns its own context. */
    metalbear_notifier *notifier;
#ifdef METALBEAR_MODULE_EMAIL
    metalbear_email *email;
#endif
    char *service_did;
    /* Moderator service (e.g. ozone) DID trusted to read another account's
     * preferences via app.bsky.actor.getPreferences's undocumented `did`
     * query param, mirroring the reference's PDS_MOD_SERVICE_DID. NULL when
     * unset, in which case getPreferences never accepts a service JWT. */
    char *mod_service_did;
    char *public_url;
    char *user_domain;
    char *data_directory;
    char *account_email;
    /* Override for the operator email shown on the landing page
     * and in operator.json. When set, this takes precedence over
     * account_email for the operator contact address. */
    char *operator_email;
    /* Built frontend directory; see metalbear_config.frontend_dir. */
    char *frontend_dir;
    /* Who runs this instance; surfaced on describeServer where the protocol
     * defines a field, and on /operator.json where it does not. */
    char *operator_name;
    char *operator_url;
    char *support_url;
    char *instance_description;
    char *privacy_policy_url;
    char *terms_of_service_url;
    /* Operator branding (issue #260), copied from config. Empty fields are
     * left NULL so the JSON helper can publish MetalBear's defaults. */
    char *branding_service_name;
    char *branding_logo_url;
    char *branding_primary_color;
    char *branding_primary_hover_color;
    char *branding_error_color;
    char *branding_warning_color;
    char *branding_info_color;
    char *branding_success_color;
    char *branding_background_light_url;
    char *branding_background_dark_url;
    char *branding_home_url;
    bool development;
    /* Single-user restriction (issue #264). The mutex serialises the one
     * permitted bootstrap createAccount so two concurrent requests cannot both
     * observe an empty registry; `single_user_ready` is set once the account
     * exists and stays set for the process lifetime. */
    bool single_user;
    pthread_mutex_t single_user_mutex;
    bool single_user_ready;
    /* Opt-in public resource status (issue #267). Off unless explicitly set;
     * gates every resource field in /operator.json and the landing panel. */
    bool public_status;
    int64_t retention_max_age;
    int64_t retention_min_events;
    /* Scheduled backup timer, or NULL when backups are off. */
    metalbear_backup_schedule *backup_schedule;
    /* Periodic repo-GC timer, or NULL when repo.gc_interval_seconds is 0. */
    metalbear_repo_gc_schedule *repo_gc_schedule;
    /* Blob lifecycle state and its expiry sweep timer (issue #253). */
    metalbear_blob_lifecycle *blob_lifecycle;
    metalbear_blob_sweep_schedule *blob_sweep_schedule;
    /* Deferred hard-deletion timer, or NULL when the hold is 0/off. */
    metalbear_deletion_sweep *deletion_sweep;
    /* Server key for two-factor login (docs/totp.md). Not ready when the key
     * file could not be loaded: enrolment and two-factor logins then fail. */
    unsigned char totp_key[METALBEAR_TWOFACTOR_KEY_BYTES];
    bool totp_key_ready;
    /* Lifetime of an issued trusted-device token (issue #131). */
    int64_t trusted_device_seconds;
    /* refpds-mirrored config (METALBEAR_*) */
    char *admin_password; /* may be NULL => admin endpoints 401 */
    char *crawlers;       /* comma-separated relay hosts, may be NULL */
    bool invite_required;
    /* Opt-in custom-domain handles (issue #250). `allowed_custom_domains` is
     * a comma-separated dotted-suffix allowlist; empty means any domain. */
    bool allow_custom_domains;
    char *allowed_custom_domains;
    /* Per-domain signup policy; the mode is the resolved fallback and the
     * strings are comma-separated leading-dot suffixes (issue #163). */
    metalbear_admission_mode admission_default_mode;
    char *admission_open_domains;
    char *admission_invite_domains;
    char *admission_closed_domains;
    int64_t blob_upload_limit; /* 0 => unlimited */
    int64_t repo_byte_quota;   /* default per-account repo bytes; 0 unlimited */
    int64_t blob_byte_quota;   /* default per-account blob bytes; 0 unlimited */
    int64_t blob_temp_seconds; /* unreferenced upload lifetime; 0 = immediate */
    bool accepting_imports;    /* gates com.atproto.repo.importRepo */
    int64_t max_import_size;   /* 0 => unlimited; caps importRepo's CAR body */
    char *plc_url;             /* PLC directory URL or NULL */
    char *appview_url;         /* Upstream AppView URL or NULL */
    char *appview_did; /* Upstream AppView DID for service-auth or NULL */
    /* Extra `atproto-proxy` destinations (issue #251), comma-separated
     * `<did>` or `<did>#<service_id>`; NULL when unset. */
    char *proxy_destinations;
    metalbear_account_cache *account_cache;
    metalbear_report_store *reports;
    /* Operator-visible admin action audit trail (issue #160). */
    metalbear_admin_audit *audit;
    /* This server's own labels (labels.sqlite3): one `!takedown` per account
     * takedown, served from com.atproto.label.queryLabels. */
    metalbear_label_store *labels;
    /* The PDS-wide firehose log. subscribeRepos is one stream for the whole
     * host, so every account publishes into this rather than its own. */
    metalbear_sequencer *sequencer;
    /* Lexicon corpus used to validate records on write. NULL when no corpus
     * was found, in which case every write reports validationStatus
     * "unknown" rather than pretending records were checked. */
    wf_lexicon_registry *lexicons;
    /* Publishes the `_atproto` TXT records that make minted handles resolve.
     * NULL when no DNS provider is configured, which leaves those records to
     * the operator. */
#ifdef METALBEAR_MODULE_DNS
    metalbear_handle_dns *handle_dns;
#endif
#ifdef METALBEAR_MODULE_UPDATE_WATCHER
    metalbear_update_watcher *update_watcher;
#endif
};

/* Point/retract `_atproto.<handle>` at `did`, if a DNS provider is
 * configured. Never fatal to the operation that triggered it -- see the
 * definitions in server.c for why. */
void publish_handle_dns(metalbear_server *server, const char *handle,
                        const char *did);
void retract_handle_dns(metalbear_server *server, const char *handle);
/* Hard-delete an account from every store and the firehose, with the same
 * event sequence as com.atproto.server.deleteAccount. Shared with the
 * scheduled deletion sweep so the two paths cannot drift. */
void metalbear_hard_delete_account(metalbear_server *server, const char *did,
                                   const char *data_dir, const char *handle);

/* Join a directory and a name into a heap-allocated path, adding exactly one
 * '/' regardless of whether `directory` already ends with one. */
char *join_path(const char *directory, const char *name);

/* Clamped integer query parameter, defaulting to `fallback` when absent, not
 * a number, or out of [min, max]. */
int query_param_int(const cJSON *params, const char *name, int fallback,
                    int min, int max);

/* Boolean query parameter, defaulting to fallback when absent or not a boolean
 * / string bool. */
bool query_param_bool(const cJSON *params, const char *name, bool fallback);

/* Split `at://<authority>/<collection>/<rkey>` into its three parts, each
 * copied into the caller's buffer. False unless all three are present and
 * fit. */
bool split_at_uri(const char *uri, char *authority, size_t authority_sz,
                  char *collection, size_t collection_sz, char *rkey,
                  size_t rkey_sz);

/* Return the cached context for `did`, owned by the cache (never freed by
 * the caller). NULL when the DID is unknown / cannot be opened. */
metalbear_account_context *context_for_did(metalbear_server *server,
                                           const char *did);

/* Resolve `identifier` (DID or handle) to its account context via the
 * registry, then context_for_did. Owned by the cache, never freed by the
 * caller. */
metalbear_account_context *context_for_identifier(metalbear_server *server,
                                                  const char *identifier);

/* The takedown ref recorded against an account, or NULL. Caller frees. */
char *account_takedown_ref(metalbear_server *server, const char *did);

/* The account status the lexicons report (mirrors the reference PDS's
 * formatAccountStatus): a takedown outranks a deactivation, and an active
 * account carries no `status` at all (returns NULL). Writes the
 * accompanying `active` boolean through `out_active`. */
const char *account_status_string(metalbear_server *server,
                                  metalbear_account_context *acct,
                                  bool *out_active);

/* Signup-handle constraints shared by createAccount, updateHandle, the admin
 * override and com.atproto.temp.checkHandleAvailability. Syntax includes the
 * server's configured user-domain suffix and the 3-18 character label rule
 * used at signup. `except_did`, when non-NULL, lets an account keep its own
 * handle while still treating every other registered handle as taken. */
bool handle_syntax_and_domain_valid(metalbear_server *server,
                                    const char *handle);
bool handle_is_reserved_now(metalbear_server *server, const char *handle);
bool handle_is_available_for_signup(metalbear_server *server,
                                    const char *handle, const char *except_did);

/* Domain policy shared by createAccount, updateHandle, the admin override and
 * availability. Host-minted handles use `server->user_domain`; custom-domain
 * handles are only considered when the opt-in is enabled and, when an
 * allowlist is configured, the handle's dotted suffix matches it. */
bool metalbear_handle_is_host_domain(const metalbear_server *server,
                                     const char *handle);
bool metalbear_handle_is_allowed_custom_domain(const metalbear_server *server,
                                               const char *handle);
bool metalbear_handle_domain_supported(const metalbear_server *server,
                                       const char *handle);
bool metalbear_handle_requires_ownership_verification(
    const metalbear_server *server, const char *handle);

/* Test-only resolver seam. NULL in production, where the implementation
 * calls wf_handle_resolve. Tests substitute a deterministic DID resolver; the
 * comparison against the account's expected DID stays in production code. */
typedef wf_status (*metalbear_handle_resolver_fn)(const char *handle,
                                                  const char *expected_did,
                                                  char **out_did);
extern metalbear_handle_resolver_fn metalbear_test_handle_resolver;
wf_status metalbear_verify_handle_ownership(const metalbear_server *server,
                                            const char *handle,
                                            const char *expected_did);
/* Shared response mapping: a custom handle that fails resolution is a clear
 * 400 InvalidRequest and leaves the caller before any PLC write or local
 * handle mutation. Host handles are a no-op. */
bool metalbear_verify_handle_ownership_or_respond(metalbear_server *server,
                                                  wf_xrpc_response *response,
                                                  const char *handle,
                                                  const char *expected_did);

/* Serialize `root` (consumed) into `response` as the XRPC JSON body. */
wf_status set_json(wf_xrpc_response *response, cJSON *root);

/* Parse HTTP Basic `admin:<password>` from the Authorization header and
 * compare it (constant-time) against the configured admin password. True
 * only when a password is configured AND the header matches exactly. Gates
 * /metrics and /_debug/health in src/ops/status.c. */
bool admin_authenticated(metalbear_server *server, const wf_xrpc_request *req);

/* Append one admin audit row for `action`. Uses req (when non-NULL) to derive
 * the target DID; a NULL audit store is a no-op so stacks assembled in tests
 * do not have to open one. Never stores credential material. */
void admin_audit_record(metalbear_server *server, const char *action,
                        const wf_xrpc_request *req, const char *outcome);

/* Resolve an XRPC request's bearer token to its account context. Owned by
 * the cache, never freed by the caller. NULL when unauthenticated or the
 * token names an unknown account. */
metalbear_account_context *resolve_request_context(metalbear_server *server,
                                                   const wf_xrpc_request *req);

/* Whether the account is taken down, which no bearer token may act
 * through. */
bool account_is_taken_down(metalbear_server *server, const char *did);

/* Build this server's DID document for a local account. Caller must
 * cJSON_Delete the result. */
cJSON *build_did_doc(metalbear_server *server, metalbear_account_context *acct);

/* Whether `acct`'s current DID document (built locally for a self-hosted
 * did:web, fetched over the network otherwise) still names this service and
 * this repo's signing key. */
bool did_doc_matches_service(metalbear_server *server,
                             metalbear_account_context *acct);

/* Consume from up to two rate-limiter tiers under the same key, matching the
 * reference PDS's MethodRateLimit[] semantics for multi-tier endpoints.
 * `tier_b` may be NULL for a single-tier check. `cost` is the number of
 * points this request consumes (1 for a normal request; repo writes are
 * weighted per rate-limits.ts's calcPoints -- create=3, update=2, delete=1).
 * Always sets the RateLimit and Retry-After response headers; returns false
 * (with the {"error":"RateLimitExceeded",...} body filled in) when any tier
 * is empty. */
bool check_endpoint_rate_limit(wf_rate_limiter *tier_a, wf_rate_limiter *tier_b,
                               const char *key, unsigned int cost,
                               wf_xrpc_response *response);

/* The token after "Bearer " in an Authorization header, or NULL when the
 * header is absent or uses a different scheme. */
const char *bearer_token(const char *header);

/* Decode a named claim from a JWT *without* verifying its signature. Used
 * only to route a request to the verifier that can then perform real
 * signature/expiry/scope verification (the `sub` claim picks the account
 * whose auth store checks an access token; the `iss` claim decides whether
 * a token is worth attempting mod-service verification at all, before any
 * DID resolution). Returns a caller-owned string (free() it), or NULL on
 * any parse failure. */
char *jwt_claim(const char *token, const char *name);

/* Decode the `sub` claim from a JWT *without* verifying its signature. */
char *jwt_subject(const char *token);

/* True when the request is OAuth rather than a session. *out_scope is then the
 * token's scope claim (caller frees; NULL if it cannot be read). Only for a
 * request metalbear_authenticate has already admitted: it verifies nothing. */
bool request_oauth_scope(const wf_xrpc_request *req, char **out_scope);
/* The parts of an OAuth grant only a handler can check. Both are true for a
 * request that is not OAuth. */
bool oauth_permits_upload(const wf_xrpc_request *req, const char *mime);
bool oauth_permits_proxy(const metalbear_server *server,
                         const wf_xrpc_request *req);

/* The reference PDS's assertRepoAvailability, which every sync read runs
 * before touching the repository. A taken-down repository reports a
 * different error from a deactivated one. Returns false with the response
 * already filled in. */
bool assert_repo_available(metalbear_server *server,
                           metalbear_account_context *acct,
                           const wf_xrpc_request *request,
                           wf_xrpc_response *response);

/* Shared PLC handle update for admin + identity routes: for did:plc,
 * submit the alsoKnownAs update before any local mutation (reference
 * account-manager.ts ordering); did:web needs nothing. Returns true when
 * the caller should proceed; false fills response with 500 and the caller
 * returns WF_OK. */
bool metalbear_plc_update_handle(metalbear_server *server,
                                 wf_xrpc_response *response, const char *did,
                                 const char *handle, const char *log_name);

/* Effective signing key advertised by an account's DID document: the admin
 * override when one has been published, else the repo's creation-time key.
 * Heap-allocated; caller frees. */
char *metalbear_account_signing_key_did(const metalbear_account_context *acct);

/* Publish a new #atproto verification method to the PLC directory, copying
 * every other field of the account's last operation forward. did:web needs
 * nothing (its document is served locally). Returns true when the caller may
 * persist the new key; false fills `response` with 500 and the caller returns
 * WF_OK without mutating local state. */
bool metalbear_plc_update_signing_key(metalbear_server *server,
                                      wf_xrpc_response *response,
                                      const char *did,
                                      const char *signing_key_didkey,
                                      const char *log_name);

/* server_auth.c, server_guards.c and server_identity.c: what server.c wires in.
 */
void metalbear_account_cache_request_observer(void *ctx, const char *nsid,
                                              const char *path,
                                              const char *method,
                                              unsigned int status);
wf_status metalbear_authenticate(wf_xrpc_request *req, void *ctx);
wf_status metalbear_repo_resolver(void *ctx, const wf_xrpc_request *req,
                                  metalbear_repo_store **out_repo,
                                  metalbear_blob_store **out_blobs);
/* Offline test seam: run one repo route handler against an explicit store.
 * Production uses the server-registered handlers and resolver bundle; this
 * only lets tests exercise the same handler code through wf_xrpc_set_handler
 * without opening a socket. `service_did`/`public_url` are borrowed. */
wf_status metalbear_repo_routes_dispatch(metalbear_repo_store *store,
                                         const char *service_did,
                                         const char *public_url,
                                         const char *nsid,
                                         const wf_xrpc_request *req,
                                         wf_xrpc_response *resp);
bool metalbear_repo_access_guard(void *ctx, const wf_xrpc_request *req,
                                 const char *record_uri,
                                 wf_xrpc_response *resp);
wf_status metalbear_get_service_auth(void *ctx, const wf_xrpc_request *request,
                                     wf_xrpc_response *response);
char *metalbear_public_url_from_service_did(const char *did);
wf_status metalbear_register_identity_documents(metalbear_server *server);

#ifdef __cplusplus
}
#endif

#endif /* METALBEAR_SERVER_INTERNAL_H */
