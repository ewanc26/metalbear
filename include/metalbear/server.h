#ifndef METALBEAR_SERVER_H
#define METALBEAR_SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct metalbear_server metalbear_server;

/*
 * Validate handles.allowed_custom_domains. Entries are comma-separated dotted
 * suffixes (".example.com"); an empty list is valid and allows any custom
 * domain when handles.allow_custom_domains is on. Writes a short reason to err
 * when returning false.
 */
bool metalbear_custom_domain_config_valid(const char *domains, char *err,
                                          size_t err_len);

typedef struct metalbear_config {
    const char *listen_address;
    uint16_t port;
    unsigned int thread_count;
    const char *data_directory;
    const char *service_did;
    const char *public_url; /* optional; derived from did:web when omitted */
    const char *user_domain;
    /* Opt-in custom-domain handles (issue #250). When false, createAccount
     * and updateHandle continue to accept only handles under user_domain.
     * When true, a handle outside it must be proved by `_atproto.<handle>`
     * TXT or HTTPS well-known resolution to the account's DID before any
     * PLC operation is submitted. `allowed_custom_domains` is an optional
     * comma-separated list of dotted suffixes (".example.com"); empty means
     * any otherwise-valid custom domain. Host-zone DNS automation and
     * reserved host labels never apply to these handles. */
    bool allow_custom_domains;
    const char *allowed_custom_domains;
    /*
     * Hex-encoded secp256k1 private key used to sign PLC operations
     * (refpds PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX).
     *
     * This is the server's identity authority, not an account's. MetalBear
     * used to take the rotation key from a configured "bootstrap" account,
     * which made one account structurally privileged and meant a host could
     * not exist before its first user. The reference PDS has no such account:
     * it holds a rotation key and mints DIDs on demand. When unset, the key
     * is generated once and persisted under the data directory.
     */
    const char *plc_rotation_key;
    /* Email configuration (optional) */
    const char *smtp_host;
    uint16_t smtp_port;
    const char *smtp_username;
    const char *smtp_password;
    const char *from_address;
    const char *from_name;
    bool smtp_starttls;
    /* Outbound notification webhook (issue #132). A channel is off unless it
     * has settings: email uses smtp.* above, the webhook uses these. The
     * secret is sent as a bearer token and never logged. */
    const char *notify_webhook_url;
    const char *notify_webhook_secret;
    /* Account email for notifications */
    const char *account_email;
    /* Override for the operator email shown on the landing page
     * and in operator.json. When set, this takes precedence over
     * account_email for the operator contact address. */
    const char *operator_email;
    /* Directory of a built frontend (METALBEAR_FRONTEND_DIR). When set, its
     * files are served from "/" and the C landing page moves to /landing. */
    const char *frontend_dir;
    /*
     * Restrict this host to one account (issue #264). A restriction, not a
     * fork: the same binary keeps every federation, blob and account path, but
     * a second createAccount, invite codes, com.atproto.admin.* and the bundled
     * frontend's /admin and /signup pages stop existing. Mapped to
     * server.single_user / METALBEAR_SINGLE_USER. Lightweight defaults for
     * workers, resident accounts, DID cache and firehose retention are applied
     * only where the operator has not chosen a value. Off keeps today's
     * multi-account server unchanged.
     */
    bool single_user;
    /* Firehose retention (optional, defaults: max_age=30d, min_events=1000) */
    int64_t retention_max_age_seconds;
    int64_t retention_min_events;
    /* Scheduled backups (see repo/backup_schedule.h). Off unless the interval
     * is set, and then backup_dir is required: a default beside the data
     * directory is outside the volume in a container. It must not be inside
     * the data directory. */
    int64_t backup_interval_seconds;
    int64_t backup_retain;
    const char *backup_dir;
    /* Periodic repo garbage collection (issue #167). Seconds between passes
     * that drop MST/record blocks unreachable from each account's current
     * head. 0 (the default) leaves collection off; negative values are
     * refused at startup. Mapped to repo.gc_interval_seconds /
     * METALBEAR_REPO_GC_INTERVAL_SECONDS. */
    int64_t repo_gc_interval_seconds;
    /* Server key file for two-factor login. Defaults to totp.key in the data
     * directory. Keep it outside the data directory where you can: see
     * docs/totp.md. */
    const char *totp_key_file;
    /* How long a device issued a trusted-device token may skip the second
     * factor (issue #131), in seconds. 0 selects the 30-day default. Mapped to
     * totp.trusted_device_seconds / METALBEAR_TRUSTED_DEVICE_SECONDS. */
    int64_t trusted_device_seconds;
    /* Admin password (refpds PDS_ADMIN_PASSWORD). When set, admin
     * endpoints require HTTP Basic `admin:<password>` auth. When unset,
     * admin endpoints return 401 honestly. */
    const char *admin_password;
    /* Comma-separated crawler/relay hostnames (refpds PDS_CRAWLERS).
     * Each is POSTed a com.atproto.sync.requestCrawl when a new PDS
     * instance declares itself. Empty => requestCrawl returns an honest
     * NoCrawlersConfigured error. */
    const char *crawlers;
    /* When true, createAccount requires a valid invite code (refpds
     * PDS_INVITE_REQUIRED). Honest minimum: reject when absent. This is the
     * fallback when no per-domain admission policy matches. */
    bool invite_required;
    /* Per-domain signup admission (issue #163). `admission_default` is
     * "open", "invite" or "closed"; when unset, invite_required supplies the
     * fallback. Each list is a comma-separated set of handle suffixes
     * including the leading dot, e.g. ".open.example.com". Explicit domains
     * win over the fallback; closed wins over invite and open. */
    const char *admission_default;
    const char *admission_open_domains;
    const char *admission_invite_domains;
    const char *admission_closed_domains;
    /* Resident account-context budget (MetalBear-specific; no refpds
     * equivalent). Caps the number of open account contexts (repo + auth +
     * blob stores) the cache holds at once; idle ones are evicted past it.
     * 0 keeps the conservative default. Overridable at runtime by
     * METALBEAR_MAX_RESIDENT_ACCOUNTS, which wins over this. */
    int64_t max_resident_accounts;
    /* Seconds a deactivated account is held before the sweep hard-deletes it
     * and emits the same takedown events as deleteAccount. 0 disables the
     * sweep entirely: accounts stay on disk until an operator deletes them.
     * Negative values are refused at startup. Mapped to
     * accounts.deletion_hold_seconds / METALBEAR_DELETION_HOLD_SECONDS. */
    int64_t deletion_hold_seconds;
    /* Maximum blob upload size in bytes (refpds PDS_BLOB_UPLOAD_LIMIT).
     * 0 => no limit. Enforced in the blob upload path. */
    int64_t blob_upload_limit;
    /* Default per-account storage quotas in bytes (issue #152). 0 (the
     * default) means unlimited. These fill in accounts with no stored quota;
     * an existing per-account quota always wins. Enforced by the repo and
     * blob stores against the account's own usage counter. */
    int64_t repo_byte_quota;
    int64_t blob_byte_quota;
    /* Seconds an unreferenced uploaded blob stays temporary before the sweep
     * may delete it. 0 means immediate expiry; default 86400 (one day). */
    int64_t blob_temp_seconds;
    /* Whether com.atproto.repo.importRepo accepts requests at all (refpds
     * PDS_ACCEPTING_REPO_IMPORTS). Defaults true; an operator who wants the
     * bulk-replace path closed off entirely can disable it. */
    bool accepting_imports;
    /* Maximum importRepo CAR body size in bytes (refpds
     * PDS_MAX_REPO_IMPORT_SIZE). 0 => no limit. */
    int64_t max_import_size;
    /*
     * Per-client (IP-keyed) request budget: `rate_limit` requests per
     * `rate_limit_window` seconds. Both default to 3000/300 when zero,
     * matching the reference PDS's "global-ip" bucket (rate-limits.ts)
     * exactly. sync.getRepo carries its own separate route budget and does
     * not draw from this one, also matching the reference.
     */
    int64_t rate_limit;
    int64_t rate_limit_window;
    /* Header a reverse proxy sets to the real client address (for example
     * "CF-Connecting-IP" or "X-Real-IP"). When empty, rate limits use the
     * socket peer, which behind a proxy is always the proxy.
     * The same address is sent to the AppView. Only safe when
     * the proxy overwrites this header on every request and clients cannot
     * reach the server directly; see docs/reverse-proxy.md. Must be an HTTP
     * header token. */
    const char *trusted_client_ip_header;
    /* Resolved DID documents are cached for `did_cache_ttl_seconds` across
     * `did_cache_entries` slots. Zero uses the defaults (300s, 64). Without a
     * cache every describeRepo becomes an outbound request to the PLC
     * directory, which a federating host cannot sustain. */
    int64_t did_cache_ttl_seconds;
    int64_t did_cache_entries;
    /* Throttle between requestCrawl announcements (default 20 minutes) and
     * firehose keepalive ping interval (default 20 seconds; must stay well
     * under the tightest idle timeout in the proxy path). Zero uses these. */
    int64_t crawl_notify_seconds;
    int64_t firehose_ping_seconds;
    /*
     * Who runs this instance, and what to say about it.
     *
     * `contact_email` and the two policy links are the fields
     * com.atproto.server.describeServer already defines, so they go on the
     * wire where any client can read them. The rest has no standard home and
     * is served from /operator.json, which is MetalBear's own and named so it
     * cannot be mistaken for a protocol route.
     */
    const char *operator_name;
    const char *operator_url;
    const char *support_url;
    const char *instance_description;
    const char *privacy_policy_url;
    const char *terms_of_service_url;
    /*
     * Operator branding for the user-facing screens (issue #260). Every field
     * is optional: empty means "use MetalBear's built-in default", so an
     * operator who sets nothing sees exactly the appearance this server has
     * always had. The values are published in /operator.json under `branding`
     * with those defaults resolved, because the frontend is static and has to
     * learn them at runtime. `on_primary_color` is derived from primary_color
     * by the server so every client picks the same accessible text colour.
     *
     * home_url fills the footer's home link; the other footer links reuse the
     * operator.* support/policy fields above. Colours must be #RGB or #RRGGBB
     * and URLs must be relative or http(s); the loader refuses anything else
     * so a config file cannot inject CSS into a page.
     */
    const char *branding_service_name;
    const char *branding_logo_url;
    const char *branding_primary_color;
    const char *branding_primary_hover_color;
    const char *branding_error_color;
    const char *branding_warning_color;
    const char *branding_info_color;
    const char *branding_success_color;
    const char *branding_background_light_url;
    const char *branding_background_dark_url;
    const char *branding_home_url;
    /* Marks a testing instance, so the landing page can say plainly that the
     * accounts on it are not people. */
    bool development;
    /*
     * Opt-in public resource status (issue #267). Off by default: /metrics is
     * admin-gated because it publishes a private host's activity, and the
     * landing panel has to follow the same reasoning. When true, aggregate
     * resource figures are added to /operator.json and rendered on the
     * landing page. No per-account identifiers are ever included.
     */
    bool public_status;
    /* PLC directory URL for did:plc account creation. NULL/empty => accounts
     * default to did:key instead of did:plc. */
    const char *plc_url;
    /* Upstream AppView URL and DID for app.bsky.* proxying. When set, unmatched
     * app.bsky.* XRPC NSIDs are forwarded to the AppView with a short-lived
     * service-auth JWT minted from the PDS's repo key. */
    const char *appview_url;
    const char *appview_did;
    /* Extra `atproto-proxy` destinations this PDS will forward to (issue
     * #251), as a comma-separated list of `<did>` or `<did>#<service_id>`.
     * The well-known Bluesky chat/labeler/push destinations, `appview_did`
     * and `mod_service_did` are always allowed; this list only adds to them.
     * A bare DID allows any known service id; a `#service_id` entry narrows
     * it to that one service. Empty means no extras. */
    const char *proxy_destinations;
    /* Moderator service (e.g. ozone) DID this PDS trusts to read another
     * account's preferences. When set, app.bsky.actor.getPreferences
     * additionally accepts a service JWT whose issuer is this DID (bare or
     * with a `#atproto_labeler` fragment) and acts on the undocumented `did`
     * query param, matching the reference's PDS_MOD_SERVICE_DID. NULL/empty
     * disables the mod-service path. */
    const char *mod_service_did;
    /* Directory of lexicon JSON documents used to validate records on write.
     * NULL falls back to the install/source locations; when no corpus is
     * found, writes are stored unvalidated and report "unknown". */
    const char *lexicon_dir;
    /*
     * DNS provider for publishing the `_atproto` TXT records that make handles
     * resolve.
     *
     * A wildcard certificate covers one label, so a host minting
     * `alice.pds.example.com` under `*.example.com` has no certificate for the
     * handle and the HTTPS resolution route cannot work for it at all. The DNS
     * route always can, but writing a record per account by hand does not scale
     * past the operator's own account.
     *
     * `dns_provider` is "cloudflare", "digitalocean", "desec", "rfc2136", or
     * empty. Empty leaves handle resolution to the operator, which is what
     * every deployment did before this existed.
     *
     * `dns_server` is only read by the rfc2136 provider, which talks to a
     * nameserver rather than to a vendor's API and so needs to be told which
     * one. `host` or `host:port`.
     */
    const char *dns_provider;
    const char *dns_api_token;
    const char *dns_zone_id;
    const char *dns_server;
    int64_t dns_record_ttl;
    /* Update watcher (optional) */
    bool update_check_enabled;
    int64_t update_check_interval;
    const char *update_metalbear_repo;
    const char *update_wolfram_repo;
    /* Graceful drain timeout in seconds (issue #164). On SIGINT/SIGTERM the
     * server stops accepting new writes and waits this long for in-flight
     * writes to finish before flushing the sequencer and exiting. 0 keeps the
     * immediate-stop behaviour; keep it under the orchestrator's stop grace
     * period (Docker's default is 10s). Negative values are refused at
     * startup. Mapped to server.drain_timeout_seconds /
     * METALBEAR_DRAIN_TIMEOUT_SECONDS. */
    int64_t drain_timeout_seconds;
} metalbear_config;

/* Start a single-account AT Protocol PDS. All strings are copied. */
metalbear_server *metalbear_server_start(const metalbear_config *config);

/* The actual bound port, useful when config.port was zero. */
uint16_t metalbear_server_port(const metalbear_server *server);

/*
 * Begin graceful drain (issue #164): refuse new writes with 503 and wait up
 * to the configured drain timeout for in-flight writes to finish. Safe to
 * call from a signal handler's main loop, at most once before free(). Returns
 * once writes are quiescent or the timeout elapsed. Reads keep working until
 * metalbear_server_free() stops the listener. Idempotent.
 */
void metalbear_server_drain(metalbear_server *server);

/* True once metalbear_server_drain() has latched. Write handlers use this to
 * turn away new mutations with 503 while a drain is in progress. */
bool metalbear_server_is_draining(const metalbear_server *server);

/* Stop and free the server. Durable repository and blob data remain on disk.
 * Calls metalbear_server_drain() first when a drain has not run yet. */
void metalbear_server_free(metalbear_server *server);

#ifdef __cplusplus
}
#endif

#endif
