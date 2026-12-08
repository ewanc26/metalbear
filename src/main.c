#define _POSIX_C_SOURCE 200809L

#include "metalbear/admission.h"
#include "metalbear/branding.h"
#include "metalbear/config_file.h"
#include "metalbear/server.h"
#include "metalbear/log.h"
#include "metalbear/schema_version.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <cJSON.h>

#include "wolfram/plc.h"
#include "wolfram/syntax.h"
#include "metalbear/repo/key_rotation.h"
#include "metalbear/repo/repo_store.h"

static volatile sig_atomic_t stopping;

static void stop_handler(int signal_number) {
    (void)signal_number;
    stopping = 1;
}

/*
 * Validate an operator-supplied DID before it becomes an account identity.
 *
 * A DID reaching the registry is effectively permanent: the repo is created
 * under it and its commits embed it in signed CBOR, so a bad value cannot be
 * corrected later without discarding the repo. A placeholder
 * ("did:plc:bearbootstrap") once passed generic DID validation here and became
 * a live account, and every record written under it got an AT-URI resolving
 * nowhere.
 *
 * did:web and other methods stay permitted — only the generic grammar applies
 * to them — but a did:plc must satisfy the method's own 24-character base32
 * rule. Returns 0 and logs when the value is unusable.
 */
static int did_env_is_usable(const char *name, const char *value) {
    if (!value || !value[0]) return 0; /* the caller reports a missing value */

    if (!wf_syntax_did_is_valid(value)) {
        LOG_ERROR("%s is not a valid DID: %s", name, value);
        return 0;
    }
    if (strncmp(value, "did:plc:", 8) == 0 &&
        !wf_syntax_did_plc_is_valid(value)) {
        fprintf(stderr,
                "MetalBear [ERROR] %s is not a valid did:plc: %s\n"
                "  A did:plc identifier is exactly 24 characters from the "
                "base32 alphabet abcdefghijklmnopqrstuvwxyz234567.\n"
                "  Mint a real one with METALBEAR_MINT_BOOTSTRAP_DID=1 rather "
                "than using a placeholder.\n",
                name, value);
        return 0;
    }
    return 1;
}

static void print_usage(FILE *out, const char *argv0) {
    fprintf(
        out,
        "MetalBear %s — an AT Protocol Personal Data Server\n"
        "\n"
        "Usage: %s [options]\n"
        "\n"
        "  -V, --version   print the version and exit\n"
        "  -h, --help      print this message and exit\n"
        "\n"
        "MetalBear is configured entirely through a config file and the\n"
        "environment, not through flags. Settings are read from "
        "./config.toml,\n"
        "./config.yaml, ./config.yml, or the path in METALBEAR_CONFIG (any\n"
        "filename, dialect chosen by its .yml/.yaml/other extension), and "
        "every\n"
        "value can also be given as an environment variable, which overrides "
        "the\n"
        "file.\n"
        "\n"
        "METALBEAR_SERVICE_DID and METALBEAR_USER_DOMAIN are required. See\n"
        "config.example.toml or config.example.yaml for the full set.\n",
        METALBEAR_VERSION, argv0);
}

int main(int argc, char **argv) {
    /* Before any message can be emitted, so configuration errors come out in
     * the format the operator asked for. */
    metalbear_log_configure();
    /*
     * Handled before anything else reads configuration: asking a binary what
     * version it is must work on a host that has none, which is exactly the
     * situation someone filing a bug report is in.
     */
    const char *argv0 = (argc > 0 && argv[0]) ? argv[0] : "metalbear";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            /* line 1 is the release version, which the updater matches against
             * the tag; line 2 is the database schema this build understands,
             * which the updater reads to tell whether a release changes it */
            printf("%s\nschema %d\n", METALBEAR_VERSION,
                   METALBEAR_SCHEMA_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(stdout, argv0);
            return 0;
        }
        LOG_ERROR("unknown argument: %s", argv[i]);
        print_usage(stderr, argv0);
        return 2;
    }

    const char *port_text = getenv("METALBEAR_PORT");
    char *end = NULL;
    unsigned long port = port_text ? strtoul(port_text, &end, 10) : 2583;
    if ((port_text && (!end || *end)) || port > 65535) {
        fprintf(stderr,
                "MetalBear [ERROR] METALBEAR_PORT must be between 0 and "
                "65535\n");
        return 2;
    }

    const char *listen_address = getenv("METALBEAR_LISTEN");
    const char *data_directory = getenv("METALBEAR_DATA");

    /*
     * A config file supplies values; the environment overrides them.
     *
     * That order lets an operator keep a checked-in config.toml and still
     * override one setting per deployment without editing it, which is how the
     * container here is driven.
     */
    metalbear_config_file *config_owner = NULL;
    const char *config_path = getenv("METALBEAR_CONFIG");
    if (!config_path) {
        static const char *const default_paths[] = {
            "config.toml", "config.yaml", "config.yml"};
        for (size_t i = 0; i < sizeof(default_paths) / sizeof(default_paths[0]);
             i++) {
            if (access(default_paths[i], R_OK) == 0) {
                config_path = default_paths[i];
                break;
            }
        }
    }

    metalbear_config config = {
        .listen_address = "127.0.0.1",
        .port = 2583,
        .thread_count = 0,
        .data_directory = "data",
        .smtp_starttls = true,
        /* The reference PDS requires invite codes unless told otherwise;
         * defaulting to open registration turns any reachable host into one
         * anybody can create accounts on. */
        .invite_required = true,
        /* Match the reference PDS's 5 MB default. Defaulting to unlimited
         * makes an unauthenticated-adjacent upload path a disk-exhaustion
         * lever on a server whose operator never thought about it; an
         * operator who wants no cap can still set 0 explicitly. */
        .blob_upload_limit = 5 * 1024 * 1024,
        /* Unreferenced uploads stay temporary until a record references them;
         * the sweep may delete them after this window (0 = immediate). */
        .blob_temp_seconds = 86400,
        /* SIGTERM drains in-flight writes for up to this long (issue #164).
         * Five seconds is short enough to fit inside Docker's 10s stop grace
         * and long enough for an applyWrites batch on a small host. */
        .drain_timeout_seconds = 5,
        /* The reference PDS accepts repo imports by default
         * (config.ts: `acceptingImports: env.acceptingImports ?? true`); an
         * operator who wants the bulk-replace path closed can disable it. */
        .accepting_imports = true,
        /* Unset (0 = unlimited) matches the reference, which only applies a
         * cap when PDS_MAX_REPO_IMPORT_SIZE is explicitly configured. */
        .max_import_size = 0,
    };

    if (config_path) {
        char cfg_err[512] = "";
        if (metalbear_config_file_load(config_path, &config, &config_owner,
                                       cfg_err, sizeof(cfg_err)) != WF_OK) {
            /* A config file that cannot be read is fatal: starting with
             * defaults would silently ignore what the operator asked for. */
            LOG_ERROR("%s",
                      cfg_err[0] ? cfg_err : "could not read config file");
            return 2;
        }
        LOG_INFO("loaded config from %s", config_path);
    }

/* Environment overrides the file, one setting at a time. */
#define ENV_STR(var, field)                                                    \
    do {                                                                       \
        const char *v = getenv(var);                                           \
        if (v && v[0]) config.field = v;                                       \
    } while (0)
#define ENV_I64(var, field)                                                    \
    do {                                                                       \
        const char *v = getenv(var);                                           \
        if (v && v[0]) {                                                       \
            char *e = NULL;                                                    \
            long long n = strtoll(v, &e, 10);                                  \
            if (e && !*e) config.field = (int64_t)n;                           \
        }                                                                      \
    } while (0)

    ENV_STR("METALBEAR_LISTEN", listen_address);
    ENV_STR("METALBEAR_DATA", data_directory);
    ENV_STR("METALBEAR_SERVICE_DID", service_did);
    ENV_STR("METALBEAR_MOD_SERVICE_DID", mod_service_did);
    ENV_STR("METALBEAR_PUBLIC_URL", public_url);
    ENV_STR("METALBEAR_USER_DOMAIN", user_domain);
    ENV_STR("METALBEAR_ALLOWED_CUSTOM_DOMAINS", allowed_custom_domains);
    ENV_STR("METALBEAR_PLC_ROTATION_KEY", plc_rotation_key);
    ENV_STR("METALBEAR_PLC_URL", plc_url);
    ENV_STR("METALBEAR_ADMIN_PASSWORD", admin_password);
    ENV_STR("METALBEAR_CRAWLERS", crawlers);
    ENV_STR("METALBEAR_APPVIEW_URL", appview_url);
    ENV_STR("METALBEAR_APPVIEW_DID", appview_did);
    ENV_STR("METALBEAR_PROXY_DESTINATIONS", proxy_destinations);
    ENV_STR("METALBEAR_LEXICON_DIR", lexicon_dir);
    ENV_STR("METALBEAR_ACCOUNT_EMAIL", account_email);
    ENV_STR("METALBEAR_OPERATOR_EMAIL", operator_email);
    ENV_STR("METALBEAR_FRONTEND_DIR", frontend_dir);
    ENV_STR("METALBEAR_OPERATOR_NAME", operator_name);
    ENV_STR("METALBEAR_OPERATOR_URL", operator_url);
    ENV_STR("METALBEAR_SUPPORT_URL", support_url);
    ENV_STR("METALBEAR_DESCRIPTION", instance_description);
    ENV_STR("METALBEAR_PRIVACY_POLICY", privacy_policy_url);
    ENV_STR("METALBEAR_TERMS_OF_SERVICE", terms_of_service_url);
    ENV_STR("METALBEAR_BRANDING_SERVICE_NAME", branding_service_name);
    ENV_STR("METALBEAR_BRANDING_LOGO_URL", branding_logo_url);
    ENV_STR("METALBEAR_BRANDING_PRIMARY_COLOR", branding_primary_color);
    ENV_STR("METALBEAR_BRANDING_PRIMARY_HOVER_COLOR",
            branding_primary_hover_color);
    ENV_STR("METALBEAR_BRANDING_ERROR_COLOR", branding_error_color);
    ENV_STR("METALBEAR_BRANDING_WARNING_COLOR", branding_warning_color);
    ENV_STR("METALBEAR_BRANDING_INFO_COLOR", branding_info_color);
    ENV_STR("METALBEAR_BRANDING_SUCCESS_COLOR", branding_success_color);
    ENV_STR("METALBEAR_BRANDING_BACKGROUND_LIGHT_URL",
            branding_background_light_url);
    ENV_STR("METALBEAR_BRANDING_BACKGROUND_DARK_URL",
            branding_background_dark_url);
    ENV_STR("METALBEAR_BRANDING_HOME_URL", branding_home_url);
    ENV_STR("METALBEAR_SMTP_HOST", smtp_host);
    ENV_STR("METALBEAR_SMTP_USERNAME", smtp_username);
    ENV_STR("METALBEAR_SMTP_PASSWORD", smtp_password);
    ENV_STR("METALBEAR_FROM_ADDRESS", from_address);
    ENV_STR("METALBEAR_FROM_NAME", from_name);
    ENV_STR("METALBEAR_NOTIFY_WEBHOOK_URL", notify_webhook_url);
    ENV_STR("METALBEAR_NOTIFY_WEBHOOK_SECRET", notify_webhook_secret);
    ENV_STR("METALBEAR_DNS_PROVIDER", dns_provider);
    ENV_STR("METALBEAR_DNS_API_TOKEN", dns_api_token);
    ENV_STR("METALBEAR_DNS_ZONE_ID", dns_zone_id);
    ENV_STR("METALBEAR_DNS_SERVER", dns_server);

    ENV_I64("METALBEAR_RATE_LIMIT", rate_limit);
    ENV_I64("METALBEAR_RATE_LIMIT_WINDOW", rate_limit_window);
    ENV_STR("METALBEAR_TRUSTED_CLIENT_IP_HEADER", trusted_client_ip_header);
    ENV_I64("METALBEAR_BLOB_UPLOAD_LIMIT", blob_upload_limit);
    ENV_I64("METALBEAR_REPO_BYTES", repo_byte_quota);
    ENV_I64("METALBEAR_BLOB_BYTES", blob_byte_quota);
    ENV_I64("METALBEAR_BLOB_TEMP_SECONDS", blob_temp_seconds);
    ENV_I64("METALBEAR_DRAIN_TIMEOUT_SECONDS", drain_timeout_seconds);
    ENV_I64("METALBEAR_MAX_IMPORT_SIZE", max_import_size);
    ENV_I64("METALBEAR_DELETION_HOLD_SECONDS", deletion_hold_seconds);
    ENV_I64("METALBEAR_DID_CACHE_TTL", did_cache_ttl_seconds);
    ENV_I64("METALBEAR_DID_CACHE_ENTRIES", did_cache_entries);
    ENV_I64("METALBEAR_CRAWL_NOTIFY_SECONDS", crawl_notify_seconds);
    ENV_I64("METALBEAR_FIREHOSE_PING_SECONDS", firehose_ping_seconds);
    ENV_I64("METALBEAR_RETENTION_MAX_AGE", retention_max_age_seconds);
    ENV_I64("METALBEAR_RETENTION_MIN_EVENTS", retention_min_events);
    ENV_I64("METALBEAR_BACKUP_INTERVAL_SECONDS", backup_interval_seconds);
    ENV_I64("METALBEAR_BACKUP_RETAIN", backup_retain);
    ENV_I64("METALBEAR_REPO_GC_INTERVAL_SECONDS", repo_gc_interval_seconds);
    ENV_STR("METALBEAR_BACKUP_DIR", backup_dir);
    ENV_STR("METALBEAR_TOTP_KEY_FILE", totp_key_file);
    ENV_I64("METALBEAR_TRUSTED_DEVICE_SECONDS", trusted_device_seconds);
    ENV_I64("METALBEAR_DNS_TTL", dns_record_ttl);
    ENV_I64("METALBEAR_UPDATE_CHECK_INTERVAL", update_check_interval);
    ENV_STR("METALBEAR_UPDATE_METALBEAR_REPO", update_metalbear_repo);
    ENV_STR("METALBEAR_UPDATE_WOLFRAM_REPO", update_wolfram_repo);
#undef ENV_STR
#undef ENV_I64

    /* Only an explicitly set METALBEAR_PORT overrides the file; the parsed
     * default would otherwise silently win over a configured port. */
    if (port_text && port_text[0] && port > 0) config.port = (uint16_t)port;
    {
        const char *v = getenv("METALBEAR_UPDATE_CHECK_ENABLED");
        if (v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0))
            config.update_check_enabled = true;
    }
    {
        const char *v = getenv("METALBEAR_DEVELOPMENT");
        if (v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0))
            config.development = true;
    }
    {
        const char *v = getenv("METALBEAR_ALLOW_CUSTOM_DOMAINS");
        if (v && v[0]) {
            if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0)
                config.allow_custom_domains = true;
            else if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0)
                config.allow_custom_domains = false;
        }
    }
    {
        const char *v = getenv("METALBEAR_PUBLIC_STATUS");
        if (v && v[0]) {
            if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0)
                config.public_status = true;
            else if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0)
                config.public_status = false;
        }
    }
    {
        const char *v = getenv("METALBEAR_SINGLE_USER");
        if (v && v[0]) {
            if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0)
                config.single_user = true;
            else if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0)
                config.single_user = false;
        }
    }
    {
        char err[256] = "";
        if (!metalbear_custom_domain_config_valid(config.allowed_custom_domains,
                                                  err, sizeof(err))) {
            fprintf(stderr, "MetalBear [ERROR] %s\n", err);
            return 2;
        }
    }
    /* Branding values reach a browser verbatim, so a config file may only use
     * the small colour and URL grammars the frontend can render safely. */
    {
        const char *const colors[] = {
            config.branding_primary_color, config.branding_primary_hover_color,
            config.branding_error_color,   config.branding_warning_color,
            config.branding_info_color,    config.branding_success_color};
        for (size_t i = 0; i < sizeof(colors) / sizeof(colors[0]); i++) {
            if (!metalbear_branding_color_valid(colors[i])) {
                fprintf(stderr,
                        "MetalBear [ERROR] branding colours must be #RGB or "
                        "#RRGGBB\n");
                return 2;
            }
        }
        const char *const urls[] = {
            config.branding_logo_url, config.branding_background_light_url,
            config.branding_background_dark_url, config.branding_home_url};
        for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
            if (!metalbear_branding_url_valid(urls[i])) {
                fprintf(stderr,
                        "MetalBear [ERROR] branding URLs must be a / path or "
                        "an http(s) URL\n");
                return 2;
            }
        }
    }
    {
        const char *v = getenv("METALBEAR_THREADS");
        if (v && v[0]) {
            char *e = NULL;
            long n = strtol(v, &e, 10);
            if (e && !*e && n > 0) config.thread_count = (unsigned int)n;
        }
    }
    if (!config.service_did) {
        LOG_ERROR("METALBEAR_SERVICE_DID or server.service_did is required");
        return 2;
    }
    if (!config.user_domain) {
        LOG_ERROR("METALBEAR_USER_DOMAIN or server.user_domain is required");
        return 2;
    }
    if (config.repo_byte_quota < 0 || config.blob_byte_quota < 0) {
        LOG_ERROR("limits.repo_bytes and limits.blob_bytes "
                  "(METALBEAR_REPO_BYTES / METALBEAR_BLOB_BYTES) must not be "
                  "negative");
        return 2;
    }
    if (config.blob_temp_seconds < 0) {
        LOG_ERROR("limits.blob_temp_seconds "
                  "(METALBEAR_BLOB_TEMP_SECONDS) must not be negative");
        return 2;
    }
    if (config.deletion_hold_seconds < 0) {
        LOG_ERROR("accounts.deletion_hold_seconds "
                  "(METALBEAR_DELETION_HOLD_SECONDS) must not be negative");
        return 2;
    }
    if (config.repo_gc_interval_seconds < 0) {
        LOG_ERROR("repo.gc_interval_seconds "
                  "(METALBEAR_REPO_GC_INTERVAL_SECONDS) must not be negative");
        return 2;
    }
    /* Refuse to start on a malformed service identity rather than bake it into
     * repos that cannot be corrected afterwards. */
    if (!did_env_is_usable("METALBEAR_SERVICE_DID", config.service_did))
        return 1;

    const char *invite_required_text = getenv("METALBEAR_INVITE_REQUIRED");
    if (invite_required_text && (strcmp(invite_required_text, "0") == 0 ||
                                 strcmp(invite_required_text, "false") == 0))
        config.invite_required = false;
    /* Per-domain admission overrides (issue #163). */
    {
        const char *v = getenv("METALBEAR_ADMISSION_DEFAULT");
        if (v && v[0]) config.admission_default = v;
        v = getenv("METALBEAR_ADMISSION_OPEN_DOMAINS");
        if (v) config.admission_open_domains = v;
        v = getenv("METALBEAR_ADMISSION_INVITE_DOMAINS");
        if (v) config.admission_invite_domains = v;
        v = getenv("METALBEAR_ADMISSION_CLOSED_DOMAINS");
        if (v) config.admission_closed_domains = v;
        char err[256] = {0};
        if (!metalbear_admission_config_valid(
                config.admission_default, config.admission_open_domains,
                config.admission_invite_domains,
                config.admission_closed_domains, err, sizeof(err))) {
            fprintf(stderr, "MetalBear [ERROR] %s\n", err);
            return 2;
        }
    }
    const char *accepting_imports_text = getenv("METALBEAR_ACCEPTING_IMPORTS");
    if (accepting_imports_text &&
        (strcmp(accepting_imports_text, "0") == 0 ||
         strcmp(accepting_imports_text, "false") == 0))
        config.accepting_imports = false;
    const char *rate_text = getenv("METALBEAR_RATE_LIMIT");
    if (rate_text && rate_text[0]) {
        char *end = NULL;
        long long v = strtoll(rate_text, &end, 10);
        if (end && !*end && v > 0) config.rate_limit = (int64_t)v;
    }
    const char *rate_window_text = getenv("METALBEAR_RATE_LIMIT_WINDOW");
    if (rate_window_text && rate_window_text[0]) {
        char *end = NULL;
        long long v = strtoll(rate_window_text, &end, 10);
        if (end && !*end && v > 0) config.rate_limit_window = (int64_t)v;
    }
    const char *blob_limit_text = getenv("METALBEAR_BLOB_UPLOAD_LIMIT");
    if (blob_limit_text && blob_limit_text[0]) {
        char *end = NULL;
        unsigned long long lim = strtoull(blob_limit_text, &end, 10);
        if (end && !*end) config.blob_upload_limit = (int64_t)lim;
    }
    const char *smtp_port_text = getenv("METALBEAR_SMTP_PORT");
    if (smtp_port_text && smtp_port_text[0]) {
        char *end = NULL;
        unsigned long p = strtoul(smtp_port_text, &end, 10);
        if (end && !*end && p <= 65535) config.smtp_port = (uint16_t)p;
    }
    if (!config.service_did || !config.user_domain) return 2;

    /*
     * Single-user is a footprint profile as well as an access restriction.
     * These are defaults, not overrides: an operator who explicitly chose a
     * worker count, resident-account budget, DID cache or firehose floor keeps
     * that value. A host with one account does not need four request workers,
     * 256 resident contexts, a 64-entry DID cache or a 1000-event replay floor.
     * The values here target #34's small-host envelope; they are not hardware
     * measurements, and no Pi result is implied.
     */
    if (config.single_user) {
        if (!config.thread_count) config.thread_count = 1;
        if (config.max_resident_accounts <= 0) config.max_resident_accounts = 1;
        if (config.did_cache_entries <= 0) config.did_cache_entries = 16;
        if (config.retention_min_events <= 0) config.retention_min_events = 100;
        LOG_INFO("single-user mode: 1 worker, 1 resident account, 16 DID cache "
                 "entries and a 100-event firehose floor unless configured");
    }

    metalbear_server *server = metalbear_server_start(&config);
    if (!server) {
        LOG_ERROR("failed to start MetalBear");
        return 1;
    }

    signal(SIGINT, stop_handler);
    signal(SIGTERM, stop_handler);
    LOG_INFO("listening on %s:%u", config.listen_address,
             (unsigned)metalbear_server_port(server));
    while (!stopping) pause();
    /* Drain writes before the listener and stores are torn down (issue #164).
     * A write that entered before the latch commits; a late writer gets 503. */
    metalbear_server_drain(server);
    metalbear_server_free(server);
    return 0;
}
