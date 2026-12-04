#include "oauth_credentials.h"
#include "../server_internal.h"
#include "../twofactor/totp_routes.h"

#include <string.h>
#include <stdio.h>

/*
 * Resolve an OAuth `login_hint` (handle or DID) to the account's DID.
 *
 * Handed to the OAuth routes so an authorization names a real account hosted
 * here. Returning 0 for an unknown hint is what keeps the endpoint from
 * issuing a token for an identity this server does not host.
 */
int resolve_oauth_subject(void *ctx, const char *hint, char *out,
                          size_t out_len) {
    metalbear_server *server = ctx;
    if (!server || !hint || !hint[0] || !out || out_len == 0) return 0;
    metalbear_account_context *acct = context_for_identifier(server, hint);
    if (!acct || !acct->did || !acct->did[0]) return 0;
    if (strlen(acct->did) >= out_len) return 0;
    snprintf(out, out_len, "%s", acct->did);
    return 1;
}

/*
 * Verify credentials for a device session — /oauth/authorize's proof that
 * the browser controls the account login_hint names, not merely that it
 * knows the handle.
 *
 * Account password only. metalbear_account_verify_credential also accepts
 * app passwords, which valid_login (createSession's own check) is right to
 * allow: an app password is meant to open a session scoped to one
 * third-party client. A device session is not that — it authorizes THIS
 * endpoint to grant arbitrary OTHER OAuth clients access, and opens the web
 * UI's account management including creating further app passwords. An app
 * password that could open one would be a scoped credential escalating
 * itself to full account control, so METALBEAR_CREDENTIAL_ACCOUNT is
 * checked explicitly rather than accepting whatever
 * metalbear_account_verify_credential accepted.
 */
int verify_oauth_credential(void *ctx, const char *identifier,
                            const char *password, const char *client_ip,
                            char *out, size_t out_len) {
    metalbear_server *server = ctx;
    if (!server || !identifier || !identifier[0] || !password || !out ||
        out_len == 0)
        return 0;
    /* Every password attempt is charged to the same identifier+address budget
     * createSession uses, before any password is hashed, so a guesser cannot
     * run scrypt at unlimited rate against /oauth/signin. Charged once, on
     * both tiers, as createSession does. */
    char key[320];
    snprintf(key, sizeof(key), "%s-%s", identifier,
             client_ip ? client_ip : "unknown");
    unsigned int retry_after = 0;
    if (wf_rate_limiter_consume(server->rl_create_session_5min, key, 1,
                                &retry_after) != WF_OK ||
        wf_rate_limiter_consume(server->rl_create_session_day, key, 1,
                                &retry_after) != WF_OK)
        return -1;
    metalbear_account_context *acct =
        context_for_identifier(server, identifier);
    if (!acct || !acct->did || !acct->did[0]) return 0;
    metalbear_credential_kind credential =
        metalbear_account_verify_credential(acct->account, password, NULL);
    if (credential != METALBEAR_CREDENTIAL_ACCOUNT) return 0;
    if (strlen(acct->did) >= out_len) return 0;
    snprintf(out, out_len, "%s", acct->did);
    return 1;
}

/*
 * The second factor for /oauth/signin, checked after the password has
 * verified. It mirrors the check createSession makes: an account without the
 * factor passes, a valid trusted-device token passes, and otherwise a TOTP or
 * backup code is required. A presented code counts against a limit keyed by
 * the account's DID and the client address, so a guessing run is capped.
 */
metalbear_oauth_factor_result
verify_oauth_second_factor(void *ctx, const char *identifier,
                           const char *client_ip, const char *factor_token,
                           const char *trusted_device_token) {
    metalbear_server *server = ctx;
    if (!server || !identifier || !identifier[0])
        return METALBEAR_OAUTH_FACTOR_REJECTED;
    metalbear_account_context *acct =
        context_for_identifier(server, identifier);
    if (!acct) return METALBEAR_OAUTH_FACTOR_REJECTED;
    if (!metalbear_totp_login_required(server, acct))
        return METALBEAR_OAUTH_FACTOR_OK;
    if (trusted_device_token && trusted_device_token[0] &&
        metalbear_totp_trusted_device_valid(server, acct, trusted_device_token))
        return METALBEAR_OAUTH_FACTOR_OK;

    /* Asking for a code guesses nothing, so only a presented code is counted.
     */
    if (!factor_token || !factor_token[0])
        return METALBEAR_OAUTH_FACTOR_REQUIRED;

    /* Keyed by the resolved DID, not the identifier as typed: a handle and a
     * DID for one account then share one budget. */
    char key[320];
    snprintf(key, sizeof(key), "%s-%s", acct->did,
             client_ip ? client_ip : "unknown");
    unsigned int retry_after = 0;
    if (wf_rate_limiter_consume(server->rl_create_session_5min, key, 1,
                                &retry_after) != WF_OK ||
        wf_rate_limiter_consume(server->rl_create_session_day, key, 1,
                                &retry_after) != WF_OK)
        return METALBEAR_OAUTH_FACTOR_LIMITED;

    bool accepted = false;
    if (metalbear_totp_check_login_token(server, acct, factor_token,
                                         &accepted) != WF_OK ||
        !accepted)
        return METALBEAR_OAUTH_FACTOR_REJECTED;
    return METALBEAR_OAUTH_FACTOR_OK;
}
