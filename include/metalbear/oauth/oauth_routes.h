#ifndef METALBEAR_OAUTH_ROUTES_H
#define METALBEAR_OAUTH_ROUTES_H

#include "metalbear/oauth/oauth.h"
#include "wolfram/xrpc_server.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Register all OAuth HTTP routes on the XRPC server.
 * Routes bypass the XRPC auth callback and handle their own authentication.
 * Paths registered:
 *   GET  /.well-known/oauth-authorization-server
 *   GET  /.well-known/oauth-protected-resource
 *   GET  /oauth/jwks
 *   POST /oauth/par
 *   POST /oauth/token
 *   POST /oauth/revoke
 *   GET  /oauth/authorize
 *   POST /oauth/signin
 *   POST /oauth/signout
 *   POST /oauth/passkey/register/options
 *   POST /oauth/passkey/register/verify
 *   POST /oauth/passkey/authenticate/options
 *   POST /oauth/passkey/authenticate/verify
 *   GET  /oauth/passkey/list
 *   POST /oauth/passkey/remove */
/*
 * Resolve an account hint (a handle or DID supplied as `login_hint`) to the
 * account's DID. Writes it into `out` and returns 1, or returns 0 when no such
 * account is hosted here.
 */
typedef int (*metalbear_oauth_subject_resolver)(void *ctx, const char *hint,
                                                char *out, size_t out_len);

/*
 * Verify an account password (never an app password — see the note on
 * /oauth/signin in oauth_routes.c for why) and resolve the account's DID.
 * `client_ip` is the caller's address, for the password budget.
 * Writes the DID into `out` and returns 1 on success. Returns 0 on any
 * failure: unknown identifier, wrong password, or a credential that verified
 * but was an app password rather than the account's own. Returns -1 when the
 * identifier+address password budget is spent, and the password is not
 * checked at all.
 */
typedef int (*metalbear_oauth_credential_verifier)(void *ctx,
                                                   const char *identifier,
                                                   const char *password,
                                                   const char *client_ip,
                                                   char *out, size_t out_len);

/* What the second-factor check decided for a /oauth/signin attempt. */
typedef enum metalbear_oauth_factor_result {
    METALBEAR_OAUTH_FACTOR_OK = 0,   /* no factor needed, or it checked out */
    METALBEAR_OAUTH_FACTOR_REQUIRED, /* the account has a factor; none given */
    METALBEAR_OAUTH_FACTOR_REJECTED, /* the factor given was wrong or spent */
    METALBEAR_OAUTH_FACTOR_LIMITED   /* too many attempts; try later */
} metalbear_oauth_factor_result;

/*
 * Checks the second factor for an account whose password has already
 * verified. `factor_token` is a TOTP code or backup code, and
 * `trusted_device_token` skips the factor when still valid; either may be
 * NULL. Without this check a password alone would issue a device session for
 * an account with two-factor login on.
 */
typedef metalbear_oauth_factor_result (*metalbear_oauth_second_factor_check)(
    void *ctx, const char *identifier, const char *client_ip,
    const char *factor_token, const char *trusted_device_token);

/* Replaces the HTTP fetch of client metadata documents, so tests can name
 * clients that do not exist. Returns malloc'd JSON, or NULL. NULL restores
 * the fetch. */
typedef char *(*metalbear_oauth_client_metadata_source)(const char *client_id);
void metalbear_oauth_set_client_metadata_source(
    metalbear_oauth_client_metadata_source source);

/*
 * `resolve_subject` names which account an authorization is for. It is
 * required: with no privileged account there is no default identity to issue
 * a token for, and guessing one would hand a client somebody else's session.
 *
 * `verify_credential` is what makes `/oauth/authorize` safe to expose:
 * without it, the endpoint would have no way to confirm that the browser
 * asking for a code actually controls the account named by `login_hint`,
 * and login_hint is not a secret — it is the same handle anyone can look up.
 * `verify_second_factor` is required for the same reason: a password that
 * verifies must still pass the account's second factor before /oauth/signin
 * issues a device session. All three callbacks receive `resolver_ctx`.
 */
wf_status metalbear_oauth_routes_register(
    wf_xrpc_server *server, metalbear_oauth_store *store,
    const char *public_url, const char *service_did,
    metalbear_oauth_subject_resolver resolve_subject,
    metalbear_oauth_credential_verifier verify_credential,
    metalbear_oauth_second_factor_check verify_second_factor,
    void *resolver_ctx);

#ifdef __cplusplus
}
#endif

#endif
