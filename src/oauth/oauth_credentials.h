#ifndef METALBEAR_OAUTH_CREDENTIALS_H
#define METALBEAR_OAUTH_CREDENTIALS_H

/* metalbear_oauth_subject_resolver / metalbear_oauth_credential_verifier
 * implementations (see metalbear/oauth/oauth_routes.h) handed to
 * metalbear_oauth_routes_register by server.c's metalbear_server_start. Not
 * part of the public API. */

#include <stddef.h>

#include "metalbear/oauth/oauth_routes.h"

#ifdef __cplusplus
extern "C" {
#endif

int resolve_oauth_subject(void *ctx, const char *hint, char *out,
                          size_t out_len);
int verify_oauth_credential(void *ctx, const char *identifier,
                            const char *password, const char *client_ip,
                            char *out, size_t out_len);
metalbear_oauth_factor_result
verify_oauth_second_factor(void *ctx, const char *identifier,
                           const char *client_ip, const char *factor_token,
                           const char *trusted_device_token);

#ifdef __cplusplus
}
#endif

#endif /* METALBEAR_OAUTH_CREDENTIALS_H */
