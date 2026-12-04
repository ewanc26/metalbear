#ifndef METALBEAR_OAUTH_SIGNING_H
#define METALBEAR_OAUTH_SIGNING_H

/*
 * The algorithm MetalBear's own OAuth key signs with: the `alg` in access-token
 * headers, the `alg` and `crv` in the JWK published in the JWKS, and the raw
 * signature size. These names are shared here so a change touches one header.
 * Key generation still names the curve directly (NID_X9_62_prime256v1 in
 * src/oauth/oauth.c), so changing the curve also needs that line.
 * This is ES256 over P-256, the default, and nothing reads a setting to change
 * it.
 */

#define METALBEAR_OAUTH_JWT_ALG "ES256"
#define METALBEAR_OAUTH_JWK_CRV "P-256"
/* Raw r||s signature length for the curve above: 2 x 32 bytes. */
#define METALBEAR_OAUTH_SIG_BYTES 64

#endif
