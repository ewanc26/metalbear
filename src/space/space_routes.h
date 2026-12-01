#ifndef METALBEAR_SPACE_ROUTES_H
#define METALBEAR_SPACE_ROUTES_H

#include "../server_internal.h"

/* Register the personal-space routes. Every one acts on the authenticated
 * account's own data only; metalbear_authenticate admits nothing but a
 * full-access session token to them. */
wf_status metalbear_space_routes_register(metalbear_server *server);

#endif /* METALBEAR_SPACE_ROUTES_H */
