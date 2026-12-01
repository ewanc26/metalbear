/*
 * space_scope.h — OAuth `space:` permissions.
 *
 *   space:<type>[?authority=self|*|<did>][&skey=*|<key>]
 *               [&collection=*|<nsid>...][&action=<action>...]
 *               [&manage=create|update|delete...]
 *
 * Matching follows bluesky-social/atproto's space-permission.ts. Only a
 * `space:` token grants anything here: `atproto` and `transition:*` never
 * reach a space.
 */
#ifndef METALBEAR_SPACE_SCOPE_H
#define METALBEAR_SPACE_SCOPE_H

#include "wolfram/validate.h"

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum mb_space_op {
    MB_SPACE_READ_SELF,
    MB_SPACE_CREATE,
    MB_SPACE_UPDATE,
    MB_SPACE_DELETE,
    MB_SPACE_MANAGE_CREATE,
    MB_SPACE_MANAGE_DELETE,
} mb_space_op;

/* What a request wants. `type`, `authority` and `skey` may be "*", which only
 * a grant of "*" matches. `collection` is needed for record writes. */
typedef struct mb_space_request {
    const char *type;
    const char *authority;
    const char *skey;
    mb_space_op op;
    const char *collection;
} mb_space_request;

/* True when `scope` holds at least one well-formed `space:` permission. */
bool mb_scope_has_space(const char *scope);

/*
 * True when some `space:` token in `scope`, granted by `subject`, allows
 * `request`. A write by a token naming no collection is allowed only for the
 * collections the space type's lexicon declares, looked up in `lexicons`
 * (NULL, or an unknown type, means none).
 */
bool mb_scope_allows_space(const char *scope, const char *subject,
                           const wf_lexicon_registry *lexicons,
                           const mb_space_request *request);

#ifdef __cplusplus
}
#endif

#endif /* METALBEAR_SPACE_SCOPE_H */
