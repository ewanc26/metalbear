/* test_space_scope.c — which requests a `space:` permission allows. */
#include "metalbear/oauth/space_scope.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define ME "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
#define OTHER "did:plc:z72i7hdynmk6r22z27h6tvur"
#define TYPE "com.example.notes"
#define COLL "com.example.note"

static const char *LEXICON =
    "{\"lexicon\":1,\"id\":\"" TYPE "\",\"defs\":{\"main\":{\"type\":"
    "\"space\",\"key\":\"any\",\"collections\":[\"" COLL "\"]}}}";

int main(void) {
    static const struct {
        const char *scope;
        const char *type, *authority, *skey;
        mb_space_op op;
        const char *collection;
        bool allowed;
    } cases[] = {
#define REQ(s, op, c, ok) {s, TYPE, ME, "self", op, c, ok}
        /* Broad grants for public data never reach a space. */
        REQ("atproto", MB_SPACE_READ_SELF, NULL, false),
        REQ("atproto transition:generic", MB_SPACE_CREATE, COLL, false),
        REQ("repo:*", MB_SPACE_CREATE, COLL, false),
        /* A bare grant: reads, and writes to declared collections only. */
        REQ("space:" TYPE, MB_SPACE_READ_SELF, NULL, true),
        REQ("space:" TYPE, MB_SPACE_CREATE, COLL, true),
        REQ("space:" TYPE, MB_SPACE_DELETE, COLL, true),
        REQ("space:" TYPE, MB_SPACE_CREATE, "com.example.other", false),
        REQ("space:" TYPE, MB_SPACE_MANAGE_CREATE, NULL, false),
        REQ("space:" TYPE, MB_SPACE_MANAGE_DELETE, NULL, false),
        REQ("space:com.example.unknown", MB_SPACE_READ_SELF, NULL, false),
        REQ("space:*", MB_SPACE_CREATE, COLL, false),
        REQ("space:*", MB_SPACE_READ_SELF, NULL, true),
        REQ("space:*?collection=*", MB_SPACE_UPDATE, COLL, true),
        /* Explicit collections replace the declared ones. */
        REQ("space:" TYPE "?collection=com.example.other", MB_SPACE_CREATE,
            COLL, false),
        REQ("space:" TYPE "?collection=com.example.a&collection=" COLL,
            MB_SPACE_CREATE, COLL, true),
        /* Actions. */
        REQ("space:" TYPE "?action=read_self", MB_SPACE_READ_SELF, NULL, true),
        REQ("space:" TYPE "?action=read_self", MB_SPACE_CREATE, COLL, false),
        REQ("space:" TYPE "?action=create", MB_SPACE_READ_SELF, NULL, false),
        REQ("space:" TYPE "?action=create", MB_SPACE_CREATE, COLL, true),
        REQ("space:" TYPE "?action=create", MB_SPACE_UPDATE, COLL, false),
        /* Management. */
        REQ("space:" TYPE "?manage=create", MB_SPACE_MANAGE_CREATE, NULL, true),
        REQ("space:" TYPE "?manage=create", MB_SPACE_MANAGE_DELETE, NULL,
            false),
        REQ("space:" TYPE "?manage=update&manage=delete",
            MB_SPACE_MANAGE_DELETE, NULL, true),
        /* Authority and key. */
        {"space:" TYPE, TYPE, OTHER, "self", MB_SPACE_READ_SELF, NULL, false},
        {"space:" TYPE "?authority=*", TYPE, OTHER, "self", MB_SPACE_READ_SELF,
         NULL, true},
        {"space:" TYPE "?authority=" OTHER, TYPE, OTHER, "self",
         MB_SPACE_READ_SELF, NULL, true},
        REQ("space:" TYPE "?authority=" OTHER, MB_SPACE_READ_SELF, NULL, false),
        REQ("space:" TYPE "?skey=other", MB_SPACE_READ_SELF, NULL, false),
        REQ("space:" TYPE "?skey=self", MB_SPACE_READ_SELF, NULL, true),
        /* A wildcard request needs a wildcard grant. */
        {"space:" TYPE, "*", "*", "*", MB_SPACE_READ_SELF, NULL, false},
        {"space:*?authority=*&action=read_self", "*", "*", "*",
         MB_SPACE_READ_SELF, NULL, true},
        /* Spellings, and tokens that must grant nothing. */
        REQ("space?spaceType=" TYPE, MB_SPACE_READ_SELF, NULL, true),
        REQ("space:com%2Eexample%2Enotes", MB_SPACE_READ_SELF, NULL, true),
        REQ("space:" TYPE "?spaceType=" TYPE, MB_SPACE_READ_SELF, NULL, false),
        REQ("space:" TYPE "?bogus=1", MB_SPACE_READ_SELF, NULL, false),
        REQ("space:" TYPE "?action=write", MB_SPACE_READ_SELF, NULL, false),
        REQ("space:" TYPE "?authority=self&authority=*", MB_SPACE_READ_SELF,
            NULL, false),
        REQ("space:" TYPE "?skey=%00", MB_SPACE_READ_SELF, NULL, false),
        REQ("space:com.example.*", MB_SPACE_READ_SELF, NULL, false),
        REQ("space:", MB_SPACE_READ_SELF, NULL, false),
        REQ("spaces:" TYPE, MB_SPACE_READ_SELF, NULL, false),
    };

    wf_lexicon_registry *lexicons = wf_lexicon_registry_new();
    if (!lexicons ||
        wf_lexicon_registry_load(lexicons, LEXICON, strlen(LEXICON)) != WF_OK) {
        fprintf(stderr, "cannot load the space lexicon\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        mb_space_request request = {cases[i].type, cases[i].authority,
                                    cases[i].skey, cases[i].op,
                                    cases[i].collection};
        if (mb_scope_allows_space(cases[i].scope, ME, lexicons, &request) !=
            cases[i].allowed) {
            fprintf(stderr, "FAIL case %zu: %s\n", i, cases[i].scope);
            failures++;
        }
    }
    if (mb_scope_has_space("atproto repo:*") || mb_scope_has_space(NULL) ||
        !mb_scope_has_space("atproto space:" TYPE)) {
        fprintf(stderr, "FAIL has_space\n");
        failures++;
    }
    wf_lexicon_registry_free(lexicons);
    return failures ? 1 : 0;
}
