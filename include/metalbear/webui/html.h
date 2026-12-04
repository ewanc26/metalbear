/*
 * html.h -- an HTML string builder that escapes by default.
 *
 * The browser UI's pages are built in C. Every value that comes from a request,
 * a record or the database goes through mb_html_text() or mb_html_attr(), so
 * attacker-chosen handles and record contents cannot end up as markup. Markup
 * the page itself writes goes through mb_html_raw(), which is the only way to
 * emit unescaped text.
 */
#ifndef METALBEAR_WEBUI_HTML_H
#define METALBEAR_WEBUI_HTML_H

#include <stddef.h>

typedef struct {
    char *data; /* NUL-terminated; owned by the buffer */
    size_t len;
    size_t cap;
    int failed; /* set once an allocation fails; the rest of the calls are
                   no-ops */
} mb_html;

/* Starts an empty buffer. Nothing is allocated until the first append. */
void mb_html_init(mb_html *h);

/* Frees the buffer. Safe on a zeroed or already-freed buffer. */
void mb_html_free(mb_html *h);

/* Appends markup the caller wrote itself. Never pass user data here. */
void mb_html_raw(mb_html *h, const char *markup);

/* Appends text, escaping & < > " and '. NULL appends nothing. */
void mb_html_text(mb_html *h, const char *text);

/* Appends text for a quoted attribute value. Same escaping as mb_html_text. */
void mb_html_attr(mb_html *h, const char *value);

/* True if any append ran out of memory. The output is then incomplete and
 * must not be sent. */
int mb_html_ok(const mb_html *h);

#endif
