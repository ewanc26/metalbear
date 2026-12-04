/*
 * html.c -- see include/metalbear/webui/html.h.
 */
#include "metalbear/webui/html.h"

#include <stdlib.h>
#include <string.h>

void mb_html_init(mb_html *h) {
    h->data = NULL;
    h->len = 0;
    h->cap = 0;
    h->failed = 0;
}

void mb_html_free(mb_html *h) {
    if (!h) return;
    free(h->data);
    h->data = NULL;
    h->len = 0;
    h->cap = 0;
}

static void grow(mb_html *h, size_t extra) {
    if (h->failed) return;
    if (extra > (size_t)-1 - h->len - 1) {
        h->failed = 1;
        return;
    }
    size_t need = h->len + extra + 1;
    if (need <= h->cap) return;
    size_t cap = h->cap ? h->cap : 256;
    while (cap < need) {
        if (cap > ((size_t)-1) / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    char *grown = realloc(h->data, cap);
    if (!grown) {
        h->failed = 1;
        return;
    }
    h->data = grown;
    h->cap = cap;
    h->data[h->len] = '\0';
}

static void append(mb_html *h, const char *s, size_t n) {
    grow(h, n);
    if (h->failed) return;
    memcpy(h->data + h->len, s, n);
    h->len += n;
    h->data[h->len] = '\0';
}

void mb_html_raw(mb_html *h, const char *markup) {
    if (!markup) return;
    append(h, markup, strlen(markup));
}

static void escaped(mb_html *h, const char *text) {
    if (!text) return;
    const char *run = text;
    for (const char *p = text; *p; p++) {
        const char *entity = NULL;
        switch (*p) {
            case '&':
                entity = "&amp;";
                break;
            case '<':
                entity = "&lt;";
                break;
            case '>':
                entity = "&gt;";
                break;
            case '"':
                entity = "&quot;";
                break;
            case '\'':
                entity = "&#39;";
                break;
            default:
                break;
        }
        if (!entity) continue;
        append(h, run, (size_t)(p - run));
        append(h, entity, strlen(entity));
        run = p + 1;
    }
    append(h, run, strlen(run));
}

void mb_html_text(mb_html *h, const char *text) {
    escaped(h, text);
}

void mb_html_attr(mb_html *h, const char *value) {
    escaped(h, value);
}

int mb_html_ok(const mb_html *h) {
    return !h->failed;
}
