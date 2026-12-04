/*
 * The escaping HTML builder. Every interpolated value must come out with its
 * markup characters neutralised, and raw markup must pass through unchanged.
 */
#include <stdio.h>
#include <string.h>

#include "metalbear/webui/html.h"

static int failures = 0;

static void expect(const char *what, const mb_html *h, const char *want) {
    if (!mb_html_ok(h) || strcmp(h->data ? h->data : "", want) != 0) {
        fprintf(stderr, "FAIL %s\n  got:  %s\n  want: %s\n", what,
                h->data ? h->data : "(null)", want);
        failures++;
    }
}

int main(void) {
    mb_html h;

    mb_html_init(&h);
    mb_html_text(&h, "<script>alert('x')</script>");
    expect("text escapes tags and quotes", &h,
           "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;");
    mb_html_free(&h);

    mb_html_init(&h);
    mb_html_text(&h, "a & b \"c\"");
    expect("text escapes ampersand and double quote", &h,
           "a &amp; b &quot;c&quot;");
    mb_html_free(&h);

    mb_html_init(&h);
    mb_html_attr(&h, "\" onmouseover=\"x");
    expect("attr cannot close the quoted value", &h,
           "&quot; onmouseover=&quot;x");
    mb_html_free(&h);

    mb_html_init(&h);
    mb_html_raw(&h, "<p class=\"x\">");
    mb_html_text(&h, "<b>");
    mb_html_raw(&h, "</p>");
    expect("raw markup passes, text inside is escaped", &h,
           "<p class=\"x\">&lt;b&gt;</p>");
    mb_html_free(&h);

    mb_html_init(&h);
    mb_html_text(&h, NULL);
    mb_html_raw(&h, NULL);
    expect("NULL appends nothing", &h, "");
    mb_html_free(&h);

    mb_html_init(&h);
    for (int i = 0; i < 5000; i++) mb_html_text(&h, "<");
    if (!mb_html_ok(&h) || h.len != 5000 * 4) {
        fprintf(stderr, "FAIL growth: len=%zu\n", h.len);
        failures++;
    }
    mb_html_free(&h);

    mb_html_free(&h); /* double free is a no-op */

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    puts("webui html: ok");
    return 0;
}
