# Web interface in C

Status: design, for the port of the browser UI from SvelteKit to C. Nothing is
built yet. The Svelte UI keeps serving until each page has a C version that
matches it.

## Why

- One language and one build for the server and its pages.
- No Node toolchain or npm dependency churn in the image.
- Pages that work without JavaScript, apart from the few that need it.
- Smaller download; the server already holds the work in memory.

## Scope

Pages are ported in this order, each in its own PR:

1. Sign-in and the account overview (cookie session, see below).
2. Two-factor login and its account page, which carry the safety-critical flows.
3. Handle & identity, Your data, Spaces.
4. Admin, repo browser, OAuth consent (the consent page already exists in C).

The status page and the repo browser may stay on the Svelte build longest.

## Shape

- A module behind `METALBEAR_MODULE_WEBUI` (default ON, off in the `minimal`
  profile), so the minimal build keeps working.
- Pages are HTML templates in `src/webui/templates/*.html`. A small generator
  in `tools/` turns each into a C function that escapes every interpolated
  value. Escaping is the default; raw output needs a named helper.
- Styles stay the compiled `layout.css` output, copied in as a static file.
  The class names are the same as the Svelte UI, so pages look the same.
- Forms post to C handlers. Every state-changing form carries a CSRF token
  bound to the session cookie.
- Client-only pieces stay in JavaScript: passkeys (WebAuthn), copy buttons and
  the media download packer.

## Sessions

Today a browser holds a bearer token in local storage. A server-rendered page
cannot read that, so the C pages need a cookie session:

- `HttpOnly; Secure; SameSite=Lax` cookie, separate from the OAuth device cookie.
- The sign-out, passkey register and passkey remove routes, and the trusted-device step of sign-in, refuse a request the browser marks `Sec-Fetch-Site: cross-site`, or whose `Origin` is not the public URL, with `403 CrossSiteRequestRefused`. A request with neither header is allowed, as a native client's is.
- Sign-in re-checks the password and any second factor, as `createSession`
  does, and issues the same tokens internally.
- Sensitive actions (turn two-factor off, change password, delete, import)
  ask for the password again.

## Risks to close before shipping

- Escaping and CSRF each need tests in `test/`, including a page that renders
  attacker-chosen handles and record values.
- Cookie session expiry and logout must match `deleteSession`.
- `/oauth/signin` must check the second factor before the C pages are the
  main way to sign in.

## Not in this design

- A general template language, or a framework.
- Any change to the XRPC API. The pages call the same handlers the Svelte UI does.

## Decisions

Recorded so the port does not reopen them page by page.

- **Session cookie:** `mb_web`, `HttpOnly; Secure; SameSite=Strict; Path=/`.
  `Strict` rather than the OAuth cookie's `Lax`, because nothing in the account
  pages is reached by a cross-site link.
- **Lifetime:** 12 hours sliding from the last request, and a hard cap of 7
  days. Sign-out deletes the server-side row, so a copied cookie stops working
  at once.
- **Storage:** a row in the account's auth database, keyed by a hash of the
  cookie value. The raw value is never stored, as the trusted-device tokens
  already are.
- **CSRF:** a synchronizer token per session, in a hidden field, checked on
  every state-changing POST. Not a double-submit cookie, because the token
  already lives server-side.
- **Re-authentication:** turning two-factor off, changing the password, deleting
  the account and importing a repository ask for the password again, and count
  as fresh for five minutes.
- **Two-factor on the web sign-in:** the C sign-in page calls the same
  `createSession` path as the Svelte form, so it asks for the factor the same
  way.
- **Phase one scope:** sign-in, sign-out and the account overview only. The
  Svelte build keeps the other pages until their C versions exist.
- **Open security item:** `/oauth/signin` must check the second factor before
  phase one ships. Tracked privately, not in this document.
