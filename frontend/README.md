# MetalBear frontend

The browser UI MetalBear serves at `/`: the status page, sign-in and sign-up, the
OAuth consent screen, the account pages, the repo browser and the operator's
admin page.

It is a SvelteKit app built with `adapter-static`, so it prerenders to plain
files. Nothing runs on the server but MetalBear itself: every dynamic part is
fetched in the browser from the PDS's own XRPC endpoints, on the same origin.
There are no runtime dependencies.

## Develop

```sh
npm ci
npm run dev        # hot-reloading dev server
npm run check      # svelte-check: types and Svelte diagnostics
npm run lint       # prettier --check and eslint
npm run build      # static output in build/
```

`build/` is what the server serves. Point a running MetalBear at it with
`METALBEAR_FRONTEND_DIR=frontend/build`.

## Layout

- `src/lib/pds.ts`: the one client for the PDS. Every XRPC call goes through
  `send()`, which keeps the server's error code and message and refreshes an
  expired access token once.
- `src/lib/ui.ts`, `src/lib/format.ts`, `src/lib/tar.ts`: small helpers shared by
  the pages. `tar.ts` is a minimal writer for the media export.
- `src/routes/account/+layout.svelte`: the account section nav. Add a page there
  to make it reachable from every account page.
- `src/routes/layout.css`: the shared look (`.card`, `.btn`, `.input`, `.alert-*`
  and so on). Colours come from the `--mb-*` variables, so an operator's
  branding reaches every page.

## Style

Dark by default, one accent colour, Tailwind v4 utilities plus the component
classes in `layout.css`. Use the component classes rather than repeating long
utility strings, and only use the emerald, red, amber, blue and sky shades the
theme remaps, so operator branding keeps working.
