# Beszel frontend in the standalone dashboard

`frontend/` started as a pristine copy of [`internal/site/` at v0.21.2](https://github.com/henrygd/beszel/tree/v0.21.2/internal/site) (upstream tag `v0.21.2`, imported into this repository's initial commit). This is the site source, not a Hub binary. The independent FastAPI service, Linux collector and deployment templates live outside this tree. See [third-party notices](../THIRD_PARTY_NOTICES.md).

## Local changes to preserve

- `index.html`, `vite.config.ts`, `src/types.d.ts`, `src/lib/api.ts` and `src/main.tsx`: static SPA at `/`, separate PocketBase base `/api/plugins/beszel/pb`, native Beszel login. Do not reintroduce automatic login or a privileged proxy token.
- `src/components/router.tsx`, `navbar.tsx`, `routes/security.tsx`, `mcp-settings.tsx` and `src/lib/security-utils.ts`: desktop/mobile navigation, Security views, authenticated requests and downloads, admin MCP controls. The local MCP transport is not the browser API.
- `public/countries-50m.json`, `d3-geo` and `topojson-client`: attack map assets and dependencies. Keep the table, input and install-command patches. Linux installer URLs use the panel origin; the top-level [installer](../install.sh) stages the public agent files **after** Vite builds `dist/`.
- `package.json`, `package-lock.json`, `tests/` and `src/lib/*.test.ts`: run upstream test cases and Security utility tests with Vitest. Use npm for this checkout.

## Refreshing the vendor baseline

1. Start clean. Keep a pristine checkout of the upstream tag you imported (this repository carries no imported upstream history). Diff `frontend/` against that checkout and separate local patches from generated translations.
2. Import only the target tag's `internal/site/` into `frontend/`. Replay the local patches listed above.
3. In `frontend/`, run `npm ci`, then `npm run sync` when extracting changed strings. Review the generated `.po` catalogs; do not hand-edit them or commit compiled locale `.ts` files. Run `npm test` and `npm run build:ci` (compile, typecheck, build without extraction).
4. Verify direct SPA routes, login, realtime SSE, Security authorization, exports and installation links against the [standalone routing template](../deploy/nginx-beszel.conf). Test Hub compatibility separately; replacing this directory does not upgrade the Hub or migrate data.
