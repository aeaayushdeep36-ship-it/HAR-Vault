# HarVault — Local AST-Aware HAR Sanitizer, Diff Bench & Zero-Knowledge Vault

HarVault is a local-first HAR 1.2 sanitizer, differential regression workbench, headless CI/CD CLI (`@harvault/engine`), and optional zero-knowledge Cloud Vault for safely scrubbing and sharing HTTP Archive captures without breaking JSON syntax or leaking secrets.

## Architecture

- **3-Pass AST Sanitization Engine (`src/engine/astSanitizer.ts`)**
  1. **Pass 1 — Structural AST Harvest**: Walks HAR 1.2 + Chromium fields (`headers`, RFC 6265 `Cookie`/`Set-Cookie`, `url`, `queryString`, `postData`, JSON/`*+json`/NDJSON/SSE/base64-text bodies, `log.pages[].title`, `_initiator`, `_webSocketMessages`) and assigns deterministic format-preserving pseudonyms (`<JWT_1>`, `<COOKIE_1>`, `<API_KEY_1>`) so session correlation survives redaction.
  2. **Pass 2 — Global Aho-Corasick Sweep**: Sweeps all AST string leaves (never raw serialized JSON) with leftmost-longest overlap resolution across raw, DQUOTE-stripped, URL-encoded, and URL-decoded variants.
  3. **Pass 3 — Parse-Parity & Residual Leak Gate**: Verifies 100% JSON/NDJSON/SSE parse parity, Chrome DevTools numeric-type re-import compatibility, and 0 residual leaks across raw, URL-decoded, and base64-decoded views.
- **Worker-Pool Execution (`src/worker/`)**: Transfers raw `ArrayBuffer` zero-copy into Comlink Web Workers, shards large captures across multiple workers, and exports via streaming `CompressionStream('gzip')` / chunked `BlobPart[]`.
- **Differential Regression Bench (`src/engine/harDiff.ts`)**: Aligns baseline vs. candidate captures by normalized route (`:uuid`, `:id`, `:objectId`, `:prefixedId`, `:slug`) and diffs status codes, latency deltas, headers, query params, and JSON ASTs with optional volatile-key stripping.
- **Optional Zero-Knowledge Cloud Vault (`server/vaultRoutes.ts`, `firestore.rules`)**: Firebase Auth & Firestore are loaded lazily only when opening the Vault or a shared link (`?vault=` / `?diff=`). Before anything is stored, the Express verification gate re-runs Pass 1–3 with mandatory detectors enforced and issues a tamper-evident SHA-256 + HMAC-SHA256 attestation.
- **Headless CLI (`cli/harvault.ts`)**: Runs the exact same `@harvault/engine` in CI/CD pipelines for `.har` / `.har.gz` sanitization, `--verify-only` leak checks, and `--fail-on-regression` diffs.

## Quick Start

```bash
npm install
npm run dev
```

Open `http://localhost:3000`, drop any `.har` capture onto the page, or press `1` (Demo 01: OAuth & Stripe leak) / `2` (Demo 02: Staging vs. Prod diff).

## CLI Usage

```bash
# Sanitize a capture to a gzipped archive using an optional org rule profile
npm run harvault -- sanitize capture.har --profile rules.json --gzip -o capture.sanitized.har.gz

# Verify an already-sanitized capture in CI (exits 2 on any leak or broken JSON)
npm run harvault -- sanitize capture.sanitized.har.gz --verify-only

# Diff staging vs. production and fail CI on status or latency regressions
npm run harvault -- diff staging.har prod.har --fail-on-regression --max-latency-delta-ms 250 --json
```

## Verification & Build

```bash
npm run typecheck
npm test
npm run lint
npm run build
```

## Environment Variables

See `.env.example`:
- `PORT` — HTTP server port (defaults to `3000`).
- `HARVAULT_ATTESTATION_SECRET` — Server-only secret used for HMAC-SHA256 attestation signing (falls back to an ephemeral 256-bit CSPRNG key in dev if unset).

## Keyboard Shortcuts

- `J` / `K` (or `↓` / `↑`): Step through requests or diff routes
- `Hold Space`: Momentary raw-byte peek (snaps shut on release or window blur)
- `T`: Toggle active token correlation sightline in the Patchbay gutter
- `/`: Focus request filter (`status:500`, `leaks:>0`, `token:JWT`)
- `D`: Toggle Sanitize ↔ Diff view
- `1` / `2`: Load bundled Demo 01 or Demo 02
- `Ctrl/Cmd + E`: Export verified sanitized `.har`
- `Esc`: Clear active token sightline
