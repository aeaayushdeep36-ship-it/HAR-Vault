# HarVault — Local AST-Aware HAR Sanitizer & Diff Bench

**Built for Silicon Valley Buildathon 2026**  
100% client-side, zero-network-egress **Anodized Signal Bench** for safely scrubbing sensitive `.har` captures and diffing staging vs. production traffic—filling the gap left when `cloudflare/har-sanitizer` was archived in June 2026.

## Why HarVault Exists
- **Broken regex scrubbers**: Naive string replacement over serialized HAR JSON corrupts JSON syntax when RFC 6265 double-quoted cookies are echoed inside response bodies (`Multiplex#165`), fails on cookie names with regex metacharacters (`cloudflare#49`), misses presigned query params inside JSON strings (`cloudflare#44`), and leaks secrets on partial exports (`Multiplex#181`).
- **Paywalled / fragmented diffing**: Comparing two `.har` files by normalized route and structural JSON AST normally requires paid IDE extensions or manual CLI scripts.

## Core Architecture
- **3-Pass AST Sanitization Engine (`src/engine/astSanitizer.ts`)**:
  1. **Pass 1 (Full-Capture AST Harvest)**: Walks every HAR 1.2 + Chromium extension field (`headers`, RFC 6265 `Cookie`/`Set-Cookie`, `url`, `queryString`, `postData`, JSON/`*+json`/NDJSON/SSE/base64-text bodies, `_initiator`, `_webSocketMessages`) and assigns deterministic format-preserving pseudonyms (`<JWT_1>`, `<COOKIE_1>`, `<API_KEY_1>`) so cross-request session correlation stays intact.
  2. **Pass 2 (Global Aho-Corasick Sweep)**: Sweeps all AST string leaves (never raw serialized JSON) with leftmost-longest overlap resolution across raw, DQUOTE-stripped, URL-encoded, and URL-decoded variants.
  3. **Pass 3 (Parse-Parity & Residual Leak Gate)**: Verifies 100% JSON/NDJSON/SSE parse parity, Chrome DevTools numeric-type re-import compatibility, and 0 residual leaks across raw, URL-decoded, and base64-decoded views.
- **Worker-Resident & Memory-Safe (`src/worker/har.worker.ts`)**: Transfers raw `ArrayBuffer` zero-copy into a Comlink Web Worker and exports via chunked `BlobPart[]` serialization to avoid V8 string-length limits on 50MB+ captures.
- **Anodized Signal Bench UI**: Daylight matte hardware test bench (`Switzer` + `Azeret Mono`) featuring a live `PerformanceObserver` Airgap Sentinel (`0 B EGRESS`), `48px` **SVG Patchbay Gutter** for token correlation sightlines, **`Hold Space` Mechanical Declassification Shutter**, **Macro Butterfly Diff Timeline**, and a live **15-Case Adversarial Torture Suite** comparing `v1 Naive Regex` vs. `v2 AST Engine`.

## Quick Start (Windows PowerShell)

```powershell
npm install
npm run dev
```

Open the local URL shown by Vite, then press **`1`** to load Demo Cartridge 01 (`OAuth + Stripe Checkout Leak`), **`2`** for Demo Cartridge 02 (`Staging vs. Prod Regression Diff`), or open **TORTURE SUITE** to run all 15 adversarial cases live.

## Verification Commands

```powershell
npm run typecheck
npm test
npm run build
```

## Deploy to Cloudflare Pages (Free Tier)

```powershell
npm run build
npx wrangler pages deploy dist --project-name harvault
```

## Keyboard Shortcuts
- `J` / `K` (or `↓` / `↑`): Step through requests
- `Hold Space`: Momentary Raw Peek (Mechanical Declassification Shutter)
- `T`: Toggle active token correlation sightline in SVG Patchbay
- `/`: Focus request filter (`status:500`, `leaks:>0`, `token:JWT`)
- `D`: Toggle Sanitize ↔ Diff Bench
- `1` / `2`: Load Demo Cartridge 01 or 02
- `Ctrl/Cmd + E`: Export verified sanitized `.har`
- `Esc`: Clear active token sightline
