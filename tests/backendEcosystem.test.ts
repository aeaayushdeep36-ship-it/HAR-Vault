import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import type { AddressInfo } from 'node:net';
import express from 'express';
import { describe, expect, it } from 'vitest';
import { runHarVaultCli } from '../cli/harvault';
import { createVaultRouter } from '../server/vaultRoutes';
import {
  compileSafeCustomRegexes,
  sanitizeHarDocument,
  verifyAlreadySanitizedHar,
} from '../src/engine/index';
import { buildDemoCartridge01, buildDemoCartridge02 } from '../src/fixtures/bundledDemo';
import { buildExportStream } from '../src/utils/exportHar';

describe('Backend Verification API, Headless CLI, Custom Profiles & Gzip Streaming', () => {
  it('Express /api/vault/verify-har rejects unsanitized HARs (422) and attests clean HARs (200)', async () => {
    const app = express();
    app.use('/api', createVaultRouter());
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const port = (server.address() as AddressInfo).port;
      const base = `http://127.0.0.1:${port}`;

      // 1. Health endpoint
      const healthRes = await fetch(`${base}/api/health`);
      expect(healthRes.status).toBe(200);
      const health = (await healthRes.json()) as { ok: boolean; zeroRawRetention: boolean };
      expect(health.ok).toBe(true);
      expect(health.zeroRawRetention).toBe(true);

      // 2. Unsanitized raw HAR MUST be rejected with HTTP 422
      const rawDoc = buildDemoCartridge01();
      const rawRes = await fetch(`${base}/api/vault/verify-har`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileName: 'raw-leak.har', har: rawDoc }),
      });
      expect(rawRes.status).toBe(422);
      const rawJson = (await rawRes.json()) as { verified: boolean; residualSecretsFound: number };
      expect(rawJson.verified).toBe(false);
      expect(rawJson.residualSecretsFound).toBeGreaterThan(0);

      // 3. Pass-3 sanitized HAR MUST pass server-side re-verification with SHA-256 + HMAC attestation
      const sanitized = sanitizeHarDocument(rawDoc).sanitized;
      const cleanRes = await fetch(`${base}/api/vault/verify-har`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileName: 'clean.sanitized.har', har: sanitized }),
      });
      expect(cleanRes.status).toBe(200);
      const cleanJson = (await cleanRes.json()) as {
        verified: boolean;
        sha256: string;
        attestation: string;
        parseParityPercent: number;
        residualLeaks: number;
      };
      expect(cleanJson.verified).toBe(true);
      expect(cleanJson.sha256).toMatch(/^[a-f0-9]{64}$/);
      expect(cleanJson.attestation).toMatch(/^[a-f0-9]{64}$/);
      expect(cleanJson.parseParityPercent).toBe(100);
      expect(cleanJson.residualLeaks).toBe(0);

      // 4. Diff endpoint rejects raw secret leaked in normalizedPath (422) and accepts clean summary (200)
      const badDiffRes = await fetch(`${base}/api/vault/verify-diff`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileNameA: 'a.har',
          fileNameB: 'b.har',
          itemsPreview: [
            {
              method: 'GET',
              normalizedPath: `/v1/${['sk', 'live', '51SecretLeakedKey12345678'].join('_')}`,
            },
          ],
        }),
      });
      expect(badDiffRes.status).toBe(422);

      const goodDiffRes = await fetch(`${base}/api/vault/verify-diff`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileNameA: 'staging.har',
          fileNameB: 'prod.har',
          releaseTag: 'v2.14.0',
          itemsPreview: [{ method: 'POST', normalizedPath: '/v1/checkout/:id' }],
        }),
      });
      expect(goodDiffRes.status).toBe(200);
      const goodDiff = (await goodDiffRes.json()) as { verified: boolean; sha256: string; attestation: string };
      expect(goodDiff.verified).toBe(true);
      expect(goodDiff.sha256).toMatch(/^[a-f0-9]{64}$/);

      // 5. Cryptographic attestation verification (valid + tampered)
      const attestOkRes = await fetch(`${base}/api/vault/verify-attestation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: 'har-v1',
          sha256: cleanJson.sha256,
          attestation: cleanJson.attestation,
        }),
      });
      expect(attestOkRes.status).toBe(200);
      expect(((await attestOkRes.json()) as { valid: boolean }).valid).toBe(true);

      const attestTamperedRes = await fetch(`${base}/api/vault/verify-attestation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: 'har-v1',
          sha256: cleanJson.sha256,
          attestation: '0'.repeat(64),
        }),
      });
      expect(attestTamperedRes.status).toBe(200);
      expect(((await attestTamperedRes.json()) as { valid: boolean }).valid).toBe(false);

      // 6. Security PoC: Attacker trying to bypass server verification via untrusted options MUST be rejected (422)
      const bypassRes = await fetch(`${base}/api/vault/verify-har`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileName: 'bypass-attempt.har',
          har: rawDoc,
          options: {
            fullJwtRedaction: false,
            entropyThreshold: 999,
            disabledTokens: ['<JWT_1>', '<API_KEY_1>', '<COOKIE_1>'],
            allowlistValues: ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'],
            enabledCategories: {
              JWT: false,
              COOKIE: false,
              BEARER: false,
              API_KEY: false,
              QUERY_SECRET: false,
              JSON_SECRET: false,
              ENTROPY: false,
              URL_USERINFO: false,
              CUSTOM: false,
            },
          },
        }),
      });
      expect(bypassRes.status).toBe(422);
      const bypassJson = (await bypassRes.json()) as { verified: boolean; residualSecretsFound: number };
      expect(bypassJson.verified).toBe(false);
      expect(bypassJson.residualSecretsFound).toBeGreaterThan(0);

      // 7. Malformed hex sha256 on verify-attestation returns 400 and API sets Cache-Control: no-store
      expect(healthRes.headers.get('cache-control')).toBe('no-store');
      const badHexRes = await fetch(`${base}/api/vault/verify-attestation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: 'har-v1',
          sha256: 'not-a-valid-hex-digest',
          attestation: cleanJson.attestation,
        }),
      });
      expect(badHexRes.status).toBe(400);

      // 8. Structured JSON 404 & malformed JSON 400
      const notFoundRes = await fetch(`${base}/api/does-not-exist`);
      expect(notFoundRes.status).toBe(404);
      expect(notFoundRes.headers.get('content-type')).toContain('application/json');

      const badJsonRes = await fetch(`${base}/api/vault/verify-har`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{not-valid-json',
      });
      expect(badJsonRes.status).toBe(400);
      expect(badJsonRes.headers.get('content-type')).toContain('application/json');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('enforces sliding-window rate limiting on /api/vault/* with HTTP 429 and Retry-After', async () => {
    const app = express();
    app.use('/api', createVaultRouter({ rateLimitMax: 2, rateLimitWindowMs: 60_000 }));
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const port = (server.address() as AddressInfo).port;
      const base = `http://127.0.0.1:${port}`;
      const payload = JSON.stringify({
        domain: 'har-v1',
        sha256: 'a'.repeat(64),
        attestation: 'b'.repeat(64),
      });

      const r1 = await fetch(`${base}/api/vault/verify-attestation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
      });
      const r2 = await fetch(`${base}/api/vault/verify-attestation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
      });
      const r3 = await fetch(`${base}/api/vault/verify-attestation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
      });

      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      expect(r3.status).toBe(429);
      expect(Number(r3.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('supports synced organization customRegexPatterns (ReDoS-guarded) and allowlistValues', () => {
    // ReDoS patterns (nested quantifiers, quantified alternations, backreferences, repeated wildcards, deep nesting) must be rejected
    const safeRegexes = compileSafeCustomRegexes([
      '(a+)+$',
      '(a{1,5})+',
      '(a|aa)+',
      '([a-z]+)\\1+',
      '.*.*.*',
      '((((a))))',
      'acme_sec_[A-Za-z0-9]{12,}',
    ]);
    expect(safeRegexes.length).toBe(1);

    const doc = buildDemoCartridge01();
    doc.log.entries[0].response.content.text = JSON.stringify({
      orgToken: 'acme_sec_998877665544aabb',
      apiKey: 'sandbox_public_key_ok',
    });

    const result = sanitizeHarDocument(doc, {
      customRegexPatterns: ['acme_sec_[A-Za-z0-9]{12,}'],
      allowlistValues: ['sandbox_public_key_ok'],
    });
    const outBody = result.sanitized.log.entries[0].response.content.text ?? '';
    expect(outBody).not.toContain('acme_sec_998877665544aabb');
    expect(outBody).toContain('<CUSTOM_1>');
    expect(outBody).toContain('sandbox_public_key_ok');
    expect(verifyAlreadySanitizedHar(result.sanitized, {
      customRegexPatterns: ['acme_sec_[A-Za-z0-9]{12,}'],
      allowlistValues: ['sandbox_public_key_ok'],
    }).ok).toBe(true);
  });

  it('Headless CLI sanitizes to .har.gz, verifies clean captures, and fails CI on regressions', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'harvault-cli-'));
    try {
      const rawPath = path.join(tmpDir, 'raw.har');
      const outGzPath = path.join(tmpDir, 'out.sanitized.har.gz');
      const diffAPath = path.join(tmpDir, 'staging.har');
      const diffBPath = path.join(tmpDir, 'prod.har');

      await fs.writeFile(rawPath, JSON.stringify(buildDemoCartridge01()), 'utf8');
      const { a, b } = buildDemoCartridge02();
      await fs.writeFile(diffAPath, JSON.stringify(a), 'utf8');
      await fs.writeFile(diffBPath, JSON.stringify(b), 'utf8');

      const outLogs: string[] = [];
      const errLogs: string[] = [];
      const io = {
        stdout: (l: string) => outLogs.push(l),
        stderr: (l: string) => errLogs.push(l),
      };

      // Verify-only on raw HAR fails with exit code 2
      expect(await runHarVaultCli(['sanitize', rawPath, '--verify-only'], io)).toBe(2);

      // Sanitize raw HAR -> gzipped .har.gz exits 0
      expect(await runHarVaultCli(['sanitize', rawPath, '--gzip', '-o', outGzPath], io)).toBe(0);
      const gzBytes = await fs.readFile(outGzPath);
      expect(gzBytes[0]).toBe(0x1f);
      expect(gzBytes[1]).toBe(0x8b);

      // Verify-only on generated .har.gz auto-decompresses and passes with exit code 0
      expect(await runHarVaultCli(['sanitize', outGzPath, '--verify-only'], io)).toBe(0);

      // Diff with --fail-on-regression exits 1 when regressions exist (Demo 02 has 200->500)
      expect(
        await runHarVaultCli(['diff', diffAPath, diffBPath, '--fail-on-regression', '--json'], io),
      ).toBe(1);

      // Diff baseline vs baseline exits 0
      expect(
        await runHarVaultCli(['diff', diffAPath, diffAPath, '--fail-on-regression'], io),
      ).toBe(0);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('buildExportStream compresses sanitized HAR via native CompressionStream("gzip") losslessly', async () => {
    const sanitized = sanitizeHarDocument(buildDemoCartridge01()).sanitized;
    const json = JSON.stringify(sanitized);
    const blob = new Blob([json], { type: 'application/json' });
    const { stream, compressed } = buildExportStream(blob, 'har.gz');
    expect(compressed).toBe(true);

    const gzBuf = Buffer.from(await new Response(stream).arrayBuffer());
    expect(gzBuf[0]).toBe(0x1f);
    expect(gzBuf[1]).toBe(0x8b);
    expect(gzBuf.length).toBeLessThan(json.length);

    const gunzipped = zlib.gunzipSync(gzBuf).toString('utf8');
    expect(gunzipped).toBe(json);
  });
});
