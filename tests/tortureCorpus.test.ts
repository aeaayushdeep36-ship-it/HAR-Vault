import { describe, expect, it } from 'vitest';
import {
  parseCookieHeader,
  parseSetCookieHeader,
  serializeCookieHeader,
  serializeSetCookieHeader,
} from '../src/engine/cookieParser';
import { isAllowlistedValue, shannonEntropy } from '../src/engine/detectors';
import { runTortureSuite, TORTURE_CORPUS } from '../src/fixtures/tortureCorpus';

describe('HarVault Core Engine & 15-Case Adversarial Torture Corpus', () => {
  it('parses and preserves RFC 6265 cookies with embedded = and DQUOTEs', () => {
    const pairs = parseCookieHeader('sid="abc=def=="; prefs=dark');
    expect(pairs).toHaveLength(2);
    expect(pairs[0]).toEqual({ name: 'sid', value: 'abc=def==', wasQuoted: true });
    expect(serializeCookieHeader(pairs)).toBe('sid="abc=def=="; prefs=dark');

    const sc = parseSetCookieHeader(
      'auth="tok=123=="; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly',
    );
    expect(sc?.name).toBe('auth');
    expect(sc?.value).toBe('tok=123==');
    expect(sc?.attributes).toHaveLength(3);
    expect(serializeSetCookieHeader(sc!)).toContain('Expires=Wed, 21 Oct 2026 07:28:00 GMT');
  });

  it('allowlists UUIDs, SRI hashes, and W3C traceparent without suppressing entropy', () => {
    expect(isAllowlistedValue('550e8400-e29b-41d4-a716-446655440000')).toBe(true);
    expect(isAllowlistedValue('sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=')).toBe(true);
    expect(isAllowlistedValue('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01')).toBe(true);
    expect(shannonEntropy(['sk', 'live', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('_'))).toBeGreaterThan(4.0);
  });

  it('contains exactly 15 adversarial torture cases', () => {
    expect(TORTURE_CORPUS).toHaveLength(15);
  });

  it('proves v1 naive regex fails >= 5 cases while v2 AST engine passes 15/15 with 100% parity and 0 leaks', () => {
    const results = runTortureSuite();
    expect(results).toHaveLength(15);

    const v1Failures = results.filter((r) => !r.v1Passed);
    expect(v1Failures.length).toBeGreaterThanOrEqual(5);

    for (const r of results) {
      expect(r.v2Passed, `${r.id} (${r.name}) failed v2: ${r.v2FailureReason}`).toBe(true);
      expect(r.parseParityOk, `${r.id} parse parity failed`).toBe(true);
      expect(r.residualLeaks, `${r.id} had residual leaks`).toBe(0);
    }
  });
});
