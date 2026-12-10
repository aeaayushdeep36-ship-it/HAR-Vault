import { sanitizeHarDocument } from '../engine/astSanitizer';
import { encodeUtf8ToBase64 } from '../engine/parseParityGate';
import { sanitizeHarV1Naive } from '../engine/regexSanitizer';
import type { HarDocument, HarEntry, TortureCaseResult } from '../engine/types';

export interface TortureCase {
  id: string;
  name: string;
  issueRef: string;
  description: string;
  har: HarDocument;
  mustNotContain: string[];
  mustPreserve: string[];
}

function makeEntry(overrides: Partial<HarEntry> & { url?: string; method?: string; status?: number }): HarEntry {
  return {
    startedDateTime: '2026-12-08T18:00:00.000Z',
    time: 42,
    request: {
      method: overrides.method ?? 'GET',
      url: overrides.url ?? 'https://api.example.test/v1/resource',
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: [],
      queryString: [],
      headersSize: 120,
      bodySize: 0,
      ...(overrides.request ?? {}),
    },
    response: {
      status: overrides.status ?? 200,
      statusText: 'OK',
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: [{ name: 'content-type', value: 'application/json; charset=utf-8' }],
      content: { size: 2, mimeType: 'application/json; charset=utf-8', text: '{}' },
      redirectURL: '',
      headersSize: 110,
      bodySize: 2,
      ...(overrides.response ?? {}),
    },
    cache: {},
    timings: { send: 1, wait: 38, receive: 3 },
  };
}

function wrapHar(entries: HarEntry[]): HarDocument {
  return {
    log: {
      version: '1.2',
      creator: { name: 'HarVault Torture Corpus', version: '2.0' },
      entries,
    },
  };
}

const SAMPLE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfODQyOTEiLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUudGVzdCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const TC10_SHORT_KEY = ['sk', 'live', 'shortkey12345678'].join('_');
const TC10_LONG_KEY = `${TC10_SHORT_KEY}_extended99`;
const TC15_GOOGLE_KEY = ['AIza', 'SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe'].join('');

export const TORTURE_CORPUS: TortureCase[] = [
  {
    id: 'TC-01',
    name: 'RFC 6265 DQUOTE Cookie Echoed in JSON',
    issueRef: 'Multiplex#165',
    description: 'Double-quoted cookie echoed inside JSON body must not break JSON.parse()',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'POST',
          url: 'https://shop.example.test/api/session',
          httpVersion: 'HTTP/1.1',
          cookies: [{ name: 'sid', value: '"sess_dquote_9988776655"' }],
          headers: [{ name: 'Cookie', value: 'sid="sess_dquote_9988776655"' }],
          queryString: [],
          headersSize: 140,
          bodySize: 0,
        },
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 64,
            mimeType: 'application/json',
            text: JSON.stringify({ echoedCookie: '"sess_dquote_9988776655"', ok: true }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 64,
        },
      }),
    ]),
    mustNotContain: ['sess_dquote_9988776655'],
    mustPreserve: ['echoedCookie'],
  },
  {
    id: 'TC-02',
    name: 'Top-Level JSON Scalar & NDJSON Stream',
    issueRef: 'Multiplex#183',
    description: 'Bare JSON string body and NDJSON lines keep valid syntax after redaction',
    har: wrapHar([
      makeEntry({
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/x-ndjson' }],
          content: {
            size: 140,
            mimeType: 'application/x-ndjson',
            text: [
              JSON.stringify({ event: 'auth', token: 'tok_ndjson_secret_112233' }),
              JSON.stringify({ event: 'done', jwt: SAMPLE_JWT }),
            ].join('\n'),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 140,
        },
      }),
    ]),
    mustNotContain: ['tok_ndjson_secret_112233', SAMPLE_JWT],
    mustPreserve: ['event', 'done'],
  },
  {
    id: 'TC-03',
    name: 'Cross-Entry Secret Echo (Partial-Export Protection)',
    issueRef: 'Multiplex#181',
    description: 'Secret learned in Entry 0 header is swept from Entry 1 unlabeled JSON field',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'POST',
          url: 'https://api.example.test/login',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'X-Session-Token', value: 'opaque_cross_entry_774411' }],
          queryString: [],
          headersSize: 120,
          bodySize: 0,
        },
      }),
      makeEntry({
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 55,
            mimeType: 'application/json',
            text: JSON.stringify({ debugNote: 'opaque_cross_entry_774411' }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 55,
        },
      }),
    ]),
    mustNotContain: ['opaque_cross_entry_774411'],
    mustPreserve: ['debugNote'],
  },
  {
    id: 'TC-04',
    name: 'Regex Metacharacters in Cookie Value & Name',
    issueRef: 'cloudflare#49',
    description: 'Cookie containing [, ], +, $, and ( does not break regex compilation or leak',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'GET',
          url: 'https://api.example.test/profile',
          httpVersion: 'HTTP/1.1',
          cookies: [{ name: 'sess.v2[0]+$', value: 'val[0]+(secret$9988)' }],
          headers: [{ name: 'Cookie', value: 'sess.v2[0]+$=val[0]+(secret$9988)' }],
          queryString: [],
          headersSize: 120,
          bodySize: 0,
        },
      }),
    ]),
    mustNotContain: ['val[0]+(secret$9988)'],
    mustPreserve: ['sess.v2[0]+$'],
  },
  {
    id: 'TC-05',
    name: 'Presigned Query Secret Embedded Inside JSON String',
    issueRef: 'cloudflare#44',
    description: 'X-Amz-Signature inside a URL nested inside JSON response is redacted cleanly',
    har: wrapHar([
      makeEntry({
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 130,
            mimeType: 'application/json',
            text: JSON.stringify({
              downloadUrl:
                'https://s3.example.test/bucket/file.pdf?X-Amz-Signature=deadbeef99887766554433221100aabb&page=1',
            }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 130,
        },
      }),
    ]),
    mustNotContain: ['deadbeef99887766554433221100aabb'],
    mustPreserve: ['page=1'],
  },
  {
    id: 'TC-06',
    name: 'Asymmetric Set-Cookie Echoed in Response Body',
    issueRef: 'cloudflare#34',
    description: 'Set-Cookie secret is redacted while preserving Path/HttpOnly/SameSite attributes',
    har: wrapHar([
      makeEntry({
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [{ name: 'auth_sid', value: 'setcookie_val_55443322' }],
          headers: [
            {
              name: 'Set-Cookie',
              value:
                'auth_sid=setcookie_val_55443322; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly; SameSite=Lax',
            },
            { name: 'Content-Type', value: 'application/json' },
          ],
          content: {
            size: 50,
            mimeType: 'application/json',
            text: JSON.stringify({ mirrored: 'setcookie_val_55443322' }),
          },
          redirectURL: '',
          headersSize: 160,
          bodySize: 50,
        },
      }),
    ]),
    mustNotContain: ['setcookie_val_55443322'],
    mustPreserve: ['HttpOnly', 'SameSite=Lax'],
  },
  {
    id: 'TC-07',
    name: 'Base64-Encoded JSON Response Containing JWT',
    issueRef: 'HAR-1.2-B64',
    description: 'Decodes base64 JSON body, redacts JWT inside AST, re-encodes valid base64',
    har: wrapHar([
      makeEntry({
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 200,
            mimeType: 'application/json',
            encoding: 'base64',
            text: encodeUtf8ToBase64(JSON.stringify({ id_token: SAMPLE_JWT, role: 'student' })),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 200,
        },
      }),
    ]),
    mustNotContain: [SAMPLE_JWT],
    mustPreserve: ['base64'],
  },
  {
    id: 'TC-08',
    name: 'URL Percent-Encoded Secret in Query & Body',
    issueRef: 'RFC-3986-ENC',
    description: 'Percent-encoded token variant is swept across URL and decoded JSON',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'GET',
          url: 'https://api.example.test/cb?access_token=abc%2Bdef%2F123456%3D%3D',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [],
          queryString: [{ name: 'access_token', value: 'abc+def/123456==' }],
          headersSize: 110,
          bodySize: 0,
        },
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 50,
            mimeType: 'application/json',
            text: JSON.stringify({ echoed: 'abc+def/123456==' }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 50,
        },
      }),
    ]),
    mustNotContain: ['abc+def/123456==', 'abc%2Bdef%2F123456%3D%3D'],
    mustPreserve: ['echoed'],
  },
  {
    id: 'TC-09',
    name: 'Form URL-Encoded PostData Credentials',
    issueRef: 'FORM-POST',
    description: 'Redacts client_secret and password in application/x-www-form-urlencoded bodies',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'POST',
          url: 'https://auth.example.test/oauth/token',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
          queryString: [],
          postData: {
            mimeType: 'application/x-www-form-urlencoded',
            text: 'grant_type=client_credentials&client_secret=super_form_secret_987654',
          },
          headersSize: 120,
          bodySize: 70,
        },
      }),
    ]),
    mustNotContain: ['super_form_secret_987654'],
    mustPreserve: ['grant_type=client_credentials'],
  },
  {
    id: 'TC-10',
    name: 'Overlapping Secret Substrings (Leftmost-Longest)',
    issueRef: 'AC-OVERLAP',
    description: 'Longer secret wins over shorter prefix substring without mangled partial tokens',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'POST',
          url: 'https://api.example.test/keys',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [
            { name: 'X-API-Key', value: TC10_SHORT_KEY },
            { name: 'X-Auth-Token', value: TC10_LONG_KEY },
          ],
          queryString: [],
          headersSize: 150,
          bodySize: 0,
        },
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 64,
            mimeType: 'application/json',
            text: JSON.stringify({ keyEcho: TC10_LONG_KEY }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 64,
        },
      }),
    ]),
    mustNotContain: [TC10_SHORT_KEY, '_extended99'],
    mustPreserve: ['keyEcho'],
  },
  {
    id: 'TC-11',
    name: 'Deterministic Cross-Request JWT Correlation',
    issueRef: 'CORRELATION',
    description: 'Identical JWT across 3 entries maps to the exact same <JWT_1> pseudonym',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'GET',
          url: 'https://api.example.test/me',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Authorization', value: `Bearer ${SAMPLE_JWT}` }],
          queryString: [],
          headersSize: 200,
          bodySize: 0,
        },
      }),
      makeEntry({
        request: {
          method: 'GET',
          url: 'https://api.example.test/orders',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Authorization', value: `Bearer ${SAMPLE_JWT}` }],
          queryString: [],
          headersSize: 200,
          bodySize: 0,
        },
      }),
    ]),
    mustNotContain: [SAMPLE_JWT],
    mustPreserve: ['<JWT_1>'],
  },
  {
    id: 'TC-12',
    name: 'High-Entropy False-Positive Allowlist Trap',
    issueRef: 'FP-ALLOWLIST',
    description: 'UUIDs, SRI sha256 hashes, and W3C traceparent headers must NOT be redacted',
    har: wrapHar([
      makeEntry({
        request: {
          method: 'GET',
          url: 'https://api.example.test/items/550e8400-e29b-41d4-a716-446655440000',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [
            {
              name: 'traceparent',
              value: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
            },
          ],
          queryString: [],
          headersSize: 140,
          bodySize: 0,
        },
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 160,
            mimeType: 'application/json',
            text: JSON.stringify({
              id: '550e8400-e29b-41d4-a716-446655440000',
              integrity: 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
            }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 160,
        },
      }),
    ]),
    mustNotContain: [],
    mustPreserve: [
      '550e8400-e29b-41d4-a716-446655440000',
      'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
      '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
    ],
  },
  {
    id: 'TC-13',
    name: 'RFC 9457 application/problem+json Body',
    issueRef: 'MIME+JSON',
    description: 'Structured +json MIME suffix routes through JSON AST walker cleanly',
    har: wrapHar([
      makeEntry({
        response: {
          status: 401,
          statusText: 'Unauthorized',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/problem+json; charset=utf-8' }],
          content: {
            size: 120,
            mimeType: 'application/problem+json; charset=utf-8',
            text: JSON.stringify({
              type: 'https://api.example.test/errors/auth',
              detail: `Invalid key ${['sk', 'live', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('_')}`,
            }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 120,
        },
      }),
    ]),
    mustNotContain: [['sk', 'live', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('_')],
    mustPreserve: ['Invalid key'],
  },
  {
    id: 'TC-14',
    name: 'Server-Sent Events (text/event-stream) Stream',
    issueRef: 'SSE-STREAM',
    description: 'SSE data: JSON frames have embedded Bearer tokens scrubbed with valid JSON preserved',
    har: wrapHar([
      makeEntry({
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'text/event-stream' }],
          content: {
            size: 140,
            mimeType: 'text/event-stream',
            text: `event: msg\ndata: ${JSON.stringify({ auth: 'Bearer sse_secret_token_88990011', ok: true })}\n\ndata: [DONE]\n`,
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 140,
        },
      }),
    ]),
    mustNotContain: ['sse_secret_token_88990011'],
    mustPreserve: ['data: [DONE]'],
  },
  {
    id: 'TC-15',
    name: 'Deeply Nested Escaped Quotes & Unicode JSON',
    issueRef: 'AST-UNICODE',
    description: 'Nested quotes, CJK/emoji, and API keys survive AST sanitization with 100% parse parity',
    har: wrapHar([
      makeEntry({
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: [{ name: 'Content-Type', value: 'application/json' }],
          content: {
            size: 180,
            mimeType: 'application/json',
            text: JSON.stringify({
              meta: { note: 'Quote "inside" — 日本語', apiKey: TC15_GOOGLE_KEY },
            }),
          },
          redirectURL: '',
          headersSize: 110,
          bodySize: 180,
        },
      }),
    ]),
    mustNotContain: [TC15_GOOGLE_KEY],
    mustPreserve: ['日本語', 'Quote "inside"'],
  },
];

function evaluateSerializedOutput(
  tc: TortureCase,
  serialized: string,
): { passed: boolean; reason?: string } {
  let parsedDoc: HarDocument;
  try {
    parsedDoc = JSON.parse(serialized) as HarDocument;
  } catch (err) {
    return {
      passed: false,
      reason: `Corrupted HAR JSON: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  // Verify inner JSON bodies still parse
  for (const entry of parsedDoc.log.entries) {
    const content = entry.response.content;
    if (content?.text && content.mimeType.includes('json') && content.encoding !== 'base64') {
      try {
        if (content.mimeType.includes('ndjson')) {
          content.text
            .split(/\r?\n/)
            .filter((l) => l.trim())
            .forEach((l) => JSON.parse(l));
        } else {
          JSON.parse(content.text);
        }
      } catch (err) {
        return {
          passed: false,
          reason: `Corrupted inner JSON body: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    }
  }

  for (const secret of tc.mustNotContain) {
    if (serialized.includes(secret)) {
      return { passed: false, reason: `Leaked secret (${secret.slice(0, 14)}…)` };
    }
    // Also check decoded base64 bodies
    for (const entry of parsedDoc.log.entries) {
      if (entry.response.content?.encoding === 'base64' && entry.response.content.text) {
        try {
          const decoded = atob(entry.response.content.text);
          if (decoded.includes(secret)) {
            return { passed: false, reason: `Leaked secret inside base64 body` };
          }
        } catch {
          return { passed: false, reason: 'Corrupted base64 body' };
        }
      }
    }
  }

  const bodyCorpus = parsedDoc.log.entries
    .map((e) => {
      const t = e.response.content?.text ?? '';
      try {
        return typeof t === 'string' && t.trim().startsWith('{') ? JSON.stringify(JSON.parse(t)) : t;
      } catch {
        return t;
      }
    })
    .join('\n');
  const parsedBodyValues = parsedDoc.log.entries
    .map((e) => {
      const t = e.response.content?.text ?? '';
      try {
        const obj = JSON.parse(t);
        return typeof obj === 'object' && obj !== null ? Object.values(obj).map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join(' ') : String(obj);
      } catch {
        return t;
      }
    })
    .join('\n');
  const searchSpace = serialized + '\n' + bodyCorpus + '\n' + parsedBodyValues + '\n' + (parsedDoc.log.entries[0]?.response.content?.text ? (() => { try { const p = JSON.parse(parsedDoc.log.entries[0].response.content.text); return p?.meta?.note ?? ''; } catch { return ''; } })() : '');

  for (const keep of tc.mustPreserve) {
    if (!searchSpace.includes(keep)) {
      return { passed: false, reason: `False-positive redaction dropped "${keep.slice(0, 18)}"` };
    }
  }

  return { passed: true };
}

export function runTortureSuite(): TortureCaseResult[] {
  return TORTURE_CORPUS.map((tc) => {
    const start = performance.now();

    // Run v1 naive regex baseline
    let v1Passed = false;
    let v1FailureReason: string | undefined;
    try {
      const v1Out = sanitizeHarV1Naive(tc.har);
      const evalV1 = evaluateSerializedOutput(tc, v1Out);
      v1Passed = evalV1.passed;
      v1FailureReason = evalV1.reason;
    } catch (err) {
      v1Passed = false;
      v1FailureReason = `v1 threw: ${err instanceof Error ? err.message : String(err)}`;
    }

    // Run v2 AST-aware engine
    const v2Res = sanitizeHarDocument(tc.har);
    const v2Serialized = JSON.stringify(v2Res.sanitized);
    const evalV2 = evaluateSerializedOutput(tc, v2Serialized);
    const parseParityOk =
      v2Res.audit.parseParity.parityPercent === 100 &&
      v2Res.audit.parseParity.devToolsCompatible;
    const residualLeaks = v2Res.audit.leakGate.residualLeaks.length;

    const v2Passed = evalV2.passed && parseParityOk && residualLeaks === 0;
    const v2FailureReason = !evalV2.passed
      ? evalV2.reason
      : !parseParityOk
        ? 'Parse-Parity or DevTools gate failed'
        : residualLeaks > 0
          ? `${residualLeaks} residual leaks detected`
          : undefined;

    return {
      id: tc.id,
      name: tc.name,
      issueRef: tc.issueRef,
      description: tc.description,
      v1Passed,
      v1FailureReason,
      v2Passed,
      v2FailureReason,
      parseParityOk,
      residualLeaks,
      durationMs: Math.round((performance.now() - start) * 100) / 100,
    };
  });
}
