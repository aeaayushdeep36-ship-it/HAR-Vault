import { encodeUtf8ToBase64 } from '../engine/parseParityGate';
import type { HarDocument, HarEntry } from '../engine/types';

export const DEMO_CARTRIDGE_01_NAME = 'oauth-stripe-checkout.har';
export const DEMO_CARTRIDGE_02_NAMES = {
  a: 'staging-checkout.har',
  b: 'prod-checkout.har',
} as const;

const DEMO_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfOTk0MjEiLCJyb2xlIjoiYWRtaW4iLCJlbWFpbCI6ImV2YUBhY21lLmRldiJ9.K9xLmPqRsTuVwXyZ0123456789abcdef_sig';
const DEMO_STRIPE_KEY = ['sk', 'live', '51Nx9QpLkJhGfDsAzXcVbNmQwErTyUiOp'].join('_');
const DEMO_WEBHOOK_SECRET = ['whsec', 'test', '9911223344556677'].join('_');
const DEMO_DQUOTE_COOKIE = '"sid_live_98a7b6c5d4e3f2a1"';
const DEMO_BEARER_B64 = 'tok_internal_ledger_445566778899';

function createEntry(params: {
  method: string;
  url: string;
  status: number;
  time: number;
  offsetSec: number;
  reqHeaders?: Array<{ name: string; value: string }>;
  resHeaders?: Array<{ name: string; value: string }>;
  reqCookies?: Array<{ name: string; value: string }>;
  resCookies?: Array<{ name: string; value: string }>;
  reqBody?: string;
  resBody?: string;
  resMime?: string;
  resEncoding?: string;
}): HarEntry {
  const startedDateTime = new Date(
    Date.UTC(2026, 11, 8, 18, 0, params.offsetSec),
  ).toISOString();
  const mimeType = params.resMime ?? 'application/json; charset=utf-8';
  const resText = params.resBody ?? '{}';

  return {
    startedDateTime,
    time: params.time,
    request: {
      method: params.method,
      url: params.url,
      httpVersion: 'HTTP/2.0',
      cookies: params.reqCookies ?? [],
      headers: params.reqHeaders ?? [],
      queryString: [],
      ...(params.reqBody
        ? {
            postData: {
              mimeType: 'application/json',
              text: params.reqBody,
            },
          }
        : {}),
      headersSize: 180,
      bodySize: params.reqBody?.length ?? 0,
    },
    response: {
      status: params.status,
      statusText: params.status === 200 ? 'OK' : params.status === 500 ? 'Internal Server Error' : 'Forbidden',
      httpVersion: 'HTTP/2.0',
      cookies: params.resCookies ?? [],
      headers: [
        { name: 'content-type', value: mimeType },
        ...(params.resHeaders ?? []),
      ],
      content: {
        size: resText.length,
        mimeType,
        text: resText,
        ...(params.resEncoding ? { encoding: params.resEncoding } : {}),
      },
      redirectURL: '',
      headersSize: 140,
      bodySize: resText.length,
    },
    cache: {},
    timings: {
      blocked: 1,
      dns: 2,
      connect: 8,
      send: 1,
      wait: Math.max(5, params.time - 15),
      receive: 3,
    },
  };
}

export function buildDemoCartridge01(): HarDocument {
  const entries: HarEntry[] = [
    createEntry({
      method: 'POST',
      url: 'https://auth.acme.dev/oauth/token',
      status: 200,
      time: 118,
      offsetSec: 0,
      reqHeaders: [{ name: 'X-API-Key', value: DEMO_STRIPE_KEY }],
      resHeaders: [
        {
          name: 'Set-Cookie',
          value: `acme_sid=${DEMO_DQUOTE_COOKIE}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        },
      ],
      resCookies: [{ name: 'acme_sid', value: DEMO_DQUOTE_COOKIE }],
      reqBody: JSON.stringify({ grant_type: 'authorization_code', client_secret: 'cs_secret_9988112233' }),
      resBody: JSON.stringify({
        access_token: DEMO_JWT,
        token_type: 'Bearer',
        expires_in: 3600,
        sessionCookieEcho: DEMO_DQUOTE_COOKIE,
      }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/users/usr_99421/profile',
      status: 200,
      time: 46,
      offsetSec: 1,
      reqHeaders: [
        { name: 'Authorization', value: `Bearer ${DEMO_JWT}` },
        { name: 'Cookie', value: `acme_sid=${DEMO_DQUOTE_COOKIE}` },
        { name: 'traceparent', value: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' },
      ],
      reqCookies: [{ name: 'acme_sid', value: DEMO_DQUOTE_COOKIE }],
      resBody: JSON.stringify({
        id: '550e8400-e29b-41d4-a716-446655440000',
        integrity: 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
        plan: 'pro',
      }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/cart/84921',
      status: 200,
      time: 38,
      offsetSec: 2,
      reqHeaders: [{ name: 'Authorization', value: `Bearer ${DEMO_JWT}` }],
      resBody: JSON.stringify({ cartId: 84921, items: [{ sku: 'PRO-SEAT', qty: 2, amountCents: 4900 }] }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://api.acme.dev/v1/checkout/sessions',
      status: 200,
      time: 164,
      offsetSec: 3,
      reqHeaders: [
        { name: 'Authorization', value: `Bearer ${DEMO_JWT}` },
        { name: 'X-Stripe-Key', value: DEMO_STRIPE_KEY },
      ],
      reqBody: JSON.stringify({ cartId: 84921, currency: 'USD', idempotencyKey: '550e8400-e29b-41d4-a716-446655440000' }),
      resBody: JSON.stringify({
        sessionId: 'cs_live_a1b2c3d4e5f6',
        receiptUrl:
          'https://s3.acme.dev/receipts/84921.pdf?X-Amz-Signature=99887766554433221100ffeeddccbbaa&inline=1',
        stripeKeyDebug: DEMO_STRIPE_KEY,
      }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/ledger/export?format=base64',
      status: 200,
      time: 92,
      offsetSec: 4,
      reqHeaders: [{ name: 'Authorization', value: `Bearer ${DEMO_JWT}` }],
      resEncoding: 'base64',
      resBody: encodeUtf8ToBase64(
        JSON.stringify({
          ledgerId: 'ord_778899',
          upstreamAuth: `Bearer ${DEMO_BEARER_B64}`,
          totalCents: 9800,
        }),
      ),
    }),
    createEntry({
      method: 'POST',
      url: 'https://api.acme.dev/v1/checkout/sessions/cs_live_a1b2c3d4e5f6/confirm',
      status: 200,
      time: 215,
      offsetSec: 5,
      reqHeaders: [
        { name: 'Authorization', value: `Bearer ${DEMO_JWT}` },
        { name: 'Cookie', value: `acme_sid=${DEMO_DQUOTE_COOKIE}` },
      ],
      reqCookies: [{ name: 'acme_sid', value: DEMO_DQUOTE_COOKIE }],
      reqBody: JSON.stringify({ paymentMethod: 'pm_card_visa', amountCents: 9800 }),
      resBody: JSON.stringify({ status: 'succeeded', orderId: 84921, echoedSid: DEMO_DQUOTE_COOKIE }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/orders/84921',
      status: 200,
      time: 44,
      offsetSec: 6,
      reqHeaders: [{ name: 'Authorization', value: `Bearer ${DEMO_JWT}` }],
      resBody: JSON.stringify({ orderId: 84921, status: 'paid', totalCents: 9800 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://cdn.acme.dev/assets/app.a1b2c3d4e5.js',
      status: 200,
      time: 18,
      offsetSec: 7,
      resMime: 'application/javascript',
      resBody: 'console.log("acme checkout ready");',
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/flags',
      status: 200,
      time: 29,
      offsetSec: 8,
      resBody: JSON.stringify({ newCheckout: true, airgapMode: true }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://api.acme.dev/v1/telemetry/events',
      status: 200,
      time: 22,
      offsetSec: 9,
      reqBody: JSON.stringify({ event: 'checkout_completed', orderId: 84921 }),
      resBody: JSON.stringify({ accepted: true }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/invoices/inv_44556677',
      status: 200,
      time: 51,
      offsetSec: 10,
      reqHeaders: [{ name: 'Cookie', value: `acme_sid=${DEMO_DQUOTE_COOKIE}` }],
      reqCookies: [{ name: 'acme_sid', value: DEMO_DQUOTE_COOKIE }],
      resBody: JSON.stringify({ invoiceId: 'inv_44556677', paid: true }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/notifications?unread=true',
      status: 200,
      time: 33,
      offsetSec: 11,
      reqHeaders: [{ name: 'Authorization', value: `Bearer ${DEMO_JWT}` }],
      resBody: JSON.stringify({ unreadCount: 1 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/health',
      status: 200,
      time: 12,
      offsetSec: 12,
      resBody: JSON.stringify({ ok: true, region: 'us-west-2' }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://api.acme.dev/v1/webhooks/verify',
      status: 200,
      time: 61,
      offsetSec: 13,
      reqBody: JSON.stringify({ webhook_secret: DEMO_WEBHOOK_SECRET }),
      resBody: JSON.stringify({ verified: true }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://api.acme.dev/v1/audit/stream',
      status: 200,
      time: 74,
      offsetSec: 14,
      resMime: 'text/event-stream',
      resBody: `event: log\ndata: ${JSON.stringify({ msg: 'receipt sent', token: DEMO_BEARER_B64 })}\n\ndata: [DONE]\n`,
    }),
    createEntry({
      method: 'POST',
      url: 'https://auth.acme.dev/oauth/logout',
      status: 200,
      time: 39,
      offsetSec: 15,
      reqHeaders: [{ name: 'Cookie', value: `acme_sid=${DEMO_DQUOTE_COOKIE}` }],
      reqCookies: [{ name: 'acme_sid', value: DEMO_DQUOTE_COOKIE }],
      resBody: JSON.stringify({ loggedOut: true }),
    }),
  ];

  return {
    log: {
      version: '1.2',
      creator: { name: 'HarVault Demo Cartridge 01', version: '2.0' },
      entries,
    },
  };
}

export function buildDemoCartridge02(): { a: HarDocument; b: HarDocument } {
  const stagingEntries: HarEntry[] = [
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/health',
      status: 200,
      time: 18,
      offsetSec: 0,
      resBody: JSON.stringify({ ok: true, version: '2.14.0', timestamp: '2026-12-08T18:00:00Z', requestId: 'req-aaa-1' }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/catalog/products',
      status: 200,
      time: 62,
      offsetSec: 1,
      resBody: JSON.stringify({ count: 3, currency: 'USD', timestamp: '2026-12-08T18:00:01Z' }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/cart/1042',
      status: 200,
      time: 45,
      offsetSec: 2,
      resBody: JSON.stringify({ id: 1042, subtotalCents: 9800, taxCents: 882, requestId: 'req-aaa-2' }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://staging.acme.dev/v1/checkout/sessions',
      status: 200,
      time: 120,
      offsetSec: 3,
      reqHeaders: [{ name: 'X-Idempotency-Key', value: 'idem-001' }],
      resBody: JSON.stringify({ sessionId: 'cs_stg_112233', status: 'open', taxRate: 0.09, timestamp: '2026-12-08T18:00:03Z' }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://staging.acme.dev/v1/checkout/sessions/cs_stg_112233/confirm?apiVersion=2026-01',
      status: 200,
      time: 140,
      offsetSec: 4,
      reqHeaders: [{ name: 'X-Idempotency-Key', value: 'idem-002' }],
      reqBody: JSON.stringify({ captureMethod: 'automatic', retryCount: 0 }),
      resBody: JSON.stringify({ status: 'succeeded', paymentIntent: 'pi_stg_9988', retryable: false, timestamp: '2026-12-08T18:00:04Z' }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/orders/1042',
      status: 200,
      time: 48,
      offsetSec: 5,
      resBody: JSON.stringify({ orderId: 1042, status: 'paid', items: 2, requestId: 'req-aaa-5' }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/shipping/rates',
      status: 200,
      time: 54,
      offsetSec: 6,
      resBody: JSON.stringify({ standardCents: 500, expressCents: 1500 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/users/usr_1001/preferences',
      status: 200,
      time: 31,
      offsetSec: 7,
      resBody: JSON.stringify({ locale: 'en-US', marketingOptIn: false }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://staging.acme.dev/v1/coupons/validate',
      status: 200,
      time: 40,
      offsetSec: 8,
      resBody: JSON.stringify({ code: 'BUILD2026', valid: true, discountPct: 15 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/invoices/inv_1001',
      status: 200,
      time: 52,
      offsetSec: 9,
      resBody: JSON.stringify({ paid: true, amountCents: 10682 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://staging.acme.dev/v1/flags',
      status: 200,
      time: 20,
      offsetSec: 10,
      resBody: JSON.stringify({ v2TaxEngine: true, instantPayout: true }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://staging.acme.dev/v1/telemetry',
      status: 200,
      time: 19,
      offsetSec: 11,
      resBody: JSON.stringify({ ok: true }),
    }),
  ];

  const prodEntries: HarEntry[] = [
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/health',
      status: 200,
      time: 21,
      offsetSec: 0,
      resBody: JSON.stringify({ ok: true, version: '2.14.0', timestamp: '2026-12-08T19:15:00Z', requestId: 'req-bbb-9' }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/catalog/products',
      status: 200,
      time: 65,
      offsetSec: 1,
      resBody: JSON.stringify({ count: 3, currency: 'USD', timestamp: '2026-12-08T19:15:01Z' }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/cart/88412',
      status: 200,
      time: 49,
      offsetSec: 2,
      resBody: JSON.stringify({ id: 88412, subtotalCents: 9800, taxCents: 882, requestId: 'req-bbb-2' }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://prod.acme.dev/v1/checkout/sessions',
      status: 200,
      time: 132,
      offsetSec: 3,
      reqHeaders: [],
      resBody: JSON.stringify({ sessionId: 'cs_prd_998877', status: 'open', taxRate: 0.0825, timestamp: '2026-12-08T19:15:03Z' }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://prod.acme.dev/v1/checkout/sessions/cs_prd_998877/confirm?apiVersion=2025-09&fallback=true',
      status: 500,
      time: 480,
      offsetSec: 4,
      reqHeaders: [],
      reqBody: JSON.stringify({ captureMethod: 'manual', retryCount: 2 }),
      resBody: JSON.stringify({
        status: 'failed',
        error: 'GATEWAY_TIMEOUT',
        retryable: true,
        timestamp: '2026-12-08T19:15:04Z',
      }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/orders/88412',
      status: 403,
      time: 52,
      offsetSec: 5,
      resBody: JSON.stringify({ error: 'FORBIDDEN_SCOPE', requiredScope: 'orders:read', requestId: 'req-bbb-5' }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/shipping/rates',
      status: 200,
      time: 58,
      offsetSec: 6,
      resBody: JSON.stringify({ standardCents: 500, expressCents: 1800 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/users/usr_7741/preferences',
      status: 200,
      time: 33,
      offsetSec: 7,
      resBody: JSON.stringify({ locale: 'en-US', marketingOptIn: false }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://prod.acme.dev/v1/coupons/validate',
      status: 200,
      time: 41,
      offsetSec: 8,
      resBody: JSON.stringify({ code: 'BUILD2026', valid: true, discountPct: 15 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/invoices/inv_7741',
      status: 200,
      time: 55,
      offsetSec: 9,
      resBody: JSON.stringify({ paid: true, amountCents: 10682 }),
    }),
    createEntry({
      method: 'GET',
      url: 'https://prod.acme.dev/v1/flags',
      status: 200,
      time: 22,
      offsetSec: 10,
      resBody: JSON.stringify({ v2TaxEngine: false, instantPayout: true }),
    }),
    createEntry({
      method: 'POST',
      url: 'https://prod.acme.dev/v1/telemetry',
      status: 200,
      time: 20,
      offsetSec: 11,
      resBody: JSON.stringify({ ok: true }),
    }),
  ];

  return {
    a: {
      log: {
        version: '1.2',
        creator: { name: 'HarVault Demo Cartridge 02 (Staging)', version: '2.0' },
        entries: stagingEntries,
      },
    },
    b: {
      log: {
        version: '1.2',
        creator: { name: 'HarVault Demo Cartridge 02 (Prod)', version: '2.0' },
        entries: prodEntries,
      },
    },
  };
}

export function harToArrayBuffer(doc: HarDocument): ArrayBuffer {
  const bytes = new TextEncoder().encode(JSON.stringify(doc));
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}
