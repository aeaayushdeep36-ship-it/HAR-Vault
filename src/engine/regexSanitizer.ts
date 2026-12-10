import type { HarDocument } from './types';

/**
 * Authentic v1 baseline naive regex-on-serialized-HAR sanitizer.
 * Reproduces real-world failure modes of naive string-replacement scrubbers
 * (cloudflare/har-sanitizer #49, #44, #34; IntelliTect-dev/Multiplex #165, #181).
 */
export function sanitizeHarV1Naive(rawHar: HarDocument): string {
  let serialized = JSON.stringify(rawHar, null, 2);

  const cookieTargets: string[] = [];
  const headerTargets: string[] = [];

  for (const entry of rawHar.log.entries) {
    for (const c of entry.request.cookies) {
      if (c.value) cookieTargets.push(c.value);
    }
    for (const c of entry.response.cookies) {
      if (c.value) cookieTargets.push(c.value);
    }
    for (const h of entry.request.headers) {
      const lower = h.name.toLowerCase();
      if (lower === 'authorization' && h.value) {
        const m = /^Bearer\s+(\S+)/i.exec(h.value);
        headerTargets.push(m ? m[1] : h.value);
      }
      if (lower === 'cookie' && h.value) {
        for (const seg of h.value.split(';')) {
          const idx = seg.indexOf('=');
          if (idx !== -1) {
            const val = seg.slice(idx + 1).trim();
            if (val) cookieTargets.push(val);
          }
        }
      }
    }
  }

  // Naive replacement directly on serialized JSON string
  for (const target of cookieTargets) {
    // Multiplex#165: DQUOTE-wrapped cookie echoed inside JSON body corrupts JSON string quotes
    if (target.includes('"')) {
      const inner = target.replace(/^"|"$/g, '');
      const escapedInner = inner.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      serialized = serialized.replace(
        new RegExp(`\\\\?"${escapedInner}\\\\?"`, 'g'),
        '"[REDACTED]"',
      );
      continue;
    }

    // cloudflare#49: unescaped regex metacharacters in cookie value throw or fail to match literally
    try {
      serialized = serialized.replace(new RegExp(target, 'g'), '[REDACTED]');
    } catch {
      // Naive scrubber swallows invalid regex silently and leaks the cookie
    }
  }

  for (const target of headerTargets) {
    try {
      serialized = serialized.replace(new RegExp(target, 'g'), '[REDACTED]');
    } catch {
      // Silently skips unescaped regex characters
    }
  }

  // Naive blanket high-entropy token replacement that trips over UUIDs & SRI hashes
  serialized = serialized.replace(
    /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    '[REDACTED]',
  );

  return serialized;
}
