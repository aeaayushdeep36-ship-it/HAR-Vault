export interface ParsedCookiePair {
  name: string;
  value: string;
  wasQuoted: boolean;
}

export interface CookieAttribute {
  name: string;
  value?: string;
}

export interface ParsedSetCookie {
  name: string;
  value: string;
  wasQuoted: boolean;
  attributes: CookieAttribute[];
}

export function stripOuterDquotes(value: string): string {
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    return value.slice(1, -1);
  }
  return value;
}

function splitSemicolonRespectingQuotes(input: string): string[] {
  const parts: string[] = [];
  let current = '';
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && inQuotes) {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }
    if (ch === ';' && !inQuotes) {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.length > 0 || parts.length === 0) {
    parts.push(current);
  }
  return parts;
}

export function parseCookieHeader(headerValue: string): ParsedCookiePair[] {
  if (!headerValue || !headerValue.trim()) {
    return [];
  }

  const segments = splitSemicolonRespectingQuotes(headerValue);
  const pairs: ParsedCookiePair[] = [];

  for (const rawSeg of segments) {
    const seg = rawSeg.trim();
    if (!seg) continue;

    const eqIdx = seg.indexOf('=');
    if (eqIdx === -1) {
      pairs.push({ name: seg, value: '', wasQuoted: false });
      continue;
    }

    const name = seg.slice(0, eqIdx).trim();
    const rawVal = seg.slice(eqIdx + 1).trim();
    const wasQuoted =
      rawVal.length >= 2 && rawVal.startsWith('"') && rawVal.endsWith('"');
    const value = wasQuoted ? rawVal.slice(1, -1) : rawVal;

    pairs.push({ name, value, wasQuoted });
  }

  return pairs;
}

export function serializeCookieHeader(pairs: ParsedCookiePair[]): string {
  return pairs
    .map((pair) => {
      const formattedValue =
        pair.wasQuoted && !(pair.value.startsWith('"') && pair.value.endsWith('"'))
          ? `"${pair.value}"`
          : pair.value;
      return pair.name ? `${pair.name}=${formattedValue}` : formattedValue;
    })
    .join('; ');
}

export function parseSetCookieHeader(headerValue: string): ParsedSetCookie | null {
  if (!headerValue || !headerValue.trim()) {
    return null;
  }

  const segments = splitSemicolonRespectingQuotes(headerValue);
  const first = segments[0]?.trim() ?? '';
  if (!first) return null;

  const eqIdx = first.indexOf('=');
  let name: string;
  let rawVal: string;
  if (eqIdx === -1) {
    name = first;
    rawVal = '';
  } else {
    name = first.slice(0, eqIdx).trim();
    rawVal = first.slice(eqIdx + 1).trim();
  }

  const wasQuoted =
    rawVal.length >= 2 && rawVal.startsWith('"') && rawVal.endsWith('"');
  const value = wasQuoted ? rawVal.slice(1, -1) : rawVal;

  const attributes: CookieAttribute[] = [];
  for (let i = 1; i < segments.length; i++) {
    const attrSeg = segments[i].trim();
    if (!attrSeg) continue;
    const attrEq = attrSeg.indexOf('=');
    if (attrEq === -1) {
      attributes.push({ name: attrSeg });
    } else {
      attributes.push({
        name: attrSeg.slice(0, attrEq).trim(),
        value: attrSeg.slice(attrEq + 1).trim(),
      });
    }
  }

  return { name, value, wasQuoted, attributes };
}

export function serializeSetCookieHeader(parsed: ParsedSetCookie): string {
  const formattedValue =
    parsed.wasQuoted &&
    !(parsed.value.startsWith('"') && parsed.value.endsWith('"'))
      ? `"${parsed.value}"`
      : parsed.value;

  const parts: string[] = [`${parsed.name}=${formattedValue}`];
  for (const attr of parsed.attributes) {
    if (attr.value !== undefined) {
      parts.push(`${attr.name}=${attr.value}`);
    } else {
      parts.push(attr.name);
    }
  }
  return parts.join('; ');
}
