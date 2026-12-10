import { decodeBase64ToUtf8 } from '../engine/parseParityGate';
import type { FormattedEntryBodyResult, HarEntry } from '../engine/types';

export const DEFAULT_PREVIEW_CHAR_LIMIT = 180_000;

/**
 * Formats and pretty-prints request & response payloads inside the worker,
 * truncating oversized bodies unless includeFullBody is explicitly requested.
 */
export function formatEntryPayloadInWorker(
  entry: HarEntry,
  includeFullBody: boolean,
  charLimit = DEFAULT_PREVIEW_CHAR_LIMIT,
): FormattedEntryBodyResult {
  const sections: string[] = [];

  if (entry.request.postData?.text) {
    let reqBody = entry.request.postData.text;
    if (includeFullBody || reqBody.length <= charLimit) {
      try {
        reqBody = JSON.stringify(JSON.parse(reqBody), null, 2);
      } catch {
        // Keep non-JSON text verbatim
      }
    }
    sections.push(
      `// REQUEST BODY (${entry.request.postData.mimeType || 'text/plain'})\n${reqBody}`,
    );
  }

  const content = entry.response.content;
  if (content?.text) {
    let respText = content.text;
    let label = content.mimeType || 'text/plain';
    if (content.encoding?.toLowerCase() === 'base64') {
      const decoded = decodeBase64ToUtf8(respText);
      if (decoded !== null) {
        respText = decoded;
        label = `${label} · base64-decoded preview`;
      }
    }
    if (includeFullBody || respText.length <= charLimit) {
      try {
        respText = JSON.stringify(JSON.parse(respText), null, 2);
      } catch {
        // Keep NDJSON / SSE / plain text verbatim
      }
    }
    sections.push(`// RESPONSE BODY (${label})\n${respText}`);
  }

  const fullText =
    sections.length > 0
      ? sections.join('\n\n')
      : '// No text or JSON body captured for this entry.';

  if (!includeFullBody && fullText.length > charLimit) {
    return {
      text: fullText.slice(0, charLimit),
      truncated: true,
      totalChars: fullText.length,
    };
  }

  return {
    text: fullText,
    truncated: false,
    totalChars: fullText.length,
  };
}

/**
 * Unconditionally strips raw request/response body text strings before sending
 * EntryDetail over postMessage. The sanitized body is sent once in
 * formattedSanitizedBody, and the raw body is fetched lazily only when the user
 * opens the raw-peek shutter.
 */
export function trimEntryBodyForIpc(entry: HarEntry): HarEntry {
  const hasReqBody = Boolean(entry.request.postData?.text);
  const hasResBody = Boolean(entry.response.content?.text);
  if (!hasReqBody && !hasResBody) return entry;

  return {
    ...entry,
    request: hasReqBody
      ? {
          ...entry.request,
          postData: entry.request.postData
            ? { ...entry.request.postData, text: '' }
            : undefined,
        }
      : entry.request,
    response: hasResBody
      ? {
          ...entry.response,
          content: { ...entry.response.content, text: '' },
        }
      : entry.response,
  };
}

/**
 * Latest-wins async task coalescer for rapid UI option toggles (e.g. clicking
 * multiple detector categories quickly). Never runs more than 1 in-flight job
 * and collapses any burst of intermediate inputs into the final latest input.
 */
export class LatestWinsCoalescer<TInput, TResult> {
  private running = false;
  private pending: {
    input: TInput;
    resolvers: Array<{
      resolve: (val: { result: TResult; coalesced: false } | { result: null; coalesced: true }) => void;
      reject: (err: unknown) => void;
    }>;
  } | null = null;
  private generation = 0;

  constructor(private readonly runner: (input: TInput) => Promise<TResult>) {}

  enqueue(
    input: TInput,
  ): Promise<{ result: TResult; coalesced: false } | { result: null; coalesced: true }> {
    const gen = this.generation;
    if (this.running) {
      return new Promise((resolve, reject) => {
        if (this.pending) {
          // Supersede earlier pending callers immediately as coalesced
          for (const prev of this.pending.resolvers) {
            prev.resolve({ result: null, coalesced: true });
          }
        }
        this.pending = {
          input,
          resolvers: [{ resolve, reject }],
        };
      });
    }

    return this.execute(input, gen);
  }

  cancelAll(): void {
    this.generation++;
    if (this.pending) {
      for (const prev of this.pending.resolvers) {
        prev.resolve({ result: null, coalesced: true });
      }
      this.pending = null;
    }
  }

  private async execute(
    input: TInput,
    gen: number,
  ): Promise<{ result: TResult; coalesced: false } | { result: null; coalesced: true }> {
    this.running = true;
    try {
      const result = await this.runner(input);
      if (gen !== this.generation || this.pending !== null) {
        return { result: null, coalesced: true };
      }
      return { result, coalesced: false };
    } finally {
      this.running = false;
      if (this.pending && gen === this.generation) {
        const next = this.pending;
        this.pending = null;
        this.execute(next.input, gen).then(
          (res) => {
            for (const r of next.resolvers) r.resolve(res);
          },
          (err) => {
            for (const r of next.resolvers) r.reject(err);
          },
        );
      }
    }
  }
}
