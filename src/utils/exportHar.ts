export type HarExportFormat = 'har' | 'har.gz';

export interface HarExportResult {
  method: 'fs-stream' | 'blob-download' | 'cancelled';
  fileName: string;
  compressed: boolean;
}

interface SaveFilePickerOptions {
  suggestedName?: string;
  types?: Array<{
    description?: string;
    accept: Record<string, string[]>;
  }>;
}

interface FileSystemFileHandleLike {
  createWritable: () => Promise<WritableStream<Uint8Array>>;
}

type ShowSaveFilePickerFn = (
  options?: SaveFilePickerOptions,
) => Promise<FileSystemFileHandleLike>;

export function supportsGzipCompressionStream(): boolean {
  return typeof CompressionStream !== 'undefined';
}

export function supportsFileSystemAccess(): boolean {
  return typeof window !== 'undefined' && typeof (window as unknown as { showSaveFilePicker?: unknown }).showSaveFilePicker === 'function';
}

/**
 * Builds a ReadableStream of bytes for a HAR Blob, optionally piped through
 * native CompressionStream('gzip') for streaming .har.gz output.
 */
export function buildExportStream(
  plainHarBlob: Blob,
  format: HarExportFormat,
): { stream: ReadableStream<Uint8Array>; compressed: boolean } {
  const sourceStream = plainHarBlob.stream() as ReadableStream<Uint8Array>;
  if (format === 'har.gz' && supportsGzipCompressionStream()) {
    const gzipStream = new CompressionStream('gzip');
    return {
      stream: sourceStream.pipeThrough(gzipStream as unknown as ReadableWritablePair<Uint8Array, Uint8Array>),
      compressed: true,
    };
  }
  return {
    stream: sourceStream,
    compressed: false,
  };
}

/**
 * Exports a sanitized HAR either as plain .har or gzip-compressed .har.gz.
 * Prefers File System Access API (`showSaveFilePicker`) streaming directly to disk
 * without buffering the full output in RAM, falling back cleanly to Blob download
 * inside iframes or browsers without File System Access support.
 */
export async function exportSanitizedHarFile(
  plainHarBlob: Blob,
  originalFileName: string,
  format: HarExportFormat = 'har',
): Promise<HarExportResult> {
  const baseName = originalFileName
    .replace(/^.*[\\/]/, '')
    .replace(/\.har(\.gz)?$/i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120);
  const cleanBase = baseName || 'capture';
  const useGzip = format === 'har.gz' && supportsGzipCompressionStream();
  const suggestedName = `${cleanBase}.sanitized.${useGzip ? 'har.gz' : 'har'}`;

  const picker = (window as unknown as { showSaveFilePicker?: ShowSaveFilePickerFn })
    .showSaveFilePicker;

  if (typeof picker === 'function') {
    try {
      const handle = await picker({
        suggestedName,
        types: useGzip
          ? [{ description: 'Gzipped Sanitized HAR Archive', accept: { 'application/gzip': ['.har.gz', '.gz'] } }]
          : [{ description: 'Sanitized HTTP Archive (HAR 1.2)', accept: { 'application/json': ['.har'] } }],
      });
      const writable = await handle.createWritable();
      const { stream } = buildExportStream(plainHarBlob, useGzip ? 'har.gz' : 'har');
      await stream.pipeTo(writable);
      return {
        method: 'fs-stream',
        fileName: suggestedName,
        compressed: useGzip,
      };
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return { method: 'cancelled', fileName: suggestedName, compressed: useGzip };
      }
      // Inside cross-origin iframes showSaveFilePicker throws SecurityError — fall through to Blob download
    }
  }

  let outBlob = plainHarBlob;
  if (useGzip) {
    const { stream } = buildExportStream(plainHarBlob, 'har.gz');
    outBlob = await new Response(stream).blob();
  }

  const url = URL.createObjectURL(outBlob);
  const a = document.createElement('a');
  a.href = url;
  a.download = suggestedName;
  a.click();
  URL.revokeObjectURL(url);

  return {
    method: 'blob-download',
    fileName: suggestedName,
    compressed: useGzip,
  };
}
