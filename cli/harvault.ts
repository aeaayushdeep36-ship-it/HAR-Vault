#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import {
  computeHarDiff,
  sanitizeHarDocument,
  verifyAlreadySanitizedHar,
  type HarDocument,
  type SanitizeOptions,
} from '../src/engine/index.ts';

const gunzipAsync = promisify(zlib.gunzip);
const gzipAsync = promisify(zlib.gzip);

export interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
};

const MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024;

async function readHarFile(filePath: string): Promise<HarDocument> {
  const resolved = path.resolve(filePath);
  const rawBuf = await fs.readFile(resolved);
  const isGzip =
    resolved.toLowerCase().endsWith('.gz') ||
    (rawBuf.length >= 2 && rawBuf[0] === 0x1f && rawBuf[1] === 0x8b);
  const text = isGzip
    ? (await gunzipAsync(rawBuf, { maxOutputLength: MAX_DECOMPRESSED_BYTES })).toString('utf8')
    : rawBuf.toString('utf8');
  const parsed = JSON.parse(text) as HarDocument;
  if (!parsed || typeof parsed !== 'object' || !parsed.log || !Array.isArray(parsed.log.entries)) {
    throw new Error(`Invalid HAR 1.2 file: ${filePath}`);
  }
  return parsed;
}

async function readRuleProfile(profilePath: string): Promise<Partial<SanitizeOptions>> {
  const raw = await fs.readFile(path.resolve(profilePath), 'utf8');
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid rule profile JSON (expected object): ${profilePath}`);
  }
  return parsed as Partial<SanitizeOptions>;
}

function printUsage(io: CliIo) {
  io.stdout(`HarVault CLI (@harvault/engine)

Usage:
  harvault sanitize <input.har[.gz]> [-o <out.har[.gz]>] [--gzip] [--profile <rules.json>] [--verify-only] [--json]
  harvault diff <baseline.har[.gz]> <candidate.har[.gz]> [--fail-on-regression] [--max-latency-delta-ms <N>] [--include-volatile] [-o <report.json>] [--json]
`);
}

export async function runHarVaultCli(argv: string[], io: CliIo = DEFAULT_IO): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '-h' || command === '--help') {
    printUsage(io);
    return 0;
  }

  if (command === 'sanitize') {
    let inputPath = '';
    let outputPath = '';
    let profilePath = '';
    let forceGzip = false;
    let verifyOnly = false;
    let jsonOut = false;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '-o' || arg === '--out') {
        outputPath = rest[++i] ?? '';
      } else if (arg === '--profile') {
        profilePath = rest[++i] ?? '';
      } else if (arg === '--gzip') {
        forceGzip = true;
      } else if (arg === '--verify-only') {
        verifyOnly = true;
      } else if (arg === '--json') {
        jsonOut = true;
      } else if (!arg.startsWith('-') && !inputPath) {
        inputPath = arg;
      }
    }

    if (!inputPath) {
      io.stderr('Error: missing input HAR path.');
      return 2;
    }

    try {
      const doc = await readHarFile(inputPath);
      const profileOpts = profilePath ? await readRuleProfile(profilePath) : undefined;

      if (verifyOnly) {
        const verifyRes = verifyAlreadySanitizedHar(doc, profileOpts);
        if (jsonOut) {
          io.stdout(JSON.stringify(verifyRes, null, 2));
        } else if (verifyRes.ok) {
          io.stdout(
            `PASS: ${inputPath} (${verifyRes.entryCount} entries · 100.0% parity · 0 leaks)`,
          );
        } else {
          io.stderr(`FAIL: ${verifyRes.reasons.join(' ')}`);
        }
        return verifyRes.ok ? 0 : 2;
      }

      const result = sanitizeHarDocument(doc, profileOpts);
      const gatePassed =
        result.audit.parseParity.parityPercent === 100 &&
        result.audit.parseParity.devToolsCompatible &&
        result.audit.leakGate.passed;

      if (!gatePassed) {
        io.stderr(
          `Gate failed: parity=${result.audit.parseParity.parityPercent.toFixed(1)}% leaks=${result.audit.leakGate.residualLeaks.length}`,
        );
        return 2;
      }

      const useGzip = forceGzip || outputPath.toLowerCase().endsWith('.gz');
      const resolvedOut =
        outputPath ||
        inputPath.replace(/\.har(\.gz)?$/i, '') + (useGzip ? '.sanitized.har.gz' : '.sanitized.har');
      const serialized = JSON.stringify(result.sanitized, null, 2);
      const bytes = useGzip ? await gzipAsync(Buffer.from(serialized, 'utf8')) : Buffer.from(serialized, 'utf8');
      await fs.writeFile(path.resolve(resolvedOut), bytes);

      const summary = {
        input: inputPath,
        output: resolvedOut,
        gzip: useGzip,
        bytesWritten: bytes.length,
        entries: result.sanitized.log.entries.length,
        secretsRedacted: result.audit.totalSecretsRedacted,
        uniqueSecrets: result.audit.uniqueSecrets,
        parseParityPercent: result.audit.parseParity.parityPercent,
        residualLeaks: result.audit.leakGate.residualLeaks.length,
        processingMs: Number(result.audit.processingMs.toFixed(1)),
      };

      if (jsonOut) {
        io.stdout(JSON.stringify(summary, null, 2));
      } else {
        io.stdout(
          `Sanitized ${summary.entries} entries -> ${summary.output} (${summary.secretsRedacted} secrets redacted, ${summary.parseParityPercent.toFixed(1)}% parity, 0 leaks, ${summary.processingMs} ms)`,
        );
      }
      return 0;
    } catch (err) {
      io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
  }

  if (command === 'diff') {
    const positionals: string[] = [];
    let failOnRegression = false;
    let includeVolatile = false;
    let maxLatencyDeltaMs: number | null = null;
    let outputPath = '';
    let jsonOut = false;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--fail-on-regression') {
        failOnRegression = true;
      } else if (arg === '--include-volatile') {
        includeVolatile = true;
      } else if (arg === '--max-latency-delta-ms') {
        const val = Number(rest[++i]);
        if (!Number.isNaN(val) && val >= 0) maxLatencyDeltaMs = val;
      } else if (arg === '-o' || arg === '--out') {
        outputPath = rest[++i] ?? '';
      } else if (arg === '--json') {
        jsonOut = true;
      } else if (!arg.startsWith('-')) {
        positionals.push(arg);
      }
    }

    if (positionals.length < 2) {
      io.stderr('Error: diff requires <baseline.har> and <candidate.har>.');
      return 2;
    }

    try {
      const [rawA, rawB] = await Promise.all([
        readHarFile(positionals[0]),
        readHarFile(positionals[1]),
      ]);
      const sanA = sanitizeHarDocument(rawA).sanitized;
      const sanB = sanitizeHarDocument(rawB).sanitized;
      const diff = computeHarDiff(
        sanA,
        sanB,
        path.basename(positionals[0]),
        path.basename(positionals[1]),
        !includeVolatile,
      );

      const latencyRegressions =
        maxLatencyDeltaMs !== null
          ? diff.summary.items.filter((i) => (i.latencyDeltaMs ?? 0) > maxLatencyDeltaMs)
          : [];

      const report = {
        fileNameA: diff.summary.fileNameA,
        fileNameB: diff.summary.fileNameB,
        matchedCount: diff.summary.matchedCount,
        onlyACount: Math.max(0, diff.summary.totalA - diff.summary.matchedCount),
        onlyBCount: Math.max(0, diff.summary.totalB - diff.summary.matchedCount),
        statusRegressions: diff.summary.statusRegressions,
        latencyRegressions: latencyRegressions.length,
        volatileIgnored: !includeVolatile,
        items: diff.summary.items,
      };

      if (outputPath) {
        await fs.writeFile(path.resolve(outputPath), JSON.stringify(report, null, 2), 'utf8');
      }

      if (jsonOut) {
        io.stdout(JSON.stringify(report, null, 2));
      } else {
        io.stdout(
          `Diff ${report.fileNameA} -> ${report.fileNameB}: ${report.matchedCount} matched, ${report.statusRegressions} status regressions${maxLatencyDeltaMs !== null ? `, ${report.latencyRegressions} latency regressions (>${maxLatencyDeltaMs}ms)` : ''}`,
        );
      }

      const failed =
        (failOnRegression && report.statusRegressions > 0) ||
        (maxLatencyDeltaMs !== null && latencyRegressions.length > 0);
      return failed ? 1 : 0;
    } catch (err) {
      io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
  }

  io.stderr(`Unknown command: ${command}`);
  printUsage(io);
  return 2;
}

// Execute when invoked directly from Node / tsx
const isDirectEntry =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  path.resolve(process.argv[1]).endsWith(path.join('cli', 'harvault.ts'));

if (isDirectEntry) {
  void runHarVaultCli(process.argv.slice(2)).then((code) => {
    process.exit(code);
  });
}
