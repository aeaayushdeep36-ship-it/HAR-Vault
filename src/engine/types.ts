export interface HarNameValue {
  name: string;
  value: string;
  comment?: string;
}

export interface HarCookie {
  name: string;
  value: string;
  path?: string;
  domain?: string;
  expires?: string | null;
  httpOnly?: boolean;
  secure?: boolean;
  comment?: string;
}

export interface HarPostParam {
  name: string;
  value?: string;
  fileName?: string;
  contentType?: string;
  comment?: string;
}

export interface HarPostData {
  mimeType: string;
  text?: string;
  params?: HarPostParam[];
  comment?: string;
}

export interface HarContent {
  size: number;
  compression?: number;
  mimeType: string;
  text?: string;
  encoding?: string;
  comment?: string;
}

export interface HarRequest {
  method: string;
  url: string;
  httpVersion: string;
  cookies: HarCookie[];
  headers: HarNameValue[];
  queryString: HarNameValue[];
  postData?: HarPostData;
  headersSize: number;
  bodySize: number;
  comment?: string;
}

export interface HarResponse {
  status: number;
  statusText: string;
  httpVersion: string;
  cookies: HarCookie[];
  headers: HarNameValue[];
  content: HarContent;
  redirectURL: string;
  headersSize: number;
  bodySize: number;
  comment?: string;
}

export interface HarTimings {
  blocked?: number;
  dns?: number;
  connect?: number;
  send: number;
  wait: number;
  receive: number;
  ssl?: number;
  comment?: string;
}

export interface HarWebSocketMessage {
  type: 'send' | 'receive';
  time: number;
  opcode: number;
  data: string;
}

export interface HarEntry {
  pageref?: string;
  startedDateTime: string;
  time: number;
  request: HarRequest;
  response: HarResponse;
  cache: Record<string, unknown>;
  timings: HarTimings;
  serverIPAddress?: string;
  connection?: string;
  comment?: string;
  _initiator?: Record<string, unknown>;
  _resourceType?: string;
  _webSocketMessages?: HarWebSocketMessage[];
}

export interface HarPage {
  startedDateTime: string;
  id: string;
  title: string;
  pageTimings: Record<string, unknown>;
  comment?: string;
}

export interface HarLog {
  version: string;
  creator: { name: string; version: string; comment?: string };
  browser?: { name: string; version: string; comment?: string };
  pages?: HarPage[];
  entries: HarEntry[];
  comment?: string;
}

export interface HarDocument {
  log: HarLog;
}

export type SecretCategory =
  | 'JWT'
  | 'COOKIE'
  | 'BEARER'
  | 'API_KEY'
  | 'QUERY_SECRET'
  | 'JSON_SECRET'
  | 'ENTROPY'
  | 'URL_USERINFO'
  | 'CUSTOM';

export interface SanitizeOptions {
  fullJwtRedaction: boolean;
  entropyThreshold: number;
  enabledCategories: Record<SecretCategory, boolean>;
  customHeaderNames: string[];
  disabledTokens: string[];
}

export const DEFAULT_SANITIZE_OPTIONS: SanitizeOptions = {
  fullJwtRedaction: true,
  entropyThreshold: 3.5,
  enabledCategories: {
    JWT: true,
    COOKIE: true,
    BEARER: true,
    API_KEY: true,
    QUERY_SECRET: true,
    JSON_SECRET: true,
    ENTROPY: true,
    URL_USERINFO: true,
    CUSTOM: true,
  },
  customHeaderNames: [],
  disabledTokens: [],
};

export interface SecretLedgerEntry {
  token: string;
  category: SecretCategory;
  maskedPreview: string;
  occurrences: number;
  entryIndices: number[];
  firstSeenField: string;
  rawLength: number;
}

export interface RedactionSpan {
  entryIndex: number;
  location: string;
  token: string;
  category: SecretCategory;
}

export interface ParseParityReport {
  totalJsonBodies: number;
  validBefore: number;
  validAfter: number;
  parityPercent: number;
  brokenEntries: Array<{ entryIndex: number; location: string; error: string }>;
  devToolsCompatible: boolean;
  devToolsIssues: string[];
}

export interface LeakGateReport {
  residualLeaks: Array<{
    entryIndex: number;
    location: string;
    matchedToken: string;
    encoding: 'raw' | 'url-decoded' | 'base64-decoded';
  }>;
  passed: boolean;
}

export interface AuditReport {
  parseParity: ParseParityReport;
  leakGate: LeakGateReport;
  totalSecretsRedacted: number;
  uniqueSecrets: number;
  processingMs: number;
  chromePreSanitizedWarning: boolean;
}

export interface EntrySummary {
  index: number;
  method: string;
  url: string;
  path: string;
  normalizedPath: string;
  origin: string;
  status: number;
  mimeType: string;
  size: number;
  timeMs: number;
  startedDateTime: string;
  secretCount: number;
  tokens: string[];
}

export interface EntryDetail {
  index: number;
  raw: HarEntry;
  sanitized: HarEntry;
  spans: RedactionSpan[];
}

export interface SanitizeSessionSummary {
  fileName: string;
  byteSize: number;
  entryCount: number;
  entries: EntrySummary[];
  ledger: SecretLedgerEntry[];
  audit: AuditReport;
}

export interface HarDiffSummaryItem {
  id: string;
  method: string;
  normalizedPath: string;
  matchState: 'matched' | 'only-a' | 'only-b';
  entryIndexA: number | null;
  entryIndexB: number | null;
  statusA: number | null;
  statusB: number | null;
  statusChanged: boolean;
  timeA: number | null;
  timeB: number | null;
  latencyDeltaMs: number | null;
  headerChanges: number;
  bodyAdded: number;
  bodyRemoved: number;
  bodyChanged: number;
}

export interface HeaderDiffRow {
  name: string;
  valueA?: string;
  valueB?: string;
  state: 'added' | 'removed' | 'changed' | 'unchanged';
}

export interface HarDiffDetail {
  id: string;
  method: string;
  normalizedPath: string;
  entryA: HarEntry | null;
  entryB: HarEntry | null;
  headerDiffs: HeaderDiffRow[];
  bodyDelta: unknown | null;
  bodyA: unknown | null;
  bodyB: unknown | null;
  volatileIgnored: boolean;
}

export interface DiffSessionSummary {
  fileNameA: string;
  fileNameB: string;
  totalA: number;
  totalB: number;
  matchedCount: number;
  statusRegressions: number;
  items: HarDiffSummaryItem[];
  processingMs: number;
}

export interface TortureCaseResult {
  id: string;
  name: string;
  issueRef: string;
  description: string;
  v1Passed: boolean;
  v1FailureReason?: string;
  v2Passed: boolean;
  v2FailureReason?: string;
  parseParityOk: boolean;
  residualLeaks: number;
  durationMs: number;
}

export interface HarWorkerApi {
  ingestAndSanitize(
    buffer: ArrayBuffer,
    fileName: string,
    options?: Partial<SanitizeOptions>
  ): Promise<SanitizeSessionSummary>;
  reSanitize(options: Partial<SanitizeOptions>): Promise<SanitizeSessionSummary>;
  getEntryDetail(index: number): Promise<EntryDetail>;
  exportSanitizedHar(pretty?: boolean): Promise<Blob>;
  ingestDiff(
    bufferA: ArrayBuffer,
    fileNameA: string,
    bufferB: ArrayBuffer,
    fileNameB: string,
    useSanitized?: boolean,
    ignoreVolatile?: boolean
  ): Promise<DiffSessionSummary>;
  reDiff(ignoreVolatile: boolean): Promise<DiffSessionSummary>;
  getDiffDetail(itemId: string, ignoreVolatile?: boolean): Promise<HarDiffDetail>;
  runTortureSuite(): Promise<TortureCaseResult[]>;
}
