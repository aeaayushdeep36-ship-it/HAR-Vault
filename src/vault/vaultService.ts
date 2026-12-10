import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  type Timestamp,
} from 'firebase/firestore';
import { auth, db, handleFirestoreError, OperationType } from '../firebase';
import type {
  DiffSessionSummary,
  HarDocument,
  SanitizeOptions,
  SanitizeSessionSummary,
  SecretCategory,
} from '../engine/types';

export type VaultVisibility = 'private' | 'shared';

export interface VaultSnapshotRecord {
  id: string;
  ownerId: string;
  ownerName: string;
  fileName: string;
  entryCount: number;
  totalSecretsRedacted: number;
  uniqueSecrets: number;
  parseParityPercent: number;
  residualLeaks: number;
  sha256: string;
  attestation: string;
  visibility: VaultVisibility;
  shareNote: string;
  sanitizedEntriesPreview: Array<{
    index: number;
    method: string;
    path: string;
    status: number;
    timeMs: number;
    secretCount: number;
  }>;
  ledgerSummary: Array<{
    token: string;
    category: string;
    occurrences: number;
  }>;
  createdAt?: Timestamp | null;
  updatedAt?: Timestamp | null;
}

export interface DiffReportRecord {
  id: string;
  ownerId: string;
  ownerName: string;
  fileNameA: string;
  fileNameB: string;
  matchedCount: number;
  onlyACount: number;
  onlyBCount: number;
  statusRegressions: number;
  volatileIgnored: boolean;
  sha256: string;
  attestation: string;
  visibility: VaultVisibility;
  releaseTag: string;
  itemsPreview: Array<{
    id: string;
    method: string;
    normalizedPath: string;
    statusA: number | null;
    statusB: number | null;
    statusChanged: boolean;
    latencyDeltaMs: number | null;
    bodyAdded: number;
    bodyChanged: number;
    bodyRemoved: number;
  }>;
  createdAt?: Timestamp | null;
  updatedAt?: Timestamp | null;
}

export interface RuleProfileRecord {
  id: string;
  ownerId: string;
  name: string;
  orgTag: string;
  fullJwtRedaction: boolean;
  entropyThreshold: number;
  customHeaderNames: string[];
  customRegexPatterns: string[];
  allowlistValues: string[];
  enabledCategories: Record<SecretCategory, boolean>;
  createdAt?: Timestamp | null;
  updatedAt?: Timestamp | null;
}

function makeDocId(prefix: string): string {
  const bytes = new Uint8Array(9);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${hex}`;
}

function safeDisplayName(): string {
  const raw = auth.currentUser?.displayName?.trim() || 'Vault Operator';
  return raw.slice(0, 80);
}

async function safeReadJson<T>(res: Response): Promise<T | null> {
  try {
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

function timestampMillis(ts?: Timestamp | null): number {
  if (!ts) return 0;
  return typeof ts.toMillis === 'function' ? ts.toMillis() : 0;
}

/**
 * Step 1: Sends ONLY the already-sanitized HAR document to our Express server
 * so the server re-runs Pass 1–3 leak & parity verification and signs an attestation.
 */
async function verifyHarWithServer(
  fileName: string,
  sanitizedHar: HarDocument,
  options: SanitizeOptions,
): Promise<{ sha256: string; attestation: string }> {
  const res = await fetch('/api/vault/verify-har', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fileName, har: sanitizedHar, options }),
  });
  const data = await safeReadJson<{
    verified?: boolean;
    sha256?: string;
    attestation?: string;
    reasons?: string[];
  }>(res);
  if (!res.ok || !data?.verified || !data.sha256 || !data.attestation) {
    throw new Error(
      data?.reasons?.join(' ') || `Server verification rejected payload (HTTP ${res.status}).`,
    );
  }
  return { sha256: data.sha256, attestation: data.attestation };
}

async function verifyDiffWithServer(payload: {
  fileNameA: string;
  fileNameB: string;
  releaseTag: string;
  itemsPreview: Array<{ method: string; normalizedPath: string }>;
}): Promise<{ sha256: string; attestation: string }> {
  const res = await fetch('/api/vault/verify-diff', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await safeReadJson<{
    verified?: boolean;
    sha256?: string;
    attestation?: string;
    reasons?: string[];
  }>(res);
  if (!res.ok || !data?.verified || !data.sha256 || !data.attestation) {
    throw new Error(
      data?.reasons?.join(' ') || `Server diff verification rejected payload (HTTP ${res.status}).`,
    );
  }
  return { sha256: data.sha256, attestation: data.attestation };
}

export async function publishSanitizedSnapshot(
  session: SanitizeSessionSummary,
  sanitizedHar: HarDocument,
  options: SanitizeOptions,
  visibility: VaultVisibility,
  shareNote: string,
): Promise<VaultSnapshotRecord> {
  const user = auth.currentUser;
  if (!user) throw new Error('Sign in with Google to publish to the Sanitized Vault.');
  if (
    session.audit.parseParity.parityPercent !== 100 ||
    !session.audit.parseParity.devToolsCompatible ||
    !session.audit.leakGate.passed
  ) {
    throw new Error('Client Pass 3 gate failed: refusing to transmit unverified capture.');
  }

  const { sha256, attestation } = await verifyHarWithServer(
    session.fileName,
    sanitizedHar,
    options,
  );

  const id = makeDocId('snap');
  const path = `vaultSnapshots/${id}`;
  const docPayload = {
    ownerId: user.uid,
    ownerName: safeDisplayName(),
    fileName: session.fileName.slice(0, 200),
    entryCount: session.entryCount,
    totalSecretsRedacted: session.audit.totalSecretsRedacted,
    uniqueSecrets: session.audit.uniqueSecrets,
    parseParityPercent: 100,
    residualLeaks: 0,
    sha256,
    attestation,
    visibility,
    shareNote: shareNote.trim().slice(0, 400),
    sanitizedEntriesPreview: session.entries.slice(0, 100).map((e) => ({
      index: e.index,
      method: e.method.slice(0, 16),
      path: e.path.slice(0, 240),
      status: e.status,
      timeMs: e.timeMs,
      secretCount: e.secretCount,
    })),
    ledgerSummary: session.ledger.slice(0, 50).map((l) => ({
      token: l.token.slice(0, 48),
      category: l.category,
      occurrences: l.occurrences,
    })),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'vaultSnapshots', id), docPayload);
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }

  return {
    id,
    ...docPayload,
    createdAt: null,
    updatedAt: null,
  };
}

export async function publishDiffReport(
  summary: DiffSessionSummary,
  volatileIgnored: boolean,
  visibility: VaultVisibility,
  releaseTag: string,
): Promise<DiffReportRecord> {
  const user = auth.currentUser;
  if (!user) throw new Error('Sign in with Google to save Diff reports.');

  const cleanTag = releaseTag.trim().slice(0, 100);
  const itemsPreview = summary.items.slice(0, 100).map((i) => ({
    id: i.id.slice(0, 80),
    method: i.method.slice(0, 16),
    normalizedPath: i.normalizedPath.slice(0, 240),
    statusA: i.statusA,
    statusB: i.statusB,
    statusChanged: i.statusChanged,
    latencyDeltaMs: i.latencyDeltaMs,
    bodyAdded: i.bodyAdded,
    bodyChanged: i.bodyChanged,
    bodyRemoved: i.bodyRemoved,
  }));

  const { sha256, attestation } = await verifyDiffWithServer({
    fileNameA: summary.fileNameA.slice(0, 200),
    fileNameB: summary.fileNameB.slice(0, 200),
    releaseTag: cleanTag,
    itemsPreview: itemsPreview.map((i) => ({
      method: i.method,
      normalizedPath: i.normalizedPath,
    })),
  });

  const id = makeDocId('diff');
  const path = `diffReports/${id}`;
  const docPayload = {
    ownerId: user.uid,
    ownerName: safeDisplayName(),
    fileNameA: summary.fileNameA.slice(0, 200),
    fileNameB: summary.fileNameB.slice(0, 200),
    matchedCount: summary.matchedCount,
    onlyACount: Math.max(0, summary.totalA - summary.matchedCount),
    onlyBCount: Math.max(0, summary.totalB - summary.matchedCount),
    statusRegressions: summary.statusRegressions,
    volatileIgnored,
    sha256,
    attestation,
    visibility,
    releaseTag: cleanTag,
    itemsPreview,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'diffReports', id), docPayload);
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }

  return {
    id,
    ...docPayload,
    createdAt: null,
    updatedAt: null,
  };
}

export async function listMyVaultSnapshots(): Promise<VaultSnapshotRecord[]> {
  const uid = auth.currentUser?.uid;
  if (!uid) return [];
  try {
    const q = query(collection(db, 'vaultSnapshots'), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => ({ id: d.id, ...(d.data() as Omit<VaultSnapshotRecord, 'id'>) }))
      .sort((a, b) => timestampMillis(b.createdAt) - timestampMillis(a.createdAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'vaultSnapshots');
  }
}

export async function listMyDiffReports(): Promise<DiffReportRecord[]> {
  const uid = auth.currentUser?.uid;
  if (!uid) return [];
  try {
    const q = query(collection(db, 'diffReports'), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => ({ id: d.id, ...(d.data() as Omit<DiffReportRecord, 'id'>) }))
      .sort((a, b) => timestampMillis(b.createdAt) - timestampMillis(a.createdAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'diffReports');
  }
}

export async function listMyRuleProfiles(): Promise<RuleProfileRecord[]> {
  const uid = auth.currentUser?.uid;
  if (!uid) return [];
  try {
    const q = query(collection(db, 'ruleProfiles'), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => ({ id: d.id, ...(d.data() as Omit<RuleProfileRecord, 'id'>) }))
      .sort((a, b) => timestampMillis(b.createdAt) - timestampMillis(a.createdAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'ruleProfiles');
  }
}

export async function getSharedVaultSnapshot(id: string): Promise<VaultSnapshotRecord | null> {
  const path = `vaultSnapshots/${id}`;
  try {
    const snap = await getDoc(doc(db, 'vaultSnapshots', id));
    if (!snap.exists()) return null;
    return { id: snap.id, ...(snap.data() as Omit<VaultSnapshotRecord, 'id'>) };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function getSharedDiffReport(id: string): Promise<DiffReportRecord | null> {
  const path = `diffReports/${id}`;
  try {
    const snap = await getDoc(doc(db, 'diffReports', id));
    if (!snap.exists()) return null;
    return { id: snap.id, ...(snap.data() as Omit<DiffReportRecord, 'id'>) };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function toggleSnapshotVisibility(
  id: string,
  visibility: VaultVisibility,
): Promise<void> {
  if (!auth.currentUser) throw new Error('Sign in required to update snapshot visibility.');
  const path = `vaultSnapshots/${id}`;
  try {
    await updateDoc(doc(db, 'vaultSnapshots', id), {
      visibility,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function toggleDiffVisibility(
  id: string,
  visibility: VaultVisibility,
): Promise<void> {
  if (!auth.currentUser) throw new Error('Sign in required to update diff report visibility.');
  const path = `diffReports/${id}`;
  try {
    await updateDoc(doc(db, 'diffReports', id), {
      visibility,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteVaultSnapshot(id: string): Promise<void> {
  if (!auth.currentUser) throw new Error('Sign in required to delete snapshot.');
  const path = `vaultSnapshots/${id}`;
  try {
    await deleteDoc(doc(db, 'vaultSnapshots', id));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function deleteDiffReport(id: string): Promise<void> {
  if (!auth.currentUser) throw new Error('Sign in required to delete diff report.');
  const path = `diffReports/${id}`;
  try {
    await deleteDoc(doc(db, 'diffReports', id));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function saveRuleProfile(
  name: string,
  orgTag: string,
  options: SanitizeOptions,
  existingId?: string,
): Promise<RuleProfileRecord> {
  const user = auth.currentUser;
  if (!user) throw new Error('Sign in with Google to sync organization rule profiles.');

  const cleanName = name.trim().slice(0, 80);
  if (!cleanName) throw new Error('Rule profile name is required.');

  const boundedHeaders = (options.customHeaderNames ?? [])
    .map((h) => h.trim().slice(0, 80))
    .filter(Boolean)
    .slice(0, 30);
  const boundedRegexes = (options.customRegexPatterns ?? [])
    .map((r) => r.trim().slice(0, 200))
    .filter(Boolean)
    .slice(0, 20);
  const boundedAllowlist = (options.allowlistValues ?? [])
    .map((a) => a.trim().slice(0, 200))
    .filter(Boolean)
    .slice(0, 50);

  const id = existingId || makeDocId('prof');
  const path = `ruleProfiles/${id}`;
  const clampedEntropy = Math.max(2.0, Math.min(6.0, Number(options.entropyThreshold) || 3.5));

  if (existingId) {
    try {
      await updateDoc(doc(db, 'ruleProfiles', id), {
        name: cleanName,
        orgTag: orgTag.trim().slice(0, 64),
        fullJwtRedaction: Boolean(options.fullJwtRedaction),
        entropyThreshold: clampedEntropy,
        customHeaderNames: boundedHeaders,
        customRegexPatterns: boundedRegexes,
        allowlistValues: boundedAllowlist,
        enabledCategories: options.enabledCategories,
        updatedAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, path);
    }
  } else {
    try {
      await setDoc(doc(db, 'ruleProfiles', id), {
        ownerId: user.uid,
        name: cleanName,
        orgTag: orgTag.trim().slice(0, 64),
        fullJwtRedaction: Boolean(options.fullJwtRedaction),
        entropyThreshold: clampedEntropy,
        customHeaderNames: boundedHeaders,
        customRegexPatterns: boundedRegexes,
        allowlistValues: boundedAllowlist,
        enabledCategories: options.enabledCategories,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, path);
    }
  }

  return {
    id,
    ownerId: user.uid,
    name: cleanName,
    orgTag: orgTag.trim().slice(0, 64),
    fullJwtRedaction: Boolean(options.fullJwtRedaction),
    entropyThreshold: clampedEntropy,
    customHeaderNames: boundedHeaders,
    customRegexPatterns: boundedRegexes,
    allowlistValues: boundedAllowlist,
    enabledCategories: options.enabledCategories,
    createdAt: null,
    updatedAt: null,
  };
}

export async function deleteRuleProfile(id: string): Promise<void> {
  if (!auth.currentUser) throw new Error('Sign in required to delete rule profile.');
  const path = `ruleProfiles/${id}`;
  try {
    await deleteDoc(doc(db, 'ruleProfiles', id));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}
