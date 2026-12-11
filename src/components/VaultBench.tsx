import { memo, useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut, type User } from 'firebase/auth';
import {
  Check,
  CloudUpload,
  Copy,
  Download,
  Globe,
  Lock,
  LogIn,
  LogOut,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { auth, googleProvider } from '../firebase';
import { LoadingBench } from './LoadingBench';
import type {
  DiffSessionSummary,
  HarDocument,
  SanitizeOptions,
  SanitizeSessionSummary,
} from '../engine/types';
import {
  deleteDiffReport,
  deleteRuleProfile,
  deleteVaultSnapshot,
  listMyDiffReports,
  listMyRuleProfiles,
  listMyVaultSnapshots,
  publishDiffReport,
  publishSanitizedSnapshot,
  saveRuleProfile,
  toggleDiffVisibility,
  toggleSnapshotVisibility,
  type DiffReportRecord,
  type RuleProfileRecord,
  type VaultSnapshotRecord,
  type VaultVisibility,
} from '../vault/vaultService';

type VaultTab = 'snapshots' | 'diffs' | 'profiles';

interface VaultBenchProps {
  session: SanitizeSessionSummary | null;
  diffSummary: DiffSessionSummary | null;
  ignoreVolatile: boolean;
  options: SanitizeOptions;
  onApplyOptions: (nextOptions: SanitizeOptions) => void;
  onGetSanitizedHarForVerify: () => Promise<HarDocument | null>;
  sharedSnapshot: VaultSnapshotRecord | null;
  sharedDiff: DiffReportRecord | null;
  onClearSharedView: () => void;
}

export const VaultBench = memo(function VaultBench({
  session,
  diffSummary,
  ignoreVolatile,
  options,
  onApplyOptions,
  onGetSanitizedHarForVerify,
  sharedSnapshot,
  sharedDiff,
  onClearSharedView,
}: VaultBenchProps) {
  const [user, setUser] = useState<User | null>(auth.currentUser);
  const [authReady, setAuthReady] = useState(false);
  const [tab, setTab] = useState<VaultTab>(sharedDiff ? 'diffs' : 'snapshots');
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Server health probe
  const [apiStatus, setApiStatus] = useState<'checking' | 'online' | 'offline'>('checking');

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (u) => {
      setUser(u);
      setAuthReady(true);
    });
    return unsubscribe;
  }, []);

  // Persisted Firestore collections
  const [snapshots, setSnapshots] = useState<VaultSnapshotRecord[]>([]);
  const [diffReports, setDiffReports] = useState<DiffReportRecord[]>([]);
  const [profiles, setProfiles] = useState<RuleProfileRecord[]>([]);

  // Publish form states
  const [shareNote, setShareNote] = useState('');
  const [snapVis, setSnapVis] = useState<VaultVisibility>('shared');
  const [releaseTag, setReleaseTag] = useState('');
  const [diffVis, setDiffVis] = useState<VaultVisibility>('shared');

  // Rule profile editor form states
  const [profileName, setProfileName] = useState('');
  const [orgTag, setOrgTag] = useState('');
  const [headersInput, setHeadersInput] = useState(options.customHeaderNames.join(', '));
  const [regexInput, setRegexInput] = useState((options.customRegexPatterns ?? []).join('\n'));
  const [allowlistInput, setAllowlistInput] = useState((options.allowlistValues ?? []).join(', '));

  useEffect(() => {
    let cancelled = false;
    void fetch('/api/health')
      .then((r) =>
        r.ok && r.headers.get('content-type')?.includes('application/json') ? r.json() : null,
      )
      .then((data: { ok?: boolean } | null) => {
        if (!cancelled) setApiStatus(data?.ok ? 'online' : 'offline');
      })
      .catch(() => {
        if (!cancelled) setApiStatus('offline');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const refreshVault = useCallback(async () => {
    if (!authReady || !user) {
      setSnapshots([]);
      setDiffReports([]);
      setProfiles([]);
      return;
    }
    try {
      const [snaps, diffs, profs] = await Promise.all([
        listMyVaultSnapshots(),
        listMyDiffReports(),
        listMyRuleProfiles(),
      ]);
      setSnapshots(snaps);
      setDiffReports(diffs);
      setProfiles(profs);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load Vault records');
    }
  }, [authReady, user]);

  useEffect(() => {
    void refreshVault();
  }, [refreshVault]);

  const handleSignIn = async () => {
    setErrorMsg(null);
    try {
      await signInWithPopup(auth, googleProvider);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Sign-in cancelled');
    }
  };

  const handleSignOut = async () => {
    setErrorMsg(null);
    await signOut(auth);
  };

  const handleCopyLink = (kind: 'vault' | 'diff', id: string) => {
    const shareUrl = `${window.location.origin}/?${kind}=${encodeURIComponent(id)}`;
    void navigator.clipboard?.writeText(shareUrl);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
  };

  const handlePublishSnapshot = async () => {
    if (!session) return;
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg('Re-running Pass 3 leak & parity gate on server…');
    try {
      const harDoc = await onGetSanitizedHarForVerify();
      if (!harDoc) throw new Error('No sanitized HAR available in worker.');
      const saved = await publishSanitizedSnapshot(session, harDoc, options, snapVis, shareNote);
      setSnapshots((prev) => [saved, ...prev]);
      setShareNote('');
      setStatusMsg(`Verified & published (${saved.sha256.slice(0, 12)}…)`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to publish sanitized snapshot');
      setStatusMsg(null);
    } finally {
      setBusy(false);
    }
  };

  const handlePublishDiff = async () => {
    if (!diffSummary) return;
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg('Verifying diff summary has zero raw secrets…');
    try {
      const saved = await publishDiffReport(diffSummary, ignoreVolatile, diffVis, releaseTag);
      setDiffReports((prev) => [saved, ...prev]);
      setStatusMsg(`Diff report saved (${saved.sha256.slice(0, 12)}…)`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to publish diff report');
      setStatusMsg(null);
    } finally {
      setBusy(false);
    }
  };

  const parseDraftOptions = (): SanitizeOptions => ({
    ...options,
    customHeaderNames: headersInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 30),
    customRegexPatterns: regexInput
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 20),
    allowlistValues: allowlistInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 50),
  });

  const handleApplyLocalDraft = () => {
    const next = parseDraftOptions();
    onApplyOptions(next);
    setStatusMsg('Applied custom headers, regexes & allowlist to local sanitizer.');
    setErrorMsg(null);
  };

  const handleSaveProfile = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const next = parseDraftOptions();
      onApplyOptions(next);
      const saved = await saveRuleProfile(profileName, orgTag, next);
      setProfiles((prev) => [saved, ...prev]);
      setStatusMsg(`Synced rule profile "${saved.name}" to Firestore.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save rule profile');
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadCliProfile = () => {
    const draft = parseDraftOptions();
    const blob = new Blob([JSON.stringify(draft, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${(orgTag || 'harvault').replace(/[^a-z0-9_-]/gi, '_')}.rules.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const canPublishSession = Boolean(
    session &&
      session.audit.parseParity.parityPercent === 100 &&
      session.audit.parseParity.devToolsCompatible &&
      session.audit.leakGate.passed,
  );

  if (!authReady) {
    return (
      <LoadingBench
        variant="page"
        title="Connecting Cloud Vault"
        subtitle="Checking Firebase authentication state…"
        skeletonRows={4}
      />
    );
  }

  return (
    <div className="diff-shell vault-workspace">
      <div className="butterfly-bar">
        <div className="telemetry-strip">
          <div className="telemetry-stat">
            <span className="telemetry-stat__label">Zero-Knowledge Vault</span>
            <span className="telemetry-stat__val telemetry">
              Server gate:{' '}
              <em style={{ color: apiStatus === 'online' ? 'var(--mint)' : 'var(--amber)' }}>
                {apiStatus === 'online' ? 'verified API online' : apiStatus}
              </em>
            </span>
          </div>
          <div className="telemetry-stat">
            <span className="telemetry-stat__label">Guarantee</span>
            <span className="telemetry-stat__val telemetry">
              Pass-3 verified · 0 raw secrets
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {user ? (
            <>
              <span className="badge telemetry">{user.displayName || 'Signed in'}</span>
              <button type="button" className="btn btn--sm" onClick={() => void handleSignOut()}>
                <LogOut size={13} />
                Sign out
              </button>
            </>
          ) : (
            <button type="button" className="btn btn--primary" onClick={() => void handleSignIn()}>
              <LogIn size={14} />
              Sign in with Google
            </button>
          )}
        </div>
      </div>

      <div className="vault-workspace">
        {errorMsg && (
          <div style={{ padding: '10px 24px 0' }}>
            <div className="error-banner">{errorMsg}</div>
          </div>
        )}
        {statusMsg && (
          <div className="status-banner-ok">
            <ShieldCheck size={15} color="var(--mint)" />
            <span className="telemetry">{statusMsg}</span>
          </div>
        )}

        {(sharedSnapshot || sharedDiff) && (
          <section className="vault-shared-banner">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <Globe size={15} color="var(--sky)" />
                <strong>
                  {sharedSnapshot
                    ? `Shared Sanitized Snapshot · ${sharedSnapshot.fileName}`
                    : `Shared Diff Report · ${sharedDiff?.fileNameA} → ${sharedDiff?.fileNameB}`}
                </strong>
                <span className="badge telemetry">
                  SHA-256 {(sharedSnapshot?.sha256 || sharedDiff?.sha256 || '').slice(0, 12)}
                </span>
              </div>
              <button type="button" className="btn btn--sm" onClick={onClearSharedView}>
                Close shared view
              </button>
            </div>
            {sharedSnapshot && (
              <div className="telemetry" style={{ fontSize: 12, color: 'var(--text-2)' }}>
                {sharedSnapshot.entryCount} entries · {sharedSnapshot.totalSecretsRedacted} secrets redacted ·{' '}
                {sharedSnapshot.parseParityPercent}% parity · 0 residual leaks
                {sharedSnapshot.shareNote ? ` · Note: ${sharedSnapshot.shareNote}` : ''}
              </div>
            )}
            {sharedDiff && (
              <div className="telemetry" style={{ fontSize: 12, color: 'var(--text-2)' }}>
                Release {sharedDiff.releaseTag || 'untagged'} · {sharedDiff.matchedCount} matched ·{' '}
                {sharedDiff.statusRegressions} regressions
              </div>
            )}
          </section>
        )}

        <section className="bench-pane" style={{ flex: 1 }}>
          <div className="pane-subheader" style={{ padding: '0 24px' }}>
            <div className="deck-subtabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'snapshots'}
                className="deck-subtab"
                onClick={() => setTab('snapshots')}
              >
                Sanitized Snapshots ({snapshots.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'diffs'}
                className="deck-subtab"
                onClick={() => setTab('diffs')}
              >
                Diff &amp; Regression History ({diffReports.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'profiles'}
                className="deck-subtab"
                onClick={() => setTab('profiles')}
              >
                Rule Profiles &amp; CLI ({profiles.length})
              </button>
            </div>
          </div>

          {tab === 'snapshots' && (
            <div className="pane-scroll" style={{ display: 'flex', flexDirection: 'column' }}>
              <div className="vault-publish-band">
                <div>
                  <div className="eyebrow">Publish verified sanitized HAR</div>
                  <div className="telemetry" style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 4 }}>
                    {session
                      ? `${session.fileName} · ${session.entryCount} req · ${session.audit.totalSecretsRedacted} redacted · 0 leaks`
                      : 'Load and sanitize a HAR capture first (press 1 for Demo 01).'}
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                  <input
                    type="text"
                    className="vault-input"
                    value={shareNote}
                    onChange={(e) => setShareNote(e.target.value)}
                    placeholder="Note (e.g. Checkout 500)"
                    maxLength={400}
                  />
                  <select
                    className="vault-select"
                    value={snapVis}
                    onChange={(e) => setSnapVis(e.target.value as VaultVisibility)}
                    aria-label="Snapshot visibility"
                  >
                    <option value="shared">Shareable link</option>
                    <option value="private">Private (owner only)</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn--primary"
                    disabled={busy || !user || !canPublishSession}
                    onClick={() => void handlePublishSnapshot()}
                  >
                    <CloudUpload size={14} />
                    {busy ? 'Verifying…' : 'Verify & Publish'}
                  </button>
                </div>
              </div>

              <table className="kv-table telemetry">
                <thead>
                  <tr>
                    <th>Capture</th>
                    <th>Audit</th>
                    <th>SHA-256</th>
                    <th>Visibility</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshots.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <div className="cell-strong">{s.fileName}</div>
                        {s.shareNote && <div className="cell-muted">{s.shareNote}</div>}
                      </td>
                      <td>
                        {s.entryCount} req · {s.totalSecretsRedacted} redacted · 0 leaks
                      </td>
                      <td className="cell-muted">{s.sha256.slice(0, 14)}…</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn--sm"
                          onClick={async () => {
                            const next: VaultVisibility = s.visibility === 'shared' ? 'private' : 'shared';
                            setErrorMsg(null);
                            try {
                              await toggleSnapshotVisibility(s.id, next);
                              setSnapshots((prev) =>
                                prev.map((x) => (x.id === s.id ? { ...x, visibility: next } : x)),
                              );
                            } catch (err) {
                              setErrorMsg(err instanceof Error ? err.message : 'Failed to update visibility');
                            }
                          }}
                        >
                          {s.visibility === 'shared' ? <Globe size={12} /> : <Lock size={12} />}
                          {s.visibility}
                        </button>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={s.visibility !== 'shared'}
                            onClick={() => handleCopyLink('vault', s.id)}
                          >
                            {copiedId === s.id ? <Check size={12} /> : <Copy size={12} />}
                            {copiedId === s.id ? 'Copied' : 'Link'}
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            onClick={async () => {
                              setErrorMsg(null);
                              try {
                                await deleteVaultSnapshot(s.id);
                                setSnapshots((prev) => prev.filter((x) => x.id !== s.id));
                              } catch (err) {
                                setErrorMsg(err instanceof Error ? err.message : 'Failed to delete snapshot');
                              }
                            }}
                            aria-label={`Delete ${s.fileName}`}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {snapshots.length === 0 && (
                    <tr>
                      <td colSpan={5} className="cell-muted">
                        {user
                          ? 'No sanitized snapshots published yet.'
                          : 'Sign in with Google to publish and manage verified sanitized snapshots.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'diffs' && (
            <div className="pane-scroll" style={{ display: 'flex', flexDirection: 'column' }}>
              <div className="vault-publish-band">
                <div>
                  <div className="eyebrow">Save verified diff report to regression history</div>
                  <div className="telemetry" style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 4 }}>
                    {diffSummary
                      ? `${diffSummary.fileNameA} → ${diffSummary.fileNameB} · ${diffSummary.matchedCount} matched · ${diffSummary.statusRegressions} regressions`
                      : 'Run a Diff comparison first (press 2 for Demo 02).'}
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                  <input
                    type="text"
                    className="vault-input"
                    value={releaseTag}
                    onChange={(e) => setReleaseTag(e.target.value)}
                    placeholder="Release / PR tag (e.g. release-2026-12)"
                    maxLength={100}
                  />
                  <select
                    className="vault-select"
                    value={diffVis}
                    onChange={(e) => setDiffVis(e.target.value as VaultVisibility)}
                    aria-label="Diff visibility"
                  >
                    <option value="shared">Shareable link</option>
                    <option value="private">Private</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn--primary"
                    disabled={busy || !user || !diffSummary}
                    onClick={() => void handlePublishDiff()}
                  >
                    <CloudUpload size={14} />
                    {busy ? 'Verifying…' : 'Save Diff Report'}
                  </button>
                </div>
              </div>

              <table className="kv-table telemetry">
                <thead>
                  <tr>
                    <th>Release</th>
                    <th>Baseline → Candidate</th>
                    <th>Matched / Regressions</th>
                    <th>Visibility</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {diffReports.map((d) => (
                    <tr key={d.id}>
                      <td className="cell-strong">{d.releaseTag || 'untagged'}</td>
                      <td>
                        {d.fileNameA} → {d.fileNameB}
                      </td>
                      <td>
                        {d.matchedCount} matched ·{' '}
                        <span style={{ color: d.statusRegressions > 0 ? 'var(--coral)' : 'var(--mint)' }}>
                          {d.statusRegressions} regressions
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn--sm"
                          onClick={async () => {
                            const next: VaultVisibility = d.visibility === 'shared' ? 'private' : 'shared';
                            setErrorMsg(null);
                            try {
                              await toggleDiffVisibility(d.id, next);
                              setDiffReports((prev) =>
                                prev.map((x) => (x.id === d.id ? { ...x, visibility: next } : x)),
                              );
                            } catch (err) {
                              setErrorMsg(err instanceof Error ? err.message : 'Failed to update visibility');
                            }
                          }}
                        >
                          {d.visibility === 'shared' ? <Globe size={12} /> : <Lock size={12} />}
                          {d.visibility}
                        </button>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={d.visibility !== 'shared'}
                            onClick={() => handleCopyLink('diff', d.id)}
                          >
                            {copiedId === d.id ? <Check size={12} /> : <Copy size={12} />}
                            {copiedId === d.id ? 'Copied' : 'Link'}
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            onClick={async () => {
                              setErrorMsg(null);
                              try {
                                await deleteDiffReport(d.id);
                                setDiffReports((prev) => prev.filter((x) => x.id !== d.id));
                              } catch (err) {
                                setErrorMsg(err instanceof Error ? err.message : 'Failed to delete diff report');
                              }
                            }}
                            aria-label={`Delete ${d.releaseTag}`}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {diffReports.length === 0 && (
                    <tr>
                      <td colSpan={5} className="cell-muted">
                        {user
                          ? 'No regression reports saved yet.'
                          : 'Sign in with Google to save shareable diff reports and track regression history.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'profiles' && (
            <div className="pane-scroll vault-profiles-grid">
              <div className="vault-profiles-col vault-profiles-col--left">
                <div className="eyebrow">Organization Redaction Rule Profile</div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                  <input
                    type="text"
                    className="vault-input"
                    value={profileName}
                    onChange={(e) => setProfileName(e.target.value)}
                    placeholder="Profile name"
                    maxLength={80}
                  />
                  <input
                    type="text"
                    className="vault-input"
                    value={orgTag}
                    onChange={(e) => setOrgTag(e.target.value)}
                    placeholder="Org / team tag"
                    maxLength={64}
                  />
                </div>
                <label className="vault-field">
                  <span className="eyebrow">Custom sensitive headers (comma-separated, max 30)</span>
                  <input
                    type="text"
                    className="vault-input"
                    value={headersInput}
                    onChange={(e) => setHeadersInput(e.target.value)}
                    placeholder="x-internal-auth, x-tenant-secret, x-csrf-token"
                  />
                </label>
                <label className="vault-field">
                  <span className="eyebrow">Custom secret regexes (one per line, ReDoS-guarded, max 20)</span>
                  <textarea
                    className="vault-textarea telemetry"
                    rows={3}
                    value={regexInput}
                    onChange={(e) => setRegexInput(e.target.value)}
                    placeholder="acme_sec_[A-Za-z0-9]{20,}"
                  />
                </label>
                <label className="vault-field">
                  <span className="eyebrow">Allowlisted values (comma-separated, max 50)</span>
                  <input
                    type="text"
                    className="vault-input"
                    value={allowlistInput}
                    onChange={(e) => setAllowlistInput(e.target.value)}
                    placeholder="demo-public-tenant, sandbox_key_ok"
                  />
                </label>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                  <button type="button" className="btn" onClick={handleApplyLocalDraft}>
                    Apply Locally
                  </button>
                  <button
                    type="button"
                    className="btn btn--primary"
                    disabled={busy || !user}
                    onClick={() => void handleSaveProfile()}
                  >
                    <CloudUpload size={14} />
                    Sync Profile to Vault
                  </button>
                  <button type="button" className="btn" onClick={handleDownloadCliProfile}>
                    <Download size={14} />
                    Export rules.json
                  </button>
                </div>

                {profiles.length > 0 && (
                  <table className="kv-table telemetry" style={{ marginTop: 8 }}>
                    <thead>
                      <tr>
                        <th>Synced Profile</th>
                        <th>Rules</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {profiles.map((p) => (
                        <tr key={p.id}>
                          <td>
                            <div className="cell-strong">{p.name}</div>
                            <div className="cell-muted">{p.orgTag}</div>
                          </td>
                          <td>
                            {p.customHeaderNames.length} hdr · {p.customRegexPatterns.length} rx ·{' '}
                            {p.allowlistValues.length} allow
                          </td>
                          <td>
                            <div style={{ display: 'flex', gap: 6 }}>
                              <button
                                type="button"
                                className="btn btn--sm"
                                onClick={() => {
                                  setProfileName(p.name);
                                  setOrgTag(p.orgTag);
                                  setHeadersInput(p.customHeaderNames.join(', '));
                                  setRegexInput(p.customRegexPatterns.join('\n'));
                                  setAllowlistInput(p.allowlistValues.join(', '));
                                  onApplyOptions({
                                    ...options,
                                    fullJwtRedaction: p.fullJwtRedaction,
                                    entropyThreshold: p.entropyThreshold,
                                    customHeaderNames: p.customHeaderNames,
                                    customRegexPatterns: p.customRegexPatterns,
                                    allowlistValues: p.allowlistValues,
                                    enabledCategories: p.enabledCategories,
                                  });
                                  setStatusMsg(`Applied synced profile "${p.name}".`);
                                }}
                              >
                                Apply
                              </button>
                              <button
                                type="button"
                                className="btn btn--sm"
                                onClick={async () => {
                                  setErrorMsg(null);
                                  try {
                                    await deleteRuleProfile(p.id);
                                    setProfiles((prev) => prev.filter((x) => x.id !== p.id));
                                  } catch (err) {
                                    setErrorMsg(err instanceof Error ? err.message : 'Failed to delete rule profile');
                                  }
                                }}
                                aria-label={`Delete ${p.name}`}
                              >
                                <Trash2 size={12} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>

              <div className="vault-profiles-col">
                <div className="eyebrow" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <Terminal size={13} />
                  Headless CI/CD CLI (@harvault/engine)
                </div>
                <pre className="diff-code telemetry">{`# 1. Sanitize Playwright/Cypress HAR to gzipped archive
npm run harvault -- sanitize capture.har \\
  --profile rules.json \\
  --gzip -o capture.sanitized.har.gz

# 2. Verify an already-sanitized HAR in CI (exit 2 on leak)
npm run harvault -- sanitize capture.sanitized.har.gz \\
  --verify-only

# 3. Fail CI pipeline on status/latency regressions
npm run harvault -- diff staging.har prod.har \\
  --fail-on-regression \\
  --max-latency-delta-ms 250 \\
  --json -o diff-report.json`}</pre>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
});
