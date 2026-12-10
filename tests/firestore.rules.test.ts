import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('Firestore Security Rules & Blueprint Invariants', () => {
  const rulesText = fs.readFileSync(path.resolve('firestore.rules'), 'utf8');
  const blueprint = JSON.parse(
    fs.readFileSync(path.resolve('firebase-blueprint.json'), 'utf8'),
  ) as {
    entities: Record<string, unknown>;
    firestore: Record<string, unknown>;
  };

  it('enforces default-deny catch-all and covers every collection in firebase-blueprint.json', () => {
    expect(rulesText).toContain("rules_version = '2';");
    expect(rulesText).toMatch(/match \/\{document=\*\*\}\s*\{\s*allow read, write: if false;\s*\}/);

    for (const collectionPath of Object.keys(blueprint.firestore)) {
      const normalized = collectionPath.replace(/^\//, '');
      expect(rulesText).toContain(`match /${normalized}`);
    }
  });

  it('enforces verified email, owner-scoped list queries, zero-leak parity gate, and server timestamps', () => {
    // Verified identity on writes
    expect(rulesText).toContain('request.auth.token.email_verified == true');
    // Zero-leak & 100% parity invariants enforced in rules on vaultSnapshots
    expect(rulesText).toContain('d.parseParityPercent == 100');
    expect(rulesText).toContain('d.residualLeaks == 0');
    // Every allow list explicitly restricts to resource.data.ownerId == request.auth.uid
    const listRules = rulesText.match(/allow list:[^\n;]+;/g) ?? [];
    expect(listRules.length).toBe(3);
    for (const rule of listRules) {
      expect(rule).toContain('resource.data.ownerId == request.auth.uid');
    }
    // Temporal integrity on create & update
    expect(rulesText).toContain('request.resource.data.createdAt == request.time');
    expect(rulesText).toContain('request.resource.data.updatedAt == request.time');
    expect(rulesText).toContain('request.resource.data.createdAt == resource.data.createdAt');

    // Path ID validation, strict schema helpers, and update affectedKeys allowlists
    expect(rulesText).toContain('function isValidId(id)');
    expect(rulesText).toContain('function isValidVaultSnapshot(d)');
    expect(rulesText).toContain('function isValidDiffReport(d)');
    expect(rulesText).toContain('function isValidRuleProfile(d)');
    expect(rulesText).toContain("affectedKeys().hasOnly(['visibility', 'shareNote', 'updatedAt'])");
    expect(rulesText).toContain("affectedKeys().hasOnly(['visibility', 'releaseTag', 'updatedAt'])");
    expect(rulesText).toContain('request.resource.data.attestation == resource.data.attestation');
  });
});
