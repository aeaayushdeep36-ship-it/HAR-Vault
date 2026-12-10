# HarVault Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **Zero Unverified HAR Storage**: A `vaultSnapshots/{snapshotId}` document can ONLY be created if `parseParityPercent == 100`, `residualLeaks == 0`, `sha256` is a 64-char lowercase hex digest, and `attestation` is a 64-char server-issued hex HMAC.
2. **Strict Ownership & Verified Identity**: All writes across `vaultSnapshots`, `diffReports`, and `ruleProfiles` require an authenticated user with `request.auth.token.email_verified == true` whose `request.auth.uid == incoming().ownerId`.
3. **No Cross-Tenant List Scraping**: Every `allow list` rule explicitly requires `resource.data.ownerId == request.auth.uid`. Shareable links (`visibility == 'shared'`) only allow single-document `allow get` by exact unguessable document ID—never `list`.
4. **Immutable Audit Provenance**: Once created, `ownerId`, `sha256`, `attestation`, `parseParityPercent`, `residualLeaks`, and `createdAt` can NEVER be altered on update.
5. **No PII Exposure**: Documents store only display name (`ownerName`) and sanitized technical metadata—never email addresses, phone numbers, raw tokens, or credentials.
6. **Strict Volumetric & Key Bounds**: Every string has `.size()` bounds, every array has `.size() <= MAX` and first-element type validation, and every create/update checks `hasAll`/`hasOnly` or `affectedKeys().hasOnly()`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unverified Leak Bypass**: Create `vaultSnapshots` with `residualLeaks: 1` -> MUST be denied.
2. **Broken Parity Bypass**: Create `vaultSnapshots` with `parseParityPercent: 98.5` -> MUST be denied.
3. **Identity Spoofing**: Authenticated user A creates `vaultSnapshots` with `ownerId: "user-B"` -> MUST be denied.
4. **Unverified Email Write**: Authenticated user with `email_verified: false` attempts to create `ruleProfiles` -> MUST be denied.
5. **Shadow Ghost Field Injection**: Create `diffReports` with extra field `isAdminApproved: true` -> MUST be denied by `hasOnly()`.
6. **ID Poisoning**: Create `vaultSnapshots` with document ID containing `../evil` or 200 characters -> MUST be denied by `isValidId()`.
7. **Timestamp Forgery**: Create `ruleProfiles` with client-backdated `createdAt` != `request.time` -> MUST be denied.
8. **Provenance Tampering on Update**: Owner updates `vaultSnapshots` trying to modify `sha256` or `attestation` -> MUST be denied by `affectedKeys().hasOnly(['visibility', 'shareNote', 'updatedAt'])`.
9. **Value Poisoning on Allowed Update Field**: Owner updates `vaultSnapshots` setting `visibility: "public-all"` (invalid enum) or `shareNote` > 400 chars -> MUST be denied by `isValidVaultSnapshot(incoming())`.
10. **Array Flood (Denial of Wallet)**: Create `ruleProfiles` with 31 entries in `customHeaderNames` (> 30 max) -> MUST be denied.
11. **Cross-Tenant List Scraping**: Authenticated user A runs `list` query on `vaultSnapshots` without filtering to own `ownerId` -> MUST be denied.
12. **Private Document Read Theft**: Authenticated user B attempts `get` on user A's `vaultSnapshots` doc with `visibility: "private"` or on user A's `ruleProfiles` doc -> MUST be denied.
