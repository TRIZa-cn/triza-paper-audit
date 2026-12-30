# TRIZa Paper Audit `v1.1.0` — TIC `E1`/`E2` Lineage Export & Opt-In Push Spec

- **Module**: `lib/tic-lineage-export.mjs`
- **CLI Entry**: `bin/paper-audit.mjs`
- **Dependencies**: Zero (pure Node.js >= 20 standard library)
- **Default Behavior**: 100% offline (zero network traffic unless BOTH `--push-tic` AND `--confirm-public-push` are passed)

---

## 1. Fail-Closed Privacy & Scientific Integrity Gates

1. **Unpublished Manuscript Block (`UNPUBLISHED_MANUSCRIPT_BLOCKED`)**:
   - The citing manuscript MUST provide a verifiable public scholarly identifier (`doi`, `arxiv_id`, `pmcid`, or `openalex_id`) AND `publicationStatus: "published"` (or `"preprint"` with explicit `--allow-preprint` / `allowPreprintExport: true`).
   - Unpublished drafts, blind peer-review manuscripts, and internal lab notes are **hard-blocked** from TIC export.
2. **Integrity Quarantine Gate (`QUARANTINED_BY_INTEGRITY_AUDIT`)**:
   - If the paper triggers `BLOCK_HARD_CONTRADICTION` (e.g., GRIM/GRIMMER/statcheck/Carlisle/pHash/roofline violation), positive `E1`/`E2` lineage export is automatically blocked so suspect literature cannot contaminate TIC.
3. **PII & Secret Scanner (`BLOCKED_PII_OR_SECRET_DETECTED`)**:
   - Before packaging any ZIP, every output field is scanned for bearer tokens, API keys (`sk-`, `ghp_`, `github_pat_`, `AKIA`), PEM private keys, email addresses, 11-digit mobile numbers, and local user paths (`C:\Users\...`, `/Users/...`, `/home/...`). Any match aborts packaging fail-closed.
4. **Strict Anonymous Alias Validation**:
   - `reviewerAlias` must match `^[a-z0-9][a-z0-9_-]{2,47}$` (identical to `https://triza.cn/tic/`).
5. **Blind Review & Tier-A Quorum Honesty**:
   - `blind_review_batch.json` (`tic.micro_review_batch.v1`) strictly strips `e1_auto_score`, `role_class`, and `method_mentions` so external human reviewers on `https://triza.cn/tic/#review` remain completely blind.
   - Human reviewer confirmations exported inside `e2_attestations.json` (`tic.e2_attestation.v1`) are explicitly tagged `single_reviewer_pending_second_blind_quorum` — never unilaterally self-promoting to final `E2_community_verified` without a second independent human reviewer.

---

## 2. ZIP Bundle Layout (`TIC-AUDIT-<alias>-<timestamp>.zip`, ≤ 256 KiB)

| File inside ZIP | Schema | Purpose |
|---|---|---|
| `manifest.json` | `tic.paper_audit_export.v1` | Citing work descriptor, per-file SHA-256s, edge counts, back-link to `auditReport.auditDigest`, privacy attestation |
| `e1_amendments.jsonl` | `tic.e1_audit_enrichment.v1` | Append-Only CISH v2.2 `E1-auto` edge scores (`1.0×total + 3.0×method + 1.5×substantive`) + `quote_sha256` |
| `blind_review_batch.json` | `tic.micro_review_batch.v1` | 100% compatible with `https://triza.cn/tic/#review` (verbatim `citing_contexts`, zero machine labels) |
| `e2_attestations.json` | `tic.e2_attestation.v1` | Optional single-reviewer human audit verdicts (`E2_CORE_METHOD` / `E2_BACKGROUND_ONLY` / `ABSTAIN_NEED_FULLTEXT` / `FLAG_ERROR`) awaiting second independent blind reviewer |

---

## 3. Opt-In Anonymous Push Protocol (Aligned with `https://triza.cn/tic/`)

- Requires BOTH `--push-tic` AND `--confirm-public-push` (HTTPS only, `redirect: "error"`, ≤ 256 KiB, zero retry on HTTP 401/403/429):
  1. `POST https://triza.cn/tic/seat` (`X-TIC-Seat: create`, `X-TIC-Nonce: <uuid>`) → ephemeral anonymous `token`
  2. `POST https://triza.cn/tic/submit-zip` (`Authorization: Bearer <token>`, `Content-Type: application/zip`, `X-TIC-SHA256: <64-hex>`, `X-TIC-Source: triza-paper-audit/1.1.0`) → uploads ONLY the single verified ZIP
  3. Verifies server-echoed `sha256` byte-for-byte and saves receipt JSON to `<exportDir>/TIC-receipt-<sha8>.json`.
