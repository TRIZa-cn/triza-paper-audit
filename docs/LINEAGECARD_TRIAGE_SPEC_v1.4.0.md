# TRIZa Paper Audit `v1.4.0` — Pre-Submission `LineageCard (+L)` Triage & Zero-Leak Receipt Spec

- **Module**: `lib/lineage-card-triage.mjs`
- **CLI Entry**: `bin/paper-audit.mjs`
- **Dependencies**: Zero (pure Node.js >= 20 standard library)
- **Network Default**: **100% Offline** (zero outbound requests; suitable for unpublished manuscripts, student theses, and blind peer-review drafts)
- **Protocol Alignment**: `TIC-RFC-0001 v1.2.1` (RFC 8785 restricted integer-only JCS canonicalization, 64-hex lowercase SHA-256, TIC evidence tiers `E0 / E1-p / E1-text / E1-record / E1-exec / E2 / R1`)

---

## 1. Six Pre-Submission Screening Dimensions

1. **`E1-text` Method Coverage & Gray-Zone Disambiguation**:
   - Classifies bibliography links into `core_method` (Methods/Experiments anchor), **gray-zone outside-Methods usage** (`GRAY_ZONE_USAGE_OUTSIDE_METHODS` — reflecting TIC's empirical finding that 20/59 outside-Methods links were methodological), `background_only`, and `R1` unlocated bibliography items (`R1_UNLOCATED_BIBLIOGRAPHY_LINK`).
   - Verifies that every `core_method` claim carries a valid 64-hex `quote_sha256` passage anchor (`CORE_METHOD_MISSING_QUOTE_ANCHOR`).
2. **Offline Retraction & Correction Risk Screening**:
   - Matches normalized DOI / arXiv / PMCID / OpenAlex IDs against any local offline watchlist (`--watchlist <json>`), embedded reference flags, or 2-hop upstream audit findings.
   - A retracted `core_method` dependency raises `RETRACTED_CORE_METHOD_DEPENDENCY` (`HARD` → `BLOCK_CRITICAL_RISK` & master quarantine); a retracted background reference or erratum raises `WARN`.
3. **Persistent-Identifier & Chronology Hygiene**:
   - Flags `CORE_METHOD_MISSING_PERSISTENT_ID`, `MALFORMED_DOI_IDENTIFIER`, and `CHRONOLOGY_INVERSION` (`cited_year > manuscript_year`).
4. **Software Dependency & Vendoring Hygiene (`E1-exec`)**:
   - Parses R `DESCRIPTION`, Python `requirements.txt`, and Node `package.json` offline (`parseSoftwareManifestText`).
   - Flags unpinned versions (`UNPINNED_SOFTWARE_DEPENDENCY`), retired/archived upstream packages (ships with curated CRAN archived set including `SDMTools`, `rgeos`, `cghseg`, `clues`, `harvestr`, `wBoot`, `optimr`, extensible via `--watchlist`), and declared vendored code lacking a 64-hex `exec_anchor_sha256` (`VENDORED_CODE_MISSING_EXEC_ANCHOR`).
5. **`LineageCard (+L)` Integrity & 3-Level Journal Policy Readiness**:
   - Verifies `card_canonical_sha256 = SHA256("TIC-LINEAGECARD-V1\n" + JCS(body))` to catch post-seal tampering (`LINEAGECARD_HASH_TAMPERED`).
   - Validates attached `TIC-RFC-0001 v1.2.1` commit/anchor receipts (`tic.commit_receipt.v1.2.1` / `tic.anchor_receipt.v1.2.1`, enforcing §2.2 rule that `externally_anchored` requires an `operator_independent_witness`).
   - Scores 3-level journal policy readiness:
     - **Level 1**: Structured `LineageCard (+L)` disclosure or valid exemption (`privacy_irb`, `clinical_phi`, `pure_math_no_empirical_deps`, `ip_embargo`, `security_embargo`).
     - **Level 2**: Ready for auditable NDA peer-review escrow (zero `HARD` findings, zero missing evidence anchors).
     - **Level 3**: Ready for post-publication ≥ 5-year open federated archival (`TIC`, `Zenodo`, or publisher mirror).
6. **Zero-Leak Public-Safe Verifiable Receipt (`triza.lineage_triage_receipt.v1`)**:
   - Emits a compact JSON receipt containing **ONLY hashes, integer counts, policy readiness booleans, and finding codes** — zero manuscript text, zero unpublished titles, zero passages, zero PII (enforced fail-closed via `scanForPiiOrSecrets`).

---

## 2. Browser / Frontend Pure-Client Verifier Contract (for `https://triza.cn/tic/`)

Any static webpage on `https://triza.cn/tic/` can verify a pasted `triza.lineage_triage_receipt.v1` JSON **100% client-side with zero upload**:

```js
// 1. Canonicalize receipt.receipt_payload with integer-only RFC 8785 JCS (UTF-16 key sort)
// 2. Compute SHA-256 of UTF-8 bytes of: "TRIZA-TRIAGE-RECEIPT-V1\n" + jcsDumps(receipt.receipt_payload)
// 3. Assert digest === receipt.receipt_sha256 && receipt.schema === "triza.lineage_triage_receipt.v1"
```

---

## 3. CLI Examples

```bash
# Audit manuscript offline + emit draft LineageCard (+L) and zero-leak verifiable receipt
node bin/paper-audit.mjs --input draft_spec.json --format markdown \
  --emit-lineage-card ./draft.lineagecard.json \
  --emit-triage-receipt ./draft.triage_receipt.json

# Journal editor / reviewer: triage a standalone LineageCard (+L) against an offline retraction watchlist
node bin/paper-audit.mjs --triage-lineage-card ./submitted.lineagecard.json \
  --watchlist ./retraction_watchlist.json --format markdown

# Verify any triage receipt offline (exit 0 = valid, exit 1 = invalid/tampered)
node bin/paper-audit.mjs --verify-triage-receipt ./draft.triage_receipt.json
```
