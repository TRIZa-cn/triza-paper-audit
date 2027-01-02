# triza-paper-audit (`v1.4.0`)

**100% Local-First, Zero-Cloud-By-Default, Deterministic Scientific Manuscript & Data Integrity Auditor + Fail-Closed TIC (`E1`/`E2`) Lineage Exporter** (Apache-2.0).

Built for authors, PIs, peer reviewers, and journal editors who need to audit unpublished manuscripts, raw tables, and figures **strictly offline on their local machine** without leaking unpublished ideas, trade secrets, or student drafts to third-party cloud APIs.

---

## Forensic Detection Modules (`v1.0.1`)

| Dimension | Module / Function | What It Catches | Severity |
| :--- | :--- | :--- | :---: |
| **Statistical Reporting Consistency** | `auditStatcheck(text)` | Parses APA `t(df)`, `F(df1,df2)`, `r(df)`, `χ²(df)`, `Z` + reported `p`; recomputes exact two-tailed *p*-values and flags **Decision Errors** (significance reversal) and rounding mismatches | `HARD` / `WARN` |
| **Integer Mean & SD Feasibility** | `auditPubPeerAndCurveForensics` (**GRIM**) + `auditGrimmer` (**GRIMMER**) | Mathematical impossibility of reported mean (`GRIM`) and standard deviation (`GRIMMER`, integer sum-of-squares parity & variance bounds) for integer-scale samples ($N \le 100$) | `HARD` |
| **RCT Baseline Uniformity** | `auditCarlisleBaseline` (**Carlisle Method**) | Welch *t*-test baseline *p*-values combined via Stouffer $Z$ & two-sided Fisher test; catches Fujii/Saitoh-style overly-balanced fabricated arms ($p_{\text{sim}} < 10^{-4}$) and randomization failure ($p_{\text{diff}} < 10^{-4}$) | `HARD` / `ANOMALY` |
| **Summary-Stat Reconstruction** | `auditSprite` (**SPRITE**) | Iteratively reconstructs valid integer distributions matching `(N, mean, SD, min, max)`; flags impossible distributions and Ivermectin-style hollow bimodal polarization ($\ge 85\%$ pinned to extremes) | `HARD` / `ANOMALY` |
| **Default-Seed PRNG Matching** | `auditRngSequenceMatch` | Exact 32-bit **MT19937** (NumPy / Python / MATLAB `rng('default')` compatible) sequence matching across common seeds (`0, 1, 42, 123, 1234, 2020–2026`, offsets `0..64`) | `HARD` |
| **Digit Randomness Screening** | `auditFdrsDigitScreening` (**FDRS**) | Multi-feature digit forensics: last-digit Shannon entropy, KL divergence, $\chi^2$, leading-digit Benford KL, adjacent two-decimal Cramer's $V$, 0/5 digit preference index, and calibrated logistic risk score | `ANOMALY` |
| **Image Forensics (PaperGuard-style)** | `auditImageForensics` | Pure-JS PNG decoder + **64-bit 2D-DCT pHash** cross-figure duplication (Hamming $\le 8$), **intra-image copy-move** textured block-shift clustering, and PNG/JPEG EXIF editing-software metadata (`Photoshop/GIMP`) | `HARD` / `WARN` |
| **Engineering & ML Forensics** | `auditHardwareRoofline`, `auditMetricsTable`, `auditPubPeerAndCurveForensics` | GPU TOPS & HBM bandwidth roofline violations, `F1`/`Avg`/`MSE ≥ 1-cos²`, Rank-1 synthetic tables, constant offsets, discrete lattices, cloned rows, ETH-SRI mean-vs-seed & white-noise PRNG residual autocorrelation, Cabanac tortured phrases | `HARD` / `ANOMALY` |
| **Provenance & Idea Overlap** | `auditDocumentProvenance`, `auditCitationsAndIdeaOverlap` | Content SHA-256 verification, verifiable DOI/arXiv/RFC/URL anchor check, metadata author/timestamp mismatch, 1s batch-compile clusters, citation 1-to-1 reconciliation, and canonical idea-overlap detection | `HARD` / `WARN` |
| **TIC `E1`/`E2` Lineage Export & PIPL Informed Consent (`v1.1.1`)** | `extractE1FromManuscript`, `buildTicConsentDisclosure`, `buildTicLineageExport`, `formatAuditSessionMarkdown`, `pushTicExportZip` | Deterministic CISH v2.2 `E1-auto` section/usage scoring (`1.0×total + 3.0×method + 1.5×substantive`), PIPL-compliant itemized closing disclosure (`sessionClosingMarkdown`, listing every candidate public edge & zero-PII boundary and asking explicit user consent before any upload), blind `tic.micro_review_batch.v1` packaging, single-reviewer `E2` attestations (`pending_second_blind_quorum`), fail-closed unpublished/PII/secret/quarantine guards, pure-Node PKZIP export, and explicit opt-in anonymous push to `https://triza.cn/tic/` | `EXPORT` / `BLOCK` |
| **2-Hop Upstream Lineage Audit (`v1.2.0`)** | `runUpstreamTwoHopAudit`, `buildUpstream2HopConsentDisclosure`, `parseAr5ivHtmlToSpecText`, `parseJatsXmlToSpecText` | Keeps unpublished manuscript `O` 100% local while (opt-in) fetching public core method precursors `A` (OpenAlex + ar5iv HTML5 / Europe PMC JATS XML), auditing `A → B` for self-retractions, upstream retracted `B`, secondary review proxies, and foundational origins `B` missing from `O`, and packaging zero-`O`, side-channel-decoupled per-`A` TIC export bundles for per-paper PIPL selection | `ADVISORY` / `EXPORT` |
| **Citation-Copy & Hallucinated Reference Forensics (`v1.3.0`)** | `auditCitationCopyAndBibIntegrity`, `detectErrorPropagatingReferenceCopy`, `detectHallucinatedReferences` | Catches Simkin–Roychowdhury error-propagating citation copy, verbatim citing-text copy, Related-Work reference-block clones, AI ghost/Frankenstein references, and outputs 1-minute bibliography cleanup patches | `HARD` / `WARN` |
| **Pre-Submission `LineageCard (+L)` Triage & Zero-Leak Receipt (`v1.4.0`)** | `buildDraftLineageCard`, `triageLineageCard`, `verifyTriageReceipt`, `parseSoftwareManifestText`, `jcsDumps` | 100% offline 6-dimension screening of unpublished drafts, student theses, or standalone `LineageCard (+L)` JSONs: `E1-text` coverage & outside-Methods gray-zone disambiguation, offline retraction/correction watchlists, R `DESCRIPTION` / Python `requirements.txt` / `package.json` archived-package & vendoring (`E1-exec`) hygiene, 3-level journal policy readiness, and RFC 8785 JCS zero-PII verifiable receipt (`triza.lineage_triage_receipt.v1`) | `HARD` / `WARN` |

---

## Quick Start (100% Offline by Default)

```bash
npm test

# 1. Pure offline integrity audit (zero network calls) + Markdown session feedback ending with itemized PIPL TIC disclosure
node bin/paper-audit.mjs --input manuscript_audit_spec.json --out audit_report.json --format markdown

# 2. Audit a PUBLISHED paper and export a local TIC E1/E2 lineage bundle (still 100% offline)
node bin/paper-audit.mjs --input published_paper_spec.json --out audit_report.json --export-tic ./tic_export

# 3. ONLY AFTER the user reviews the itemized disclosure and gives explicit affirmative consent:
node bin/paper-audit.mjs --input published_paper_spec.json --export-tic ./tic_export --push-tic --confirm-public-push --reviewer-alias anon_handle

# 4. For UNPUBLISHED drafts O: keep O 100% local, opt-in 2-hop audit of public core precursors A -> B, and generate decoupled per-A TIC bundles
node bin/paper-audit.mjs --input unpublished_draft_spec.json --audit-upstream-refs --max-upstream-refs 6 --export-upstream ./upstream_tic --format markdown

# 5. Pre-submission LineageCard (+L) triage + zero-leak verifiable receipt (100% offline, safe for unpublished drafts!)
node bin/paper-audit.mjs --input draft_spec.json --format markdown --emit-lineage-card ./draft.lineagecard.json --emit-triage-receipt ./draft.triage_receipt.json
node bin/paper-audit.mjs --triage-lineage-card ./draft.lineagecard.json --watchlist ./retraction_watchlist.json --format markdown
node bin/paper-audit.mjs --verify-triage-receipt ./draft.triage_receipt.json
```

### Privacy & Scientific Integrity Guards for TIC Export (`v1.1.0`)
- **Unpublished drafts are hard-blocked**: export requires a verifiable public DOI/arXiv/PMCID/OpenAlex ID AND `publicationStatus: "published"` (or `"preprint"` with explicit `--allow-preprint`).
- **Quarantined papers cannot pollute TIC**: manuscripts with `BLOCK_HARD_CONTRADICTION` cannot export positive `E1`/`E2` inheritance links.
- **Fail-closed PII & secret scan**: emails, mobile numbers, API keys, private keys, bearer tokens, and local user paths (`C:\Users\...` / `/home/...`) abort packaging before any ZIP is written.
- **Strict blind review & quorum honesty**: `blind_review_batch.json` strictly omits all machine scores/labels so external reviewers remain unanchored; human reviewer attestations are tagged `single_reviewer_pending_second_blind_quorum` until a second independent human confirms them in TIC.
- **Explicit opt-in push only**: zero network traffic unless BOTH `--push-tic` AND `--confirm-public-push` are passed (HTTPS-only, redirect-blocked, `<= 256 KiB`, zero retry on HTTP 401/403/429, byte-for-byte SHA-256 receipt verification).

### Recommended Layered Screening Workflow
1. **Batch First Pass**: run `statcheck` + `GRIM` / `GRIMMER` + `auditMetricsTable` + `auditTextAndPlaceholders` on the manuscript text & tables.
2. **Targeted Deep Check**: apply `SPRITE` reconstruction and `Carlisle` RCT baseline screening to flagged papers.
3. **Raw Data & Figure Forensics**: when raw tables or figure files are available, layer `FDRS`, `MT19937 RNG` sequence matching, and `auditImageForensics` (pHash + copy-move + EXIF).
4. **Honest Boundaries**: `GRIM/GRIMMER/SPRITE` apply strictly to integer-valued scales; `Carlisle` has limited single-study sensitivity at $p < 10^{-4}$; `statcheck` requires APA-formatted test strings. Every `HARD` finding triggers `quarantined_pending_e1t_proof` rather than accusing authors—requesting raw logs, scripts, and uncropped instrument captures (`E1-t`) for resolution.

---

## License
Apache-2.0 — Part of the **TRIZa / Ingenuity Commons** open scientific integrity suite (`https://github.com/TRIZa-cn`).
