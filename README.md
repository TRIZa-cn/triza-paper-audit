# triza-paper-audit (`v1.0.1`)

**100% Local-First, Zero-Cloud, Deterministic Scientific Manuscript & Data Integrity Auditor** (Apache-2.0).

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

---

## Quick Start (100% Offline)

```bash
npm test
node bin/paper-audit.mjs --input manuscript_audit_spec.json --out audit_report.json
```

### Recommended Layered Screening Workflow
1. **Batch First Pass**: run `statcheck` + `GRIM` / `GRIMMER` + `auditMetricsTable` + `auditTextAndPlaceholders` on the manuscript text & tables.
2. **Targeted Deep Check**: apply `SPRITE` reconstruction and `Carlisle` RCT baseline screening to flagged papers.
3. **Raw Data & Figure Forensics**: when raw tables or figure files are available, layer `FDRS`, `MT19937 RNG` sequence matching, and `auditImageForensics` (pHash + copy-move + EXIF).
4. **Honest Boundaries**: `GRIM/GRIMMER/SPRITE` apply strictly to integer-valued scales; `Carlisle` has limited single-study sensitivity at $p < 10^{-4}$; `statcheck` requires APA-formatted test strings. Every `HARD` finding triggers `quarantined_pending_e1t_proof` rather than accusing authors—requesting raw logs, scripts, and uncropped instrument captures (`E1-t`) for resolution.

---

## License
Apache-2.0 — Part of the **TRIZa / Ingenuity Commons** open scientific integrity suite (`https://github.com/TRIZa-cn`).
