#!/usr/bin/env node
/**
 * byline-audit.mjs — Integrity-Gated Data Authenticity, Provenance, PubPeer/PRNG-Curve &
 * Idea-Overlap Auditor (v1.0.2)
 *
 * Local-first, zero-API, deterministic forensic suite:
 *  1. Hardware physical roofline & memory-bandwidth ceiling checks
 *  2. Metrics table arithmetic (F1=2PR/(P+R), row averages, MSE>=1-cos^2) & synthetic-pattern
 *     detectors (Rank-1 additive R^2 + 100% monotonicity, constant offsets, discrete lattices)
 *  3. Unfilled placeholder / template residue scanner
 *  4. Citation 1-to-1 integrity & Canonical Idea Overlap (Snap-Rounding unattributed similarity)
 *  5. Document Provenance & Source Verification (SHA-256 digest, verifiable DOI/arXiv/RFC/URL,
 *     metadata author/timestamp consistency, 1-second batch-compilation cluster detection)
 *  6. PubPeer & ETH-SRI ICLR-2027 Curve Forensics (GRIM test, Mean-vs-Seed mismatch,
 *     PRNG white-noise residual lag-1 autocorrelation, cloned rows, trailing-digit chi-square,
 *     Cabanac tortured phrases)
 *  7. Contribution Quarantine Gate (quarantined_pending_e1t_proof on hard contradictions)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  auditStatcheck,
  auditGrimmer,
  auditCarlisleBaseline,
  auditSprite,
  auditRngSequenceMatch,
  auditFdrsDigitScreening,
  auditImageForensics,
  MT19937,
  computePHash64,
  hammingDistance,
} from "../lib/forensics-v101.mjs";
import {
  TIC_EXPORT_MANIFEST_SCHEMA,
  TIC_E1_AMENDMENT_SCHEMA,
  TIC_BLIND_BATCH_SCHEMA,
  TIC_E2_ATTESTATION_SCHEMA,
  TIC_PIPL_DISCLOSURE_SCHEMA,
  DEFAULT_TIC_ENDPOINT,
  checkPublicExportEligibility,
  parseSectionedParagraphs,
  extractE1FromManuscript,
  buildBlindMicroReviewBatch,
  buildE2Attestations,
  scanForPiiOrSecrets,
  createDeterministicZipBuffer,
  buildTicLineageExport,
  writeTicLineageExport,
  pushTicExportZip,
  buildTicConsentDisclosure,
} from "../lib/tic-lineage-export.mjs";
import {
  UPSTREAM_2HOP_SCHEMA,
  UPSTREAM_PIPL_DISCLOSURE_SCHEMA,
  parseAr5ivHtmlToSpecText,
  parseJatsXmlToSpecText,
  buildUpstream2HopConsentDisclosure,
  runUpstreamTwoHopAudit,
} from "../lib/upstream-2hop-audit.mjs";
import {
  CITATION_COPY_SCHEMA,
  computeBibDiscrepancies,
  detectErrorPropagatingReferenceCopy,
  detectCitationTextCopy,
  detectReferenceBlockClone,
  detectHallucinatedReferences,
  auditCitationCopyAndBibIntegrity,
} from "../lib/citation-copy-forensics.mjs";
import {
  LINEAGECARD_SCHEMA,
  TRIAGE_REPORT_SCHEMA,
  TRIAGE_RECEIPT_SCHEMA,
  TRIAGE_VERSION,
  VALID_EVIDENCE_TIERS,
  VALID_EXEMPTION_REASONS,
  BUILTIN_ARCHIVED_PACKAGES,
  jcsDumps,
  parseSoftwareManifestText,
  buildDraftLineageCard,
  triageLineageCard,
  verifyTriageReceipt,
  formatLineageTriageMarkdown,
} from "../lib/lineage-card-triage.mjs";

export {
  auditStatcheck,
  auditGrimmer,
  auditCarlisleBaseline,
  auditSprite,
  auditRngSequenceMatch,
  auditFdrsDigitScreening,
  auditImageForensics,
  MT19937,
  computePHash64,
  hammingDistance,
  TIC_EXPORT_MANIFEST_SCHEMA,
  TIC_E1_AMENDMENT_SCHEMA,
  TIC_BLIND_BATCH_SCHEMA,
  TIC_E2_ATTESTATION_SCHEMA,
  TIC_PIPL_DISCLOSURE_SCHEMA,
  UPSTREAM_2HOP_SCHEMA,
  UPSTREAM_PIPL_DISCLOSURE_SCHEMA,
  CITATION_COPY_SCHEMA,
  DEFAULT_TIC_ENDPOINT,
  checkPublicExportEligibility,
  parseSectionedParagraphs,
  extractE1FromManuscript,
  buildBlindMicroReviewBatch,
  buildE2Attestations,
  scanForPiiOrSecrets,
  createDeterministicZipBuffer,
  buildTicLineageExport,
  writeTicLineageExport,
  pushTicExportZip,
  buildTicConsentDisclosure,
  parseAr5ivHtmlToSpecText,
  parseJatsXmlToSpecText,
  buildUpstream2HopConsentDisclosure,
  runUpstreamTwoHopAudit,
  computeBibDiscrepancies,
  detectErrorPropagatingReferenceCopy,
  detectCitationTextCopy,
  detectReferenceBlockClone,
  detectHallucinatedReferences,
  auditCitationCopyAndBibIntegrity,
  LINEAGECARD_SCHEMA,
  TRIAGE_REPORT_SCHEMA,
  TRIAGE_RECEIPT_SCHEMA,
  TRIAGE_VERSION,
  VALID_EVIDENCE_TIERS,
  VALID_EXEMPTION_REASONS,
  BUILTIN_ARCHIVED_PACKAGES,
  jcsDumps,
  parseSoftwareManifestText,
  buildDraftLineageCard,
  triageLineageCard,
  verifyTriageReceipt,
  formatLineageTriageMarkdown,
};

export const AUDIT_SCHEMA = "triza.paper_audit.integrity_report.v1.4.0";
export const BYLINE_AUDIT_VERSION = "1.4.0";
export const PAPER_AUDIT_VERSION = "1.4.0";

export const HARDWARE_SPECS = {
  jetson_orin_nx_8gb_25w: { name: "NVIDIA Jetson Orin NX 8GB (25W)", denseTops: 35, sparseTops: 70, bwGbps: 102.4 },
  jetson_orin_nx_16gb_25w: { name: "NVIDIA Jetson Orin NX 16GB (25W)", denseTops: 50, sparseTops: 100, bwGbps: 102.4 },
  rtx_3090: { name: "NVIDIA RTX 3090", denseTops: 142, sparseTops: 285, bwGbps: 936.0 },
  rtx_4090: { name: "NVIDIA RTX 4090", denseTops: 660, sparseTops: 1321, bwGbps: 1008.0 },
  rtx_5090: { name: "NVIDIA RTX 5090", denseTops: 838, sparseTops: 1676, bwGbps: 1792.0 },
  a100_80gb: { name: "NVIDIA A100 80GB SXM", denseTops: 624, sparseTops: 1248, bwGbps: 2039.0 },
  h100_80gb: { name: "NVIDIA H100 80GB SXM", denseTops: 989, sparseTops: 1979, bwGbps: 3350.0 },
};

export const UNRELEASED_OR_NONEXISTENT_GPUS = [
  /rtx\s*5080\s*ti/i,
  /rtx\s*4090\s*ti/i,
];

export const TORTURED_PHRASES = [
  /counterfeit\s+consciousness/i,
  /bosom\s+peril/i,
  /kidney\s+disappointment/i,
  /sun-orient\s+force/i,
  /flag\s+to\s+clamor/i,
  /irregular\s+woodland/i,
  /assist\s+vector\s+machine/i,
  /profound\s+neural\s+organization/i,
  /guiltless\s+bayes/i,
];

const VERIFIABLE_SOURCE_PAT = /^(https?:\/\/|doi:10\.|10\.\d{4,9}\/|arxiv:\d{4}\.\d{4,5}|rfc\s*\d{3,5}|sha256:[0-9a-f]{64})/i;

function tokenize(text) {
  const stop = new Set([
    "the", "and", "for", "with", "from", "that", "this", "using", "based", "via",
    "into", "over", "model", "models", "method", "approach", "framework", "system",
  ]);
  const toks = String(text || "").toLowerCase().match(/[a-z0-9]{3,}/g) || [];
  return new Set(toks.filter((t) => !stop.has(t)));
}

function jaccard(setA, setB) {
  if (!setA.size || !setB.size) return 0;
  let inter = 0;
  for (const x of setA) if (setB.has(x)) inter += 1;
  const union = setA.size + setB.size - inter;
  return union > 0 ? inter / union : 0;
}

function lag1Autocorr(arr) {
  const n = arr.length;
  if (n < 6) return null;
  const mean = arr.reduce((a, b) => a + b, 0) / n;
  let num = 0;
  let den = 0;
  for (let i = 0; i < n; i++) {
    const d = arr[i] - mean;
    den += d * d;
    if (i < n - 1) num += d * (arr[i + 1] - mean);
  }
  return den > 1e-12 ? num / den : 0;
}

/**
 * 1. Hardware Roofline & Memory Bandwidth Audit
 */
export function auditHardwareRoofline(claims = []) {
  const hard = [];
  const warns = [];
  for (const c of claims) {
    const hwKey = String(c.hardwareId || "").toLowerCase();
    const hwLabel = String(c.hardwareName || c.hardwareId || "");
    for (const pat of UNRELEASED_OR_NONEXISTENT_GPUS) {
      if (pat.test(hwLabel)) {
        warns.push({
          code: "UNVERIFIED_HARDWARE_MODEL",
          severity: "WARN",
          message: `Claimed GPU '${hwLabel}' has no official NVIDIA release; verify actual lab hardware.`,
        });
      }
    }
    const spec = HARDWARE_SPECS[hwKey];
    if (!spec) continue;

    if (typeof c.gflopsPerItem === "number" && typeof c.throughputPerSec === "number") {
      const reqTops = (c.gflopsPerItem * c.throughputPerSec) / 1000;
      const ceiling = c.usesStructured24Sparsity ? spec.sparseTops : spec.denseTops;
      const absoluteCeiling = spec.sparseTops;
      if (reqTops > absoluteCeiling) {
        hard.push({
          code: "HARDWARE_ROOFLINE_VIOLATION",
          severity: "HARD",
          message: `Required sustained compute ${reqTops.toFixed(1)} TOPS exceeds ${spec.name} absolute peak ${absoluteCeiling} TOPS (${(reqTops / absoluteCeiling).toFixed(2)}x peak; ${(reqTops / ceiling).toFixed(2)}x applicable ceiling).`,
          metrics: { reqTops: Number(reqTops.toFixed(2)), peakSparseTops: absoluteCeiling, peakDenseTops: spec.denseTops },
        });
      } else if (reqTops > ceiling) {
        warns.push({
          code: "HARDWARE_DENSE_CEILING_EXCEEDED",
          severity: "WARN",
          message: `Required compute ${reqTops.toFixed(1)} TOPS exceeds ${spec.name} dense peak ${ceiling} TOPS; verify whether 2:4 structured sparsity kernel was used.`,
        });
      }
    }

    if (typeof c.modelWeightGB === "number" && typeof c.latencyMs === "number" && c.latencyMs > 0) {
      const minLatencyMs = (c.modelWeightGB / spec.bwGbps) * 1000;
      if (c.latencyMs < minLatencyMs * 0.99) {
        hard.push({
          code: "BANDWIDTH_ROOFLINE_VIOLATION",
          severity: "HARD",
          message: `Claimed latency ${c.latencyMs} ms is below ${spec.name} 100%-bandwidth floor ${minLatencyMs.toFixed(2)} ms for reading ${c.modelWeightGB} GB weights at ${spec.bwGbps} GB/s.`,
          metrics: { claimedLatencyMs: c.latencyMs, floorLatencyMs: Number(minLatencyMs.toFixed(2)) },
        });
      }
    }
  }
  return { hard, warns };
}

/**
 * 2. Metrics Table Arithmetic & Synthetic Pattern Audit
 */
export function auditMetricsTable(tables = []) {
  const hard = [];
  const anomalies = [];

  for (const tbl of tables) {
    const tName = tbl.name || "UnnamedTable";

    // 2a. Row-level F1, average, MSE>=1-cos^2, and cloned-row checks
    const seenRowFingerprints = new Map();
    for (const row of tbl.rows || []) {
      const rName = row.name || "row";
      if (typeof row.precision === "number" && typeof row.recall === "number" && typeof row.f1 === "number") {
        const expectedF1 = (row.precision + row.recall) > 0
          ? (2 * row.precision * row.recall) / (row.precision + row.recall)
          : 0;
        if (Math.abs(expectedF1 - row.f1) > 0.005) {
          hard.push({
            code: "F1_ARITHMETIC_MISMATCH",
            severity: "HARD",
            message: `[${tName}/${rName}] Reported F1=${row.f1} contradicts 2PR/(P+R)=${expectedF1.toFixed(4)} (P=${row.precision}, R=${row.recall}).`,
          });
        }
      }
      if (Array.isArray(row.values) && row.values.length > 0 && typeof row.claimedAvg === "number") {
        const trueAvg = row.values.reduce((a, b) => a + b, 0) / row.values.length;
        if (Math.abs(trueAvg - row.claimedAvg) > (tbl.avgTolerance ?? 0.005)) {
          hard.push({
            code: "ROW_AVERAGE_MISMATCH",
            severity: "HARD",
            message: `[${tName}/${rName}] Claimed avg=${row.claimedAvg} contradicts true mean=${trueAvg.toFixed(4)}.`,
          });
        }
      }
      if (Array.isArray(row.values) && row.values.length >= 4) {
        const fp = row.values.map((v) => Number(v).toFixed(4)).join("|");
        if (seenRowFingerprints.has(fp)) {
          hard.push({
            code: "CLONED_TABLE_ROWS",
            severity: "HARD",
            message: `[${tName}] Row '${rName}' is bit-for-bit identical across ${row.values.length} numeric columns to row '${seenRowFingerprints.get(fp)}'.`,
          });
        } else {
          seenRowFingerprints.set(fp, rName);
        }
      }
      if (typeof row.mse === "number" && typeof row.cosine === "number") {
        const lowerBound = Math.max(0, 1 - row.cosine * row.cosine);
        if (row.mse < lowerBound - 0.02) {
          hard.push({
            code: "CAUCHY_SCHWARZ_MSE_VIOLATION",
            severity: "HARD",
            message: `[${tName}/${rName}] Reported MSE=${row.mse} violates unit-variance projection lower bound 1-cos^2=${lowerBound.toFixed(4)} (cos=${row.cosine}).`,
          });
        }
      }
    }

    // 2b. Matrix Rank-1 Additive Synthetic Detector
    if (Array.isArray(tbl.matrix) && tbl.matrix.length >= 5 && Array.isArray(tbl.matrix[0]) && tbl.matrix[0].length >= 4) {
      const M = tbl.matrix;
      const R = M.length;
      const C = M[0].length;
      const rowMeans = M.map((r) => r.reduce((a, b) => a + b, 0) / C);
      const colMeans = Array.from({ length: C }, (_, j) => M.reduce((acc, r) => acc + r[j], 0) / R);
      const grand = rowMeans.reduce((a, b) => a + b, 0) / R;

      let ssTot = 0;
      let ssRes = 0;
      for (let i = 0; i < R; i++) {
        for (let j = 0; j < C; j++) {
          const pred = rowMeans[i] + colMeans[j] - grand;
          ssTot += (M[i][j] - grand) ** 2;
          ssRes += (M[i][j] - pred) ** 2;
        }
      }
      const r2 = ssTot > 0 ? 1 - ssRes / ssTot : 0;

      let transitions = 0;
      let strictInc = 0;
      for (let i = 0; i < R - 1; i++) {
        for (let j = 0; j < C; j++) {
          transitions += 1;
          if (M[i + 1][j] > M[i][j]) strictInc += 1;
        }
      }
      if (r2 >= 0.99 && strictInc === transitions) {
        anomalies.push({
          code: "SYNTHETIC_RANK1_MATRIX_ALERT",
          severity: "ANOMALY",
          message: `[${tName}] ${R}x${C} matrix shows additive R^2=${r2.toFixed(4)} with ${strictInc}/${transitions} (100%) strictly increasing transitions and zero ranking reversals; request raw per-seed logs.`,
          metrics: { r2: Number(r2.toFixed(5)), strictInc, transitions },
        });
      }
    }

    // 2c. Exact Constant Additive Offset Detector
    if (Array.isArray(tbl.pairedColumns)) {
      for (const pair of tbl.pairedColumns) {
        const { colA, colB, valuesA = [], valuesB = [] } = pair;
        if (valuesA.length >= 5 && valuesA.length === valuesB.length) {
          const diffs = valuesA.map((a, i) => Number((a - valuesB[i]).toFixed(4)));
          if (new Set(diffs).size === 1) {
            anomalies.push({
              code: "CONSTANT_OFFSET_ALERT",
              severity: "ANOMALY",
              message: `[${tName}] Column '${colA} - ${colB}' equals exact constant ${diffs[0]} across all ${diffs.length}/${diffs.length} rows; inspect for synthetic table generation.`,
            });
          }
        }
      }
    }

    // 2d. Coarse Discrete Lattice Detector
    if (Array.isArray(tbl.latticeCheck) && tbl.latticeCheck.length >= 5 && typeof tbl.latticeStep === "number" && tbl.latticeStep > 0) {
      const step = tbl.latticeStep;
      const mult = tbl.latticeDenominator || 1;
      const tol = Math.max(0.025, (0.0006 * mult) / step);
      const hits = tbl.latticeCheck.filter((v) => {
        const scaled = (v * mult) / step;
        return Math.abs(scaled - Math.round(scaled)) < tol;
      }).length;
      if (hits === tbl.latticeCheck.length) {
        anomalies.push({
          code: "DISCRETE_LATTICE_ALERT",
          severity: "ANOMALY",
          message: `[${tName}] All ${hits}/${tbl.latticeCheck.length} continuous multi-benchmark aggregates fall on exact integer multiples of ${step}/${mult}; verify raw evaluation outputs.`,
        });
      }
    }
  }
  return { hard, anomalies };
}

/**
 * 3. Unfilled Placeholder, Template Residue & PubPeer Tortured Phrase Scanner
 */
export function auditTextAndPlaceholders(text = "") {
  const hard = [];
  const warns = [];
  if (!text) return { hard, warns };
  const checks = [
    { pat: /\b0\.9x{2,}\b|\bx\.x{2,}\b|\b\d{2}\.xx%/gi, code: "UNFILLED_NUMERIC_PLACEHOLDER", desc: "Unfilled numeric placeholder (e.g., 0.9xxx / x.xxx / xx%)" },
    { pat: /placeholder\s+CSV|layout-only\s+placeholder|must\s+not\s+be\s+submitted\s+as\s+evidence/gi, code: "PLACEHOLDER_FIGURE_WARNING", desc: "Explicit placeholder CSV / non-empirical preview warning left in manuscript" },
    { pat: /AUTHOR\s+GUIDELINES\s+FOR\s+ICASSP/g, code: "UNEDITED_TEMPLATE_TITLE", desc: "Unedited conference template title left in manuscript" },
    { pat: /View\s+Article\s+PubMed\/NCBI\s+Google\s+Scholar|\b\?\?\?\?\b/g, code: "MALFORMED_BIBTEX_SCRAPE", desc: "Raw web-scraped BibTeX string or missing publication year (????)" },
  ];
  for (const ck of checks) {
    const m = text.match(ck.pat);
    if (m && m.length > 0) {
      hard.push({ code: ck.code, severity: "HARD", message: `${ck.desc} (${m.length} hit(s): e.g. '${m[0]}').` });
    }
  }
  for (const tp of TORTURED_PHRASES) {
    const m = text.match(tp);
    if (m) {
      warns.push({
        code: "TORTURED_PHRASE_DETECTED",
        severity: "WARN",
        message: `PubPeer tortured phrase detected ('${m[0]}'), indicative of automated text-spinning/synonym laundering.`,
      });
    }
  }
  if (/[A-Z]:\\Users\\|figures_v\d+_[a-z0-9_]+\//i.test(text)) {
    warns.push({
      code: "LOCAL_PATH_LEAK",
      severity: "WARN",
      message: "Unscrubbed local filesystem or figure-build path detected in manuscript text.",
    });
  }
  return { hard, warns };
}

/**
 * 4. Citation 1-to-1 Reconciliation & Canonical Idea Overlap Probe
 */
export function auditCitationsAndIdeaOverlap(payload = {}) {
  const citationIssues = [];
  const ideaOverlapAlerts = [];

  const inText = new Set((payload.inTextCitations || []).map(Number));
  const bibIds = new Set((payload.bibliography || []).map((b) => Number(b.id)));
  for (const id of inText) {
    if (!bibIds.has(id)) {
      citationIssues.push({ code: "UNDEFINED_CITATION", severity: "HARD", message: `In-text citation [${id}] is missing from bibliography.` });
    }
  }
  for (const id of bibIds) {
    if (!inText.has(id)) {
      citationIssues.push({ code: "UNCITED_BIBLIOGRAPHY_ENTRY", severity: "WARN", message: `Bibliography entry [${id}] is never cited in text.` });
    }
  }
  const seenTitles = new Map();
  for (const b of payload.bibliography || []) {
    const norm = String(b.title || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
    if (!norm) continue;
    if (seenTitles.has(norm)) {
      citationIssues.push({
        code: "DUPLICATE_BIBLIOGRAPHY_ENTRY",
        severity: "WARN",
        message: `Duplicate reference title between [${seenTitles.get(norm)}] and [${b.id}]: '${b.title}'.`,
      });
    } else {
      seenTitles.set(norm, b.id);
    }
  }

  const citedRefIds = new Set((payload.citedIdeaIds || []).map(String));
  const corpus = payload.priorIdeaCorpus || [];
  for (const cand of payload.candidateIdeas || []) {
    const candToks = tokenize(`${cand.title || ""} ${cand.trizSignature || ""} ${cand.summary || ""}`);
    const candAnc = new Set((cand.ancestors || []).map(String));
    for (const prior of corpus) {
      if (prior.id === cand.id) continue;
      const priorToks = tokenize(`${prior.title || ""} ${prior.trizSignature || ""} ${prior.summary || ""}`);
      const priorAnc = new Set((prior.ancestors || []).map(String));
      const lexSim = jaccard(candToks, priorToks);
      const ancSim = jaccard(candAnc, priorAnc);
      const combined = (candAnc.size && priorAnc.size) ? (0.55 * lexSim + 0.45 * ancSim) : lexSim;

      if (combined >= (payload.overlapThreshold ?? 0.55)) {
        const isCited = citedRefIds.has(String(prior.id)) || candAnc.has(String(prior.id));
        if (!isCited) {
          ideaOverlapAlerts.push({
            code: "POTENTIAL_UNATTRIBUTED_IDEA_OVERLAP",
            severity: "WARN",
            candidateId: cand.id,
            matchedPriorId: prior.id,
            similarity: Number(combined.toFixed(3)),
            lexicalJaccard: Number(lexSim.toFixed(3)),
            ancestorJaccard: Number(ancSim.toFixed(3)),
            message: `Candidate idea '${cand.title}' has ${(combined * 100).toFixed(1)}% canonical overlap with uncited prior idea '${prior.title}' (${prior.id}); verify novelty boundary or add explicit attribution / node_alias_merge.`,
          });
        }
      }
    }
  }
  return { citationIssues, ideaOverlapAlerts };
}

/**
 * 5. Document Provenance & Source Consistency Audit (Never blindly trust self-declared sources!)
 */
export function auditDocumentProvenance(prov = {}) {
  const hard = [];
  const warns = [];
  if (!prov || typeof prov !== "object") return { hard, warns };

  // 5a. Content SHA-256 verification against declared canonical digest
  if (prov.actualContentSha256 && prov.declaredSourceSha256) {
    if (String(prov.actualContentSha256).toLowerCase() !== String(prov.declaredSourceSha256).toLowerCase()) {
      hard.push({
        code: "PROVENANCE_HASH_MISMATCH",
        severity: "HARD",
        message: `Document SHA-256 (${prov.actualContentSha256.slice(0, 12)}...) does not match declared authoritative source digest (${prov.declaredSourceSha256.slice(0, 12)}...).`,
      });
    }
  }

  // 5b. Require verifiable source anchor syntax (never blindly accept vague self-declared source labels)
  if (prov.claimedSource && !VERIFIABLE_SOURCE_PAT.test(String(prov.claimedSource).trim())) {
    warns.push({
      code: "UNVERIFIED_SELF_DECLARED_SOURCE",
      severity: "WARN",
      message: `Claimed source '${prov.claimedSource}' lacks a verifiable canonical identifier (DOI, arXiv ID, RFC, HTTPS URL, or SHA-256 anchor); treated as E1-p self-report until independently witnessed.`,
    });
  }

  // 5c. PDF/file metadata author vs declared author mismatch
  if (prov.declaredAuthor && prov.metadataAuthor) {
    const d = String(prov.declaredAuthor).trim().toLowerCase();
    const m = String(prov.metadataAuthor).trim().toLowerCase();
    if (d && m && !m.includes(d) && !d.includes(m)) {
      warns.push({
        code: "METADATA_AUTHOR_MISMATCH",
        severity: "WARN",
        message: `Document metadata author ('${prov.metadataAuthor}') differs from declared author ('${prov.declaredAuthor}'); verify template reuse or document provenance.`,
      });
    }
  }

  // 5d. Batch-compilation timestamp cluster across supposedly independent manuscripts (<= 2s apart)
  if (Array.isArray(prov.siblingCompilationTimestampsSec) && prov.siblingCompilationTimestampsSec.length >= 2) {
    const sorted = [...prov.siblingCompilationTimestampsSec].sort((a, b) => a - b);
    for (let i = 1; i < sorted.length; i++) {
      if (Math.abs(sorted[i] - sorted[i - 1]) <= 2) {
        warns.push({
          code: "BATCH_COMPILATION_CLUSTER",
          severity: "WARN",
          message: `Multiple supposedly distinct manuscripts were compiled within ${Math.abs(sorted[i] - sorted[i - 1])}s of each other; inspect for automated batch generation.`,
        });
        break;
      }
    }
  }

  return { hard, warns };
}

/**
 * 6. PubPeer & ETH-SRI (ICLR 2027 Agent-Reflex) Forensic Suite
 *    - GRIM Test (Brown & Heathers 2017)
 *    - Training Curve Mean-vs-Seed Mismatch & White-Noise PRNG Residual Autocorrelation
 *    - Trailing-Digit Chi-Square Bias
 */
export function auditPubPeerAndCurveForensics(forensics = {}) {
  const hard = [];
  const anomalies = [];
  if (!forensics || typeof forensics !== "object") return { hard, anomalies };

  // 6a. GRIM Test for integer-scale means (N <= 100)
  for (const g of forensics.grimChecks || []) {
    const { label = "item", n, reportedMean, decimals = 2 } = g;
    if (typeof n === "number" && n > 0 && n <= 100 && typeof reportedMean === "number") {
      const halfStep = 0.5 * Math.pow(10, -decimals);
      const minSum = Math.ceil((reportedMean - halfStep) * n - 1e-9);
      const maxSum = Math.floor((reportedMean + halfStep) * n + 1e-9);
      if (minSum > maxSum) {
        hard.push({
          code: "GRIM_INCONSISTENT_MEAN",
          severity: "HARD",
          message: `[GRIM/${label}] Reported mean ${reportedMean} (${decimals}dp) is mathematically impossible for integer sample size N=${n}.`,
        });
      }
    }
  }

  // 6b. Training Curve Forensics (ETH-SRI ICLR 2027 Agent-Reflex pattern)
  for (const curve of forensics.trainingCurves || []) {
    const { name = "curve", reportedMean = [], seedRuns = [] } = curve;
    if (Array.isArray(reportedMean) && reportedMean.length >= 10 && Array.isArray(seedRuns) && seedRuns.length >= 2) {
      const T = reportedMean.length;
      const validSeeds = seedRuns.filter((s) => Array.isArray(s) && s.length === T);
      if (validSeeds.length >= 2) {
        // Check mean-vs-seed arithmetic consistency
        let maxDiff = 0;
        for (let t = 0; t < T; t++) {
          const avg = validSeeds.reduce((acc, s) => acc + s[t], 0) / validSeeds.length;
          maxDiff = Math.max(maxDiff, Math.abs(avg - reportedMean[t]));
        }
        const scale = Math.max(1e-6, Math.max(...reportedMean) - Math.min(...reportedMean));
        if (maxDiff > Math.max(0.02, 0.03 * scale)) {
          hard.push({
            code: "MEAN_SEED_CURVE_MISMATCH",
            severity: "HARD",
            message: `[Curve/${name}] Plotted mean curve deviates from arithmetic average of individual seed runs by up to ${maxDiff.toFixed(4)} (mean-first fabricated curve tell).`,
          });
        }

        // Check lag-1 autocorrelation of seed residuals (real RL/SGD seeds are autocorrelated; reverse-engineered i.i.d. PRNG noise has |r1| ~ 0)
        if (T >= 15) {
          const r1s = validSeeds.map((s) => {
            const resid = s.map((v, t) => v - reportedMean[t]);
            return lag1Autocorr(resid);
          }).filter((v) => v !== null);
          if (r1s.length >= 2 && r1s.every((r) => r < 0.18)) {
            anomalies.push({
              code: "PRNG_WHITE_NOISE_RESIDUAL_ALERT",
              severity: "ANOMALY",
              message: `[Curve/${name}] All ${r1s.length} seed residual traces show near-zero lag-1 autocorrelation (${r1s.map((x) => x.toFixed(2)).join(", ")}), matching reverse-engineered i.i.d. PRNG noise around a synthetic mean curve; request raw training logs.`,
            });
          }
        }
      }
    }
  }

  // 6c. Trailing-Digit Chi-Square Uniformity Check (n >= 30)
  if (Array.isArray(forensics.trailingDigits) && forensics.trailingDigits.length >= 30) {
    const counts = Array(10).fill(0);
    for (const d of forensics.trailingDigits) {
      const dig = Math.abs(Math.trunc(d)) % 10;
      counts[dig] += 1;
    }
    const exp = forensics.trailingDigits.length / 10;
    const chi2 = counts.reduce((acc, c) => acc + ((c - exp) ** 2) / exp, 0);
    // df=9, p=0.01 critical value = 21.666
    if (chi2 > 21.666) {
      anomalies.push({
        code: "TRAILING_DIGIT_ANOMALY",
        severity: "ANOMALY",
        message: `Trailing-digit distribution across ${forensics.trailingDigits.length} numbers yields chi^2=${chi2.toFixed(2)} (df=9, p<0.01), indicating unnatural rounding or non-empirical digit bias.`,
      });
    }
  }

  return { hard, anomalies };
}

/**
 * 7. Master Audit & Contribution Quarantine Gate
 */
export function runBylineIntegrityAudit(input = {}) {
  const hw = auditHardwareRoofline(input.hardwareClaims || []);
  const mt = auditMetricsTable(input.tables || []);
  const tx = auditTextAndPlaceholders(input.text || "");
  const ci = auditCitationsAndIdeaOverlap(input.citationsAndIdeas || {});
  const pr = auditDocumentProvenance(input.provenance || {});
  const pp = auditPubPeerAndCurveForensics(input.forensics || {});

  // v1.0.1 extended forensic suite: statcheck, GRIMMER, Carlisle, SPRITE, RNG, FDRS, Image Forensics
  const sc = auditStatcheck(input.text || "", input.statcheckAlpha ?? 0.05);
  const gm = auditGrimmer(input.forensics?.grimmerChecks || []);
  const ca = auditCarlisleBaseline(input.forensics?.carlisleTrials || []);
  const sp = auditSprite(input.forensics?.spriteChecks || []);
  const rn = auditRngSequenceMatch(input.forensics?.rngSeries || []);
  const fd = auditFdrsDigitScreening(input.forensics?.fdrsDatasets || []);
  const im = auditImageForensics(input.images || []);

  const hasCitationCopyInput = Boolean(
    input.citationCopyAudit ||
      (Array.isArray(input.references) && input.references.length > 0) ||
      (Array.isArray(input.intermediatePapers) && input.intermediatePapers.length > 0) ||
      (Array.isArray(input.citingContexts) && input.citingContexts.length > 0)
  );
  const ccRes = hasCitationCopyInput ? auditCitationCopyAndBibIntegrity(input) : null;
  const ccHardCodes = new Set([
    "DOI_RESOLVE_NOT_FOUND",
    "DOI_TITLE_MISMATCH_FRANKENSTEIN",
    "FRANKENSTEIN_AUTHOR_YEAR_MISMATCH",
  ]);
  const ccHard = ccRes ? ccRes.findings.filter((x) => ccHardCodes.has(x.code)) : [];
  const ccWarns = ccRes ? ccRes.findings.filter((x) => !ccHardCodes.has(x.code)) : [];

  // v1.4.0 Pre-Submission LineageCard (+L) Triage (100% offline)
  const hasTriageInput = Boolean(
    input.lineageCard ||
      input.ticLineage ||
      (Array.isArray(input.softwareDependencies) && input.softwareDependencies.length > 0) ||
      (Array.isArray(input.softwareManifests) && input.softwareManifests.length > 0) ||
      (Array.isArray(input.citationsAndIdeas?.bibliography) && input.citationsAndIdeas.bibliography.length > 0 && input.text)
  );
  const triageRes = hasTriageInput ? triageLineageCard(input) : null;
  const triageHard = triageRes
    ? triageRes.findings
        .filter((f) => f.severity === "HARD")
        .map((f) => ({ code: f.code, severity: "HARD", message: f.message, target: f.target }))
    : [];

  const hardContradictions = [
    ...hw.hard,
    ...mt.hard,
    ...tx.hard,
    ...pr.hard,
    ...pp.hard,
    ...sc.hard,
    ...gm.hard,
    ...ca.hard,
    ...sp.hard,
    ...rn.hard,
    ...im.hard,
    ...ci.citationIssues.filter((x) => x.severity === "HARD"),
    ...ccHard,
    ...triageHard,
  ];
  const statisticalAnomalies = [...mt.anomalies, ...pp.anomalies, ...ca.anomalies, ...sp.anomalies, ...fd.anomalies];
  const warnings = [
    ...hw.warns,
    ...tx.warns,
    ...pr.warns,
    ...sc.warns,
    ...im.warns,
    ...ci.citationIssues.filter((x) => x.severity !== "HARD"),
    ...ccWarns,
  ];
  const ideaOverlapAlerts = ci.ideaOverlapAlerts;

  let status = "PASS";
  let creditStatus = "eligible_for_attribution";
  if (hardContradictions.length > 0) {
    status = "BLOCK_HARD_CONTRADICTION";
    creditStatus = "quarantined_pending_e1t_proof";
  } else if (statisticalAnomalies.length > 0 || ideaOverlapAlerts.length > 0 || warnings.length > 0) {
    status = "WARN_NEEDS_E1T_LOGS";
    creditStatus = "provisional_pending_review";
  }

  const requiredE1tEvidence = [];
  if (hardContradictions.some((x) => x.code.includes("ROOFLINE"))) {
    requiredE1tEvidence.push("Raw hardware profiler logs (e.g., tegrastats / nsys) and kernel source verifying claimed throughput/latency.");
  }
  if (statisticalAnomalies.length > 0 || hardContradictions.some((x) => /MISMATCH|MSE|GRIM|GRIMMER|SPRITE|STATCHECK|CARLISLE|RNG|FDRS|CLONED|CURVE/.test(x.code))) {
    requiredE1tEvidence.push("Raw per-seed / subject-level dataset, statistical scripts, and unedited logs reproducing reported summary statistics.");
  }
  if (im.hard.length > 0 || im.warns.length > 0) {
    requiredE1tEvidence.push("Original uncropped raw instrument captures (TIFF/RAW/native plots) and source plotting scripts for flagged figures.");
  }
  if (pr.hard.length > 0 || pr.warns.length > 0) {
    requiredE1tEvidence.push("Authoritative source identifier (DOI/arXiv/RFC/URL) and matching SHA-256 content manifest verifying document provenance.");
  }
  if (ideaOverlapAlerts.length > 0) {
    requiredE1tEvidence.push("Explicit novelty-delta statement or citation/node_alias_merge PR linking to overlapping prior canonical ideas.");
  }
  if (ccRes && (ccRes.findings.length > 0 || ccRes.bibCleanupPatches.length > 0)) {
    requiredE1tEvidence.push("Verify flagged copied/hallucinated references directly against primary sources (DOI/publisher PDF), rewrite any near-verbatim citing text, and apply bibliography auto-fix corrections.");
  }
  if (triageHard.length > 0) {
    requiredE1tEvidence.push("Resolve retracted core methodological dependencies or tampered LineageCard (+L) digests before submission.");
  }

  const report = {
    schema: AUDIT_SCHEMA,
    version: BYLINE_AUDIT_VERSION,
    status,
    creditStatus,
    summary: {
      hardContradictions: hardContradictions.length,
      statisticalAnomalies: statisticalAnomalies.length,
      warnings: warnings.length,
      ideaOverlapAlerts: ideaOverlapAlerts.length,
    },
    hardContradictions,
    statisticalAnomalies,
    warnings,
    ideaOverlapAlerts,
    requiredE1tEvidence,
  };
  if (ccRes) {
    report.citationCopyForensics = ccRes;
  }
  if (triageRes) {
    report.lineageTriage = triageRes;
  }
  const hasCitationInput = Boolean(
    input.ticLineage ||
      (Array.isArray(input.citationsAndIdeas?.bibliography) && input.citationsAndIdeas.bibliography.length > 0 && input.text)
  );
  if (hasCitationInput) {
    const elig = checkPublicExportEligibility(input, report);
    const extracted = extractE1FromManuscript(input, elig.citingWork);
    const localized = extracted.filter((r) => r.total_mentions > 0);
    report.ticLineageSummary = {
      offlineOnly: true,
      exportEligible: elig.eligible,
      eligibilityReasons: elig.reasons,
      bibliographyScanned: extracted.length,
      e1LocalizedEdges: localized.length,
      e1CoreCandidates: localized.filter((r) => r.role_class === "E1-t_auto_core_candidate").length,
      e1BackgroundCandidates: localized.filter((r) => r.role_class === "E1-t_auto_bg_candidate").length,
      humanE2AttestationsSupplied: Array.isArray(input.ticLineage?.humanAttestations) ? input.ticLineage.humanAttestations.length : 0,
    };
  }
  report.auditDigest = crypto.createHash("sha256").update(JSON.stringify(report)).digest("hex");
  if (hasCitationInput) {
    report.ticConsentDisclosure = buildTicConsentDisclosure(input, report);
  }
  return report;
}

/**
 * Render a concise Markdown session report whose final section is ALWAYS the
 * PIPL-compliant itemized TIC disclosure & one-click consent prompt (when present).
 */
export function formatAuditSessionMarkdown(report) {
  const lines = [];
  lines.push(`# TRIZa Paper Audit 离线体检报告（v${report.version}）`);
  lines.push("");
  lines.push(`- **总体结论**：\`${report.status}\`（归因状态：\`${report.creditStatus}\`）`);
  lines.push(
    `- **发现汇总**：硬矛盾 **${report.summary.hardContradictions}** · 统计异常 **${report.summary.statisticalAnomalies}** · 警示 **${report.summary.warnings}** · 构想重叠 **${report.summary.ideaOverlapAlerts}**`
  );
  lines.push(`- **报告摘要（SHA-256）**：\`${report.auditDigest}\``);

  if (report.hardContradictions?.length) {
    lines.push("");
    lines.push("## 硬矛盾（需原始 E1-t 证据核验）");
    for (const item of report.hardContradictions) lines.push(`- **[${item.code}]** ${item.message}`);
  }
  if (report.statisticalAnomalies?.length) {
    lines.push("");
    lines.push("## 统计异常信号");
    for (const item of report.statisticalAnomalies) lines.push(`- **[${item.code}]** ${item.message}`);
  }
  if (report.warnings?.length) {
    lines.push("");
    lines.push("## 常规警示");
    for (const item of report.warnings) lines.push(`- **[${item.code}]** ${item.message}`);
  }
  if (report.ideaOverlapAlerts?.length) {
    lines.push("");
    lines.push("## 构想重叠提示");
    for (const item of report.ideaOverlapAlerts) lines.push(`- **[${item.code}]** ${item.message}`);
  }
  if (report.requiredE1tEvidence?.length) {
    lines.push("");
    lines.push("## 建议补充的 E1-t 复核材料");
    for (const ev of report.requiredE1tEvidence) lines.push(`- ${ev}`);
  }

  if (report.citationCopyForensics?.summaryMarkdown) {
    lines.push("");
    lines.push(report.citationCopyForensics.summaryMarkdown);
  }
  if (report.lineageTriage?.summaryMarkdown) {
    lines.push("");
    lines.push(report.lineageTriage.summaryMarkdown);
  }
  if (report.ticConsentDisclosure?.sessionClosingMarkdown) {
    lines.push("");
    lines.push("---");
    lines.push("");
    lines.push(report.ticConsentDisclosure.sessionClosingMarkdown);
  }
  if (report.upstream2HopAudit?.piplDisclosure?.sessionClosingMarkdown) {
    lines.push("");
    lines.push("---");
    lines.push("");
    lines.push(report.upstream2HopAudit.piplDisclosure.sessionClosingMarkdown);
  }
  return lines.join("\n") + "\n";
}

export const runPaperIntegrityAudit = runBylineIntegrityAudit;

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const getArg = (flag) => {
    const idx = args.indexOf(flag);
    return idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--") ? args[idx + 1] : null;
  };
  const inputPath = getArg("--input");
  const triageCardPath = getArg("--triage-lineage-card");
  const verifyReceiptPath = getArg("--verify-triage-receipt");
  const watchlistPath = getArg("--watchlist");
  const emitCardPath = getArg("--emit-lineage-card");
  const emitReceiptPath = getArg("--emit-triage-receipt");

  if (verifyReceiptPath) {
    const receiptObj = JSON.parse(fs.readFileSync(verifyReceiptPath, "utf8"));
    const verification = verifyTriageReceipt(receiptObj);
    console.log(JSON.stringify(verification, null, 2));
    process.exit(verification.valid ? 0 : 1);
  }

  if (triageCardPath && !inputPath) {
    const cardObj = JSON.parse(fs.readFileSync(triageCardPath, "utf8"));
    const watchlistObj = watchlistPath ? JSON.parse(fs.readFileSync(watchlistPath, "utf8")) : undefined;
    const triage = triageLineageCard(cardObj, { watchlist: watchlistObj });
    const outPath = getArg("--out");
    const mdOutPath = getArg("--markdown-out");
    const outFormat = (getArg("--format") || "json").toLowerCase();
    if (emitReceiptPath && triage.publicReceipt) {
      fs.writeFileSync(emitReceiptPath, JSON.stringify(triage.publicReceipt, null, 2), "utf8");
    }
    if (outPath) fs.writeFileSync(outPath, JSON.stringify(triage, null, 2), "utf8");
    if (mdOutPath) fs.writeFileSync(mdOutPath, triage.summaryMarkdown + "\n", "utf8");
    if (outFormat === "markdown" || outFormat === "md") process.stdout.write(triage.summaryMarkdown + "\n");
    else console.log(JSON.stringify(triage, null, 2));
    process.exit(triage.status === "BLOCK_CRITICAL_RISK" ? 1 : 0);
  }

  if (!inputPath || args.includes("--help") || args.includes("-h")) {
    console.error(
      "Usage: triza-paper-audit --input <audit-spec.json> [--out <report.json>] [--format json|markdown] [--markdown-out <feedback.md>] [--watchlist <retraction-watchlist.json>] [--emit-lineage-card <card.json>] [--emit-triage-receipt <receipt.json>] [--export-tic <dir>] [--allow-preprint] [--reviewer-alias <alias>] [--push-tic --confirm-public-push [--dry-run-push] [--tic-endpoint <url>]] [--audit-upstream-refs [--max-upstream-refs <K>] [--export-upstream <dir>] [--push-upstream-selected <1,3> --confirm-public-push]]\n" +
      "   or: triza-paper-audit --triage-lineage-card <card.json> [--watchlist <watchlist.json>] [--emit-triage-receipt <receipt.json>] [--format json|markdown]\n" +
      "   or: triza-paper-audit --verify-triage-receipt <receipt.json>"
    );
    process.exit(args.includes("--help") || args.includes("-h") ? 0 : 2);
  }
  const spec = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  if (watchlistPath && !spec.retractionWatchlist) {
    spec.retractionWatchlist = JSON.parse(fs.readFileSync(watchlistPath, "utf8"));
  }
  const report = runBylineIntegrityAudit(spec);
  if (emitCardPath && report.lineageTriage?.draftLineageCard) {
    fs.writeFileSync(emitCardPath, JSON.stringify(report.lineageTriage.draftLineageCard, null, 2), "utf8");
  }
  if (emitReceiptPath && report.lineageTriage?.publicReceipt) {
    fs.writeFileSync(emitReceiptPath, JSON.stringify(report.lineageTriage.publicReceipt, null, 2), "utf8");
  }
  if (report.ticConsentDisclosure) {
    report.ticConsentDisclosure = buildTicConsentDisclosure(spec, report, {
      allowPreprintExport: args.includes("--allow-preprint") || undefined,
      reviewerAlias: getArg("--reviewer-alias") || undefined,
      endpoint: getArg("--tic-endpoint") || DEFAULT_TIC_ENDPOINT,
      inputPathHint: inputPath,
    });
  }
  const outPath = getArg("--out");
  const mdOutPath = getArg("--markdown-out");
  const outFormat = (getArg("--format") || "json").toLowerCase();
  const exportDir = getArg("--export-tic");
  const wantPush = args.includes("--push-tic");
  const confirmPush = args.includes("--confirm-public-push");
  const dryRunPush = args.includes("--dry-run-push");
  const allowPreprint = args.includes("--allow-preprint");
  const reviewerAlias = getArg("--reviewer-alias");
  const endpoint = getArg("--tic-endpoint") || DEFAULT_TIC_ENDPOINT;

  // Optional v1.2.0 2-Hop Upstream Lineage Audit (O -> A -> B, strictly opt-in network fetch)
  if (args.includes("--audit-upstream-refs")) {
    const maxRefsRaw = getArg("--max-upstream-refs");
    const exportUpstreamDir = getArg("--export-upstream");
    const pushSelRaw = getArg("--push-upstream-selected");
    const pushSelectedIndices = pushSelRaw
      ? pushSelRaw
          .split(",")
          .map((s) => Number(s.trim()))
          .filter((n) => Number.isInteger(n) && n > 0)
      : [];
    const upRes = await runUpstreamTwoHopAudit(spec, report, {
      allowUpstreamNetworkFetch: true,
      maxCoreRefs: maxRefsRaw ? Number(maxRefsRaw) : 8,
      reviewerAlias: reviewerAlias || undefined,
      exportDir: exportUpstreamDir || undefined,
      pushSelectedIndices: confirmPush ? pushSelectedIndices : [],
      confirmPublicPush: confirmPush,
      dryRun: dryRunPush,
      endpoint,
    });
    // Strip binary zipBuffers before serializing JSON report
    report.upstream2HopAudit = {
      ...upRes,
      auditedCorePrecursors: upRes.auditedCorePrecursors.map((a) => ({
        ...a,
        ticExport: a.ticExport
          ? {
              status: a.ticExport.status,
              batchId: a.ticExport.batchId,
              zipName: a.ticExport.zipName,
              zipBytes: a.ticExport.zipBytes,
              zipSha256: a.ticExport.zipSha256,
              submitReceiptLine: a.ticExport.submitReceiptLine,
              counts: a.ticExport.manifest?.counts,
            }
          : null,
      })),
    };
  }

  if (outPath) {
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
  }

  if (exportDir || wantPush) {
    const exp = buildTicLineageExport(spec, report, {
      allowPreprintExport: allowPreprint || undefined,
      reviewerAlias: reviewerAlias || undefined,
    });
    if (exp.status !== "READY") {
      report.ticExport = { status: exp.status, eligible: false, reasons: exp.reasons };
    } else {
      const targetDir = exportDir || "./tic_export";
      const written = writeTicLineageExport(exp, targetDir);
      report.ticExport = {
        status: exp.status,
        batchId: exp.batchId,
        zipPath: written.zipPath,
        zipBytes: exp.zipBytes,
        zipSha256: exp.zipSha256,
        submitReceiptLine: exp.submitReceiptLine,
        counts: exp.manifest.counts,
      };
      if (wantPush) {
        if (!confirmPush) {
          report.ticPush = {
            status: "BLOCKED_MISSING_CONFIRMATION",
            message: "Pass --confirm-public-push alongside --push-tic to explicitly authorize uploading ONLY the verified public TIC-*.zip.",
          };
        } else {
          report.ticPush = await pushTicExportZip(exp, {
            confirmPublicPush: true,
            dryRun: dryRunPush,
            endpoint,
            receiptDir: targetDir,
          });
        }
      }
    }
    if (outPath) {
      fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
    }
  }

  if (mdOutPath) {
    fs.writeFileSync(mdOutPath, formatAuditSessionMarkdown(report), "utf8");
  }
  if (outFormat === "markdown" || outFormat === "md") {
    process.stdout.write(formatAuditSessionMarkdown(report));
  } else {
    console.log(JSON.stringify(report, null, 2));
  }
  process.exit(report.status === "BLOCK_HARD_CONTRADICTION" ? 1 : 0);
}
