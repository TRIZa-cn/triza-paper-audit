import test from "node:test";
import assert from "node:assert/strict";
import {
  auditHardwareRoofline,
  auditMetricsTable,
  auditTextAndPlaceholders,
  auditCitationsAndIdeaOverlap,
  auditDocumentProvenance,
  auditPubPeerAndCurveForensics,
  runBylineIntegrityAudit,
} from "../bin/paper-audit.mjs";

test("detects Jetson Orin NX 8GB hardware roofline violation & non-existent GPU", () => {
  const res = auditHardwareRoofline([
    { hardwareId: "jetson_orin_nx_8gb_25w", gflopsPerItem: 181.58, throughputPerSec: 1450, usesStructured24Sparsity: false },
    { hardwareId: "jetson_orin_nx_16gb_25w", modelWeightGB: 0.70, latencyMs: 6.4 },
    { hardwareName: "涓ゅ紶RTX5080Ti" },
  ]);
  assert.ok(res.hard.some((x) => x.code === "HARDWARE_ROOFLINE_VIOLATION"));
  assert.ok(res.hard.some((x) => x.code === "BANDWIDTH_ROOFLINE_VIOLATION"));
  assert.ok(res.warns.some((x) => x.code === "UNVERIFIED_HARDWARE_MODEL"));
});

test("detects Rank-1 synthetic matrix, constant offsets, discrete lattice, cloned rows, F1 & MSE violations", () => {
  const res = auditMetricsTable([
    {
      name: "SyntheticTable",
      matrix: [
        [60.0, 56.0, 58.0, 62.0],
        [65.0, 61.0, 63.0, 67.0],
        [70.0, 66.0, 68.0, 72.0],
        [75.0, 71.0, 73.0, 77.0],
        [80.0, 76.0, 78.0, 82.0],
      ],
      pairedColumns: [
        { colA: "F1", colB: "Rec", valuesA: [0.936, 0.939, 0.944, 0.947, 0.951], valuesB: [0.928, 0.931, 0.936, 0.939, 0.943] },
      ],
      latticeCheck: [2.148, 1.607, 1.341, 1.119, 0.978],
      latticeStep: 0.4,
      latticeDenominator: 54,
      rows: [
        { name: "BadF1", precision: 0.80, recall: 0.50, f1: 0.75 },
        { name: "BadAvg", values: [0.9759, 0.8032, 0.9675, 0.9668], claimedAvg: 0.5412 },
        { name: "ClonedA", values: [0.9990, 0.9920, 0.9870, 0.9830] },
        { name: "ClonedB", values: [0.9990, 0.9920, 0.9870, 0.9830] },
        { name: "BadMSE", cosine: 0.794, mse: 0.284 },
      ],
    },
  ]);
  assert.ok(res.anomalies.some((x) => x.code === "SYNTHETIC_RANK1_MATRIX_ALERT"));
  assert.ok(res.anomalies.some((x) => x.code === "CONSTANT_OFFSET_ALERT"));
  assert.ok(res.anomalies.some((x) => x.code === "DISCRETE_LATTICE_ALERT"));
  assert.ok(res.hard.some((x) => x.code === "F1_ARITHMETIC_MISMATCH"));
  assert.ok(res.hard.some((x) => x.code === "ROW_AVERAGE_MISMATCH"));
  assert.ok(res.hard.some((x) => x.code === "CLONED_TABLE_ROWS"));
  assert.ok(res.hard.some((x) => x.code === "CAUCHY_SCHWARZ_MSE_VIOLATION"));
});

test("detects unfilled placeholders, tortured phrases, citation errors & unattributed idea overlap", () => {
  const tx = auditTextAndPlaceholders("Table 11 reports 0.9xxx and placeholder CSV preview using counterfeit consciousness.");
  assert.equal(tx.hard.length, 2);
  assert.ok(tx.warns.some((x) => x.code === "TORTURED_PHRASE_DETECTED"));

  const ci = auditCitationsAndIdeaOverlap({
    inTextCitations: [1, 2, 99],
    bibliography: [
      { id: 1, title: "Attention Is All You Need" },
      { id: 2, title: "Attention Is All You Need" },
      { id: 3, title: "Uncited Padding Paper" },
    ],
    citedIdeaIds: [],
    candidateIdeas: [
      {
        id: "NEW_1",
        title: "Temporal-Structural Dual-View Contrastive Pretraining for AML",
        trizSignature: "contradiction:heterophily_vs_signal operator:contrastive_dual_view",
        ancestors: ["P_SIMCLR_2020", "P_CONVTRANS_2019", "P_GCN_2017"],
      },
    ],
    priorIdeaCorpus: [
      {
        id: "IDEA_SVB",
        title: "SvB Temporal Behavior vs Graph Structure Contrastive Pretraining for AML",
        trizSignature: "contradiction:heterophily_vs_signal operator:contrastive_dual_view",
        ancestors: ["P_SIMCLR_2020", "P_CONVTRANS_2019", "P_GCN_2017"],
      },
    ],
  });
  assert.ok(ci.citationIssues.some((x) => x.code === "UNDEFINED_CITATION"));
  assert.ok(ci.citationIssues.some((x) => x.code === "UNCITED_BIBLIOGRAPHY_ENTRY"));
  assert.ok(ci.citationIssues.some((x) => x.code === "DUPLICATE_BIBLIOGRAPHY_ENTRY"));
  assert.equal(ci.ideaOverlapAlerts.length, 1);
  assert.equal(ci.ideaOverlapAlerts[0].code, "POTENTIAL_UNATTRIBUTED_IDEA_OVERLAP");
});

test("detects document provenance hash mismatch, unverified self-declared source, metadata author mismatch & batch cluster", () => {
  const pr = auditDocumentProvenance({
    actualContentSha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    declaredSourceSha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    claimedSource: "Internal Private Lab Report (trust me)",
    declaredAuthor: "Wu Yongye",
    metadataAuthor: "Zhanhong Liang",
    siblingCompilationTimestampsSec: [1785933192, 1785933193],
  });
  assert.ok(pr.hard.some((x) => x.code === "PROVENANCE_HASH_MISMATCH"));
  assert.ok(pr.warns.some((x) => x.code === "UNVERIFIED_SELF_DECLARED_SOURCE"));
  assert.ok(pr.warns.some((x) => x.code === "METADATA_AUTHOR_MISMATCH"));
  assert.ok(pr.warns.some((x) => x.code === "BATCH_COMPILATION_CLUSTER"));
});

test("detects PubPeer GRIM inconsistency, ETH-SRI mean-vs-seed mismatch, white-noise PRNG residuals & trailing-digit bias", () => {
  // Deterministic alternating/white-noise residuals around a smooth mean
  const mean = Array.from({ length: 20 }, (_, i) => 0.5 + 0.02 * i);
  const noise1 = [0.05, -0.04, 0.03, -0.05, 0.04, -0.03, 0.05, -0.02, 0.01, -0.04, 0.03, -0.05, 0.04, -0.01, 0.02, -0.03, 0.05, -0.04, 0.03, -0.02];
  const noise2 = noise1.map((x) => -x);
  // Also make mean-first curve intentionally shifted by +0.10 at the end (Agent-Reflex style!)
  const fakeMean = mean.map((v, i) => (i >= 16 ? v + 0.12 : v));

  const pp = auditPubPeerAndCurveForensics({
    grimChecks: [{ label: "LikertN12", n: 12, reportedMean: 3.12, decimals: 2 }], // 12*3.12=37.44 -> impossible integer!
    trainingCurves: [
      {
        name: "AgentReflexFake",
        reportedMean: fakeMean,
        seedRuns: [mean.map((v, i) => v + noise1[i]), mean.map((v, i) => v + noise2[i])],
      },
      {
        name: "WhiteNoiseSeeds",
        reportedMean: mean,
        seedRuns: [
          mean.map((v, i) => v + [0.04, 0.01, -0.03, 0.02, -0.01, 0.05, -0.04, -0.02, 0.03, -0.01, 0.02, -0.05, 0.01, 0.04, -0.03, -0.01, 0.02, -0.04, 0.03, -0.02][i]),
          mean.map((v, i) => v + [-0.04, -0.01, 0.03, -0.02, 0.01, -0.05, 0.04, 0.02, -0.03, 0.01, -0.02, 0.05, -0.01, -0.04, 0.03, 0.01, -0.02, 0.04, -0.03, 0.02][i]),
        ],
      },
    ],
    trailingDigits: Array(35).fill(0).concat([5, 5, 5, 5, 5]), // heavily biased toward 0 and 5
  });
  assert.ok(pp.hard.some((x) => x.code === "GRIM_INCONSISTENT_MEAN"));
  assert.ok(pp.hard.some((x) => x.code === "MEAN_SEED_CURVE_MISMATCH"));
  assert.ok(pp.anomalies.some((x) => x.code === "PRNG_WHITE_NOISE_RESIDUAL_ALERT"));
  assert.ok(pp.anomalies.some((x) => x.code === "TRAILING_DIGIT_ANOMALY"));
});

test("master integrity gate quarantines hard contradictions and passes clean honest data", () => {
  const blocked = runBylineIntegrityAudit({
    hardwareClaims: [{ hardwareId: "jetson_orin_nx_8gb_25w", gflopsPerItem: 181.58, throughputPerSec: 1450 }],
  });
  assert.equal(blocked.status, "BLOCK_HARD_CONTRADICTION");
  assert.equal(blocked.creditStatus, "quarantined_pending_e1t_proof");

  const clean = runBylineIntegrityAudit({
    hardwareClaims: [{ hardwareId: "rtx_3090", gflopsPerItem: 25, throughputPerSec: 100 }],
    tables: [{ name: "Clean", rows: [{ name: "M1", precision: 0.90, recall: 0.80, f1: 0.8471, values: [0.81, 0.85, 0.88], claimedAvg: 0.8467 }] }],
    citationsAndIdeas: { inTextCitations: [1], bibliography: [{ id: 1, title: "Valid Paper" }] },
    provenance: { claimedSource: "https://arxiv.org/abs/2610.04555", actualContentSha256: "abc", declaredSourceSha256: "abc" },
  });
  assert.equal(clean.status, "PASS");
  assert.equal(clean.creditStatus, "eligible_for_attribution");
});

