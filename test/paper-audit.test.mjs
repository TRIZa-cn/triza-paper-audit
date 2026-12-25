import test from "node:test";
import assert from "node:assert/strict";
import {
  auditHardwareRoofline,
  auditMetricsTable,
  auditTextAndPlaceholders,
  auditCitationsAndIdeaOverlap,
  auditDocumentProvenance,
  auditPubPeerAndCurveForensics,
  auditStatcheck,
  auditGrimmer,
  auditCarlisleBaseline,
  auditSprite,
  auditRngSequenceMatch,
  auditFdrsDigitScreening,
  auditImageForensics,
  MT19937,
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


test("v1.0.1 statcheck detects APA decision errors & passes accurate t/F/r/chi2/Z statistics", () => {
  // t(28) = 1.45 has true two-tailed p = 0.158 (non-significant!), falsely reported as p = .032 -> DECISION ERROR!
  // F(2, 45) = 4.20 has true p = 0.0213 (accurate!)
  const res = auditStatcheck("Experiment 1 found t(28) = 1.45, p = .032 and F(2, 45) = 4.20, p = .021, r(30) = 0.12, p < .01.");
  assert.ok(res.hard.some((x) => x.code === "STATCHECK_DECISION_ERROR" && x.metrics.type === "t"));
  assert.ok(res.hard.some((x) => x.code === "STATCHECK_DECISION_ERROR" && x.metrics.type === "r"));
  const fEntry = res.parsed.find((x) => x.type === "F");
  assert.ok(fEntry && !fEntry.inconsistent);
});

test("v1.0.1 GRIMMER detects impossible SD for integer sample & passes valid integer SD", () => {
  // N=5, values [1,2,3,4,5] -> mean=3.00, sum=15, sd=sqrt(10/4)=1.5811 -> 1.58 is VALID!
  // N=5, mean=3.00, sd=1.50 -> (n-1)*sd^2 = 9.0, S=15, Q=45+9=54 (even!), while S=15 (odd!) -> PARITY IMPOSSIBLE!
  const bad = auditGrimmer([{ label: "ImpossibleSD", n: 5, reportedMean: 3.00, reportedSd: 1.50 }]);
  assert.ok(bad.hard.some((x) => x.code === "GRIMMER_INCONSISTENT_SD"));

  const ok = auditGrimmer([{ label: "ValidSD", n: 5, reportedMean: 3.00, reportedSd: 1.58 }]);
  assert.equal(ok.hard.length, 0);
});

test("v1.0.1 Carlisle detects Fujii-style overly-similar fabricated baselines & randomization failure", () => {
  const fabricatedBalanced = auditCarlisleBaseline([
    {
      name: "FujiiStyleFake",
      variables: Array.from({ length: 12 }, (_, i) => ({
        name: `Var${i}`,
        mean1: 50.0, sd1: 10.0, n1: 50,
        mean2: 50.02, sd2: 10.0, n2: 50, // p ~ 0.992 across 12 variables!
      })),
    },
  ]);
  assert.ok(fabricatedBalanced.hard.some((x) => x.code === "CARLISLE_FABRICATED_SIMILARITY_EXTREME"));

  const brokenRand = auditCarlisleBaseline([
    {
      name: "BrokenRandomization",
      variables: Array.from({ length: 10 }, (_, i) => ({
        name: `Var${i}`,
        mean1: 50.0, sd1: 8.0, n1: 50,
        mean2: 58.0, sd2: 8.0, n2: 50, // p < 1e-5 across 10 variables!
      })),
    },
  ]);
  assert.ok(brokenRand.hard.some((x) => x.code === "CARLISLE_RANDOMIZATION_FAILURE_EXTREME"));

  const cleanUniform = auditCarlisleBaseline([
    {
      name: "CleanRCT",
      variables: [0.12, 0.34, 0.51, 0.67, 0.83, 0.25, 0.74, 0.46].map((pValue, i) => ({ name: `V${i}`, pValue })),
    },
  ]);
  assert.equal(cleanUniform.hard.length, 0);
  assert.equal(cleanUniform.anomalies.length, 0);
});

test("v1.0.1 SPRITE flags mathematically impossible SD & Ivermectin-style extreme bimodal reconstruction", () => {
  // N=20 on [1, 5], mean=3.00 -> Popoviciu max SD = sqrt((5-3)*(3-1)*20/19) = 2.052; SD=2.60 is impossible!
  const impossible = auditSprite([{ label: "TooLargeSD", n: 20, reportedMean: 3.00, reportedSd: 2.60, minVal: 1, maxVal: 5 }]);
  assert.ok(impossible.hard.some((x) => x.code === "SPRITE_IMPOSSIBLE_DISTRIBUTION"));

  // Extreme bimodal: N=20 on [9, 25], mean=17.0, 10x9 + 10x25 -> exact SD = sqrt(1280/19) = 8.2078 -> 8.21 (zero interior!)
  const bimodal = auditSprite([{ label: "HollowBimodal", n: 20, reportedMean: 17.00, reportedSd: 8.21, minVal: 9, maxVal: 25 }]);
  assert.equal(bimodal.hard.length, 0);
  assert.ok(bimodal.anomalies.some((x) => x.code === "SPRITE_EXTREME_BIMODAL_ALERT"));

  // Normal interior distribution: N=20 on [1, 7], mean=4.00, SD=1.30
  const normal = auditSprite([{ label: "NormalScale", n: 20, reportedMean: 4.00, reportedSd: 1.30, minVal: 1, maxVal: 7 }]);
  assert.equal(normal.hard.length, 0);
  assert.equal(normal.anomalies.length, 0);
});

test("v1.0.1 RNG matcher detects exact MT19937 default-seed sequence (seed=42)", () => {
  const mt = new MT19937(42);
  // Skip 3 values then take 10 scaled to [10, 20]
  for (let i = 0; i < 3; i++) mt.random53();
  const fakeData = Array.from({ length: 10 }, () => Number((10 + 10 * mt.random53()).toFixed(4)));

  const caught = auditRngSequenceMatch([{ name: "FakeTableCol", values: fakeData, rangeMin: 10, rangeMax: 20, tolerance: 1e-3 }]);
  assert.ok(caught.hard.some((x) => x.code === "DEFAULT_RNG_SEED_MATCH" && x.metrics.seed === 42 && x.metrics.offset === 3));

  const honest = auditRngSequenceMatch([{ name: "NonMatch", values: [11.1, 14.9, 12.3, 18.7, 15.2, 19.4, 10.8, 16.1], rangeMin: 10, rangeMax: 20 }]);
  assert.equal(honest.hard.length, 0);
});

test("v1.0.1 FDRS flags fabricated 0/5-biased digits & passes natural continuous digits", () => {
  const fake = Array.from({ length: 60 }, (_, i) => Number((10 + (i % 7) + (i % 2 === 0 ? 0.00 : 0.05)).toFixed(2)));
  const flagged = auditFdrsDigitScreening([{ name: "FabricatedDigits", values: fake, decimals: 2 }]);
  assert.ok(flagged.anomalies.some((x) => x.code === "FDRS_HIGH_FABRICATION_RISK"));
  assert.ok(flagged.reports[0].fdrsRiskScore >= 0.65);

  // Natural continuous-looking pseudo-empirical decimals with well-spread last digits
  const mt = new MT19937(98765);
  const natural = Array.from({ length: 80 }, () => Number((10 + 50 * mt.random53()).toFixed(2)));
  const clean = auditFdrsDigitScreening([{ name: "NaturalDigits", values: natural, decimals: 2 }]);
  assert.equal(clean.anomalies.length, 0);
});

test("v1.0.1 PaperGuard-style Image Forensics detects pHash reuse, intra-image copy-move & Photoshop EXIF", () => {
  const w = 64;
  const h = 64;
  const imgA = new Float64Array(w * h);
  const imgB = new Float64Array(w * h);
  const imgDistinct = new Float64Array(w * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      // Rich textured pattern
      const v = 128 + 80 * Math.sin(x * 0.25) * Math.cos(y * 0.2) + 30 * Math.sin((x + y) * 0.4);
      imgA[y * w + x] = v;
      // imgB: brightness-shifted clone of imgA (pHash must still catch!)
      imgB[y * w + x] = Math.min(255, v * 0.92 + 12);
      // imgDistinct: completely different spatial pattern
      imgDistinct[y * w + x] = 128 + 90 * Math.cos((x * x - y * y) * 0.01);
    }
  }
  // Inject a 20x20 copy-move cloned patch inside imgDistinct from (4,4) -> (36,36)
  for (let dy = 0; dy < 20; dy++) {
    for (let dx = 0; dx < 20; dx++) {
      imgDistinct[(36 + dy) * w + (36 + dx)] = imgDistinct[(4 + dy) * w + (4 + dx)];
    }
  }

  const res = auditImageForensics([
    { name: "Fig2A", width: w, height: h, gray: imgA, metadata: { Software: "Adobe Photoshop 2026" } },
    { name: "Fig5C_Reused", width: w, height: h, gray: imgB },
    { name: "Fig6_CopyMoved", width: w, height: h, gray: imgDistinct },
  ]);
  assert.ok(res.hard.some((x) => x.code === "CROSS_IMAGE_PHASH_DUPLICATION"));
  assert.ok(res.hard.some((x) => x.code === "IMAGE_COPY_MOVE_DUPLICATION"));
  assert.ok(res.warns.some((x) => x.code === "IMAGE_EDITING_SOFTWARE_METADATA"));
});
