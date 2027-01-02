import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import {
  LINEAGECARD_SCHEMA,
  TRIAGE_RECEIPT_SCHEMA,
  jcsDumps,
  parseSoftwareManifestText,
  buildDraftLineageCard,
  triageLineageCard,
  verifyTriageReceipt,
  runPaperIntegrityAudit,
  formatAuditSessionMarkdown,
} from "../bin/paper-audit.mjs";

const CLEAN_PUBLISHED_SPEC = {
  text: [
    "# 1. Introduction",
    "Citation indexing has been discussed in scholarly history since the mid-twentieth century [2].",
    "",
    "# 2. Methods",
    "We adopt and extend the scaled dot-product attention mechanism from [1] inside our encoder.",
    "",
    "# 3. Results",
    "Our experiment yields t(48) = 3.20, p = .0024.",
    "",
    "# References",
    "[1] Vaswani et al., Attention Is All You Need, 2017.",
    "[2] Garfield, Citation Indexes for Science, 1955.",
  ].join("\n"),
  citationsAndIdeas: {
    inTextCitations: [1, 2],
    bibliography: [
      { id: 1, title: "Attention Is All You Need", year: 2017, authors: "Ashish Vaswani; Noam Shazeer", doi: "10.48550/arXiv.1706.03762" },
      { id: 2, title: "Citation Indexes for Science", year: 1955, authors: "Eugene Garfield", doi: "10.1126/science.122.3159.108" },
    ],
  },
  softwareDependencies: [
    {
      ecosystem: "pypi",
      name: "torch",
      version: "==2.16.0",
      pinned: true,
      vendored: false,
      exec_anchor_sha256: "a".repeat(64),
    },
  ],
  ticLineage: {
    publicationStatus: "published",
    citingWork: {
      title: "Clean Published Lineage Example",
      year: 2026,
      doi: "10.1234/clean.2026.001",
    },
  },
};

test("v1.4.0 JCS canonicalizer sorts by UTF-16 code units and rejects floats", () => {
  assert.equal(jcsDumps({ b: 2, a: [1, true, null, "中"] }), '{"a":[1,true,null,"中"],"b":2}');
  assert.throws(() => jcsDumps({ score: 0.876 }), /float|unsafe/i);
});

test("v1.4.0 software manifest parser handles R DESCRIPTION, Python requirements.txt, and package.json offline", () => {
  const rDeps = parseSoftwareManifestText(
    "DESCRIPTION",
    "Package: demo\nImports: raster (>= 3.5),\n    SDMTools\nSuggests: testthat (== 3.2.1)\n"
  );
  assert.equal(rDeps.length, 3);
  assert.equal(rDeps.find((d) => d.name === "SDMTools").pinned, false);
  assert.equal(rDeps.find((d) => d.name === "testthat").pinned, true);

  const pyDeps = parseSoftwareManifestText("requirements.txt", "torch==2.16.0\nscipy>=1.18.0 # comment\nnumpy\n");
  assert.equal(pyDeps.length, 3);
  assert.equal(pyDeps[0].pinned, true);
  assert.equal(pyDeps[1].pinned, false);
  assert.equal(pyDeps[2].pinned, false);

  const jsDeps = parseSoftwareManifestText("package.json", JSON.stringify({ dependencies: { foo: "1.2.3", bar: "^2.0.0" } }));
  assert.equal(jsDeps.length, 2);
  assert.equal(jsDeps.find((d) => d.name === "foo").pinned, true);
  assert.equal(jsDeps.find((d) => d.name === "bar").pinned, false);
});

test("v1.4.0 clean published manuscript reaches Level 3 readiness and emits verifiable RFC 8785 receipt", () => {
  const report = runPaperIntegrityAudit(CLEAN_PUBLISHED_SPEC);
  assert.equal(report.status, "PASS");
  assert.ok(report.lineageTriage);
  assert.equal(report.lineageTriage.status, "PASS_READY");
  assert.equal(report.lineageTriage.journalPolicyReadiness.highestLevelMet, 3);
  assert.equal(report.lineageTriage.counts.e1_text_method_links, 1);
  assert.equal(report.lineageTriage.counts.e1_exec_software_links, 1);
  assert.equal(report.lineageTriage.draftLineageCard.schema, LINEAGECARD_SCHEMA);

  const receipt = report.lineageTriage.publicReceipt;
  assert.equal(receipt.schema, TRIAGE_RECEIPT_SCHEMA);
  const verified = verifyTriageReceipt(receipt);
  assert.equal(verified.valid, true);
  assert.equal(verified.pii_clean, true);

  // Tampering any receipt count must invalidate verification
  const tampered = structuredClone(receipt);
  tampered.receipt_payload.counts.retracted_core_links = 99;
  const tamperedCheck = verifyTriageReceipt(tampered);
  assert.equal(tamperedCheck.valid, false);

  const md = formatAuditSessionMarkdown(report);
  assert.ok(md.includes("LineageCard (+L)"));
  assert.ok(md.includes(receipt.receipt_sha256));
});

test("v1.4.0 unpublished draft hides title/text in public receipt and flags gray-zone outside-Methods usage + archived CRAN pkg", () => {
  const draftSpec = {
    text: [
      "# 1. Introduction",
      "Earlier surveys inspired our setup; in particular we adopt and adapt the sampling schedule from [1] in Section 1.",
      "",
      "# 2. Methods",
      "We implement our custom estimator from scratch without external citations here.",
      "",
      "# References",
      "[1] Doe et al., Secret Precursor Method, 2024.",
      "[2] Uncited Padding Reference, 2020.",
    ].join("\n"),
    citationsAndIdeas: {
      inTextCitations: [1],
      bibliography: [
        { id: 1, title: "Secret Precursor Method", year: 2024, authors: "Jane Doe", doi: "10.5555/gray.2024.01" },
        { id: 2, title: "Uncited Padding Reference", year: 2020, authors: "Bob Roe", doi: "10.5555/uncited.2020.02" },
      ],
    },
    softwareManifests: [
      { type: "DESCRIPTION", content: "Imports: SDMTools, raster (>= 3.6)\n" },
    ],
    ticLineage: {
      publicationStatus: "unpublished",
      citingWork: {
        title: "TOP SECRET UNPUBLISHED STUDENT THESIS TITLE",
        year: 2027,
      },
    },
  };

  const triage = triageLineageCard(draftSpec);
  assert.equal(triage.status, "WARN_GAPS_FOUND");
  assert.ok(triage.findings.some((f) => f.code === "GRAY_ZONE_USAGE_OUTSIDE_METHODS"));
  assert.ok(triage.findings.some((f) => f.code === "R1_UNLOCATED_BIBLIOGRAPHY_LINK"));
  assert.ok(triage.findings.some((f) => f.code === "ARCHIVED_UPSTREAM_PACKAGE"));
  assert.ok(triage.findings.some((f) => f.code === "UNPINNED_SOFTWARE_DEPENDENCY"));

  // Zero-leak guarantee: unpublished title & body MUST NEVER appear in publicReceipt
  const receiptJson = JSON.stringify(triage.publicReceipt);
  assert.equal(triage.publicReceipt.receipt_payload.manuscript_anchor.visibility, "unpublished_blind_hash_only");
  assert.ok(!receiptJson.includes("TOP SECRET UNPUBLISHED"));
  assert.ok(!receiptJson.includes("Secret Precursor Method"));
  assert.equal(verifyTriageReceipt(triage.publicReceipt).valid, true);
});

test("v1.4.0 retracted core dependency triggers HARD BLOCK and master audit quarantine", () => {
  const retractedSpec = structuredClone(CLEAN_PUBLISHED_SPEC);
  retractedSpec.retractionWatchlist = {
    retractedDois: [
      { doi: "10.48550/arXiv.1706.03762", reason: "Synthetic test retraction trigger" },
    ],
  };
  const report = runPaperIntegrityAudit(retractedSpec);
  assert.equal(report.status, "BLOCK_HARD_CONTRADICTION");
  assert.equal(report.creditStatus, "quarantined_pending_e1t_proof");
  assert.equal(report.lineageTriage.status, "BLOCK_CRITICAL_RISK");
  assert.equal(report.lineageTriage.counts.retracted_core_links, 1);
  assert.ok(report.lineageTriage.findings.some((f) => f.code === "RETRACTED_CORE_METHOD_DEPENDENCY" && f.severity === "HARD"));
});

test("v1.4.0 standalone LineageCard (+L) tampering & CLI round-trip (--emit / --triage-lineage-card / --verify-triage-receipt)", () => {
  const card = buildDraftLineageCard(CLEAN_PUBLISHED_SPEC);
  const okTriage = triageLineageCard(card);
  assert.equal(okTriage.status, "PASS_READY");

  // Mutate a field after sealing -> MUST fail closed with LINEAGECARD_HASH_TAMPERED
  const tamperedCard = structuredClone(card);
  tamperedCard.lineage_links[0].role = "background_only";
  const badTriage = triageLineageCard(tamperedCard);
  assert.equal(badTriage.status, "BLOCK_CRITICAL_RISK");
  assert.ok(badTriage.findings.some((f) => f.code === "LINEAGECARD_HASH_TAMPERED" && f.severity === "HARD"));

  // CLI round-trip in isolated temp dir
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "triza-triage-"));
  const specFile = path.join(tmp, "spec.json");
  const cardFile = path.join(tmp, "card.json");
  const receiptFile = path.join(tmp, "receipt.json");
  fs.writeFileSync(specFile, JSON.stringify(CLEAN_PUBLISHED_SPEC), "utf8");

  const cliPath = path.resolve("bin/paper-audit.mjs");
  execFileSync(process.execPath, [cliPath, "--input", specFile, "--emit-lineage-card", cardFile, "--emit-triage-receipt", receiptFile], {
    stdio: "pipe",
  });
  assert.ok(fs.existsSync(cardFile));
  assert.ok(fs.existsSync(receiptFile));

  const triageOut = execFileSync(process.execPath, [cliPath, "--triage-lineage-card", cardFile], { encoding: "utf8" });
  const parsedTriage = JSON.parse(triageOut);
  assert.equal(parsedTriage.status, "PASS_READY");

  const verifyOut = execFileSync(process.execPath, [cliPath, "--verify-triage-receipt", receiptFile], { encoding: "utf8" });
  const parsedVerify = JSON.parse(verifyOut);
  assert.equal(parsedVerify.valid, true);
  assert.equal(parsedVerify.pii_clean, true);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test("v1.4.0 enforces TIC-RFC-0001 v1.2.1 witness honesty on attached commit/anchor receipts", () => {
  const withValidCommit = structuredClone(CLEAN_PUBLISHED_SPEC);
  withValidCommit.lineageCommitReceipt = {
    schema: "tic.commit_receipt.v1.2.1",
    salted_commitment_sha256: "1".repeat(64),
    chain_hash: "2".repeat(64),
  };
  const rCommit = triageLineageCard(withValidCommit);
  assert.equal(rCommit.commitReceiptCheck.status, "tic_received");
  assert.equal(rCommit.publicReceipt.receipt_payload.commit_receipt_status, "tic_received");

  const withSameOpAnchor = structuredClone(CLEAN_PUBLISHED_SPEC);
  withSameOpAnchor.lineageCommitReceipt = {
    schema: "tic.anchor_receipt.v1.2.1",
    salted_commitment_sha256: "1".repeat(64),
    chain_hash: "2".repeat(64),
    witnesses: [{ witness_class: "same_operator_witness", provider: "trizanet" }],
  };
  const rBadAnchor = triageLineageCard(withSameOpAnchor);
  assert.equal(rBadAnchor.commitReceiptCheck.status, "missing_independent_witness");
  assert.ok(rBadAnchor.findings.some((f) => f.code === "ANCHOR_RECEIPT_MISSING_INDEPENDENT_WITNESS"));

  const withIndependentAnchor = structuredClone(withSameOpAnchor);
  withIndependentAnchor.lineageCommitReceipt.witnesses.push({
    witness_class: "operator_independent_witness",
    provider: "rfc3161_tsa",
  });
  const rGoodAnchor = triageLineageCard(withIndependentAnchor);
  assert.equal(rGoodAnchor.commitReceiptCheck.status, "externally_anchored");
  assert.equal(rGoodAnchor.status, "PASS_READY");
});

test("v1.4.0 dogfood regression: supports Nature/Science ^1-3^ superscripts and blocks Level-2 when 100% refs are R1 unlocated", () => {
  const natureSupSpec = {
    text: [
      "# 1. Introduction",
      "Static citation lists obscure borrowing^1-2^.",
      "",
      "# 2. Methods",
      "We adopt the protocol from prior work^1^ for evaluation.",
    ].join("\n"),
    citationsAndIdeas: {
      bibliography: [
        { id: 1, title: "Core Protocol Paper", year: 2023, doi: "10.1234/core.2023.1" },
        { id: 2, title: "Historical Survey", year: 2018, doi: "10.1234/bg.2018.2" },
      ],
    },
    ticLineage: { publicationStatus: "unpublished", citingWork: { title: "Nature Style Draft", year: 2027 } },
  };
  const rSup = triageLineageCard(natureSupSpec);
  assert.equal(rSup.counts.e1_text_method_links, 1);
  assert.equal(rSup.counts.e1_background_links, 1);
  assert.equal(rSup.counts.r1_unlocated_links, 0);
  assert.equal(rSup.journalPolicyReadiness.level2_nda_peer_review_escrow, true);

  // 100% R1 unlocated refs MUST NOT pass Level-2 NDA readiness
  const allUnlocatedSpec = {
    text: "# 1. Introduction\nNo citations appear anywhere in this draft body text.",
    citationsAndIdeas: {
      bibliography: [{ id: 1, title: "Orphan Paper", year: 2022, doi: "10.1234/orphan.1" }],
    },
    ticLineage: { publicationStatus: "unpublished", citingWork: { title: "All Unlocated Draft", year: 2027 } },
  };
  const rUnloc = triageLineageCard(allUnlocatedSpec);
  assert.equal(rUnloc.counts.r1_unlocated_links, 1);
  assert.equal(rUnloc.journalPolicyReadiness.level2_nda_peer_review_escrow, false);
  assert.equal(rUnloc.journalPolicyReadiness.highestLevelMet, 1);
});
