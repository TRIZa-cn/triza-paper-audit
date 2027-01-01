import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";

import {
  runPaperIntegrityAudit,
  extractE1FromManuscript,
  buildTicLineageExport,
  buildTicConsentDisclosure,
  formatAuditSessionMarkdown,
  writeTicLineageExport,
  pushTicExportZip,
  TIC_BLIND_BATCH_SCHEMA,
  TIC_E2_ATTESTATION_SCHEMA,
  TIC_PIPL_DISCLOSURE_SCHEMA,
} from "../bin/paper-audit.mjs";

const SAMPLE_PUBLISHED_SPEC = {
  text: [
    "# 1. Introduction",
    "Transformer architectures have reshaped sequence modeling across natural language processing [1]. Earlier work on recurrent networks also discussed long-range dependencies [2].",
    "",
    "# 2. Methods",
    "We adopt and extend the scaled dot-product multi-head self-attention mechanism from [1] inside our encoder architecture, initializing optimization with Adam as described in Kingma and Ba (2015) and comparing against Arabi et al. (2025b).",
    "",
    "# 3. Results",
    "Our model outperforms the baseline on standard benchmarks with t(48) = 3.20, p = .0024.",
    "",
    "# References",
    "[1] Vaswani et al., Attention Is All You Need, 2017.",
    "[2] Hochreiter & Schmidhuber, Long Short-Term Memory, 1997.",
    "[3] Kingma & Ba, Adam: A Method for Stochastic Optimization, 2015.",
  ].join("\n"),
  citationsAndIdeas: {
    inTextCitations: [1, 2],
    bibliography: [
      { id: 1, title: "Attention Is All You Need", year: 2017, authors: "Ashish Vaswani; Noam Shazeer", doi: "10.48550/arXiv.1706.03762" },
      { id: 2, title: "Long Short-Term Memory", year: 1997, authors: "Sepp Hochreiter; Jurgen Schmidhuber", doi: "10.1162/neco.1997.9.8.1735" },
      { id: 3, title: "Adam: A Method for Stochastic Optimization", year: 2015, authors: "Diederik P. Kingma; Jimmy Ba", doi: "10.48550/arXiv.1412.6980" },
      { id: 4, title: "Seal: Semantic Aware Image Watermarking", year: 2025, year_suffix: "2025b", authors: "Kasra Arabi; Niv Cohen", doi: "10.1109/iccv.2025.16196" },
    ],
  },
  ticLineage: {
    publicationStatus: "published",
    reviewerAlias: "auditor_v11",
    citingWork: {
      id: "OA_W9999999001",
      title: "Verifiable Lineages in Modern Sequence Models",
      year: 2026,
      authors: "Alice Chen; Bob Lin",
      domain: "Computing & AI",
      doi: "10.1234/example.2026.001",
      arxiv_id: "2601.01234",
    },
    humanAttestations: [
      {
        citedRefId: 1,
        verdict: "E2_CORE_METHOD",
        evidenceNote: "Section 2 explicitly adopts and extends multi-head self-attention inside the encoder.",
      },
      {
        citedRefId: 2,
        verdict: "E2_BACKGROUND_ONLY",
        evidenceNote: "Cited only once in Introduction as historical context.",
      },
    ],
  },
};

test("v1.1 E1-auto extraction computes exact CISH v2.2 score & skips References section", () => {
  const recs = extractE1FromManuscript(SAMPLE_PUBLISHED_SPEC);
  assert.equal(recs.length, 4);

  const byRef = new Map(recs.map((r) => [r.ref_id, r]));
  // Ref [1]: Intro (1 mention) + Methods (1 mention, method + substantive) => total=2, method=1, substantive=1 => 2 + 3 + 1.5 = 6.5
  const r1 = byRef.get(1);
  assert.equal(r1.total_mentions, 2);
  assert.equal(r1.method_mentions, 1);
  assert.equal(r1.substantive_mentions, 1);
  assert.equal(r1.e1_auto_score, 6.5);
  assert.equal(r1.role_class, "E1-t_auto_core_candidate");

  // Ref [2]: Intro only (1 mention, 0 method, 0 substantive) => score = 1.0
  const r2 = byRef.get(2);
  assert.equal(r2.total_mentions, 1);
  assert.equal(r2.method_mentions, 0);
  assert.equal(r2.e1_auto_score, 1.0);
  assert.equal(r2.role_class, "E1-t_auto_bg_candidate");

  // Ref [3]: Author–Year "Kingma and Ba (2015)" inside Methods => total=1, method=1, substantive=1 => score = 5.5
  const r3 = byRef.get(3);
  assert.equal(r3.total_mentions, 1);
  assert.equal(r3.method_mentions, 1);
  assert.equal(r3.e1_auto_score, 5.5);
  assert.equal(r3.role_class, "E1-t_auto_core_candidate");

  // Ref [4]: Author–Year with letter suffix "Arabi et al. (2025b)" inside Methods => score = 5.5
  const r4 = byRef.get(4);
  assert.equal(r4.total_mentions, 1);
  assert.equal(r4.method_mentions, 1);
  assert.equal(r4.role_class, "E1-t_auto_core_candidate");
});

test("v1.1 privacy gates: blocks unpublished drafts, hard-contradiction papers, and PII/secrets", () => {
  // 1. Unpublished draft MUST be blocked
  const unpublished = structuredClone(SAMPLE_PUBLISHED_SPEC);
  unpublished.ticLineage.publicationStatus = "unpublished";
  const rUnpub = buildTicLineageExport(unpublished, { status: "PASS", auditDigest: "a".repeat(64) });
  assert.equal(rUnpub.eligible, false);
  assert.equal(rUnpub.status, "BLOCKED_PRIVACY_OR_QUARANTINE");
  assert.ok(rUnpub.reasons.some((x) => x.includes("UNPUBLISHED_MANUSCRIPT_BLOCKED")));

  // 2. Quarantined paper with HARD contradiction MUST be blocked
  const rBlock = buildTicLineageExport(SAMPLE_PUBLISHED_SPEC, { status: "BLOCK_HARD_CONTRADICTION", auditDigest: "b".repeat(64) });
  assert.equal(rBlock.eligible, false);
  assert.ok(rBlock.reasons.some((x) => x.includes("QUARANTINED_BY_INTEGRITY_AUDIT")));

  // 3. PII / secret inside evidence note MUST be blocked fail-closed
  const leaky = structuredClone(SAMPLE_PUBLISHED_SPEC);
  leaky.ticLineage.humanAttestations[0].evidenceNote = "Reviewed by reviewer@uni.edu with phone 13800138000";
  const rPii = buildTicLineageExport(leaky, { status: "PASS", auditDigest: "c".repeat(64) });
  assert.equal(rPii.eligible, false);
  assert.equal(rPii.status, "BLOCKED_PII_OR_SECRET_DETECTED");
});

test("v1.1 TIC export builds blind micro-review batch (0 machine labels), E2 attestations, and valid PKZIP", () => {
  const report = runPaperIntegrityAudit(SAMPLE_PUBLISHED_SPEC);
  assert.equal(report.version, "1.3.1");
  assert.equal(report.ticLineageSummary.exportEligible, true);
  assert.equal(report.ticLineageSummary.e1CoreCandidates, 3);
  assert.equal(report.ticLineageSummary.e1BackgroundCandidates, 1);

  const exp = buildTicLineageExport(SAMPLE_PUBLISHED_SPEC, report);
  assert.equal(exp.status, "READY");
  assert.equal(exp.blindBatch.schema, TIC_BLIND_BATCH_SCHEMA);
  assert.equal(exp.blindBatch.blind_mode, true);
  assert.equal(exp.blindBatch.machine_labels_hidden, true);
  assert.equal(exp.blindBatch.item_count, 4);

  // CRITICAL blind-review invariant: machine labels MUST NOT appear anywhere in blind_review_batch.json
  const blindRaw = JSON.stringify(exp.blindBatch);
  assert.ok(!blindRaw.includes("e1_auto_score"));
  assert.ok(!blindRaw.includes("role_class"));
  assert.ok(!blindRaw.includes("method_mentions"));
  assert.ok(!blindRaw.includes("E1-t_auto_core_candidate"));

  // E2 attestation quorum honesty
  assert.equal(exp.e2Bundle.schema, TIC_E2_ATTESTATION_SCHEMA);
  assert.equal(exp.e2Bundle.count, 2);
  assert.equal(exp.e2Bundle.attestations[0].quorum_status, "single_reviewer_pending_second_blind_quorum");

  // Write to disk & verify ZIP archive integrity using Python stdlib zipfile (cross-implementation validation)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tic-audit-v11-"));
  try {
    const written = writeTicLineageExport(exp, tmpDir);
    assert.ok(fs.existsSync(written.zipPath));
    assert.ok(fs.existsSync(written.shaPath));
    const pyCheck = execFileSync(
      process.platform === "win32" ? "python" : "python3",
      [
        "-c",
        `import zipfile, json, sys; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; names=sorted(z.namelist()); m=json.loads(z.read("manifest.json")); print(",".join(names), "|", m["counts"]["e1_localized_edges"])`,
        written.zipPath,
      ],
      { encoding: "utf8" }
    ).trim();
    assert.equal(pyCheck, "blind_review_batch.json,e1_amendments.jsonl,e2_attestations.json,manifest.json | 4");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("v1.1 opt-in push enforces confirmation, polite-stops on 429, and verifies SHA-256 receipt end-to-end", async () => {
  const report = runPaperIntegrityAudit(SAMPLE_PUBLISHED_SPEC);
  const exp = buildTicLineageExport(SAMPLE_PUBLISHED_SPEC, report);

  // Refuses push without explicit confirmPublicPush
  await assert.rejects(() => pushTicExportZip(exp, { endpoint: "http://127.0.0.1:9999/tic/" }), /confirmPublicPush/);

  // Refuses non-HTTPS remote URL
  await assert.rejects(
    () => pushTicExportZip(exp, { confirmPublicPush: true, endpoint: "http://example.com/tic/" }),
    /non-HTTPS/
  );

  // Polite stop on HTTP 429 (0 retries)
  let calls429 = 0;
  const res429 = await pushTicExportZip(exp, {
    confirmPublicPush: true,
    endpoint: "https://triza.cn/tic/",
    fetchImpl: async () => {
      calls429 += 1;
      return new Response("rate limited", { status: 429 });
    },
  });
  assert.equal(res429.status, "PUSH_STOPPED_HTTP_ERROR");
  assert.equal(res429.httpStatus, 429);
  assert.equal(calls429, 1);

  // Full end-to-end local HTTP mock server test: POST /tic/seat -> POST /tic/submit-zip
  const version = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url))).version;
  assert.equal(exp.manifest.tool_version, version);
  assert.ok(exp.amendments.every(e => e.proposer.startsWith("triza-paper-audit/" + version + " (")));
  const missing = structuredClone(exp);
  missing.amendments[0].evidence.cited_work.year=null;
  await assert.rejects(pushTicExportZip(missing,{confirmPublicPush:true,fetchImpl:()=>assert.fail()}), /PAPER_YEAR_REQUIRED/);
  let receivedSha = null;
  let receivedAuth = null;
  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/tic/seat") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ token: "test-seat-token-123" }));
      return;
    }
    if (req.method === "POST" && req.url === "/tic/submit-zip") {
      receivedAuth = req.headers.authorization;
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        assert.equal(req.headers["x-tic-source"], "triza-paper-audit/" + version);
        assert.equal(req.headers["user-agent"], req.headers["x-tic-source"]);
        receivedSha = crypto.createHash("sha256").update(body).digest("hex");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "pending", sha256: receivedSha, batch_id: exp.batchId }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tic-push-v11-"));
  try {
    const pushed = await pushTicExportZip(exp, {
      confirmPublicPush: true,
      endpoint: `http://127.0.0.1:${port}/tic/`,
      receiptDir: tmpDir,
    });
    assert.equal(pushed.status, "PUSHED_VERIFIED");
    assert.equal(pushed.shaVerified, true);
    assert.equal(receivedAuth, "Bearer test-seat-token-123");
    assert.equal(receivedSha, exp.zipSha256);
    assert.ok(fs.existsSync(pushed.receiptPath));
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("v1.1.1 PIPL informed-consent disclosure itemizes every candidate TIC edge and enforces fail-closed blocking", () => {
  // 1. Published clean paper -> canOneClickSubmit=true, itemizes all 4 edges + PIPL zero-PII boundary + explicit consent prompt
  const report = runPaperIntegrityAudit(SAMPLE_PUBLISHED_SPEC);
  const disc = report.ticConsentDisclosure;
  assert.ok(disc);
  assert.equal(disc.schema, TIC_PIPL_DISCLOSURE_SCHEMA);
  assert.equal(disc.offlineOnly, true);
  assert.equal(disc.canOneClickSubmit, true);
  assert.equal(disc.piiDetected, false);
  assert.equal(disc.candidateEdges.length, 4);
  assert.equal(disc.counts.e1CoreCandidates, 3);
  assert.equal(disc.counts.e1BackgroundCandidates, 1);
  assert.equal(disc.counts.e2SingleReviewerAttestations, 2);

  const md = formatAuditSessionMarkdown(report);
  assert.ok(md.includes("中华人民共和国个人信息保护法"));
  assert.ok(md.includes("Attention Is All You Need"));
  assert.ok(md.includes("Long Short-Term Memory"));
  assert.ok(md.includes("Adam: A Method for Stochastic Optimization"));
  assert.ok(md.includes("Seal: Semantic Aware Image Watermarking"));
  assert.ok(md.includes("绝不上传"));
  assert.ok(md.includes("是否同意将上方逐条列明的 4 条公开文献谱系数据一键提交至「倕思薪火（TIC）」"));
  assert.ok(md.includes("同意一键提交 TIC"));

  // 2. Unpublished draft -> MUST auto-block one-click submission and state why
  const unpub = structuredClone(SAMPLE_PUBLISHED_SPEC);
  unpub.ticLineage.publicationStatus = "unpublished";
  const rUnpub = runPaperIntegrityAudit(unpub);
  assert.equal(rUnpub.ticConsentDisclosure.canOneClickSubmit, false);
  assert.ok(rUnpub.ticConsentDisclosure.sessionClosingMarkdown.includes("已自动拦截"));
  assert.ok(!rUnpub.ticConsentDisclosure.sessionClosingMarkdown.includes("同意一键提交 TIC"));

  // 3. PII leak inside evidence note -> MUST set piiDetected=true and block one-click submission
  const leaky = structuredClone(SAMPLE_PUBLISHED_SPEC);
  leaky.ticLineage.humanAttestations[0].evidenceNote = "Contact alice@uni.edu or 13900139000 for details";
  const rLeaky = runPaperIntegrityAudit(leaky);
  assert.equal(rLeaky.ticConsentDisclosure.canOneClickSubmit, false);
  assert.equal(rLeaky.ticConsentDisclosure.piiDetected, true);
  assert.ok(rLeaky.ticConsentDisclosure.sessionClosingMarkdown.includes("检出"));

  // 4. CLI --format markdown outputs closing PIPL section directly
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tic-md-v111-"));
  try {
    const specFile = path.join(tmpDir, "spec.json");
    fs.writeFileSync(specFile, JSON.stringify(SAMPLE_PUBLISHED_SPEC), "utf8");
    const outMd = execFileSync(
      process.execPath,
      [path.resolve("bin/paper-audit.mjs"), "--input", specFile, "--format", "markdown"],
      { encoding: "utf8" }
    );
    assert.ok(outMd.includes("# TRIZa Paper Audit 离线体检报告（v1.3.1）"));
    assert.ok(outMd.includes("请问您是否同意将上方逐条列明的 4 条公开文献谱系数据一键提交至「倕思薪火（TIC）」"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
