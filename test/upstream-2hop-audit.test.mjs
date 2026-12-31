import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  runPaperIntegrityAudit,
  runUpstreamTwoHopAudit,
  parseAr5ivHtmlToSpecText,
  parseJatsXmlToSpecText,
  UPSTREAM_2HOP_SCHEMA,
  UPSTREAM_PIPL_DISCLOSURE_SCHEMA,
} from "../bin/paper-audit.mjs";

const UNPUBLISHED_DRAFT_O = {
  text: [
    "# 1. Introduction",
    "Watermark verification is important for generative models [3].",
    "",
    "# 2. Methods",
    "Our confidential unpublished algorithm builds directly on AlphaCore (Alpha et al., 2023) [1] and compares against RetractedBaseline (Bad et al., 2022) [2].",
  ].join("\n"),
  citationsAndIdeas: {
    inTextCitations: [1, 2, 3],
    bibliography: [
      { id: 1, title: "AlphaCore Diffusion Framework", year: 2023, authors: "Alice Alpha; Bob Beta", doi: "10.48550/arXiv.2301.00001", arxiv_id: "2301.00001" },
      { id: 2, title: "RetractedBaseline: Flawed Inversion Method", year: 2022, authors: "Carl Bad", doi: "10.1234/retracted.2022.002" },
      { id: 3, title: "Background History of Digital Watermarking", year: 2001, authors: "Dan Old", doi: "10.1234/bg.2001.003" },
    ],
  },
  ticLineage: {
    publicationStatus: "unpublished",
    reviewerAlias: "anon_2hop",
    citingWork: {
      title: "SECRET_UNPUBLISHED_DRAFT_ZEROSTEP_2026_DO_NOT_LEAK",
      year: 2026,
      authors: "Private Student",
      domain: "Computing & AI",
    },
  },
};

function createMockUpstreamFetch() {
  const pushedPayloads = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.includes("api.openalex.org/works/https://doi.org/10.48550/arXiv.2301.00001")) {
      return new Response(
        JSON.stringify({
          id: "https://openalex.org/W1000000001",
          doi: "https://doi.org/10.48550/arXiv.2301.00001",
          title: "AlphaCore Diffusion Framework",
          publication_year: 2023,
          is_retracted: false,
          cited_by_count: 850,
          type: "article",
          authorships: [{ author: { display_name: "Alice Alpha" } }],
          referenced_works: ["https://openalex.org/W2000000010", "https://openalex.org/W2000000011"],
          primary_topic: { field: { display_name: "Computer Science" } },
          open_access: { oa_url: "https://arxiv.org/abs/2301.00001" },
        }),
        { status: 200 }
      );
    }
    if (u.includes("api.openalex.org/works/https://doi.org/10.1234/retracted.2022.002")) {
      return new Response(
        JSON.stringify({
          id: "https://openalex.org/W1000000002",
          doi: "https://doi.org/10.1234/retracted.2022.002",
          title: "RetractedBaseline: Flawed Inversion Method",
          publication_year: 2022,
          is_retracted: true,
          cited_by_count: 42,
          type: "article",
          authorships: [{ author: { display_name: "Carl Bad" } }],
          referenced_works: [],
          primary_topic: { field: { display_name: "Computer Science" } },
        }),
        { status: 200 }
      );
    }
    if (u.includes("filter=openalex:W2000000010")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              id: "https://openalex.org/W2000000010",
              doi: "https://doi.org/10.1109/origin.2020.010",
              title: "Foundational Denoising Diffusion Origin",
              publication_year: 2020,
              is_retracted: false,
              cited_by_count: 15000,
              type: "article",
              authorships: [{ author: { display_name: "Jonathan Ho" } }],
              primary_topic: { field: { display_name: "Computer Science" } },
            },
            {
              id: "https://openalex.org/W2000000011",
              doi: "https://doi.org/10.1000/badb.2019.011",
              title: "Retracted Auxiliary Noise Prior",
              publication_year: 2019,
              is_retracted: true,
              cited_by_count: 120,
              type: "article",
              authorships: [{ author: { display_name: "Eve Retracted" } }],
              primary_topic: { field: { display_name: "Computer Science" } },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (u.includes("ar5iv.labs.arxiv.org/html/2301.00001")) {
      const html = `
        <html><body>
          <h2>1 Introduction</h2>
          <p>Prior background discussions mentioned auxiliary priors [2] in passing context.</p>
          <h2>2 Methodology</h2>
          <p>Our core encoder directly adopts and extends the denoising diffusion objective from [1] (Ho et al., 2020) as our primary training formulation, while also testing an ablation from [2].</p>
          <section class="ltx_bibliography">
            <ul>
              <li class="ltx_bibitem"><span class="ltx_tag">[1]</span> Jonathan Ho. Foundational Denoising Diffusion Origin. 2020. 10.1109/origin.2020.010</li>
              <li class="ltx_bibitem"><span class="ltx_tag">[2]</span> Eve Retracted. Retracted Auxiliary Noise Prior. 2019. 10.1000/badb.2019.011</li>
            </ul>
          </section>
        </body></html>
      `;
      return new Response(html, { status: 200 });
    }
    if (u.endsWith("/tic/seat")) {
      return new Response(JSON.stringify({ token: "mock-seat-tok" }), { status: 200 });
    }
    if (u.endsWith("/tic/submit-zip")) {
      pushedPayloads.push({ sha: init.headers["X-TIC-SHA256"], bytes: init.body.length });
      return new Response(JSON.stringify({ status: "pending", sha256: init.headers["X-TIC-SHA256"] }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
  return { fetchImpl, pushedPayloads };
}

test("v1.2.0 2-hop audit is strictly offline by default when allowUpstreamNetworkFetch is omitted", async () => {
  const reportO = runPaperIntegrityAudit(UNPUBLISHED_DRAFT_O);
  assert.equal(reportO.ticConsentDisclosure.canOneClickSubmit, false); // O itself is strictly blocked!

  const res = await runUpstreamTwoHopAudit(UNPUBLISHED_DRAFT_O, reportO);
  assert.equal(res.schema, UPSTREAM_2HOP_SCHEMA);
  assert.equal(res.status, "OFFLINE_SKIPPED_CONSENT_REQUIRED");
  assert.equal(res.corePrecursorsDetected, 2); // Only [1] and [2] from Methods, NOT background [3]!
  assert.equal(res.auditedCorePrecursors.length, 0);
});

test("v1.2.0 2-hop audit (O -> A -> B) detects self-retracted A, retracted upstream B, missing origin B, and enforces zero-O decoupled TIC export", async () => {
  const reportO = runPaperIntegrityAudit(UNPUBLISHED_DRAFT_O);
  const { fetchImpl, pushedPayloads } = createMockUpstreamFetch();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tic-2hop-v12-"));

  try {
    const up = await runUpstreamTwoHopAudit(UNPUBLISHED_DRAFT_O, reportO, {
      allowUpstreamNetworkFetch: true,
      fetchImpl,
      exportDir: tmpDir,
      pushSelectedIndices: [1],
      confirmPublicPush: true,
      endpoint: "https://triza.cn/tic/",
    });

    assert.equal(up.status, "COMPLETED");
    assert.equal(up.summary.corePrecursorsAudited, 2);
    assert.equal(up.summary.selfRetractedCount, 1); // A2 is retracted!
    assert.equal(up.summary.upstreamRetractedAlerts, 1); // A1 cites retracted B2!
    assert.equal(up.summary.missingOriginSuggestions, 1); // Foundational Denoising Diffusion Origin missing from O!
    assert.equal(up.summary.eligibleDecoupledTicPackages, 1); // Only non-retracted A1 produces a TIC package!

    const a1 = up.auditedCorePrecursors[0];
    const a2 = up.auditedCorePrecursors[1];
    assert.equal(a1.fulltextMode, "ar5iv_html5");
    assert.equal(a1.retractedUpstreamB.length, 1);
    assert.equal(a1.retractedUpstreamB[0].citedInAMethods, true);
    assert.ok(a1.recommendationsForO.some((r) => r.code === "UPSTREAM_B_RETRACTED" && r.level === "HIGH"));
    assert.ok(a1.recommendationsForO.some((r) => r.code === "MISSING_FOUNDATIONAL_ORIGIN_B"));
    assert.equal(a2.selfRetracted, true);
    assert.ok(a2.recommendationsForO.some((r) => r.code === "A_SELF_RETRACTED" && r.level === "CRITICAL"));
    assert.equal(a2.ticExport, null); // Retracted A2 MUST NOT export to TIC!

    // CRITICAL PRIVACY ASSERTION: A1's exported TIC bundle MUST contain ZERO trace of O!
    assert.ok(a1.ticExport && a1.ticExport.status === "READY");
    const serializedA1 = JSON.stringify({
      manifest: a1.ticExport.manifest,
      amendments: a1.ticExport.amendments,
      blindBatch: a1.ticExport.blindBatch,
    });
    assert.ok(!serializedA1.includes("SECRET_UNPUBLISHED_DRAFT_ZEROSTEP"));
    assert.ok(!serializedA1.includes("Private Student"));
    assert.ok(!serializedA1.includes(reportO.auditDigest));

    // PIPL closing disclosure & per-A selective push check
    assert.equal(up.piplDisclosure.schema, UPSTREAM_PIPL_DISCLOSURE_SCHEMA);
    assert.equal(up.piplDisclosure.zeroOriginalWorkLeakVerified, true);
    assert.ok(up.piplDisclosure.sessionClosingMarkdown.includes("共现侧信道防护提示"));
    assert.ok(up.piplDisclosure.sessionClosingMarkdown.includes("Foundational Denoising Diffusion Origin"));
    assert.ok(up.piplDisclosure.sessionClosingMarkdown.includes("同意提交 TIC 仅选 #1"));
    assert.equal(pushedPayloads.length, 1);
    assert.equal(up.pushResults[0].status, "PUSHED_VERIFIED");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("v1.2.0 parsers handle both ar5iv HTML5 and Europe PMC JATS XML cleanly", () => {
  const ar5 = parseAr5ivHtmlToSpecText(
    '<h2>1 Methods</h2><p>We adopt method [1] for training.</p><section class="ltx_bibliography"><li class="ltx_bibitem"><span class="ltx_tag">[1]</span> Foo. Bar Method. 2021. 10.1000/foo</li></section>'
  );
  assert.ok(ar5.text.includes("## 1 Methods"));
  assert.equal(ar5.bibEntries.length, 1);
  assert.equal(ar5.bibEntries[0].doi, "10.1000/foo");

  const jats = parseJatsXmlToSpecText(
    '<article><body><sec><title>Methods</title><p>Assay followed protocol <xref ref-type="bibr" rid="b1">1</xref>.</p></sec></body><back><ref-list><ref id="b1"><label>1</label><article-title>Core Assay</article-title><year>2018</year><pub-id pub-id-type="doi">10.1000/assay</pub-id></ref></ref-list></back></article>'
  );
  assert.ok(jats.text.includes("[1]"));
  assert.equal(jats.bibEntries.length, 1);
  assert.equal(jats.bibEntries[0].doi, "10.1000/assay");
});
