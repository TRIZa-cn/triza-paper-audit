/**
 * tic-lineage-export.mjs — TRIZa Paper Audit v1.1.0
 * Local-First E1-auto Full-Text Extraction, Blind E2 Micro-Review Packaging & Opt-In TIC Push
 * ===========================================================================================
 * Zero external dependencies (Node.js >= 20 standard library only).
 *
 * Design & Privacy Guarantees (Fail-Closed):
 *  1. Strictly offline by default: zero network calls unless the caller explicitly sets
 *     `confirmPublicPush: true` (CLI: `--push-tic --confirm-public-push`).
 *  2. Unpublished manuscripts are HARD-BLOCKED: the citing work must carry a verifiable public
 *     scholarly identifier (DOI, arXiv ID, PMCID, or OpenAlex ID) AND be explicitly marked
 *     `publicationStatus: "published"` (or `"preprint"` with `allowPreprintExport: true`).
 *  3. Hard-contradiction quarantine: if `auditReport.status === "BLOCK_HARD_CONTRADICTION"`,
 *     positive E1/E2 inheritance edges are blocked so suspect papers never pollute TIC.
 *  4. Fail-closed PII & secret scanner: rejects bearer tokens, API keys, private keys, emails,
 *     phone numbers, and local user filesystem paths before any ZIP is written or uploaded.
 *  5. Blind review integrity: `blind_review_batch.json` (`tic.micro_review_batch.v1`) strictly
 *     strips all machine scores/labels (`e1_auto_score`, `role_class`, `method_mentions`) so
 *     external human reviewers remain unanchored; single-reviewer E2 attestations are marked
 *     `single_reviewer_pending_second_blind_quorum` (honoring TIC >=2 independent human quorum).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

export const TIC_EXPORT_MANIFEST_SCHEMA = "tic.paper_audit_export.v1";
export const TIC_E1_AMENDMENT_SCHEMA = "tic.e1_audit_enrichment.v1";
export const TIC_BLIND_BATCH_SCHEMA = "tic.micro_review_batch.v1";
export const TIC_E2_ATTESTATION_SCHEMA = "tic.e2_attestation.v1";
export const TIC_PIPL_DISCLOSURE_SCHEMA = "tic.pipl_consent_disclosure.v1";
export const DEFAULT_TIC_ENDPOINT = "https://triza.cn/tic/";
export const MAX_TIC_ZIP_BYTES = 262144; // 256 KiB (matches triza.cn/tic/ upload ceiling)

// Exact CISH v2.2 & scripts/tic_e1_enricher.py deterministic section & usage regexes
export const METHOD_SEC_RE =
  /\b(methods?|materials?\s*(and|&)\s*methods?|experimental(\s+procedures?|\s+design|\s+section)?|methodology|study\s+design|patients?\s*(and|&)\s*methods?|subjects?\s*(and|&)\s*methods?|statistical\s+analysis|computational\s+methods?|data\s+(collection|processing|analysis)|algorithms?|architecture|formulation|implementation|model|approach|framework|training|setup|experiments?|evaluation|assays?|protocols?)\b/i;

export const RESULTS_SEC_RE = /\b(results?|findings?|observations?)\b/i;
export const REF_SEC_RE = /^(?:\d+(?:\.\d+)*\.?\s+)?(references|bibliography|works\s+cited)\s*$/i;

export const SUBSTANTIVE_RE =
  /\b(build|builds|built|extend|extends|extended|adopt|adopts|adopted|follow|follows|following|based on|inspired by|using|use|used|replace|modify|modified|baseline|outperform|compare|compared|architecture|framework|algorithm|objective|loss|encoder|decoder|equation|protocol|implemented|trained|initialized|fine-tuned|evaluated|adapted|replicated)\b/i;

export const VALID_ALIAS_RE = /^[a-z0-9][a-z0-9_-]{2,47}$/;
export const VALID_E2_VERDICTS = new Set([
  "E2_CORE_METHOD",
  "E2_BACKGROUND_ONLY",
  "ABSTAIN_NEED_FULLTEXT",
  "FLAG_ERROR",
]);

const DOI_RE = /^10\.\d{4,9}\/[-._;()/:A-Za-z0-9]+$/;
const ARXIV_RE = /^(?:arXiv:)?(\d{4}\.\d{4,5}(?:v\d+)?|[a-z-]+(?:\.[A-Z]{2})?\/\d{7}(?:v\d+)?)$/i;
const PMCID_RE = /^PMC\d{4,}$/i;
const OPENALEX_RE = /^(?:OA_)?W\d{5,}$/i;

// Fail-closed secret / PII scanner aligned with https://triza.cn/tic/ client/server rules
const SECRET_OR_PII_PATTERNS = [
  { code: "BEARER_TOKEN", re: /\bbearer\s+[a-z0-9._~+/=-]{8,}/i },
  { code: "API_KEY", re: /\b(?:api[_-]?key|sk-[a-z0-9]{16,}|ghp_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b/i },
  { code: "PRIVATE_KEY", re: /-----BEGIN\s+[A-Z ]*PRIVATE\s+KEY-----/ },
  { code: "EMAIL_ADDRESS", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/ },
  { code: "CN_MOBILE_PHONE", re: /(?:^|[^0-9])1[3-9][0-9]{9}(?![0-9])/ },
  { code: "LOCAL_FILESYSTEM_PATH", re: /(?:[A-Za-z]:\\Users\\|\/Users\/[A-Za-z0-9._-]+\/|\/home\/[A-Za-z0-9._-]+\/)/ },
];

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function normalizeDoi(raw) {
  if (!raw) return null;
  let s = String(raw).trim();
  s = s.replace(/^https?:\/\/(?:dx\.)?doi\.org\//i, "").replace(/^doi:\s*/i, "").trim();
  return DOI_RE.test(s) ? s : null;
}

function normalizeArxiv(raw) {
  if (!raw) return null;
  const s = String(raw).trim().replace(/^https?:\/\/(?:arxiv\.org\/abs\/|ar5iv\.labs\.arxiv\.org\/html\/)/i, "");
  const m = s.match(ARXIV_RE);
  return m ? m[1] : null;
}

function normalizePmcid(raw) {
  if (!raw) return null;
  let s = String(raw).trim().replace(/^https?:\/\/(?:www\.)?ncbi\.nlm\.nih\.gov\/pmc\/articles\//i, "").replace(/\/+$/, "");
  if (/^\d{4,}$/.test(s)) s = "PMC" + s;
  return PMCID_RE.test(s) ? s.toUpperCase() : null;
}

function normalizeOpenAlex(raw) {
  if (!raw) return null;
  const s = String(raw).trim().replace(/^https?:\/\/openalex\.org\//i, "");
  if (!OPENALEX_RE.test(s)) return null;
  return s.toUpperCase().startsWith("OA_") ? s.toUpperCase() : "OA_" + s.toUpperCase();
}

function buildWorkCanonicalId(work) {
  const oa = normalizeOpenAlex(work.openalex_id || work.openalexId || work.id);
  if (oa) return oa;
  const doi = normalizeDoi(work.doi);
  if (doi) return "DOI_" + sha256Hex(doi.toLowerCase()).slice(0, 12);
  const ax = normalizeArxiv(work.arxiv_id || work.arxivId);
  if (ax) return "ARXIV_" + ax.replace(/[^A-Za-z0-9._-]/g, "_");
  const pmc = normalizePmcid(work.pmcid);
  if (pmc) return pmc;
  if (work.id && /^[A-Za-z0-9_-]{3,64}$/.test(String(work.id))) return String(work.id);
  const fallback = `${work.title || "untitled"}|${work.year || ""}`;
  return "REF_" + sha256Hex(fallback.toLowerCase()).slice(0, 12);
}

function sanitizeWorkDescriptor(work = {}) {
  const doi = normalizeDoi(work.doi);
  const arxivId = normalizeArxiv(work.arxiv_id || work.arxivId);
  const pmcid = normalizePmcid(work.pmcid);
  const oaId = normalizeOpenAlex(work.openalex_id || work.openalexId || work.id);
  const authors = Array.isArray(work.authors)
    ? work.authors.map((a) => String(a).trim()).filter(Boolean).join("; ")
    : String(work.authors || "").trim();
  let fulltextUrl = null;
  if (work.fulltext_url || work.fulltextUrl) {
    const u = String(work.fulltext_url || work.fulltextUrl).trim();
    if (/^https:\/\//i.test(u)) fulltextUrl = u;
  } else if (arxivId) {
    fulltextUrl = `https://ar5iv.labs.arxiv.org/html/${arxivId}`;
  } else if (pmcid) {
    fulltextUrl = `https://europepmc.org/article/PMC/${pmcid}`;
  }

  return {
    id: buildWorkCanonicalId(work),
    title: String(work.title || "").replace(/\s+/g, " ").trim(),
    year: Number.isInteger(Number(work.year)) && Number(work.year) >= 1600 && Number(work.year) <= 2035 ? Number(work.year) : null,
    authors,
    domain: String(work.domain || "Unknown").trim(),
    doi,
    doi_url: doi ? `https://doi.org/${doi}` : null,
    arxiv_id: arxivId,
    pmcid,
    openalex_id: oaId,
    fulltext_url: fulltextUrl,
  };
}

/**
 * Scan any nested object/string for secrets or PII (fail-closed).
 */
export function scanForPiiOrSecrets(obj, pathPrefix = "$") {
  const hits = [];
  function walk(val, p) {
    if (typeof val === "string") {
      // Mask legitimate 64-hex SHA digests and DOI strings before scanning
      const masked = val.replace(/\b[0-9a-f]{64}\b/gi, " ").replace(/\b10\.\d{4,9}\/\S+/gi, " ");
      for (const pat of SECRET_OR_PII_PATTERNS) {
        const m = masked.match(pat.re);
        if (m) {
          hits.push({ code: pat.code, path: p, sample: m[0].slice(0, 24) });
        }
      }
    } else if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) walk(val[i], `${p}[${i}]`);
    } else if (val && typeof val === "object") {
      for (const [k, v] of Object.entries(val)) walk(v, `${p}.${k}`);
    }
  }
  walk(obj, pathPrefix);
  return hits;
}

/**
 * Privacy & eligibility gate: strictly blocks unpublished manuscripts & quarantined audits.
 */
export function checkPublicExportEligibility(spec = {}, auditReport = null, options = {}) {
  const reasons = [];
  const ticCfg = spec.ticLineage || {};
  const rawCiting = ticCfg.citingWork || {};
  const citing = sanitizeWorkDescriptor({
    ...rawCiting,
    doi: rawCiting.doi || spec.provenance?.doi,
    arxiv_id: rawCiting.arxiv_id || rawCiting.arxivId || spec.provenance?.arxivId,
    pmcid: rawCiting.pmcid || spec.provenance?.pmcid,
    openalex_id: rawCiting.openalex_id || rawCiting.openalexId || spec.provenance?.openalexId,
  });

  const pubStatus = String(
    options.publicationStatus || ticCfg.publicationStatus || rawCiting.publicationStatus || "unpublished"
  )
    .trim()
    .toLowerCase();
  const allowPreprint = Boolean(options.allowPreprintExport ?? ticCfg.allowPreprintExport ?? false);

  const hasPublicId = Boolean(citing.doi || citing.arxiv_id || citing.pmcid || citing.openalex_id);
  if (!hasPublicId) {
    reasons.push(
      "NO_PUBLIC_IDENTIFIER: Citing work lacks a verifiable public DOI, arXiv ID, PMCID, or OpenAlex ID; refusing export to protect unpublished drafts."
    );
  }
  if (pubStatus !== "published" && !(pubStatus === "preprint" && allowPreprint)) {
    reasons.push(
      `UNPUBLISHED_MANUSCRIPT_BLOCKED: publicationStatus='${pubStatus}' is not eligible for TIC export (set 'published', or 'preprint' with allowPreprintExport=true for public preprints).`
    );
  }
  if (auditReport && auditReport.status === "BLOCK_HARD_CONTRADICTION" && !options.allowContradictionFlagOnly) {
    reasons.push(
      "QUARANTINED_BY_INTEGRITY_AUDIT: Manuscript triggered BLOCK_HARD_CONTRADICTION; positive E1/E2 lineage export is blocked pending E1-t resolution."
    );
  }
  return { eligible: reasons.length === 0, reasons, citingWork: citing, publicationStatus: pubStatus };
}

/**
 * Split manuscript text into clean (section, paragraph) blocks, skipping the References section.
 */
export function parseSectionedParagraphs(text = "") {
  const lines = String(text || "").replace(/\r\n/g, "\n").split("\n");
  let currentSection = "Main";
  let inRefs = false;
  let buf = [];
  const paragraphs = [];

  function flush() {
    if (!buf.length || inRefs) {
      buf = [];
      return;
    }
    const clean = buf.join(" ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    if (clean.length >= 20) {
      paragraphs.push({ section: currentSection, text: clean });
    }
    buf = [];
  }

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      flush();
      continue;
    }
    // Markdown heading or LaTeX \section / \subsection or numbered section header
    const mdH = line.match(/^#{1,4}\s+(.+)$/);
    const texH = line.match(/^\\(?:sub)*section\*?\{([^}]+)\}/);
    const numH =
      line.length <= 80 &&
      /^(?:\d+(?:\.\d+)*\.?\s+|[IVX]+\.\s+)(?:Introduction|Background|Related\s+Work|Methods?|Materials?\s+and\s+Methods?|Methodology|Experiments?|Experimental\s+\w+|Results?|Discussion|Conclusion|Limitations?|References|Bibliography)\b/i.test(
        line
      );

    if (mdH || texH || numH) {
      flush();
      const title = (mdH ? mdH[1] : texH ? texH[1] : line).replace(/[*`]/g, "").trim();
      if (REF_SEC_RE.test(title)) {
        inRefs = true;
      } else {
        inRefs = false;
        currentSection = title;
      }
      continue;
    }
    if (REF_SEC_RE.test(line)) {
      flush();
      inRefs = true;
      continue;
    }
    if (!inRefs) buf.push(line);
  }
  flush();
  return paragraphs;
}

function extractFirstSurname(authorsStr) {
  const first = String(authorsStr || "").split(/[;,]/)[0] || "";
  const cleaned = first.replace(/\bet\s+al\.?/gi, "").trim();
  const toks = cleaned.match(/[A-Za-z][A-Za-z'-]{2,}/g) || [];
  return toks.length ? toks[toks.length - 1] : null;
}

function paragraphMentionsRef(paraText, refEntry) {
  let count = 0;
  const refNum = Number(refEntry.id);

  // 1. Numeric bracket citations: [1], [1, 3], [1-4], [1–4]
  //    AND Nature/Science Markdown superscript citations: word^1^, text^1-3^, study^4,7^
  if (Number.isInteger(refNum) && refNum > 0) {
    const matchNumericList = (listText) => {
      for (const tok of listText.split(",")) {
        const t = tok.trim();
        const range = t.match(/^(\d+)\s*[–\-]\s*(\d+)$/);
        if (range) {
          const a = Number(range[1]);
          const b = Number(range[2]);
          if (refNum >= a && refNum <= b && b - a <= 30) count += 1;
        } else if (/^\d+$/.test(t) && Number(t) === refNum) {
          count += 1;
        }
      }
    };
    const bracketRe = /\[([0-9,\s–\-]+)\]/g;
    let m;
    while ((m = bracketRe.exec(paraText)) !== null) {
      matchNumericList(m[1]);
    }
    const supRe = /(?<=[A-Za-z0-9.)\]])\^([0-9,\s–\-]+)\^/g;
    while ((m = supRe.exec(paraText)) !== null) {
      // Skip author affiliation lines (e.g., "e-mail:" or "University," right after superscript)
      if (!/\be-?mail\s*:/i.test(paraText)) {
        matchNumericList(m[1]);
      }
    }
  }

  // 2. Author–Year citations (e.g., "Vaswani et al. (2017)", "(Arabi et al., 2025b)", "Kingma & Ba, 2015")
  if (count === 0 && (refEntry.year || refEntry.yearSuffix)) {
    const surname = extractFirstSurname(refEntry.authors);
    if (surname) {
      const esc = surname.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const yrPat = refEntry.yearSuffix
        ? String(refEntry.yearSuffix).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
        : `${refEntry.year}[a-z]?`;
      const ayRe = new RegExp(`\\b${esc}(?:\\s+et\\s+al\\.?)?(?:\\s*(?:&|and)\\s+[A-Za-z'-]+)?[,\\s()]{1,6}${yrPat}\\b`, "gi");
      const hits = paraText.match(ayRe);
      if (hits) count += hits.length;
    }
  }
  return count;
}

/**
 * Deterministic CISH v2.2 E1-auto extraction directly from audited manuscript text + bibliography.
 */
export function extractE1FromManuscript(spec = {}, citingWork = null) {
  const citing = citingWork || sanitizeWorkDescriptor(spec.ticLineage?.citingWork || {});
  const paragraphs = parseSectionedParagraphs(spec.text || "");
  const rawBib = Array.isArray(spec.ticLineage?.citedWorks) && spec.ticLineage.citedWorks.length
    ? spec.ticLineage.citedWorks
    : spec.citationsAndIdeas?.bibliography || [];

  const records = [];
  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

  for (const rawRef of rawBib) {
    const cited = sanitizeWorkDescriptor(rawRef);
    const refNumericId = Number.isInteger(Number(rawRef.id)) ? Number(rawRef.id) : null;
    if (!cited.title && !cited.doi && !cited.openalex_id) continue;

    // Optional explicit contexts supplied directly by an upstream parser/reviewer
    const matchedPassages = [];
    let totalMentions = 0;
    let methodMentions = 0;
    let resultsMentions = 0;
    let substantiveMentions = 0;
    const sectionsCited = new Set();

    if (Array.isArray(rawRef.contexts) && rawRef.contexts.length > 0) {
      for (const ctx of rawRef.contexts) {
        const sec = String(ctx.section || "Main").trim();
        const txt = String(ctx.text || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
        if (!txt) continue;
        totalMentions += 1;
        sectionsCited.add(sec);
        const isMethod = METHOD_SEC_RE.test(sec) && !RESULTS_SEC_RE.test(sec);
        const isResults = RESULTS_SEC_RE.test(sec);
        if (isMethod) methodMentions += 1;
        if (isResults) resultsMentions += 1;
        if (SUBSTANTIVE_RE.test(txt)) substantiveMentions += 1;
        matchedPassages.push({ section: sec, text: txt.slice(0, 900), isMethod });
      }
    } else {
      for (const p of paragraphs) {
        const n = paragraphMentionsRef(p.text, {
          id: refNumericId,
          authors: cited.authors,
          year: cited.year,
          yearSuffix: rawRef.year_suffix || rawRef.yearSuffix || null,
        });
        if (n <= 0) continue;
        totalMentions += n;
        sectionsCited.add(p.section);
        const isMethod = METHOD_SEC_RE.test(p.section) && !RESULTS_SEC_RE.test(p.section);
        const isResults = RESULTS_SEC_RE.test(p.section);
        if (isMethod) methodMentions += n;
        if (isResults) resultsMentions += n;
        if (SUBSTANTIVE_RE.test(p.text)) substantiveMentions += n;
        matchedPassages.push({ section: p.section, text: p.text.slice(0, 900), isMethod });
      }
    }

    // Prioritize method-section passages first (max 3 verbatim contexts)
    matchedPassages.sort((a, b) => Number(b.isMethod) - Number(a.isMethod));
    const topPassages = matchedPassages.slice(0, 3).map(({ section, text }) => ({ section, text }));

    // Exact CISH v2.2 formula: 1.0*total + 3.0*method + 1.5*substantive
    const e1AutoScore = Number((1.0 * totalMentions + 3.0 * methodMentions + 1.5 * substantiveMentions).toFixed(3));
    let roleClass = "E0_bibliography_only";
    if (methodMentions >= 1) roleClass = "E1-t_auto_core_candidate";
    else if (totalMentions >= 1) roleClass = "E1-t_auto_bg_candidate";

    const chronologyInverted = Boolean(cited.year && citing.year && cited.year > citing.year);
    const quoteBlob = topPassages.map((p) => `[${p.section}] ${p.text}`).join(" || ");
    const quoteSha = quoteBlob ? sha256Hex(quoteBlob) : null;

    records.push({
      ref_id: rawRef.id ?? cited.id,
      edge_id: `${cited.id}>${citing.id}`,
      cited_work: cited,
      citing_work: citing,
      total_mentions: totalMentions,
      method_mentions: methodMentions,
      results_mentions: resultsMentions,
      substantive_mentions: substantiveMentions,
      e1_auto_score: e1AutoScore,
      role_class: roleClass,
      chronology_inverted: chronologyInverted,
      sections_cited: [...sectionsCited],
      citing_contexts: topPassages,
      quote: quoteBlob.slice(0, 1200),
      quote_sha256: quoteSha,
      timestamp: nowIso,
    });
  }

  // Sort high-signal method-section edges first for reviewer triage
  records.sort((a, b) => b.method_mentions - a.method_mentions || b.e1_auto_score - a.e1_auto_score || a.edge_id.localeCompare(b.edge_id));
  return records;
}

/**
 * Build blind volunteer micro-review batch (`tic.micro_review_batch.v1`) with machine labels STRICTLY OMITTED.
 */
export function buildBlindMicroReviewBatch(e1Records, batchId, title) {
  const localized = e1Records.filter((r) => r.citing_contexts.length > 0 && !r.chronology_inverted);
  const items = localized.map((rec, idx) => ({
    item_id: rec.edge_id,
    order: idx + 1,
    domain: rec.citing_work.domain || rec.cited_work.domain || "Unknown",
    cited_work: {
      id: rec.cited_work.id,
      title: rec.cited_work.title,
      year: rec.cited_work.year,
      authors: rec.cited_work.authors,
      doi_url: rec.cited_work.doi_url,
    },
    citing_work: {
      id: rec.citing_work.id,
      title: rec.citing_work.title,
      year: rec.citing_work.year,
      authors: rec.citing_work.authors,
      doi_url: rec.citing_work.doi_url,
      fulltext_url: rec.citing_work.fulltext_url,
    },
    citing_contexts: rec.citing_contexts,
    sections_cited: rec.sections_cited,
    fulltext_available: true,
    evidence_digest_sha256: rec.quote_sha256,
    blind_review_prompt:
      "仅依据上方被引作品与施引论文原段落，判断施引论文是否实质沿用了被引作品的方法/模型/机制，或仅作背景提及。",
    choices: [
      { code: "E2_CORE_METHOD", label: "实质方法继承（沿用/改进了核心方法、模型或关键结论）" },
      { code: "E2_BACKGROUND_ONLY", label: "仅背景提及（引言/相关工作礼节性或综述性提及）" },
      { code: "ABSTAIN_NEED_FULLTEXT", label: "段落证据不足 / 无法判定（留白转复核）" },
      { code: "FLAG_ERROR", label: "方向错误 / 撤稿或元数据异常（需写明理由）" },
    ],
  }));

  return {
    schema: TIC_BLIND_BATCH_SCHEMA,
    batch_id: batchId,
    title,
    estimated_minutes: Math.max(2, Math.round(items.length * 0.5)),
    blind_mode: true,
    machine_labels_hidden: true,
    promotion_target: "E2_community_verified (>=2 independent human consensus)",
    generated_at_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    item_count: items.length,
    items,
  };
}

/**
 * Validate and package human reviewer E2 attestations collected during an audit session.
 * Never self-promotes to final E2: explicitly tagged `single_reviewer_pending_second_blind_quorum`.
 */
export function buildE2Attestations(rawAttestations = [], e1Records = [], auditDigest = null, defaultAlias = null) {
  const byRef = new Map();
  const byEdge = new Map();
  for (const r of e1Records) {
    byRef.set(String(r.ref_id), r);
    byEdge.set(r.edge_id, r);
  }

  const valid = [];
  const errors = [];
  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

  for (const [idx, att] of (rawAttestations || []).entries()) {
    const alias = String(att.reviewerAlias || defaultAlias || "").trim();
    if (!VALID_ALIAS_RE.test(alias)) {
      errors.push(`attestation[${idx}]: invalid anonymous reviewerAlias '${alias}' (must match ^[a-z0-9][a-z0-9_-]{2,47}$).`);
      continue;
    }
    const verdict = String(att.verdict || "").trim();
    if (!VALID_E2_VERDICTS.has(verdict)) {
      errors.push(`attestation[${idx}]: unsupported verdict '${verdict}'.`);
      continue;
    }
    const matched = byEdge.get(String(att.edgeId || "")) || byRef.get(String(att.citedRefId ?? ""));
    if (!matched) {
      errors.push(`attestation[${idx}]: cannot match edgeId/citedRefId against extracted bibliography.`);
      continue;
    }
    const note = String(att.evidenceNote || "").replace(/\s+/g, " ").trim();
    if ((verdict === "FLAG_ERROR" || verdict === "ABSTAIN_NEED_FULLTEXT") && note.length < 15) {
      errors.push(`attestation[${idx}]: verdict '${verdict}' requires an evidenceNote of at least 15 characters.`);
      continue;
    }
    const record = {
      edge_id: matched.edge_id,
      cited_id: matched.cited_work.id,
      citing_id: matched.citing_work.id,
      reviewer_alias: alias,
      verdict,
      evidence_note: note,
      evidence_digest_sha256: matched.quote_sha256,
      audit_report_digest: auditDigest,
      quorum_status: "single_reviewer_pending_second_blind_quorum",
      attested_at_utc: att.attestedAtUtc || nowIso,
    };
    record.attestation_sha256 = sha256Hex(JSON.stringify(record));
    valid.push(record);
  }

  return {
    schema: TIC_E2_ATTESTATION_SCHEMA,
    quorum_policy: "Requires >=2 independent human reviewers for final E2_community_verified promotion in TIC.",
    count: valid.length,
    attestations: valid,
    validation_errors: errors,
  };
}

// =============================================================================
// Minimal Zero-Dependency Standard PKZIP Writer (DEFLATE + CRC32)
// =============================================================================
const CRC_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function createDeterministicZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const rawBuf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), "utf8");
    const compBuf = zlib.deflateRawSync(rawBuf, { level: 9 });
    const crc = crc32(rawBuf);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4); // version needed
    lh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lh.writeUInt16LE(8, 8); // deflate
    lh.writeUInt16LE(0, 10); // mod time (deterministic 0)
    lh.writeUInt16LE(0x5821, 12); // mod date (deterministic)
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    localParts.push(lh, nameBuf, compBuf);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x5821, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

/**
 * Orchestrate full local TIC E1/E2 bundle generation with fail-closed privacy & size guards.
 */
export function buildTicLineageExport(spec = {}, auditReport = null, options = {}) {
  const elig = checkPublicExportEligibility(spec, auditReport, options);
  if (!elig.eligible) {
    return {
      status: "BLOCKED_PRIVACY_OR_QUARANTINE",
      eligible: false,
      reasons: elig.reasons,
      e1_count: 0,
      e2_count: 0,
    };
  }

  const alias = String(options.reviewerAlias || spec.ticLineage?.reviewerAlias || "audit-anon").trim();
  if (!VALID_ALIAS_RE.test(alias)) {
    return {
      status: "BLOCKED_INVALID_ALIAS",
      eligible: false,
      reasons: [`INVALID_ALIAS: '${alias}' must match ^[a-z0-9][a-z0-9_-]{2,47}$ (no real names, emails, or phones).`],
      e1_count: 0,
      e2_count: 0,
    };
  }

  const e1Records = extractE1FromManuscript(spec, elig.citingWork);
  const localizedE1 = e1Records.filter((r) => r.total_mentions > 0);
  const tag = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..+/, "").replace("T", "_");
  const batchId = options.batchId || `T-${tag}-AUD-${sha256Hex(elig.citingWork.id + stamp).slice(0, 6)}`;

  const amendments = localizedE1.map((rec) => ({
    schema: TIC_E1_AMENDMENT_SCHEMA,
    target_type: "edge",
    target_id: `${rec.cited_work.id}->${rec.citing_work.id}`,
    action: rec.role_class === "E1-t_auto_core_candidate" ? "upgrade_e0_to_e1t_candidate" : "record_e1t_bg_candidate",
    role_class: rec.role_class,
    e1_auto_score: rec.e1_auto_score,
    total_mentions: rec.total_mentions,
    method_mentions: rec.method_mentions,
    substantive_mentions: rec.substantive_mentions,
    sections_cited: rec.sections_cited,
    chronology_inverted: rec.chronology_inverted,
    evidence: {
      citing_work: rec.citing_work,
      cited_work: rec.cited_work,
      quote: rec.quote,
      quote_sha256: rec.quote_sha256,
      audit_report_digest: auditReport?.auditDigest || null,
    },
    proposer: `triza-paper-audit/1.1.1 (${alias})`,
    timestamp: rec.timestamp,
  }));

  const blindBatch = buildBlindMicroReviewBatch(
    localizedE1,
    batchId,
    `审稿顺手沉淀 · ${elig.citingWork.title.slice(0, 48)}（E1-auto → 双盲升 E2）`
  );

  const e2Bundle = buildE2Attestations(
    spec.ticLineage?.humanAttestations || [],
    e1Records,
    auditReport?.auditDigest || null,
    alias
  );
  if (e2Bundle.validation_errors.length > 0) {
    return {
      status: "BLOCKED_INVALID_E2_ATTESTATION",
      eligible: false,
      reasons: e2Bundle.validation_errors,
      e1_count: localizedE1.length,
      e2_count: e2Bundle.count,
    };
  }

  // Fail-closed PII & secret scan across ALL export payloads before creating ZIP
  const piiHits = [
    ...scanForPiiOrSecrets(amendments, "e1_amendments"),
    ...scanForPiiOrSecrets(blindBatch, "blind_review_batch"),
    ...scanForPiiOrSecrets(e2Bundle, "e2_attestations"),
  ];
  if (piiHits.length > 0) {
    return {
      status: "BLOCKED_PII_OR_SECRET_DETECTED",
      eligible: false,
      reasons: piiHits.map((h) => `PII_OR_SECRET_DETECTED (${h.code}) at ${h.path}`),
      piiHits,
      e1_count: localizedE1.length,
      e2_count: e2Bundle.count,
    };
  }

  const amendmentsJsonl = amendments.map((a) => JSON.stringify(a)).join("\n") + (amendments.length ? "\n" : "");
  const blindBatchJson = JSON.stringify(blindBatch, null, 2) + "\n";
  const e2Json = JSON.stringify(e2Bundle, null, 2) + "\n";

  const filesMeta = {
    "e1_amendments.jsonl": { bytes: Buffer.byteLength(amendmentsJsonl, "utf8"), sha256: sha256Hex(amendmentsJsonl) },
    "blind_review_batch.json": { bytes: Buffer.byteLength(blindBatchJson, "utf8"), sha256: sha256Hex(blindBatchJson) },
    "e2_attestations.json": { bytes: Buffer.byteLength(e2Json, "utf8"), sha256: sha256Hex(e2Json) },
  };

  const manifest = {
    schema: TIC_EXPORT_MANIFEST_SCHEMA,
    tool: "triza-paper-audit",
    tool_version: "1.1.1",
    batch_id: batchId,
    contributor_alias: alias,
    publication_status: elig.publicationStatus,
    citing_work: elig.citingWork,
    audit_report_status: auditReport?.status || null,
    audit_report_digest: auditReport?.auditDigest || null,
    counts: {
      total_bibliography: e1Records.length,
      e1_localized_edges: localizedE1.length,
      e1_core_candidates: localizedE1.filter((r) => r.role_class === "E1-t_auto_core_candidate").length,
      e1_bg_candidates: localizedE1.filter((r) => r.role_class === "E1-t_auto_bg_candidate").length,
      blind_review_items: blindBatch.item_count,
      e2_single_reviewer_attestations: e2Bundle.count,
    },
    privacy_attestation: {
      unpublished_draft_blocked: true,
      pii_and_secret_scan_passed: true,
      blind_batch_machine_labels_hidden: true,
      e2_requires_second_independent_human_quorum: true,
    },
    files: filesMeta,
    generated_at_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  };

  const manifestJson = JSON.stringify(manifest, null, 2) + "\n";
  const zipBuf = createDeterministicZipBuffer([
    { name: "manifest.json", data: manifestJson },
    { name: "e1_amendments.jsonl", data: amendmentsJsonl },
    { name: "blind_review_batch.json", data: blindBatchJson },
    { name: "e2_attestations.json", data: e2Json },
  ]);

  if (zipBuf.length > MAX_TIC_ZIP_BYTES) {
    return {
      status: "BLOCKED_ZIP_TOO_LARGE",
      eligible: false,
      reasons: [`ZIP_SIZE_EXCEEDS_LIMIT: ${zipBuf.length} B > ${MAX_TIC_ZIP_BYTES} B (256 KiB). Split into smaller batches.`],
      e1_count: localizedE1.length,
      e2_count: e2Bundle.count,
    };
  }

  const zipSha256 = sha256Hex(zipBuf);
  const safeAlias = alias.replace(/[^a-z0-9_-]/g, "_").slice(0, 16);
  const zipName = `TIC-AUDIT-${safeAlias}-${stamp}.zip`;

  return {
    status: "READY",
    eligible: true,
    batchId,
    zipName,
    zipBytes: zipBuf.length,
    zipSha256,
    zipBuffer: zipBuf,
    submitReceiptLine: `TIC-AUDIT-SUBMIT ${alias} ${batchId} ${zipSha256}`,
    manifest,
    amendments,
    blindBatch,
    e2Bundle,
  };
}

/**
 * Write the local TIC export package (ZIP + .sha256 + human-inspectable JSON/JSONL artifacts).
 */
export function writeTicLineageExport(exportObj, outDir) {
  if (!exportObj || exportObj.status !== "READY") {
    throw new Error(`Cannot write non-READY TIC export: ${exportObj?.status || "null"}`);
  }
  fs.mkdirSync(outDir, { recursive: true });
  const zipPath = path.join(outDir, exportObj.zipName);
  const shaPath = zipPath + ".sha256";
  const manifestPath = path.join(outDir, `${exportObj.batchId}.manifest.json`);
  const blindPath = path.join(outDir, `${exportObj.batchId}.blind_review_batch.json`);
  const e1Path = path.join(outDir, `${exportObj.batchId}.e1_amendments.jsonl`);
  const e2Path = path.join(outDir, `${exportObj.batchId}.e2_attestations.json`);

  fs.writeFileSync(zipPath, exportObj.zipBuffer);
  fs.writeFileSync(shaPath, `${exportObj.zipSha256}  ${exportObj.zipName}\n`, "utf8");
  fs.writeFileSync(manifestPath, JSON.stringify(exportObj.manifest, null, 2) + "\n", "utf8");
  fs.writeFileSync(blindPath, JSON.stringify(exportObj.blindBatch, null, 2) + "\n", "utf8");
  fs.writeFileSync(
    e1Path,
    exportObj.amendments.map((a) => JSON.stringify(a)).join("\n") + (exportObj.amendments.length ? "\n" : ""),
    "utf8"
  );
  fs.writeFileSync(e2Path, JSON.stringify(exportObj.e2Bundle, null, 2) + "\n", "utf8");

  return { zipPath, shaPath, manifestPath, blindPath, e1Path, e2Path };
}

/**
 * Opt-in polite anonymous push to `https://triza.cn/tic/` (`POST /seat` -> `POST /submit-zip`).
 * NEVER retries HTTP 401/403/429, blocks redirects, and refuses HTTP on non-localhost origins.
 */
export async function pushTicExportZip(exportObj, options = {}) {
  if (!exportObj || exportObj.status !== "READY" || !exportObj.zipBuffer) {
    throw new Error(`Refusing push: export status is '${exportObj?.status || "null"}'.`);
  }
  if (!options.confirmPublicPush) {
    throw new Error("Refusing push: explicit opt-in `confirmPublicPush: true` (--confirm-public-push) is required.");
  }
  if (!/^TIC-.*\.zip$/i.test(exportObj.zipName) || /^TIC-Worker-/i.test(exportObj.zipName)) {
    throw new Error(`Refusing push: invalid zip filename '${exportObj.zipName}'.`);
  }
  if (exportObj.zipBuffer.length > MAX_TIC_ZIP_BYTES) {
    throw new Error(`Refusing push: ZIP size ${exportObj.zipBuffer.length} exceeds 256 KiB limit.`);
  }

  const baseUrl = String(options.endpoint || DEFAULT_TIC_ENDPOINT).replace(/\/+$/, "") + "/";
  const parsed = new URL(baseUrl);
  const isLocal = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (parsed.protocol !== "https:" && !isLocal) {
    throw new Error(`Refusing push: non-HTTPS endpoint '${baseUrl}' is disallowed.`);
  }

  const seatUrl = new URL("seat", baseUrl).toString();
  const submitUrl = new URL("submit-zip", baseUrl).toString();

  if (options.dryRun) {
    return {
      status: "DRY_RUN_READY",
      seatUrl,
      submitUrl,
      zipName: exportObj.zipName,
      zipBytes: exportObj.zipBuffer.length,
      zipSha256: exportObj.zipSha256,
    };
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  let token = options.seatToken || null;
  if (!token) {
    const seatRes = await fetchImpl(seatUrl, {
      method: "POST",
      redirect: "error",
      headers: {
        "X-TIC-Seat": "create",
        "X-TIC-Nonce": crypto.randomUUID(),
        "User-Agent": "triza-paper-audit/1.1.1",
      },
    });
    if (!seatRes.ok) {
      return {
        status: "PUSH_STOPPED_HTTP_ERROR",
        stage: "seat",
        httpStatus: seatRes.status,
        retried: false,
        message: `Polite stop on seat creation (HTTP ${seatRes.status}); no retry performed.`,
      };
    }
    const seatData = await seatRes.json();
    token = seatData?.token;
    if (!token) {
      return { status: "PUSH_FAILED_NO_TOKEN", stage: "seat", message: "Server did not return a seat token." };
    }
  }

  const upRes = await fetchImpl(submitUrl, {
    method: "POST",
    redirect: "error",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/zip",
      "X-TIC-SHA256": exportObj.zipSha256,
      "X-TIC-Source": "triza-paper-audit/1.1.1",
      "User-Agent": "triza-paper-audit/1.1.1",
    },
    body: exportObj.zipBuffer,
  });

  if (!upRes.ok) {
    const errText = await upRes.text().catch(() => "");
    return {
      status: "PUSH_STOPPED_HTTP_ERROR",
      stage: "submit-zip",
      httpStatus: upRes.status,
      retried: false,
      message: `Polite stop on submit-zip (HTTP ${upRes.status}); no retry performed.`,
      serverBody: errText.slice(0, 300),
    };
  }

  const receipt = await upRes.json();
  const echoedSha = String(receipt?.sha256 || "").toLowerCase();
  const shaVerified = echoedSha === exportObj.zipSha256.toLowerCase();
  if (!shaVerified) {
    return {
      status: "PUSH_SHA_MISMATCH",
      expectedSha256: exportObj.zipSha256,
      echoedSha256: echoedSha,
      receipt,
    };
  }

  let receiptPath = null;
  if (options.receiptDir) {
    fs.mkdirSync(options.receiptDir, { recursive: true });
    receiptPath = path.join(options.receiptDir, `TIC-receipt-${exportObj.zipSha256.slice(0, 8)}.json`);
    fs.writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + "\n", "utf8");
  }

  return {
    status: "PUSHED_VERIFIED",
    receiptPrefix: exportObj.zipSha256.slice(0, 8),
    shaVerified: true,
    receiptPath,
    receipt,
  };
}

function escapeMdCell(s) {
  return String(s || "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Build a PIPL-compliant (《中华人民共和国个人信息保护法》) itemized informed-consent
 * disclosure block for conversation/CLI closing feedback.
 *
 * Guarantees:
 *  - 100% offline: zero network traffic.
 *  - WYSIWYG ("所见即所交"): itemizes EVERY public citing/cited edge, section anchor,
 *    and excerpt digest that would be included in a TIC contribution.
 *  - Zero-PII & Zero-Unpublished-Leak: explicitly lists what is NEVER uploaded, runs
 *    `scanForPiiOrSecrets` on the candidate payload, and hard-blocks unpublished drafts
 *    or quarantined manuscripts from one-click submission.
 */
export function buildTicConsentDisclosure(spec = {}, auditReport = null, options = {}) {
  const elig = checkPublicExportEligibility(spec, auditReport, options);
  const e1Records = extractE1FromManuscript(spec, elig.citingWork);
  const localizedE1 = e1Records.filter((r) => r.total_mentions > 0);
  const alias = String(options.reviewerAlias || spec.ticLineage?.reviewerAlias || "audit-anon").trim();
  const aliasValid = VALID_ALIAS_RE.test(alias);

  const e2Bundle = buildE2Attestations(
    spec.ticLineage?.humanAttestations || [],
    e1Records,
    auditReport?.auditDigest || null,
    aliasValid ? alias : "audit-anon"
  );
  const e2ByEdge = new Map(e2Bundle.attestations.map((a) => [a.edge_id, a]));

  const candidateEdges = localizedE1.map((rec, idx) => {
    const e2 = e2ByEdge.get(rec.edge_id) || null;
    const rawPreview = rec.citing_contexts?.[0]?.text || "";
    const excerptPreview = rawPreview.length > 110 ? rawPreview.slice(0, 107) + "..." : rawPreview;
    return {
      index: idx + 1,
      edge_id: rec.edge_id,
      cited_id: rec.cited_work.id,
      cited_title: rec.cited_work.title || "(untitled)",
      cited_year: rec.cited_work.year,
      cited_doi: rec.cited_work.doi,
      evidence_tier: rec.role_class,
      e1_auto_score: rec.e1_auto_score,
      method_mentions: rec.method_mentions,
      total_mentions: rec.total_mentions,
      sections_cited: rec.sections_cited,
      chronology_inverted: rec.chronology_inverted,
      excerpt_preview: excerptPreview,
      quote_sha256_prefix: rec.quote_sha256 ? rec.quote_sha256.slice(0, 12) : null,
      human_e2_verdict: e2 ? e2.verdict : null,
      human_e2_quorum_status: e2 ? e2.quorum_status : null,
    };
  });

  const citingPublicMeta = {
    id: elig.citingWork.id,
    title: elig.citingWork.title || "(untitled)",
    year: elig.citingWork.year,
    domain: elig.citingWork.domain,
    doi: elig.citingWork.doi,
    arxiv_id: elig.citingWork.arxiv_id,
    pmcid: elig.citingWork.pmcid,
    openalex_id: elig.citingWork.openalex_id,
    fulltext_url: elig.citingWork.fulltext_url,
  };

  // Run fail-closed PII/secret scan across ALL fields that could ever be submitted
  const piiHits = [
    ...scanForPiiOrSecrets(citingPublicMeta, "citing_work"),
    ...scanForPiiOrSecrets(localizedE1.map((r) => ({ cited: r.cited_work, quote: r.quote, sections: r.sections_cited })), "e1_candidates"),
    ...scanForPiiOrSecrets(e2Bundle.attestations, "e2_attestations"),
  ];

  const blockReasons = [...elig.reasons];
  if (!aliasValid) {
    blockReasons.push(`INVALID_ALIAS: '${alias}' must be an anonymous lowercase handle (3-48 chars, no real name/email/phone).`);
  }
  if (e2Bundle.validation_errors.length > 0) {
    blockReasons.push(...e2Bundle.validation_errors);
  }
  if (piiHits.length > 0) {
    blockReasons.push(...piiHits.map((h) => `PII_OR_SECRET_DETECTED (${h.code}) at ${h.path}`));
  }
  if (candidateEdges.length === 0) {
    blockReasons.push("NO_LOCALIZED_EDGES: No inline citation edges were localized in body text.");
  }

  const canOneClickSubmit = blockReasons.length === 0;
  const endpoint = String(options.endpoint || DEFAULT_TIC_ENDPOINT);
  const coreCount = candidateEdges.filter((e) => e.evidence_tier === "E1-t_auto_core_candidate").length;
  const bgCount = candidateEdges.filter((e) => e.evidence_tier === "E1-t_auto_bg_candidate").length;

  const excludedNotUploaded = [
    "论文原文全文（PDF / Word / LaTeX 源文件及未发表草稿正文）",
    "实验原始数据、数值表格、原始图片与审稿意见全文",
    "本机文件绝对路径、操作系统用户名、设备标识与网络 IP 明文",
    "真实姓名、学号/工号、电子邮箱、手机号、微信号等任何个人身份信息（PII）",
    "本地 AI 会话记录、API Key、令牌或私钥",
  ];

  const includedPublicOnly = [
    "已公开发表施引论文与被引前作的公开书目元数据（标题、年份、公开 DOI/arXiv/PMCID/OpenAlex ID）",
    "下方明细表中逐条列示的引文边关系（E1 自动章节/用法线索候选及您本人可选附带的 E2 单人复核意见，且 E2 严格标注待第 2 位独立人工复核）",
    "脱敏后的公开施引短段落摘录及其 SHA-256 摘要（不含任何个人信息）",
    `您自选的匿名公开代号（当前：${aliasValid ? alias : "audit-anon"}）及本次离线审计报告哈希摘要`,
  ];

  const inputArg = options.inputPathHint || "<audit-spec.json>";
  const preprintFlag = elig.publicationStatus === "preprint" ? " --allow-preprint" : "";
  const oneClickCommand = `node bin/paper-audit.mjs --input ${inputArg} --export-tic ./tic_export --push-tic --confirm-public-push${preprintFlag} --reviewer-alias ${aliasValid ? alias : "audit-anon"}`;

  // Render crisp Markdown closing section for conversation & CLI feedback
  const md = [];
  md.push("## 可选：向「倕思薪火（TIC）」开放思想谱系补齐数据（知情告知与一键确认）");
  md.push("");
  md.push(
    "> **合规与隐私声明（依据《中华人民共和国个人信息保护法》第十三、十四、十七条）**：`triza-paper-audit` 默认 **100% 离线本地运行、零网络外发**。仅在您**完整审阅下方公开数据明细并单独明示同意**后，才会向开放科学平台（`" +
      endpoint +
      "`，CC BY-SA 4.0）提交下表所列公开文献谱系元数据；拒绝提交完全不影响任何本地体检功能，且提交后仍可凭加密回执 SHA-256 前缀免实名申请撤回。"
  );
  md.push("");
  md.push("### 1. 拟提交公开文献与隐私安全自检摘要");
  md.push(`- **施引文献公开元数据**：${escapeMdCell(citingPublicMeta.title)}（${citingPublicMeta.year || "年份未知"} · 领域：${escapeMdCell(citingPublicMeta.domain)}）`);
  const idParts = [
    citingPublicMeta.doi ? `DOI: \`${citingPublicMeta.doi}\`` : null,
    citingPublicMeta.arxiv_id ? `arXiv: \`${citingPublicMeta.arxiv_id}\`` : null,
    citingPublicMeta.pmcid ? `PMCID: \`${citingPublicMeta.pmcid}\`` : null,
    citingPublicMeta.openalex_id ? `OpenAlex: \`${citingPublicMeta.openalex_id}\`` : null,
  ].filter(Boolean);
  md.push(`- **公开文献标识**：${idParts.length ? idParts.join(" · ") : "（无公开 DOI / arXiv / PMCID / OpenAlex ID）"}｜状态：\`${elig.publicationStatus}\``);
  md.push(`- **可补齐谱系统计**：共定位 **${candidateEdges.length} 条**引文边（其中 \`E1\` 实质方法候选 **${coreCount}** 条、\`E1\` 背景提及候选 **${bgCount}** 条；人工 \`E2\` 单人复核意见 **${e2Bundle.count}** 条，提交后仍须第 2 位独立人工复核方升正式 E2）`);
  md.push(`- **拟使用匿名公开代号**：\`${aliasValid ? alias : "未通过校验"}\`（严禁填写真实姓名/邮箱/手机号）`);
  md.push(`- **自动隐私与密钥扫描（Fail-Closed）**：${piiHits.length === 0 ? "**通过（0 项 PII / 密钥 / 本机路径泄露）**" : `**拦截（检出 ${piiHits.length} 项敏感内容，已强制禁止提交）**`}`);
  md.push("");

  md.push("### 2. 拟提交数据逐条明细（所见即所交，绝不夹带隐藏字段）");
  if (candidateEdges.length === 0) {
    md.push("- 本次未在正文中定位到可结构化补齐的引文边。");
  } else {
    md.push("| # | 被引前作（年份 / 公开 ID） | 拟补齐级别（E1 / E2） | 出现章节 | 公开摘录预览（脱敏） |");
    md.push("| :---: | :--- | :--- | :--- | :--- |");
    for (const edge of candidateEdges) {
      const tierLabel =
        edge.evidence_tier === "E1-t_auto_core_candidate"
          ? `E1 方法候选 (${edge.e1_auto_score})`
          : `E1 背景候选 (${edge.e1_auto_score})`;
      const e2Suffix = edge.human_e2_verdict ? ` + E2:${edge.human_e2_verdict}` : "";
      const idShow = edge.cited_doi ? `DOI:${edge.cited_doi}` : edge.cited_id;
      const secs = edge.sections_cited.length ? edge.sections_cited.join(", ") : "Main";
      const prev = edge.excerpt_preview ? `${escapeMdCell(edge.excerpt_preview)} (\`${edge.quote_sha256_prefix || "-"}\`)` : "—";
      md.push(
        `| ${edge.index} | ${escapeMdCell(edge.cited_title)}（${edge.cited_year || "?"} · \`${escapeMdCell(idShow)}\`） | ${tierLabel}${e2Suffix} | ${escapeMdCell(secs)} | ${prev} |`
      );
    }
  }
  md.push("");

  md.push("### 3. 零隐私泄露边界清单");
  md.push(`- **✅ 仅上传（严格限定为上表公开内容）**：${includedPublicOnly.join("；")}。`);
  md.push(`- **❌ 绝不上传（强制留存本机）**：${excludedNotUploaded.join("；")}。`);
  md.push("");

  if (canOneClickSubmit) {
    md.push("### 4. 请您确认决策（默认不提交）");
    md.push(
      `> **请问您是否同意将上方逐条列明的 ${candidateEdges.length} 条公开文献谱系数据一键提交至「倕思薪火（TIC）」开放知识图谱（\`${endpoint}\`）？**`
    );
    md.push(
      "> - **同意提交**：请直接回复 **「同意一键提交 TIC」**（如需更换匿名代号可一并告知，例如“同意一键提交 TIC，代号 anon_cs_01”），我将仅上传上述公开打包文件并立即回传 SHA-256 加密回执；"
    );
    md.push(
      "> - **不同意 / 暂不提交**：请回复 **「不同意」** 或无需操作，所有数据严格保留在您的本机，零网络外发。"
    );
    md.push(`> - *(CLI 等效显式授权命令：\`${oneClickCommand}\`)*`);
  } else {
    md.push("### 4. 提交状态：【已自动拦截 · 严守零外发】");
    md.push("> 本次检测触发以下隐私、保密或质量保护规则，**已自动关闭公网一键提交**，以上谱系预览仅保留在您的本机对话中供个人审阅：");
    for (const r of blockReasons) {
      md.push(`> - \`${r}\``);
    }
    md.push("> 如本文确为已公开发表文献/允许公开的预印本且您已人工清除上述拦截项，可补充公开 DOI/arXiv ID 并明确授权后重新生成明示确认清单。");
  }

  return {
    schema: TIC_PIPL_DISCLOSURE_SCHEMA,
    offlineOnly: true,
    legalBasis: "《中华人民共和国个人信息保护法》（PIPL）第十三、十四、十七条（充分告知、最小必要、单独明示同意与随时撤回权）",
    canOneClickSubmit,
    blockReasons,
    targetEndpoint: endpoint,
    contributorAlias: aliasValid ? alias : null,
    piiDetected: piiHits.length > 0,
    piiHits,
    citingWorkPublicMetadata: citingPublicMeta,
    counts: {
      totalLocalizedEdges: candidateEdges.length,
      e1CoreCandidates: coreCount,
      e1BackgroundCandidates: bgCount,
      e2SingleReviewerAttestations: e2Bundle.count,
    },
    candidateEdges,
    includedPublicOnly,
    excludedNotUploaded,
    retentionAndWithdrawal: "提交后仅入库公开开放图谱 CC BY-SA 4.0（零个人信息）；事后可凭加密回执 SHA-256 前缀免实名申请撤回。",
    oneClickCommand: canOneClickSubmit ? oneClickCommand : null,
    sessionClosingMarkdown: md.join("\n"),
  };
}
