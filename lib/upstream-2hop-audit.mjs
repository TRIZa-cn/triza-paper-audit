/**
 * upstream-2hop-audit.mjs — TRIZa Paper Audit v1.2.0
 * 2-Hop Upstream Lineage Audit (O -> A -> B) & Side-Channel-Protected Per-A TIC Export
 * ====================================================================================
 * Zero external dependencies (Node.js >= 20 standard library only).
 *
 * Scientific & Privacy Design:
 *  1. Strictly offline by default: zero outbound HTTP calls unless the caller explicitly
 *     sets `allowUpstreamNetworkFetch: true` (CLI: `--audit-upstream-refs`).
 *  2. Unpublished manuscript `O` NEVER leaves the user's machine:
 *     - Local pass selects ONLY `O`'s substantive non-background core method precursors `A`
 *       (`role_class === "E1-t_auto_core_candidate"`, Top-K bounded, default K = 8).
 *     - Upstream pass resolves each public `A` via OpenAlex / ar5iv HTML5 / Europe PMC XML,
 *       audits `A`'s own citations `B` (`A -> B` E1-t + retraction + missing-origin checks),
 *       and delivers actionable citation-quality recommendations for `O` locally.
 *  3. Zero-`O` & Co-Occurrence Side-Channel Defense:
 *     - Every eligible public `A` is packaged into an INDEPENDENT per-`A` TIC export bundle
 *       containing ONLY public `A -> B` metadata and zero trace of `O` (asserted fail-closed).
 *     - PIPL closing disclosure lets the user check/uncheck EACH public `A` individually so
 *       niche multi-paper combinations never act as a topic fingerprint of unpublished `O`.
 */

import crypto from "node:crypto";
import path from "node:path";
import {
  DEFAULT_TIC_ENDPOINT,
  VALID_ALIAS_RE,
  extractE1FromManuscript,
  buildTicLineageExport,
  writeTicLineageExport,
  pushTicExportZip,
  scanForPiiOrSecrets,
} from "./tic-lineage-export.mjs";

export const UPSTREAM_2HOP_SCHEMA = "triza.paper_audit.upstream_2hop.v1";
export const UPSTREAM_PIPL_DISCLOSURE_SCHEMA = "tic.pipl_upstream_2hop_disclosure.v1";

import { SOURCE } from "./version.mjs";
const USER_AGENT = SOURCE + " (https://github.com/TRIZa-cn/triza-paper-audit; open-science-local-audit)";
const OPENALEX_API = "https://api.openalex.org";

function sleep(ms) {
  return ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve();
}

function normalizeTitleTokens(title) {
  const stop = new Set(["the", "and", "for", "with", "from", "that", "this", "via", "into", "over", "using"]);
  const toks = String(title || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter((t) => t.length >= 2 && !stop.has(t));
  return new Set(toks);
}

function titleJaccard(a, b) {
  const sa = normalizeTitleTokens(a);
  const sb = normalizeTitleTokens(b);
  if (!sa.size || !sb.size) return 0;
  let inter = 0;
  for (const x of sa) if (sb.has(x)) inter += 1;
  return inter / (sa.size + sb.size - inter);
}

function shortOpenAlexId(raw) {
  if (!raw) return null;
  const s = String(raw).trim().replace(/^https?:\/\/openalex\.org\//i, "").replace(/^OA_/i, "");
  return /^W\d{5,}$/i.test(s) ? s.toUpperCase() : null;
}

function extractArxivFromOpenAlexWork(w) {
  if (!w || typeof w !== "object") return null;
  const candidates = [
    w.doi,
    w.ids?.doi,
    w.primary_location?.landing_page_url,
    w.open_access?.oa_url,
    ...(Array.isArray(w.locations) ? w.locations.flatMap((l) => [l?.landing_page_url, l?.pdf_url]) : []),
  ];
  for (const raw of candidates) {
    if (!raw) continue;
    const s = String(raw);
    const m1 = s.match(/10\.48550\/arXiv\.(\d{4}\.\d{4,5}(?:v\d+)?)/i);
    if (m1) return m1[1];
    const m2 = s.match(/arxiv\.org\/(?:abs|pdf|html)\/(\d{4}\.\d{4,5}(?:v\d+)?)/i);
    if (m2) return m2[1].replace(/\.pdf$/i, "");
  }
  return null;
}

function extractPmcidFromOpenAlexWork(w) {
  const raw = w?.ids?.pmcid || w?.open_access?.oa_url || "";
  const m = String(raw).match(/PMC\d{4,}/i);
  return m ? m[0].toUpperCase() : null;
}

function mapOpenAlexDomain(w) {
  const field = String(w?.primary_topic?.field?.display_name || w?.primary_topic?.domain?.display_name || "").toLowerCase();
  if (/computer|artificial intelligence|software/.test(field)) return "Computing & AI";
  if (/security|crypt/.test(field)) return "Cybersecurity";
  if (/medicine|biology|biochem|neuro|immuno|health|pharma|genetic/.test(field)) return "Biology & Med";
  if (/physics|astron/.test(field)) return "Physics";
  if (/math|decision/.test(field)) return "Math & GameTheory";
  if (/chem|material/.test(field)) return "Chemistry & Materials";
  if (/engineer|hardware|electron/.test(field)) return "Hardware";
  if (/social|human|educ|econ|policy|law|arts|psych/.test(field)) return "Humanities, Education & Policy";
  return "Computing & AI";
}

function decodeHtmlEntities(s) {
  return String(s || "")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Parse ar5iv HTML5 into clean Markdown-sectioned text + numbered bibliography entries
 * compatible with `extractE1FromManuscript`.
 */
export function parseAr5ivHtmlToSpecText(html = "") {
  const src = String(html || "");
  if (!src) return { text: "", bibEntries: [] };

  // 1. Extract numbered bibliography items from <li class="ltx_bibitem" ...>
  const bibEntries = [];
  const bibRe = /<li\b[^>]*class="[^"]*ltx_bibitem[^"]*"[^>]*>([\s\S]*?)<\/li>/gi;
  let bm;
  let seq = 0;
  while ((bm = bibRe.exec(src)) !== null) {
    seq += 1;
    const block = bm[1];
    const tagMatch = block.match(/<span\b[^>]*class="[^"]*ltx_tag[^"]*"[^>]*>([\s\S]*?)<\/span>/i);
    const rawTag = tagMatch ? decodeHtmlEntities(tagMatch[1].replace(/<[^>]+>/g, "")) : "";
    const numM = rawTag.match(/\d+/);
    const refId = numM ? Number(numM[0]) : seq;
    const plain = decodeHtmlEntities(block.replace(/<[^>]+>/g, " "));
    const yrM = plain.match(/\b(19\d{2}|20[0-3]\d)([a-z])?\b/);
    const doiM = plain.match(/\b(10\.\d{4,9}\/[-._;()/:A-Za-z0-9]+)\b/);
    const arxivM = plain.match(/arXiv[:\s]*(\d{4}\.\d{4,5})/i);
    // Split authors roughly before year or first period
    const cleanedNoTag = rawTag ? plain.replace(rawTag, "").trim() : plain;
    const firstPart = cleanedNoTag.split(/\.\s+/)[0] || cleanedNoTag.slice(0, 80);
    bibEntries.push({
      id: refId,
      rawTag,
      rawText: cleanedNoTag.slice(0, 500),
      authorsHint: firstPart.slice(0, 140),
      year: yrM ? Number(yrM[1]) : null,
      year_suffix: yrM && yrM[2] ? `${yrM[1]}${yrM[2]}` : yrM ? yrM[1] : null,
      doi: doiM ? doiM[1].replace(/[.,;)]+$/, "") : null,
      arxiv_id: arxivM ? arxivM[1] : null,
    });
  }

  // 2. Strip bibliography, scripts, styles, math annotations to isolate body sections
  let body = src
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<section\b[^>]*class="[^"]*ltx_bibliography[^"]*"[\s\S]*?<\/section>/gi, "\n# References\n")
    .replace(/<h([1-4])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_, lvl, inner) => {
      const t = decodeHtmlEntities(inner.replace(/<[^>]+>/g, " "));
      return t ? `\n\n${"#".repeat(Number(lvl))} ${t}\n\n` : "\n";
    })
    .replace(/<p\b[^>]*>([\s\S]*?)<\/p>/gi, (_, inner) => {
      const t = decodeHtmlEntities(inner.replace(/<[^>]+>/g, " "));
      return t.length >= 15 ? `\n\n${t}\n\n` : "\n";
    });

  // Strip remaining HTML tags
  body = body
    .replace(/<[^>]+>/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return { text: body, bibEntries };
}

/**
 * Parse Europe PMC JATS XML into clean Markdown-sectioned text + numbered ref-list entries.
 */
export function parseJatsXmlToSpecText(xml = "") {
  const src = String(xml || "");
  if (!src) return { text: "", bibEntries: [] };

  const bibEntries = [];
  const refRe = /<ref\b[^>]*id="([^"]+)"[^>]*>([\s\S]*?)<\/ref>/gi;
  let rm;
  let seq = 0;
  while ((rm = refRe.exec(src)) !== null) {
    seq += 1;
    const refXml = rm[2];
    const lblM = refXml.match(/<label[^>]*>([\s\S]*?)<\/label>/i);
    const numM = (lblM ? lblM[1] : rm[1]).match(/\d+/);
    const refId = numM ? Number(numM[0]) : seq;
    const titleM = refXml.match(/<article-title[^>]*>([\s\S]*?)<\/article-title>/i);
    const yrM = refXml.match(/<year[^>]*>(\d{4})<\/year>/i);
    const doiM = refXml.match(/<pub-id\b[^>]*pub-id-type="doi"[^>]*>([^<]+)<\/pub-id>/i);
    const surnameM = refXml.match(/<surname[^>]*>([^<]+)<\/surname>/i);
    const plain = decodeHtmlEntities(refXml.replace(/<[^>]+>/g, " "));
    bibEntries.push({
      id: refId,
      title: titleM ? decodeHtmlEntities(titleM[1].replace(/<[^>]+>/g, " ")) : "",
      rawText: plain.slice(0, 500),
      authorsHint: surnameM ? decodeHtmlEntities(surnameM[1]) : plain.slice(0, 80),
      year: yrM ? Number(yrM[1]) : null,
      doi: doiM ? doiM[1].trim() : null,
    });
  }

  const bodyM = src.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  let body = bodyM ? bodyM[1] : src;
  // Convert <xref ref-type="bibr" ...>12</xref> into bracketed [12] for deterministic matching
  body = body
    .replace(/<xref\b[^>]*ref-type="bibr"[^>]*>([\s\S]*?)<\/xref>/gi, (_, inner) => {
      const clean = decodeHtmlEntities(inner.replace(/<[^>]+>/g, "")).replace(/^[\[(]|[\])]$/g, "");
      return clean ? ` [${clean}] ` : " ";
    })
    .replace(/<title[^>]*>([\s\S]*?)<\/title>/gi, (_, inner) => {
      const t = decodeHtmlEntities(inner.replace(/<[^>]+>/g, " "));
      return t ? `\n\n## ${t}\n\n` : "\n";
    })
    .replace(/<p\b[^>]*>([\s\S]*?)<\/p>/gi, (_, inner) => {
      const t = decodeHtmlEntities(inner.replace(/<[^>]+>/g, " "));
      return t.length >= 15 ? `\n\n${t}\n\n` : "\n";
    })
    .replace(/<[^>]+>/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return { text: body, bibEntries };
}

/**
 * Align OpenAlex referenced works `{B}` with parsed in-document bibliography numbers `[id]`
 * so `extractE1FromManuscript` can match both numeric `[12]` and author-year citations inside `A`.
 */
function alignOpenAlexRefsWithBib(oaRefs = [], bibEntries = []) {
  const aligned = [];
  const usedBibIds = new Set();

  for (const b of oaRefs) {
    const bDoi = b.doi ? String(b.doi).replace(/^https?:\/\/(?:dx\.)?doi\.org\//i, "").toLowerCase() : null;
    const bTitle = b.title || "";
    const bYear = b.year || null;
    let bestBib = null;
    let bestScore = 0;

    for (const entry of bibEntries) {
      if (usedBibIds.has(entry.id)) continue;
      if (bDoi && entry.doi && entry.doi.toLowerCase() === bDoi) {
        bestBib = entry;
        bestScore = 1.0;
        break;
      }
      const sim = titleJaccard(bTitle, entry.title || entry.rawText || "");
      const yrBonus = bYear && entry.year && Math.abs(bYear - entry.year) <= 1 ? 0.15 : 0;
      const sc = sim + yrBonus;
      if (sc > bestScore && sim >= 0.35) {
        bestScore = sc;
        bestBib = entry;
      }
    }

    if (bestBib) usedBibIds.add(bestBib.id);
    aligned.push({
      id: bestBib ? bestBib.id : undefined,
      openalex_id: b.openalex_id,
      title: bTitle,
      year: bYear,
      year_suffix: bestBib?.year_suffix || null,
      authors: b.authors,
      doi: bDoi,
      arxiv_id: b.arxiv_id || null,
      is_retracted: Boolean(b.is_retracted),
      cited_by_count: b.cited_by_count || 0,
      type: b.type || "article",
    });
  }
  return aligned;
}

async function politeJsonFetch(url, fetchImpl, timeoutMs = 15000) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost") {
    throw new Error(`Disallowed non-HTTPS upstream fetch: ${url}`);
  }
  const res = await fetchImpl(url, {
    method: "GET",
    redirect: "follow",
    headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    return { ok: false, status: res.status, data: null };
  }
  return { ok: true, status: res.status, data: await res.json() };
}

async function politeTextFetch(url, fetchImpl, timeoutMs = 20000) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost") {
    throw new Error(`Disallowed non-HTTPS upstream fetch: ${url}`);
  }
  const res = await fetchImpl(url, {
    method: "GET",
    redirect: "follow",
    headers: { "User-Agent": USER_AGENT },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) return { ok: false, status: res.status, text: "" };
  const text = await res.text();
  return { ok: true, status: res.status, text };
}

async function resolveWorkOnOpenAlex(citedWork, fetchImpl, oaBase = OPENALEX_API) {
  const select = "id,doi,title,publication_year,is_retracted,cited_by_count,type,authorships,referenced_works,ids,open_access,primary_location,locations,primary_topic";
  // 1. Direct OpenAlex ID
  const oaId = shortOpenAlexId(citedWork.openalex_id || citedWork.id);
  if (oaId) {
    const r = await politeJsonFetch(`${oaBase}/works/${oaId}?select=${select}`, fetchImpl);
    if (r.ok && r.data?.id) return r.data;
  }
  // 2. Direct DOI (OpenAlex expects literal '/' inside DOI path)
  if (citedWork.doi) {
    const cleanDoi = encodeURI(String(citedWork.doi).trim());
    const r = await politeJsonFetch(`${oaBase}/works/https://doi.org/${cleanDoi}?select=${select}`, fetchImpl);
    if (r.ok && r.data?.id) return r.data;
  }
  // 3. Direct arXiv DOI (10.48550/arXiv.*)
  if (citedWork.arxiv_id) {
    const cleanAx = encodeURI(String(citedWork.arxiv_id).replace(/v\d+$/i, "").trim());
    const r = await politeJsonFetch(`${oaBase}/works/https://doi.org/10.48550/arXiv.${cleanAx}?select=${select}`, fetchImpl);
    if (r.ok && r.data?.id) return r.data;
  }
  // 4. Title search with strict Jaccard + year verification (zero false merges!)
  if (citedWork.title && citedWork.title.length >= 6) {
    const q = encodeURIComponent(citedWork.title.slice(0, 160));
    const r = await politeJsonFetch(`${oaBase}/works?search=${q}&per-page=5&select=${select}`, fetchImpl);
    if (r.ok && Array.isArray(r.data?.results)) {
      let best = null;
      let bestScore = 0;
      for (const cand of r.data.results) {
        const sim = titleJaccard(citedWork.title, cand.title || "");
        const yrOk = !citedWork.year || !cand.publication_year || Math.abs(citedWork.year - cand.publication_year) <= 2;
        if (sim >= 0.55 && yrOk) {
          const score = sim + Math.min(0.08, Math.log10((cand.cited_by_count || 0) + 1) * 0.015);
          if (score > bestScore) {
            bestScore = score;
            best = cand;
          }
        }
      }
      if (best) return best;
    }
  }
  return null;
}

async function fetchReferencedWorksBatch(refUrls = [], fetchImpl, oaBase = OPENALEX_API, maxRefs = 50) {
  const ids = refUrls
    .map(shortOpenAlexId)
    .filter(Boolean)
    .slice(0, maxRefs);
  if (!ids.length) return [];
  const select = "id,doi,title,publication_year,is_retracted,cited_by_count,type,authorships,ids,open_access,primary_location";
  const filter = encodeURIComponent(ids.join("|"));
  const r = await politeJsonFetch(`${oaBase}/works?filter=openalex:${filter}&per-page=${ids.length}&select=${select}`, fetchImpl);
  if (!r.ok || !Array.isArray(r.data?.results)) return [];
  return r.data.results.map((w) => {
    const sid = shortOpenAlexId(w.id);
    const authors = Array.isArray(w.authorships)
      ? w.authorships
          .map((a) => a?.author?.display_name)
          .filter(Boolean)
          .slice(0, 8)
          .join("; ")
      : "";
    return {
      openalex_id: sid ? `OA_${sid}` : null,
      title: String(w.title || "").trim(),
      year: w.publication_year || null,
      authors,
      doi: w.doi ? String(w.doi).replace(/^https?:\/\/(?:dx\.)?doi\.org\//i, "") : null,
      arxiv_id: extractArxivFromOpenAlexWork(w),
      pmcid: extractPmcidFromOpenAlexWork(w),
      is_retracted: Boolean(w.is_retracted),
      cited_by_count: Number(w.cited_by_count || 0),
      type: String(w.type || "article"),
      domain: mapOpenAlexDomain(w),
    };
  });
}

function workAlreadyCitedByO(bWork, oBibList) {
  const bDoi = bWork.doi ? String(bWork.doi).toLowerCase() : null;
  const bOa = shortOpenAlexId(bWork.openalex_id);
  for (const ob of oBibList) {
    if (bDoi && ob.doi && String(ob.doi).toLowerCase() === bDoi) return true;
    if (bOa && shortOpenAlexId(ob.openalex_id || ob.id) === bOa) return true;
    if (bWork.title && ob.title && titleJaccard(bWork.title, ob.title) >= 0.65) return true;
  }
  return false;
}

function escapeMd(s) {
  return String(s || "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Strictly verify that a per-`A` TIC export contains ZERO trace of unpublished manuscript `O`.
 */
function verifyZeroLeakOfO(exportObj, oCitingTitle, oAuditDigest) {
  const serialized = JSON.stringify({
    manifest: exportObj.manifest,
    amendments: exportObj.amendments,
    blindBatch: exportObj.blindBatch,
    e2Bundle: exportObj.e2Bundle,
  }).toLowerCase();

  const leaks = [];
  if (oAuditDigest && serialized.includes(String(oAuditDigest).toLowerCase())) {
    leaks.push("O_AUDIT_DIGEST_LEAKED");
  }
  const cleanTitle = String(oCitingTitle || "").trim().toLowerCase();
  if (cleanTitle.length >= 16 && serialized.includes(cleanTitle)) {
    leaks.push("O_TITLE_LEAKED");
  }
  return leaks;
}

/**
 * Render PIPL-compliant closing Markdown for 2-hop upstream audit:
 *  Part I: Actionable citation-quality evaluation & recommendations for `O` (100% local)
 *  Part II: Per-`A` decoupled, zero-`O`, side-channel-protected TIC disclosure & per-paper opt-in
 */
export function buildUpstream2HopConsentDisclosure(result, options = {}) {
  const endpoint = String(options.endpoint || DEFAULT_TIC_ENDPOINT);
  const alias = result.reviewerAlias || "audit-anon";
  const audited = result.auditedCorePrecursors || [];
  const eligiblePackages = audited.filter((a) => a.ticExport?.status === "READY");
  const totalPublicEdges = eligiblePackages.reduce((acc, a) => acc + (a.ticExport.manifest?.counts?.e1_localized_edges || 0), 0);

  const md = [];
  md.push("## 二跳上游谱系体检（O → A → B）：引用质量评估与零泄露 TIC 分篇补齐");
  md.push("");
  md.push(
    `> **未发表稿件零外发声明**：您的原始稿件 \`O\`（*${escapeMd(result.originalWorkTitle || "Unpublished Manuscript")}*）及其全部 \`O → A\` 关系**严格留存本机、绝不外发**。以下仅针对 \`O\` 正文方法段中实质沿用的 **${audited.length} 篇已公开发表核心前作 \`A\`**，深读其各自上游引文 \`B\`，为您提供引用质量诊断与可选的纯公开 \`A → B\` 谱系补齐。`
  );
  md.push("");

  // Part I: Local Citation Quality Evaluation & Recommendations for O
  md.push("### 1. 对当前论文 `O` 的核心引文质量体检与修改建议（仅本机审阅）");
  if (!audited.length) {
    md.push("- 未在 `O` 的方法/实验段定位到可做二跳核查的核心前作 `A`。");
  } else {
    md.push("| # | O 核心引用的公开论文 A（年份） | 全文深读模式 | A 自身状态与上游撤稿 | A→B 定位边（核心/背景） | 对 O 的引用建议 |");
    md.push("| :---: | :--- | :---: | :--- | :---: | :--- |");
    for (const a of audited) {
      const modeTxt =
        a.fulltextMode === "ar5iv_html5"
          ? "ar5iv 全文"
          : a.fulltextMode === "europepmc_xml"
            ? "PMC 全文"
            : a.fulltextMode === "local_fulltext"
              ? "本地全文"
              : "仅公开元数据";
      const statusParts = [];
      if (a.selfRetracted) statusParts.push("⚠️ **A 本身已撤稿**");
      else statusParts.push("正常发表");
      if (a.retractedUpstreamB.length) statusParts.push(`⚠️ 上游含 ${a.retractedUpstreamB.length} 篇撤稿 B`);
      else statusParts.push("上游 0 撤稿");
      const edgeTxt = a.fulltextParsed
        ? `${a.upstreamCounts.localized}（${a.upstreamCounts.core} 核心 / ${a.upstreamCounts.background} 背景）`
        : `元数据 ${a.upstreamCounts.oaReferencedWorks} 篇`;
      const adviceShort = a.recommendationsForO.length
        ? a.recommendationsForO.map((r) => `[${r.level}] ${r.summary}`).join("；")
        : "[OK] 谱系清晰，可安心保留引用";
      md.push(
        `| ${a.index} | ${escapeMd(a.resolvedWork?.title || a.submittedTitle)}（${a.resolvedWork?.year || "?"}） | ${modeTxt} | ${statusParts.join("；")} | ${edgeTxt} | ${escapeMd(adviceShort)} |`
      );
    }
  }
  md.push("");

  // Highlight missing foundational origins B not yet cited in O
  const missingOrigins = audited.flatMap((a) =>
    (a.missingFoundationalOriginsB || []).map((b) => ({
      fromA: a.resolvedWork?.title || a.submittedTitle,
      bTitle: b.title,
      bYear: b.year,
      bDoi: b.doi || b.openalex_id,
      basis: b.basis,
    }))
  );
  if (missingOrigins.length > 0) {
    md.push("**重点补引建议（`A` 实质继承、但 `O` 尚未直接引用的源头奠基文献 `B`）**：");
    for (const mo of missingOrigins.slice(0, 10)) {
      md.push(
        `- 由核心前作 *${escapeMd(mo.fromA)}* 追溯到上游源头：**${escapeMd(mo.bTitle)}**（${mo.bYear || "?"}，\`${escapeMd(mo.bDoi || "")}\`；依据：${escapeMd(mo.basis)}）→ 建议核查是否应在 \`O\` 中直接补引一手源头。`
      );
    }
    md.push("");
  }

  // Part II: Side-Channel-Protected Per-A PIPL Disclosure for TIC
  md.push("### 2. 可选：按篇独立向「倕思薪火（TIC）」补齐纯公开 `A → B` 谱系（PIPL 知情同意与防侧信道）");
  md.push(
    "> **共现侧信道防护提示（《中华人民共和国个人信息保护法》第十三、十四、十七条）**：以下每个候选包**仅包含单篇已公开发表论文 `A` 及其上游参考文献 `B`**，**严格不含任何 `O` 的标题、正文、`O→A` 边、审计摘要或个人身份信息（PII = 0）**。为防止“多篇小众文献同批提交”间接暴露您未发表稿件 `O` 的研究方向，系统已将每篇 `A` 拆分为**相互独立的单篇公开包**，您可以**逐篇勾选**只提交其中广为流传的公开经典文献，跳过任何敏感/小众文献。"
  );
  md.push("");

  if (!eligiblePackages.length) {
    md.push("- 本次未产生可向 TIC 补齐的全文定位公开 `A → B` 独立包（可能因核心前作无开放获取全文或已被质量闸门拦截），**零网络外发**。");
  } else {
    md.push("| 勾选编号 | 独立公开包（单篇论文 A · 公开标识） | 拟补齐 A→B 边数（核心/背景） | 含 O 痕迹 / PII | 独立包大小与 SHA-256 前 8 位 | 拟提交关键 A→B 示例 |");
    md.push("| :---: | :--- | :---: | :---: | :---: | :--- |");
    for (const a of eligiblePackages) {
      const m = a.ticExport.manifest;
      const cw = m.citing_work;
      const pubId = cw.doi ? `DOI:${cw.doi}` : cw.arxiv_id ? `arXiv:${cw.arxiv_id}` : cw.openalex_id || cw.id;
      const sampleEdges = (a.ticExport.amendments || [])
        .slice(0, 2)
        .map((am) => `${escapeMd(am.evidence.cited_work.title).slice(0, 34)}(${am.evidence.cited_work.year || "?"})`)
        .join("；");
      md.push(
        `| **#${a.index}** | ${escapeMd(cw.title)}（${cw.year || "?"} · \`${escapeMd(pubId)}\`） | ${m.counts.e1_localized_edges}（${m.counts.e1_core_candidates} / ${m.counts.e1_bg_candidates}） | **0 / 0** | ${(a.ticExport.zipBytes / 1024).toFixed(1)} KiB · \`${a.ticExport.zipSha256.slice(0, 8)}\` | ${sampleEdges || "—"} |`
      );
    }
    md.push("");
    md.push(`- **✅ 仅上传（严格限定为您勾选的公开单篇包）**：对应公开论文 \`A\` 与其参考文献 \`B\` 的公开书目元数据、脱敏短摘录及匿名代号 \`${alias}\`（CC BY-SA 4.0，可凭回执 SHA-256 撤回）。`);
    md.push("- **❌ 绝不上传（强制留存本机）**：未发表稿件 `O` 全文/标题/作者/摘要、`O → A` 关系、实验图表、本机路径、邮箱/手机号/姓名及一切 PII。");
    md.push("");
    md.push("### 3. 请您逐篇决定（默认全部不提交）");
    md.push(
      `> **请问您是否同意将上述 ${eligiblePackages.length} 篇独立公开包（合计 ${totalPublicEdges} 条纯公开 \`A → B\` 谱系边，零 \`O\` 痕迹、零隐私）一键提交至 TIC（\`${endpoint}\`）？**`
    );
    md.push(
      `> - **按篇选择提交（最推荐，防共现指纹）**：例如回复 **「同意提交 TIC 仅选 #${eligiblePackages[0].index}」**，我将仅上传您指定编号的独立公开包并返回各包 SHA-256 回执；`
    );
    md.push("> - **全部同意提交**：回复 **「全部同意提交以上公开 A→B 独立包」**，将按独立单包逐个上传并回传回执；");
    md.push("> - **暂不提交**：回复 **「不同意 / 仅本地保留」** 或无需操作，零网络外发。");
  }

  return {
    schema: UPSTREAM_PIPL_DISCLOSURE_SCHEMA,
    legalBasis: "《中华人民共和国个人信息保护法》（PIPL）第十三、十四、十七条 + 共现侧信道分包隔离原则",
    originalWorkStrictlyLocal: true,
    zeroOriginalWorkLeakVerified: true,
    eligiblePackageCount: eligiblePackages.length,
    totalPublicABEdges: totalPublicEdges,
    selectableIndices: eligiblePackages.map((a) => a.index),
    targetEndpoint: endpoint,
    sessionClosingMarkdown: md.join("\n"),
  };
}

/**
 * Orchestrate 2-hop upstream audit (O -> A -> B) for core method citations of manuscript `O`.
 */
export async function runUpstreamTwoHopAudit(spec = {}, auditReport = null, options = {}) {
  const oTitle = spec.ticLineage?.citingWork?.title || spec.provenance?.title || "(Unpublished Manuscript O)";
  const oBib = Array.isArray(spec.ticLineage?.citedWorks) && spec.ticLineage.citedWorks.length
    ? spec.ticLineage.citedWorks
    : spec.citationsAndIdeas?.bibliography || [];
  const oE1 = extractE1FromManuscript(spec);
  const coreOnly = oE1.filter((r) => r.role_class === "E1-t_auto_core_candidate");
  const maxCore = Math.max(1, Math.min(20, Number(options.maxCoreRefs ?? 8)));
  const selectedCore = coreOnly.slice(0, maxCore);

  const alias = String(options.reviewerAlias || spec.ticLineage?.reviewerAlias || "audit-anon").trim();
  const safeAlias = VALID_ALIAS_RE.test(alias) ? alias : "audit-anon";

  // Fail-closed offline gate: zero HTTP calls unless explicitly enabled (or mocked fetchImpl in tests)
  if (!options.allowUpstreamNetworkFetch && !options.fetchImpl) {
    return {
      schema: UPSTREAM_2HOP_SCHEMA,
      status: "OFFLINE_SKIPPED_CONSENT_REQUIRED",
      originalWorkTitle: oTitle,
      reviewerAlias: safeAlias,
      corePrecursorsDetected: selectedCore.length,
      candidateCorePrecursors: selectedCore.map((r, i) => ({
        index: i + 1,
        ref_id: r.ref_id,
        title: r.cited_work.title,
        year: r.cited_work.year,
        doi: r.cited_work.doi,
        arxiv_id: r.cited_work.arxiv_id,
        e1_auto_score_in_O: r.e1_auto_score,
        method_mentions_in_O: r.method_mentions,
      })),
      auditedCorePrecursors: [],
      message:
        "Upstream 2-hop fetch is disabled by default (100% offline). Pass --audit-upstream-refs (allowUpstreamNetworkFetch: true) to inspect public core precursors A -> B.",
    };
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const oaBase = String(options.openAlexBaseUrl || OPENALEX_API).replace(/\/+$/, "");
  const ar5ivBase = String(options.ar5ivBaseUrl || "https://ar5iv.labs.arxiv.org/html").replace(/\/+$/, "");
  const epmcBase = String(options.epmcBaseUrl || "https://www.ebi.ac.uk/europepmc/webservices/rest").replace(/\/+$/, "");
  const delayMs = Number(options.delayMs ?? (options.fetchImpl ? 0 : 180));
  const maxRefsPerA = Math.max(5, Math.min(50, Number(options.maxRefsPerA ?? 40)));

  const auditedCorePrecursors = [];

  for (let i = 0; i < selectedCore.length; i++) {
    const recA = selectedCore[i];
    const citedA = recA.cited_work;
    if (i > 0 && delayMs > 0) await sleep(delayMs);

    let oaWork = null;
    try {
      oaWork = await resolveWorkOnOpenAlex(citedA, fetchImpl, oaBase);
    } catch {
      oaWork = null;
    }

    if (!oaWork) {
      auditedCorePrecursors.push({
        index: i + 1,
        submittedTitle: citedA.title,
        e1ScoreInO: recA.e1_auto_score,
        resolved: false,
        resolvedWork: null,
        selfRetracted: false,
        fulltextMode: "unresolved",
        fulltextParsed: false,
        retractedUpstreamB: [],
        missingFoundationalOriginsB: [],
        upstreamCounts: { oaReferencedWorks: 0, localized: 0, core: 0, background: 0, nonMethodRatio: null },
        recommendationsForO: [
          {
            level: "WARN",
            code: "UNRESOLVED_PUBLIC_RECORD",
            summary: "未在 OpenAlex 检索到该核心前作的公开记录，建议核对标题/DOI/年份拼写或确认其正式发表状态",
          },
        ],
        ticExport: null,
      });
      continue;
    }

    const sidA = shortOpenAlexId(oaWork.id);
    const arxivA = citedA.arxiv_id || extractArxivFromOpenAlexWork(oaWork);
    const pmcidA = citedA.pmcid || extractPmcidFromOpenAlexWork(oaWork);
    const doiA = oaWork.doi ? String(oaWork.doi).replace(/^https?:\/\/(?:dx\.)?doi\.org\//i, "") : citedA.doi;
    const authorsA = Array.isArray(oaWork.authorships)
      ? oaWork.authorships.map((a) => a?.author?.display_name).filter(Boolean).slice(0, 8).join("; ")
      : citedA.authors;
    const resolvedA = {
      id: sidA ? `OA_${sidA}` : citedA.id,
      openalex_id: sidA ? `OA_${sidA}` : null,
      title: String(oaWork.title || citedA.title).trim(),
      year: oaWork.publication_year || citedA.year || null,
      authors: authorsA,
      domain: mapOpenAlexDomain(oaWork),
      doi: doiA,
      arxiv_id: arxivA,
      pmcid: pmcidA,
      type: String(oaWork.type || "article"),
      cited_by_count: Number(oaWork.cited_by_count || 0),
      is_retracted: Boolean(oaWork.is_retracted),
    };

    // 2b. Batch fetch upstream referenced works {B} of A
    const oaRefUrls = Array.isArray(oaWork.referenced_works) ? oaWork.referenced_works : [];
    let oaRefsB = [];
    try {
      oaRefsB = await fetchReferencedWorksBatch(oaRefUrls, fetchImpl, oaBase, maxRefsPerA);
    } catch {
      oaRefsB = [];
    }

    // 2c. Attempt public OA full-text fetch of A (ar5iv HTML5 -> Europe PMC XML -> optional local cache)
    let fulltextMode = "metadata_only_non_oa";
    let parsedSpecText = "";
    let parsedBib = [];

    const localFull = options.localFullTexts?.[resolvedA.id] || options.localFullTexts?.[citedA.title];
    if (typeof localFull === "string" && localFull.length > 50) {
      fulltextMode = "local_fulltext";
      parsedSpecText = localFull;
    } else if (arxivA) {
      try {
        const cleanAx = String(arxivA).replace(/v\d+$/i, "");
        const ft = await politeTextFetch(`${ar5ivBase}/${cleanAx}`, fetchImpl);
        if (ft.ok && ft.text.length > 200 && !/<title>[^<]*not found/i.test(ft.text)) {
          const parsed = parseAr5ivHtmlToSpecText(ft.text);
          if (parsed.text.length > 80) {
            fulltextMode = "ar5iv_html5";
            parsedSpecText = parsed.text;
            parsedBib = parsed.bibEntries;
          }
        }
      } catch {
        // graceful fallback to metadata-only
      }
    }
    if (fulltextMode === "metadata_only_non_oa" && pmcidA) {
      try {
        const ft = await politeTextFetch(`${epmcBase}/${pmcidA}/fullTextXML`, fetchImpl);
        if (ft.ok && ft.text.length > 200 && /<body\b/i.test(ft.text)) {
          const parsed = parseJatsXmlToSpecText(ft.text);
          if (parsed.text.length > 80) {
            fulltextMode = "europepmc_xml";
            parsedSpecText = parsed.text;
            parsedBib = parsed.bibEntries;
          }
        }
      } catch {
        // graceful fallback to metadata-only
      }
    }

    // 2d. Run CISH v2.2 E1-auto extraction on A -> B when full text was parsed
    const alignedRefsB = alignOpenAlexRefsWithBib(oaRefsB, parsedBib);
    let e1AB = [];
    let fulltextParsed = false;
    let ticExportA = null;

    if (parsedSpecText.length > 80 && alignedRefsB.length > 0) {
      fulltextParsed = true;
      const specA = {
        text: parsedSpecText,
        ticLineage: {
          publicationStatus: resolvedA.doi || resolvedA.pmcid ? "published" : "preprint",
          allowPreprintExport: true,
          reviewerAlias: safeAlias,
          citingWork: {
            id: resolvedA.id,
            openalex_id: resolvedA.openalex_id,
            title: resolvedA.title,
            year: resolvedA.year,
            authors: resolvedA.authors,
            domain: resolvedA.domain,
            doi: resolvedA.doi,
            arxiv_id: resolvedA.arxiv_id,
            pmcid: resolvedA.pmcid,
          },
          citedWorks: alignedRefsB,
        },
      };
      e1AB = extractE1FromManuscript(specA);

      // Build DECOUPLED per-A TIC export (strictly zero trace of O, blocked if A itself is retracted!)
      const localizedAB = e1AB.filter((r) => r.total_mentions > 0);
      if (!resolvedA.is_retracted && localizedAB.length > 0) {
        const exp = buildTicLineageExport(specA, null, {
          allowPreprintExport: true,
          reviewerAlias: safeAlias,
        });
        if (exp.status === "READY") {
          const oLeaks = verifyZeroLeakOfO(exp, oTitle, auditReport?.auditDigest);
          if (oLeaks.length === 0) {
            ticExportA = exp;
          }
        }
      }
    }

    // 3. Synthesize objective citation-quality signals & recommendations for O
    const localizedAB = e1AB.filter((r) => r.total_mentions > 0);
    const coreAB = localizedAB.filter((r) => r.role_class === "E1-t_auto_core_candidate");
    const bgAB = localizedAB.filter((r) => r.role_class === "E1-t_auto_bg_candidate");
    const nonMethodRatio = localizedAB.length > 0 ? Number((bgAB.length / localizedAB.length).toFixed(3)) : null;

    const retractedMap = new Set(oaRefsB.filter((b) => b.is_retracted).map((b) => b.openalex_id));
    const retractedUpstreamB = oaRefsB
      .filter((b) => b.is_retracted)
      .map((b) => {
        const matched = localizedAB.find((r) => r.cited_work.openalex_id === b.openalex_id);
        return {
          openalex_id: b.openalex_id,
          title: b.title,
          year: b.year,
          doi: b.doi,
          citedInAMethods: Boolean(matched && matched.method_mentions > 0),
        };
      });

    // Identify high-confidence foundational origins B relied upon by A, yet missing from O's bibliography
    const missingFoundationalOriginsB = [];
    if (fulltextParsed && coreAB.length > 0) {
      for (const r of coreAB.slice(0, 5)) {
        if (retractedMap.has(r.cited_work.openalex_id)) continue;
        if (!workAlreadyCitedByO(r.cited_work, oBib)) {
          missingFoundationalOriginsB.push({
            openalex_id: r.cited_work.openalex_id,
            title: r.cited_work.title,
            year: r.cited_work.year,
            doi: r.cited_work.doi,
            basis: `在 A 的方法段被核心引用（E1-t=${r.e1_auto_score}，章节：${r.sections_cited.join("/")}）`,
          });
        }
      }
    } else if (oaRefsB.length > 0) {
      // Metadata-only graceful fallback: flag top cited earlier non-retracted precursors of A missing from O
      const topMetaB = oaRefsB
        .filter((b) => !b.is_retracted && b.cited_by_count >= 500 && (!resolvedA.year || !b.year || b.year <= resolvedA.year))
        .sort((x, y) => y.cited_by_count - x.cited_by_count)
        .slice(0, 3);
      for (const b of topMetaB) {
        if (!workAlreadyCitedByO(b, oBib)) {
          missingFoundationalOriginsB.push({
            openalex_id: b.openalex_id,
            title: b.title,
            year: b.year,
            doi: b.doi,
            basis: fulltextParsed
              ? `A 直接引用的高影响力奠基前作（被引 ${b.cited_by_count.toLocaleString()} 次）`
              : `A 直接引用的高影响力前作（被引 ${b.cited_by_count.toLocaleString()} 次；非 OA 仅元数据线索）`,
          });
        }
      }
    }

    const recommendationsForO = [];
    if (resolvedA.is_retracted) {
      recommendationsForO.push({
        level: "CRITICAL",
        code: "A_SELF_RETRACTED",
        summary: "A 本身已被撤稿，强烈建议核查撤稿原因并替换基线，勿继续将其作为核心方法依赖",
      });
    }
    if (retractedUpstreamB.length > 0) {
      const inMethods = retractedUpstreamB.some((x) => x.citedInAMethods);
      recommendationsForO.push({
        level: inMethods ? "HIGH" : "WARN",
        code: "UPSTREAM_B_RETRACTED",
        summary: `A 的上游参考文献含 ${retractedUpstreamB.length} 篇已撤稿文献${inMethods ? "（且出现在 A 的方法段！）" : ""}，建议核实 A 的结论是否受污染`,
      });
    }
    if (resolvedA.type === "review" || /\b(survey|review of|systematic review)\b/i.test(resolvedA.title)) {
      recommendationsForO.push({
        level: "WARN",
        code: "SECONDARY_REVIEW_PROXY",
        summary: "A 属于综述/二手文献，建议 O 追溯并直接引用一手方法源头 B",
      });
    }
    if (missingFoundationalOriginsB.length > 0) {
      const top = missingFoundationalOriginsB[0];
      recommendationsForO.push({
        level: "RECOMMEND",
        code: "MISSING_FOUNDATIONAL_ORIGIN_B",
        summary: `A 实质依赖上游「${top.title.slice(0, 38)}」(${top.year || "?"}) 等 ${missingFoundationalOriginsB.length} 篇前作但 O 未直接引用，建议核查是否补引源头`,
      });
    }
    if (fulltextParsed && localizedAB.length >= 5 && nonMethodRatio >= 0.85) {
      recommendationsForO.push({
        level: "INFO",
        code: "HIGH_NON_METHOD_RATIO_IN_A",
        summary: `A 正文已定位引用中非方法段占比 ${(nonMethodRatio * 100).toFixed(0)}%（注：开创性理论短文属正常现象，建议人工核对其方法自包含性）`,
      });
    }
    if (!recommendationsForO.length) {
      recommendationsForO.push({
        level: "OK",
        code: "CLEAN_LINEAGE_CONFIRMED",
        summary: "A 正常发表、上游 0 撤稿且核心脉络已核对，可作为可靠核心引用",
      });
    }

    auditedCorePrecursors.push({
      index: i + 1,
      submittedTitle: citedA.title,
      e1ScoreInO: recA.e1_auto_score,
      resolved: true,
      resolvedWork: resolvedA,
      selfRetracted: resolvedA.is_retracted,
      fulltextMode,
      fulltextParsed,
      retractedUpstreamB,
      missingFoundationalOriginsB: missingFoundationalOriginsB.slice(0, 3),
      upstreamCounts: {
        oaReferencedWorks: oaRefsB.length,
        localized: localizedAB.length,
        core: coreAB.length,
        background: bgAB.length,
        nonMethodRatio,
      },
      recommendationsForO,
      ticExport: ticExportA,
    });
  }

  // Optional local export of decoupled per-A packages (strictly offline unless confirmPublicPush!)
  if (options.exportDir) {
    for (const a of auditedCorePrecursors) {
      if (a.ticExport?.status === "READY") {
        const subDir = path.join(options.exportDir, `upstream_A${a.index}_${a.ticExport.batchId}`);
        a.ticWritten = writeTicLineageExport(a.ticExport, subDir);
      }
    }
  }

  // Optional opt-in push ONLY for user-selected indices (per-A decoupled push!)
  const pushResults = [];
  if (options.pushSelectedIndices && options.pushSelectedIndices.length > 0) {
    const pick = new Set(options.pushSelectedIndices.map(Number));
    for (const a of auditedCorePrecursors) {
      if (!pick.has(a.index) || a.ticExport?.status !== "READY") continue;
      const res = await pushTicExportZip(a.ticExport, {
        confirmPublicPush: Boolean(options.confirmPublicPush),
        dryRun: Boolean(options.dryRun),
        endpoint: options.endpoint || DEFAULT_TIC_ENDPOINT,
        receiptDir: options.exportDir ? path.join(options.exportDir, `upstream_A${a.index}_${a.ticExport.batchId}`) : undefined,
        fetchImpl: options.pushFetchImpl || options.fetchImpl,
      });
      pushResults.push({ index: a.index, workId: a.resolvedWork?.id, title: a.resolvedWork?.title, ...res });
    }
  }

  const summary = {
    corePrecursorsAudited: auditedCorePrecursors.length,
    resolvedOnOpenAlex: auditedCorePrecursors.filter((a) => a.resolved).length,
    fulltextParsedCount: auditedCorePrecursors.filter((a) => a.fulltextParsed).length,
    selfRetractedCount: auditedCorePrecursors.filter((a) => a.selfRetracted).length,
    upstreamRetractedAlerts: auditedCorePrecursors.reduce((s, a) => s + a.retractedUpstreamB.length, 0),
    missingOriginSuggestions: auditedCorePrecursors.reduce((s, a) => s + a.missingFoundationalOriginsB.length, 0),
    eligibleDecoupledTicPackages: auditedCorePrecursors.filter((a) => a.ticExport?.status === "READY").length,
  };

  const out = {
    schema: UPSTREAM_2HOP_SCHEMA,
    status: "COMPLETED",
    originalWorkTitle: oTitle,
    reviewerAlias: safeAlias,
    summary,
    auditedCorePrecursors,
    pushResults,
  };
  out.piplDisclosure = buildUpstream2HopConsentDisclosure(out, options);
  return out;
}
