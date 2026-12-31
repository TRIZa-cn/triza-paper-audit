#!/usr/bin/env node
/**
 * lib/citation-copy-forensics.mjs — v1.3.0 Citation Error-Propagation, Text-Copy,
 * Reference-Block Clone, AI Hallucinated Reference & Bibliography Auto-Fix Auditor
 *
 * 100% local-first, zero-dependency, pure Node.js >=20 standard library.
 * Unpublished manuscript `O` NEVER leaves the local machine; all comparisons against
 * intermediate papers `A` and canonical ground-truth records `B*` run purely in memory.
 *
 * Five deterministic byproduct detectors:
 *   1. Error-Propagating Reference Copy (Simkin-Roychowdhury fingerprint):
 *      Detects when `O` and an intermediate paper `A` share the EXACT SAME bibliographic
 *      error (wrong page range, year, volume, author spelling, or title typo) relative to
 *      canonical ground truth `B*` — strong evidence of unread reference-list copying.
 *   2. Verbatim Citing-Text & Method-Snippet Copy:
 *      Detects consecutive word-run reuse (>=8 content words) or high 5-gram Jaccard overlap
 *      between `O`'s citing/method description of `B` and `A`'s citing description of `B`.
 *   3. Reference-Block Co-Ordering Clone:
 *      Detects when `O`'s non-method Related Work cites >=4 identical older works in nearly
 *      the exact same order as an intermediate paper `A` (LCS ratio >= 0.75) without using
 *      any of them in `O`'s Methods/Experiments section.
 *   4. AI Hallucinated / Ghost Reference Detection:
 *      Catches non-existent DOIs, Frankenstein DOIs (real DOI attached to wrong title),
 *      ghost mainstream-venue citations unresolved in canonical catalogs, and severe
 *      author/year fabrications on real titles.
 *   5. Bibliography Auto-Fix Patch Table:
 *      Emits structured, verifiable correction patches (missing DOI, wrong pages/year/
 *      volume/author spelling) for every detected discrepancy vs canonical ground truth.
 */

export const CITATION_COPY_SCHEMA = "triza.paper_audit.citation_copy_forensics.v1.3.0";

const BOILERPLATE_PHRASES = [
  "in this paper we propose a novel method for",
  "in recent years deep learning has achieved great success",
  "experimental results show that our proposed method outperforms",
  "has been widely used in many applications such as",
  "to the best of our knowledge this is the first",
  "the rest of this paper is organized as follows",
];

function isBoilerplatePhrase(phrase) {
  const p = String(phrase || "").trim();
  if (!p) return true;
  return BOILERPLATE_PHRASES.some((bp) => bp.includes(p) || p.includes(bp));
}

const STOPWORDS = new Set([
  "the", "and", "for", "with", "from", "that", "this", "into", "over", "onto",
  "upon", "were", "have", "been", "their", "which", "these", "those", "such",
  "than", "then", "also", "more", "most", "some", "many", "both", "each",
  "other", "used", "using", "based", "paper", "study", "work", "method",
  "methods", "approach", "results", "show", "shown", "shows", "propose", "proposed",
]);

const MAINSTREAM_VENUE_PAT =
  /\b(nature|science|cell|lancet|nejm|jama|pnas|neurips|nips|icml|iclr|cvpr|iccv|eccv|acl|emnlp|aaai|ijcai|kdd|sigir|sigmod|vldb|osdi|sosp|usenix|ccs|ndss|oakland|ieee\s+trans|acm\s+trans|jmlr|tpami)\b/i;

export function normalizeDoi(raw) {
  if (!raw) return "";
  return String(raw)
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\/(dx\.)?doi\.org\//i, "")
    .replace(/^doi:\s*/i, "")
    .replace(/[.,;\]]+$/, "");
}

export function normalizeTitle(raw) {
  return String(raw || "")
    .toLowerCase()
    .replace(/[^a-z0-9\u4e00-\u9fff]+/g, " ")
    .trim();
}

export function normalizePages(raw) {
  if (!raw) return "";
  const s = String(raw)
    .replace(/^(pp?\.?|pages?)\s*/i, "")
    .replace(/[–—−]/g, "-")
    .replace(/\s+/g, "")
    .trim();
  const m = s.match(/^([a-z]?\d+)(?:-([a-z]?\d+))?$/i);
  if (!m) return s.toLowerCase();
  return m[2] ? `${m[1].toLowerCase()}-${m[2].toLowerCase()}` : m[1].toLowerCase();
}

export function extractFirstAuthorSurname(raw) {
  if (!raw) return "";
  let s = Array.isArray(raw) ? String(raw[0] || "") : String(raw);
  s = s.split(/;| and | & /i)[0].trim();
  if (!s) return "";
  // Normalize Unicode diacritics (e.g., Schrörs -> schrors, Jínek -> jinek) and hyphens (Sohl-Dickstein -> sohldickstein)
  const cleanSurname = (str) =>
    String(str || "")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .toLowerCase()
      .replace(/[^a-z\u4e00-\u9fff]/g, "");
  // Handle "Surname, Initials" vs "First Last"
  if (s.includes(",")) {
    return cleanSurname(s.split(",")[0].trim());
  }
  const parts = s.replace(/\bet\s+al\.?/i, "").trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "";
  return cleanSurname(parts[parts.length - 1]);
}

export function levenshtein(a, b) {
  const s = String(a || "");
  const t = String(b || "");
  if (s === t) return 0;
  if (!s.length) return t.length;
  if (!t.length) return s.length;
  const prev = new Array(t.length + 1);
  const curr = new Array(t.length + 1);
  for (let j = 0; j <= t.length; j++) prev[j] = j;
  for (let i = 1; i <= s.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= t.length; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= t.length; j++) prev[j] = curr[j];
  }
  return prev[t.length];
}

export function tokenizeWords(text) {
  return (String(text || "").toLowerCase().match(/[a-z0-9]+(?:'[a-z]+)?|[\u4e00-\u9fff]/g) || []);
}

export function titleTokenJaccard(a, b) {
  const sa = new Set(tokenizeWords(normalizeTitle(a)).filter((w) => w.length >= 2 && !STOPWORDS.has(w)));
  const sb = new Set(tokenizeWords(normalizeTitle(b)).filter((w) => w.length >= 2 && !STOPWORDS.has(w)));
  if (!sa.size || !sb.size) return 0;
  let inter = 0;
  for (const x of sa) if (sb.has(x)) inter += 1;
  return inter / (sa.size + sb.size - inter);
}

function parseStrictYear(val) {
  if (val === null || val === undefined || String(val).trim() === "") return null;
  const n = Number(val);
  return Number.isInteger(n) && n >= 1600 && n <= 2100 ? n : null;
}

function buildCanonicalIndex(canonicalCatalog) {
  const byId = new Map();
  const byDoi = new Map();
  const list = [];
  for (const raw of canonicalCatalog || []) {
    if (!raw || typeof raw !== "object") continue;
    const rec = {
      id: raw.id || raw.openalexId || raw.refId || null,
      doi: normalizeDoi(raw.doi),
      title: String(raw.title || "").trim(),
      normTitle: normalizeTitle(raw.title),
      year: parseStrictYear(raw.year),
      pages: normalizePages(raw.pages),
      volume: raw.volume != null && String(raw.volume).trim() !== "" ? String(raw.volume).trim().toLowerCase() : "",
      firstAuthor: extractFirstAuthorSurname(raw.firstAuthor || raw.authors),
      authors: raw.authors || raw.firstAuthor || "",
      venue: String(raw.venue || "").trim(),
      status: raw.status || "verified",
    };
    list.push(rec);
    if (rec.id) byId.set(String(rec.id), rec);
    if (rec.doi) byDoi.set(rec.doi, rec);
  }
  return { byId, byDoi, list };
}

function matchCanonical(ref, canonIdx) {
  if (!ref) return { match: null, matchedBy: null, doiMismatchTarget: null };
  const refDoi = normalizeDoi(ref.doi);
  if (refDoi && canonIdx.byDoi.has(refDoi)) {
    const target = canonIdx.byDoi.get(refDoi);
    if (target.status === "not_found") {
      return { match: null, matchedBy: "doi_not_found", doiMismatchTarget: target };
    }
    const sim = ref.title && target.title ? titleTokenJaccard(ref.title, target.title) : 1;
    if (ref.title && target.title && sim < 0.2) {
      return { match: null, matchedBy: "doi_title_mismatch", doiMismatchTarget: target, titleSimilarity: sim };
    }
    return { match: target, matchedBy: "doi", doiMismatchTarget: null, titleSimilarity: sim };
  }
  const refId = ref.canonicalId || ref.openalexId;
  if (refId && canonIdx.byId.has(String(refId))) {
    return { match: canonIdx.byId.get(String(refId)), matchedBy: "id", doiMismatchTarget: null, titleSimilarity: 1 };
  }
  // Best fuzzy title match
  let best = null;
  let bestSim = 0;
  for (const c of canonIdx.list) {
    if (c.status === "not_found" || !c.title || !ref.title) continue;
    const sim = titleTokenJaccard(ref.title, c.title);
    if (sim > bestSim) {
      bestSim = sim;
      best = c;
    }
  }
  if (best && bestSim >= 0.65) {
    return { match: best, matchedBy: "title", doiMismatchTarget: null, titleSimilarity: bestSim };
  }
  return { match: null, matchedBy: null, doiMismatchTarget: null, titleSimilarity: bestSim };
}

/**
 * Compute concrete field-level bibliographic discrepancies between a raw reference entry
 * and its canonical ground-truth record B*.
 */
export function computeBibDiscrepancies(ref, canon) {
  const diffs = [];
  if (!ref || !canon) return diffs;

  // 1. Page range error
  const rPages = normalizePages(ref.pages);
  const cPages = normalizePages(canon.pages);
  if (rPages && cPages && rPages !== cPages) {
    diffs.push({
      field: "pages",
      observed: rPages,
      canonical: cPages,
      errorKey: `pages:${rPages}!=${cPages}`,
      severity: "HIGH_FINGERPRINT",
    });
  }

  // 2. Year error
  const rYear = parseStrictYear(ref.year);
  const cYear = parseStrictYear(canon.year);
  if (rYear !== null && cYear !== null && rYear !== cYear) {
    diffs.push({
      field: "year",
      observed: String(rYear),
      canonical: String(cYear),
      errorKey: `year:${rYear}!=${cYear}`,
      severity: Math.abs(rYear - cYear) >= 3 ? "SEVERE" : "MEDIUM_FINGERPRINT",
    });
  }

  // 3. Volume error
  const rVol = ref.volume != null ? String(ref.volume).trim().toLowerCase() : "";
  const cVol = canon.volume != null ? String(canon.volume).trim().toLowerCase() : "";
  if (rVol && cVol && rVol !== cVol) {
    diffs.push({
      field: "volume",
      observed: rVol,
      canonical: cVol,
      errorKey: `volume:${rVol}!=${cVol}`,
      severity: "MEDIUM_FINGERPRINT",
    });
  }

  // 4. First-author surname misspelling (edit distance 1..2 -> typo; >2 -> wrong author)
  const rAuth = extractFirstAuthorSurname(ref.firstAuthor || ref.authors);
  const cAuth = extractFirstAuthorSurname(canon.firstAuthor || canon.authors);
  if (rAuth && cAuth && rAuth !== cAuth) {
    const dist = levenshtein(rAuth, cAuth);
    if (dist <= 2 && Math.max(rAuth.length, cAuth.length) >= 4) {
      diffs.push({
        field: "firstAuthor_typo",
        observed: rAuth,
        canonical: cAuth,
        errorKey: `author_typo:${rAuth}!=${cAuth}`,
        severity: "HIGH_FINGERPRINT",
      });
    } else if (dist > 2) {
      diffs.push({
        field: "firstAuthor_mismatch",
        observed: rAuth,
        canonical: cAuth,
        errorKey: `author_mismatch:${rAuth}!=${cAuth}`,
        severity: "SEVERE",
      });
    }
  }

  // 5. Distinctive title typo (very high similarity 0.72..0.99 but distinct misspelling token)
  const rNt = normalizeTitle(ref.title);
  const cNt = normalizeTitle(canon.title);
  if (rNt && cNt && rNt !== cNt) {
    const rToks = new Set(tokenizeWords(rNt));
    const cToks = new Set(tokenizeWords(cNt));
    const extraTypos = [];
    for (const rt of rToks) {
      if (rt.length < 4 || cToks.has(rt)) continue;
      for (const ct of cToks) {
        if (ct.length >= 4 && levenshtein(rt, ct) === 1) {
          extraTypos.push(`${rt}->${ct}`);
          break;
        }
      }
    }
    if (extraTypos.length > 0) {
      const sig = extraTypos.sort().join(",");
      diffs.push({
        field: "title_typo",
        observed: sig,
        canonical: canon.title,
        errorKey: `title_typo:${sig}`,
        severity: "HIGH_FINGERPRINT",
      });
    }
  }

  return diffs;
}

/**
 * 1. Error-Propagating Reference Copy Detector (Simkin-Roychowdhury Fingerprint)
 */
export function detectErrorPropagatingReferenceCopy(manuscriptRefs, intermediateDocs, canonicalCatalog) {
  const canonIdx = buildCanonicalIndex(canonicalCatalog);
  const errorPropagatingCopies = [];
  const bibCleanupPatches = [];

  // Pre-index intermediate papers' reference discrepancies keyed by canonical target ID/DOI/normTitle
  const interErrorsByTarget = new Map();
  for (const docA of intermediateDocs || []) {
    const aId = docA.id || docA.doi || docA.title || "intermediate_A";
    for (const aRef of docA.references || []) {
      const { match: canon } = matchCanonical(aRef, canonIdx);
      if (!canon) continue;
      const targetKey = canon.id || canon.doi || canon.normTitle;
      const aDiffs = computeBibDiscrepancies(aRef, canon);
      if (!aDiffs.length) continue;
      if (!interErrorsByTarget.has(targetKey)) interErrorsByTarget.set(targetKey, []);
      interErrorsByTarget.get(targetKey).push({
        intermediateId: aId,
        intermediateTitle: docA.title || aId,
        refKey: aRef.refId || aRef.key || null,
        diffs: aDiffs,
      });
    }
  }

  for (const oRef of manuscriptRefs || []) {
    const { match: canon } = matchCanonical(oRef, canonIdx);
    if (!canon) continue;
    const targetKey = canon.id || canon.doi || canon.normTitle;
    const oDiffs = computeBibDiscrepancies(oRef, canon);

    // Emit BibTeX/metadata auto-fix patch whenever ANY field error OR missing DOI is found
    const missingDoi = !normalizeDoi(oRef.doi) && Boolean(canon.doi);
    if (oDiffs.length > 0 || missingDoi) {
      bibCleanupPatches.push({
        refId: oRef.refId || oRef.key || oRef.title,
        canonicalId: canon.id,
        canonicalTitle: canon.title,
        corrections: [
          ...oDiffs.map((d) => ({ field: d.field, current: d.observed, suggested: d.canonical })),
          ...(missingDoi ? [{ field: "doi", current: "(missing)", suggested: canon.doi }] : []),
        ],
      });
    }

    if (!oDiffs.length) continue;
    const oErrSet = new Map(oDiffs.map((d) => [d.errorKey, d]));
    const candidatesA = interErrorsByTarget.get(targetKey) || [];
    for (const recA of candidatesA) {
      const shared = [];
      for (const ad of recA.diffs) {
        if (oErrSet.has(ad.errorKey)) shared.push(ad);
      }
      if (!shared.length) continue;
      const hasHighFingerprint = shared.some((d) => d.severity === "HIGH_FINGERPRINT");
      const confidence = shared.length >= 2 || hasHighFingerprint ? "HIGH" : "MEDIUM_HIGH";
      errorPropagatingCopies.push({
        code: "ERROR_PROPAGATING_REFERENCE_COPY",
        severity: confidence === "HIGH" ? "HIGH" : "WARN",
        confidence,
        manuscriptRefId: oRef.refId || oRef.key || oRef.title,
        targetCanonicalId: canon.id,
        targetTitle: canon.title,
        copiedFromIntermediateId: recA.intermediateId,
        copiedFromIntermediateTitle: recA.intermediateTitle,
        sharedErrors: shared.map((d) => ({
          field: d.field,
          copiedWrongValue: d.observed,
          canonicalValue: d.canonical,
        })),
        message: `Reference '${oRef.refId || oRef.title}' shares ${shared.length} identical bibliographic error(s) with intermediate paper '${recA.intermediateTitle}' (${shared.map((d) => `${d.field}: ${d.observed} vs canonical ${d.canonical}`).join("; ")}) — strong Simkin-Roychowdhury indicator of unread reference-list copying.`,
      });
    }
  }

  return { errorPropagatingCopies, bibCleanupPatches };
}

/**
 * Find longest consecutive shared word run between two token arrays.
 */
function longestCommonWordRun(tokensA, tokensB) {
  if (!tokensA.length || !tokensB.length) return { length: 0, phrase: "" };
  const m = tokensA.length;
  const n = tokensB.length;
  const prev = new Int32Array(n + 1);
  const curr = new Int32Array(n + 1);
  let bestLen = 0;
  let bestEndA = 0;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      if (tokensA[i - 1] === tokensB[j - 1]) {
        const val = prev[j - 1] + 1;
        curr[j] = val;
        if (val > bestLen) {
          bestLen = val;
          bestEndA = i;
        }
      } else {
        curr[j] = 0;
      }
    }
    prev.set(curr);
    curr.fill(0);
  }
  const phrase = bestLen > 0 ? tokensA.slice(bestEndA - bestLen, bestEndA).join(" ") : "";
  return { length: bestLen, phrase };
}

function ngramSet(tokens, k = 5) {
  const s = new Set();
  for (let i = 0; i <= tokens.length - k; i++) {
    const ng = tokens.slice(i, i + k).join(" ");
    if (!isBoilerplatePhrase(ng)) s.add(ng);
  }
  return s;
}

/**
 * 2. Verbatim Citing-Text & Method-Snippet Copy Detector (100% local in-memory)
 */
export function detectCitationTextCopy(manuscriptContexts, intermediateDocs, options = {}) {
  const minRunWords = options.minRunWords ?? 8;
  const minJaccard5 = options.minJaccard5 ?? 0.35;
  const suspects = [];

  for (const oCtx of manuscriptContexts || []) {
    const oText = String(oCtx.text || "").trim();
    const oTokens = tokenizeWords(oText);
    if (oTokens.length < minRunWords) continue;
    const o5 = ngramSet(oTokens, 5);

    for (const docA of intermediateDocs || []) {
      const aId = docA.id || docA.doi || docA.title || "intermediate_A";
      const aContexts = docA.citingContexts || docA.passages || [];
      for (const aCtx of aContexts) {
        // If both specify targetRefId / targetCanonicalId and they differ, still check if same target or unspecified
        const sameTarget =
          oCtx.targetId && aCtx.targetId ? String(oCtx.targetId) === String(aCtx.targetId) : true;
        if (!sameTarget) continue;

        const aText = String(aCtx.text || "").trim();
        const aTokens = tokenizeWords(aText);
        if (aTokens.length < minRunWords) continue;

        const { length: runLen, phrase } = longestCommonWordRun(oTokens, aTokens);
        // Reject boilerplate-only runs
        const contentWordsInRun = phrase
          .split(" ")
          .filter((w) => w.length >= 3 && !STOPWORDS.has(w)).length;

        const a5 = ngramSet(aTokens, 5);
        let shared5 = 0;
        for (const ng of o5) if (a5.has(ng)) shared5 += 1;
        const union5 = o5.size + a5.size - shared5;
        const jaccard5 = union5 > 0 ? shared5 / union5 : 0;

        const isBoilerplate = isBoilerplatePhrase(phrase);
        const flaggedByRun = runLen >= minRunWords && contentWordsInRun >= 4 && !isBoilerplate;
        const flaggedByJaccard = jaccard5 >= minJaccard5 && shared5 >= 3;

        if (flaggedByRun || flaggedByJaccard) {
          const severe = runLen >= 14 || jaccard5 >= 0.55;
          suspects.push({
            code: "CITATION_TEXT_COPY_SUSPECT",
            severity: severe ? "HIGH" : "WARN",
            manuscriptSection: oCtx.section || "unknown",
            targetId: oCtx.targetId || aCtx.targetId || null,
            intermediateId: aId,
            intermediateTitle: docA.title || aId,
            longestCommonWords: runLen,
            matchedPhrase: phrase,
            ngram5Jaccard: Number(jaccard5.toFixed(4)),
            shared5Grams: shared5,
            message: `Citing/method passage in '${oCtx.section || "manuscript"}' shares ${runLen} consecutive words (5-gram Jaccard=${jaccard5.toFixed(2)}) with '${docA.title || aId}': "${phrase}". Verify primary source and rewrite in your own words.`,
          });
        }
      }
    }
  }

  return suspects;
}

function lcsLength(seqA, seqB) {
  const m = seqA.length;
  const n = seqB.length;
  const dp = Array.from({ length: m + 1 }, () => new Int32Array(n + 1));
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] =
        seqA[i - 1] === seqB[j - 1]
          ? dp[i - 1][j - 1] + 1
          : Math.max(dp[i - 1][j], dp[i][j - 1]);
    }
  }
  return dp[m][n];
}

/**
 * 3. Related-Work Reference-Block Co-Ordering Clone Detector
 */
export function detectReferenceBlockClone(manuscriptRefs, intermediateDocs, options = {}) {
  const minSharedBlock = options.minSharedBlock ?? 4;
  const minOrderRatio = options.minOrderRatio ?? 0.75;
  const clones = [];

  // Extract ordered canonical keys of non-method references in O
  const oOrder = [];
  const oSeen = new Set();
  const oMethodSet = new Set();
  for (const r of manuscriptRefs || []) {
    const key = normalizeDoi(r.doi) || r.canonicalId || r.openalexId || normalizeTitle(r.title);
    if (!key) continue;
    if (r.usedInMethods === true || (Number(r.methodMentions) || 0) > 0) {
      oMethodSet.add(key);
    }
    if (!oSeen.has(key)) {
      oSeen.add(key);
      oOrder.push(key);
    }
  }
  if (oOrder.length < minSharedBlock) return clones;

  for (const docA of intermediateDocs || []) {
    const aId = docA.id || docA.doi || docA.title || "intermediate_A";
    const aOrder = [];
    const aSeen = new Set();
    for (const r of docA.references || []) {
      const key = normalizeDoi(r.doi) || r.canonicalId || r.openalexId || normalizeTitle(r.title);
      if (key && !aSeen.has(key)) {
        aSeen.add(key);
        aOrder.push(key);
      }
    }
    const sharedInO = oOrder.filter((k) => aSeen.has(k));
    if (sharedInO.length < minSharedBlock) continue;
    const sharedInA = aOrder.filter((k) => oSeen.has(k));
    const lcs = lcsLength(sharedInO, sharedInA);
    const orderRatio = lcs / sharedInO.length;
    const nonMethodCount = sharedInO.filter((k) => !oMethodSet.has(k)).length;
    const nonMethodRatio = nonMethodCount / sharedInO.length;

    if (orderRatio >= minOrderRatio && nonMethodRatio >= 0.8) {
      clones.push({
        code: "REFERENCE_BLOCK_CLONE_SUSPECT",
        severity: sharedInO.length >= 6 && nonMethodRatio === 1 ? "HIGH" : "WARN",
        intermediateId: aId,
        intermediateTitle: docA.title || aId,
        sharedCount: sharedInO.length,
        lcsLength: lcs,
        orderPreservationRatio: Number(orderRatio.toFixed(3)),
        nonMethodRatio: Number(nonMethodRatio.toFixed(3)),
        sharedKeys: sharedInO,
        message: `${sharedInO.length} references appear in nearly identical order (LCS=${lcs}/${sharedInO.length}, ${(orderRatio * 100).toFixed(0)}%) as in '${docA.title || aId}', with ${(nonMethodRatio * 100).toFixed(0)}% unused in Methods — possible Related-Work reference-block cloning.`,
      });
    }
  }

  return clones;
}

/**
 * 4. AI Hallucinated / Ghost Reference Detector
 */
export function detectHallucinatedReferences(manuscriptRefs, canonicalCatalog, options = {}) {
  const canonIdx = buildCanonicalIndex(canonicalCatalog);
  const hasCatalog = canonIdx.list.length > 0;
  const alerts = [];

  for (const ref of manuscriptRefs || []) {
    const refLabel = ref.refId || ref.key || ref.title || "unnamed_ref";
    const refDoi = normalizeDoi(ref.doi);

    // Explicit external/local verification failure attached to ref
    if (ref.verificationStatus === "not_found" || ref.existsInCatalog === false) {
      const mainstream = MAINSTREAM_VENUE_PAT.test(String(ref.venue || ""));
      alerts.push({
        code: "GHOST_REFERENCE_UNRESOLVED",
        severity: mainstream || Boolean(refDoi) ? "HIGH" : "WARN",
        refId: refLabel,
        title: ref.title || "",
        doi: refDoi || null,
        venue: ref.venue || null,
        reason: refDoi
          ? `DOI '${refDoi}' did not resolve in canonical registries and title/author returned zero matches.`
          : `Claimed '${ref.venue || "venue"}' reference returned zero canonical matches (possible AI-hallucinated citation).`,
      });
      continue;
    }

    // Syntax check for obviously malformed DOI
    if (ref.doi && !/^10\.\d{4,9}\/\S+$/.test(refDoi)) {
      alerts.push({
        code: "MALFORMED_DOI",
        severity: "WARN",
        refId: refLabel,
        title: ref.title || "",
        doi: String(ref.doi),
        reason: `Malformed DOI syntax '${ref.doi}' (expected 10.<registrant>/<suffix>).`,
      });
    }

    if (!hasCatalog) continue;

    const { match, matchedBy, doiMismatchTarget, titleSimilarity } = matchCanonical(ref, canonIdx);

    if (matchedBy === "doi_not_found") {
      alerts.push({
        code: "DOI_RESOLVE_NOT_FOUND",
        severity: "HIGH",
        refId: refLabel,
        title: ref.title || "",
        doi: refDoi,
        reason: `DOI '${refDoi}' is confirmed non-existent in canonical lookup (high hallucination risk).`,
      });
      continue;
    }

    if (matchedBy === "doi_title_mismatch" && doiMismatchTarget) {
      alerts.push({
        code: "DOI_TITLE_MISMATCH_FRANKENSTEIN",
        severity: "HIGH",
        refId: refLabel,
        title: ref.title || "",
        doi: refDoi,
        resolvedTitle: doiMismatchTarget.title,
        titleSimilarity: Number((titleSimilarity || 0).toFixed(3)),
        reason: `DOI '${refDoi}' actually resolves to '${doiMismatchTarget.title}' (similarity ${(titleSimilarity || 0).toFixed(2)}), not '${ref.title}' — classic LLM Frankenstein citation.`,
      });
      continue;
    }

    if (match) {
      // Check severe Frankenstein author + year mismatch on a real title
      const rAuth = extractFirstAuthorSurname(ref.firstAuthor || ref.authors);
      const cAuth = extractFirstAuthorSurname(match.firstAuthor || match.authors);
      const rYear = parseStrictYear(ref.year);
      const cYear = parseStrictYear(match.year);
      const authDist = rAuth && cAuth ? levenshtein(rAuth, cAuth) : 0;
      const yearGap = rYear !== null && cYear !== null ? Math.abs(rYear - cYear) : 0;
      if (authDist > 2 && yearGap >= 3) {
        alerts.push({
          code: "FRANKENSTEIN_AUTHOR_YEAR_MISMATCH",
          severity: "HIGH",
          refId: refLabel,
          title: ref.title || "",
          canonicalTitle: match.title,
          observedAuthor: rAuth,
          canonicalAuthor: cAuth,
          observedYear: rYear,
          canonicalYear: cYear,
          reason: `Title matches '${match.title}', but both first author ('${rAuth}' vs '${cAuth}') and year (${rYear} vs ${cYear}) diverge sharply.`,
        });
      }
    } else if (options.strictCatalogComplete && ref.title) {
      const mainstream = MAINSTREAM_VENUE_PAT.test(String(ref.venue || ""));
      alerts.push({
        code: "GHOST_REFERENCE_UNRESOLVED",
        severity: mainstream ? "HIGH" : "WARN",
        refId: refLabel,
        title: ref.title,
        venue: ref.venue || null,
        reason: `Reference '${ref.title}' not found in complete canonical lookup catalog.`,
      });
    }
  }

  return alerts;
}

/**
 * Unified orchestrator: runs all 5 byproduct detectors 100% locally offline.
 */
export function auditCitationCopyAndBibIntegrity(spec = {}, options = {}) {
  const manuscriptRefs = spec.references || spec.citationCopyAudit?.references || [];
  const intermediateDocs = spec.intermediatePapers || spec.citationCopyAudit?.intermediatePapers || [];
  const canonicalCatalog = spec.canonicalCatalog || spec.citationCopyAudit?.canonicalCatalog || [];
  const manuscriptContexts = spec.citingContexts || spec.citationCopyAudit?.citingContexts || [];

  const { errorPropagatingCopies, bibCleanupPatches } = detectErrorPropagatingReferenceCopy(
    manuscriptRefs,
    intermediateDocs,
    canonicalCatalog
  );
  const textCopySuspects = detectCitationTextCopy(manuscriptContexts, intermediateDocs, options);
  const referenceBlockClones = detectReferenceBlockClone(manuscriptRefs, intermediateDocs, options);
  const hallucinatedReferences = detectHallucinatedReferences(manuscriptRefs, canonicalCatalog, {
    strictCatalogComplete: Boolean(spec.strictCatalogComplete || options.strictCatalogComplete),
  });

  const findings = [];
  for (const x of errorPropagatingCopies) {
    findings.push({
      module: "citation_copy_forensics",
      code: x.code,
      severity: x.severity === "HIGH" ? "HIGH" : "WARN",
      message: x.message,
      details: x,
    });
  }
  for (const x of textCopySuspects) {
    findings.push({
      module: "citation_copy_forensics",
      code: x.code,
      severity: x.severity,
      message: x.message,
      details: x,
    });
  }
  for (const x of referenceBlockClones) {
    findings.push({
      module: "citation_copy_forensics",
      code: x.code,
      severity: x.severity,
      message: x.message,
      details: x,
    });
  }
  for (const x of hallucinatedReferences) {
    findings.push({
      module: "citation_copy_forensics",
      code: x.code,
      severity: x.severity,
      message: x.reason,
      details: x,
    });
  }

  const lines = [];
  const totalFlags = findings.length + bibCleanupPatches.length;
  if (totalFlags > 0) {
    lines.push("## 参考文献传抄、幻觉筛查与书目纠偏（v1.3.0 本地离线副产品）");
    lines.push(
      `- 连错复制转引指纹（Simkin–Roychowdhury）：**${errorPropagatingCopies.length}** 条`
    );
    lines.push(`- 引文/方法段落近重复照搬疑似：**${textCopySuspects.length}** 条`);
    lines.push(`- 相关工作整块引文克隆疑似：**${referenceBlockClones.length}** 条`);
    lines.push(`- AI 幻觉 / 幽灵 / 拼凑参考文献预警：**${hallucinatedReferences.length}** 条`);
    lines.push(`- 参考文献书目纠偏补丁建议：**${bibCleanupPatches.length}** 篇`);
    if (errorPropagatingCopies.length) {
      lines.push("");
      lines.push("### 1) 疑似「连错一起复制」转引条目");
      for (const c of errorPropagatingCopies) {
        lines.push(`- **[${c.confidence}]** \`${c.manuscriptRefId}\` 与中间文献《${c.copiedFromIntermediateTitle}》犯了完全相同的书目错误：${c.sharedErrors.map((e) => `${e.field} 均写为 \`${e.copiedWrongValue}\`（标准为 \`${e.canonicalValue}\`）`).join("；")}`);
      }
    }
    if (textCopySuspects.length) {
      lines.push("");
      lines.push("### 2) 疑似引文/方法文字近重复照搬");
      for (const t of textCopySuspects) {
        lines.push(`- **[${t.severity}]** ${t.manuscriptSection} 与《${t.intermediateTitle}》连续重合 **${t.longestCommonWords}** 词（5-gram Jaccard=${t.ngram5Jaccard}）：\`"${t.matchedPhrase}"\``);
      }
    }
    if (referenceBlockClones.length) {
      lines.push("");
      lines.push("### 3) 疑似整块引文顺序克隆");
      for (const b of referenceBlockClones) {
        lines.push(`- **[${b.severity}]** 与《${b.intermediateTitle}》共用 **${b.sharedCount}** 篇参考文献（LCS 顺序保持率 ${(b.orderPreservationRatio * 100).toFixed(0)}%，非方法段占比 ${(b.nonMethodRatio * 100).toFixed(0)}%）`);
      }
    }
    if (hallucinatedReferences.length) {
      lines.push("");
      lines.push("### 4) AI 幻觉 / 幽灵 / DOI 拼凑参考文献");
      for (const h of hallucinatedReferences) {
        lines.push(`- **[${h.severity}]** \`${h.refId}\`（${h.code}）：${h.reason}`);
      }
    }
    if (bibCleanupPatches.length) {
      lines.push("");
      lines.push("### 5) 参考文献书目纠偏清单（投稿前 1 分钟修复）");
      for (const p of bibCleanupPatches) {
        lines.push(`- \`${p.refId}\`：《${p.canonicalTitle}》→ ${p.corrections.map((c) => `\`${c.field}\`: \`${c.current}\` → \`${c.suggested}\``).join("；")}`);
      }
    }
  }

  return {
    schema: CITATION_COPY_SCHEMA,
    privacy: "100% local offline in-memory comparison; unpublished manuscript O never transmitted.",
    counts: {
      referencesChecked: manuscriptRefs.length,
      intermediatePapersCompared: intermediateDocs.length,
      canonicalRecordsAvailable: canonicalCatalog.length,
      errorPropagatingCopies: errorPropagatingCopies.length,
      textCopySuspects: textCopySuspects.length,
      referenceBlockClones: referenceBlockClones.length,
      hallucinatedReferences: hallucinatedReferences.length,
      bibCleanupPatches: bibCleanupPatches.length,
    },
    errorPropagatingCopies,
    textCopySuspects,
    referenceBlockClones,
    hallucinatedReferences,
    bibCleanupPatches,
    findings,
    summaryMarkdown: lines.join("\n"),
  };
}
