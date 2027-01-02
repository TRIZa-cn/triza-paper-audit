/**
 * lineage-card-triage.mjs — TRIZa Paper Audit v1.4.0
 * Pre-Submission LineageCard (+L) Triage, Software-Dependency Hygiene & Zero-Leak Verifiable Receipt
 * ==================================================================================================
 * Zero external dependencies (Node.js >= 20 standard library only).
 *
 * Wave 1 Application #1 (TIC / LineageCard +L Ecosystem):
 *  1. 100% Local-First Offline Triage: audits unpublished drafts, student theses, published papers,
 *     or standalone `LineageCard (+L)` JSON files strictly on the user's machine (zero cloud calls).
 *  2. 6-Dimension Pre-Submission Evidence-Gap Screening:
 *     (a) E1-text method-borrowing coverage + gray-zone non-Methods usage disambiguation + R1 unlocated refs
 *     (b) Retraction & correction risk screening (offline watchlist + embedded flags + 2-hop propagation)
 *     (c) Persistent-identifier hygiene (DOI/arXiv/PMCID/OpenAlex on core_method links) & chronology check
 *     (d) Software dependency & vendoring hygiene (R DESCRIPTION / Python requirements.txt / package.json,
 *         unpinned versions, archived upstream libraries, undeclared vendoring / E1-exec anchor gaps)
 *     (e) LineageCard (+L) schema, quote_sha256 / content_sha256 integrity, TIC-RFC-0001 v1.2.1 commit
 *         receipt structure, and 3-level journal policy readiness (Level 1 / Level 2 NDA / Level 3 >=5yr)
 *     (f) Fail-Closed Zero-PII Public-Safe Verifiable Receipt (`triza.lineage_triage_receipt.v1`) hashed
 *         under RFC 8785 integer-only JCS so `https://triza.cn/tic/` can verify receipts purely in-browser
 *         without uploading unpublished manuscripts, titles, passages, or personal metadata.
 */

import crypto from "node:crypto";
import {
  extractE1FromManuscript,
  scanForPiiOrSecrets,
} from "./tic-lineage-export.mjs";

export const LINEAGECARD_SCHEMA = "tic.lineage_card.v1";
export const TRIAGE_REPORT_SCHEMA = "triza.paper_audit.lineage_triage.v1";
export const TRIAGE_RECEIPT_SCHEMA = "triza.lineage_triage_receipt.v1";
export const TRIAGE_VERSION = "1.4.0";

export const VALID_EVIDENCE_TIERS = new Set([
  "E0",
  "E1-p",
  "E1-text",
  "E1-record",
  "E1-exec",
  "E2",
  "R1",
]);

export const VALID_EXEMPTION_REASONS = new Set([
  "privacy_irb",
  "clinical_phi",
  "pure_math_no_empirical_deps",
  "ip_embargo",
  "security_embargo",
]);

export const VALID_LINK_ROLES = new Set([
  "core_method",
  "background_only",
  "ambiguous",
  "software_dependency",
  "standard_governance",
  "unlocated",
]);

// Curated offline catalog of empirically verified CRAN archived upstream packages
// from the TIC 10-year CRAN audit (2017-2026) — extensible via --watchlist <json>.
export const BUILTIN_ARCHIVED_PACKAGES = new Map([
  ["cran:sdmtools", { ecosystem: "cran", name: "SDMTools", status: "archived", note: "Archived on CRAN; downstream packages frequently vendor helpers or migrate to raster/landscapemetrics (verify E1-exec numeric equivalence)." }],
  ["cran:rgeos", { ecosystem: "cran", name: "rgeos", status: "archived", note: "Retired and archived on CRAN (2023); migrate to sf/terra and verify E1-exec behavior." }],
  ["cran:rgdal", { ecosystem: "cran", name: "rgdal", status: "archived", note: "Retired and archived on CRAN (2023); migrate to sf/terra." }],
  ["cran:maptools", { ecosystem: "cran", name: "maptools", status: "archived", note: "Retired and archived on CRAN (2023); migrate to sf/sp." }],
  ["cran:clues", { ecosystem: "cran", name: "clues", status: "archived", note: "Archived on CRAN; verify whether dropped or vendored." }],
  ["cran:cghseg", { ecosystem: "cran", name: "cghseg", status: "archived", note: "Archived on CRAN; replacing with jointseg may alter multivariate-to-univariate segmentation semantics." }],
  ["cran:harvestr", { ecosystem: "cran", name: "harvestr", status: "archived", note: "Archived on CRAN; inspect for inline vendored helpers." }],
  ["cran:wboot", { ecosystem: "cran", name: "wBoot", status: "archived", note: "Archived on CRAN; inspect bootstrap replacement / vendored helpers." }],
  ["cran:optimr", { ecosystem: "cran", name: "optimr", status: "archived", note: "Archived on CRAN; migrating to optimx may introduce helper argument API breaks (e.g., na.rm vs naRm)." }],
  ["cran:gwidgets", { ecosystem: "cran", name: "gWidgets", status: "archived", note: "Archived on CRAN; migrate GUI layer to gWidgets2 or headless backend." }],
  ["cran:gwidgetstcltk", { ecosystem: "cran", name: "gWidgetstcltk", status: "archived", note: "Archived on CRAN; migrate to gWidgets2tcltk." }],
  ["cran:spatstat.core", { ecosystem: "cran", name: "spatstat.core", status: "archived", note: "Split/archived on CRAN; migrate namespace imports to spatstat.random/spatstat.explore." }],
]);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const DOI_CLEAN_RE = /^10\.\d{4,9}\/[-._;()/:A-Za-z0-9]+$/;

function sha256Hex(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

/**
 * RFC 8785 Restricted Integer-Only JCS Canonical JSON Serializer
 * Bit-for-bit identical to TIC-RFC-0001 v1.2.1 (`verify_tic_commit_vectors.mjs` & `.py`).
 * Rejects floats, NaN, and Infinity to guarantee cross-language SHA-256 determinism.
 */
export function jcsDumps(obj) {
  if (obj === null) return "null";
  if (typeof obj === "boolean") return obj ? "true" : "false";
  if (typeof obj === "number") {
    if (!Number.isSafeInteger(obj)) {
      throw new Error(`JCS restricted subset rejects float or unsafe integer: ${obj}`);
    }
    return String(obj);
  }
  if (typeof obj === "string") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(jcsDumps).join(",") + "]";
  if (typeof obj === "object") {
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(); // Native JS UTF-16 code-unit sort === RFC 8785 §3.2.3
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${jcsDumps(obj[k])}`).join(",") + "}";
  }
  throw new Error(`Unsupported JCS type: ${typeof obj}`);
}

function normalizeDoiKey(raw) {
  if (!raw) return null;
  const s = String(raw)
    .trim()
    .replace(/^https?:\/\/(?:dx\.)?doi\.org\//i, "")
    .replace(/^doi:\s*/i, "")
    .trim()
    .toLowerCase();
  return DOI_CLEAN_RE.test(s) ? s : null;
}

function normalizeArxivKey(raw) {
  if (!raw) return null;
  const s = String(raw)
    .trim()
    .replace(/^https?:\/\/(?:arxiv\.org\/(?:abs|pdf|html)\/|ar5iv\.labs\.arxiv\.org\/html\/)/i, "")
    .replace(/^arxiv:\s*/i, "")
    .replace(/\.pdf$/i, "")
    .replace(/v\d+$/i, "")
    .trim()
    .toLowerCase();
  return /^(\d{4}\.\d{4,5}|[a-z-]+(?:\.[a-z]{2})?\/\d{7})$/.test(s) ? s : null;
}

function normalizePmcKey(raw) {
  if (!raw) return null;
  let s = String(raw).trim().replace(/^https?:\/\/(?:www\.)?ncbi\.nlm\.nih\.gov\/pmc\/articles\//i, "").replace(/\/+$/, "");
  if (/^\d{4,}$/.test(s)) s = "PMC" + s;
  return /^PMC\d{4,}$/i.test(s) ? s.toUpperCase() : null;
}

function normalizeOpenAlexKey(raw) {
  if (!raw) return null;
  const s = String(raw).trim().replace(/^https?:\/\/openalex\.org\//i, "").replace(/^OA_/i, "").toUpperCase();
  return /^W\d{5,}$/.test(s) ? s : null;
}

function isPinnedVersion(ecosystem, versionSpec) {
  if (!versionSpec) return false;
  const v = String(versionSpec).trim();
  if (!v || v === "*" || /^latest$/i.test(v)) return false;
  if (ecosystem === "python" || ecosystem === "pypi") {
    return /^(?:==|===)\s*[0-9]/.test(v) || /^[0-9]+\.[0-9]+/.test(v);
  }
  if (ecosystem === "npm" || ecosystem === "js") {
    return /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/.test(v);
  }
  if (ecosystem === "cran" || ecosystem === "r") {
    return /^==\s*[0-9]/.test(v) || /^[0-9]+\.[0-9]+/.test(v);
  }
  return /^[0-9]/.test(v) && !/[*^~<>]/.test(v);
}

/**
 * Parse R DESCRIPTION, Python requirements.txt, or Node package.json text completely offline.
 */
export function parseSoftwareManifestText(manifestType, rawText) {
  const kind = String(manifestType || "").trim().toLowerCase();
  const txt = String(rawText || "");
  const deps = [];

  if (kind === "description" || kind === "r_description" || kind === "cran") {
    // Unfold RFC 822 / DCF continuation lines
    const unfolded = txt.replace(/\r\n/g, "\n").replace(/\n[ \t]+/g, " ");
    const fields = ["Depends", "Imports", "LinkingTo", "Suggests"];
    for (const line of unfolded.split("\n")) {
      const m = line.match(/^([A-Za-z]+)\s*:\s*(.+)$/);
      if (!m || !fields.includes(m[1])) continue;
      const scope = m[1].toLowerCase();
      for (const tok of m[2].split(",")) {
        const cleaned = tok.trim();
        if (!cleaned) continue;
        const pm = cleaned.match(/^([A-Za-z][A-Za-z0-9._]*)(?:\s*\(([^)]+)\))?$/);
        if (!pm) continue;
        const pkgName = pm[1];
        if (pkgName === "R") continue;
        const ver = pm[2] ? pm[2].trim() : null;
        deps.push({
          ecosystem: "cran",
          name: pkgName,
          version: ver,
          scope,
          pinned: isPinnedVersion("cran", ver),
          vendored: false,
          exec_anchor_sha256: null,
        });
      }
    }
    return deps;
  }

  if (kind === "requirements" || kind === "requirements.txt" || kind === "python" || kind === "pypi") {
    for (const rawLine of txt.replace(/\r\n/g, "\n").split("\n")) {
      const line = rawLine.replace(/#.*$/, "").trim();
      if (!line || line.startsWith("-")) continue;
      const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*((?:===|==|>=|<=|~=|!=|>|<)[^;\s]+)?/);
      if (!m) continue;
      const ver = m[2] ? m[2].trim() : null;
      deps.push({
        ecosystem: "pypi",
        name: m[1],
        version: ver,
        scope: "runtime",
        pinned: isPinnedVersion("pypi", ver),
        vendored: false,
        exec_anchor_sha256: null,
      });
    }
    return deps;
  }

  if (kind === "package.json" || kind === "npm" || kind === "js") {
    try {
      const pkg = JSON.parse(txt);
      const buckets = [
        ["dependencies", "runtime"],
        ["peerDependencies", "peer"],
        ["optionalDependencies", "optional"],
      ];
      for (const [field, scope] of buckets) {
        if (!pkg[field] || typeof pkg[field] !== "object") continue;
        for (const [name, ver] of Object.entries(pkg[field])) {
          const vStr = String(ver || "").trim();
          deps.push({
            ecosystem: "npm",
            name,
            version: vStr || null,
            scope,
            pinned: isPinnedVersion("npm", vStr),
            vendored: false,
            exec_anchor_sha256: null,
          });
        }
      }
    } catch {
      // Invalid package.json will be surfaced cleanly by caller if needed
    }
    return deps;
  }

  return deps;
}

function normalizeSoftwareDependencies(input = {}) {
  const out = [];
  const rawList = Array.isArray(input.softwareDependencies)
    ? input.softwareDependencies
    : Array.isArray(input.software_dependencies)
      ? input.software_dependencies
      : [];

  for (const item of rawList) {
    if (!item || typeof item !== "object" || !item.name) continue;
    const eco = String(item.ecosystem || "other").trim().toLowerCase();
    const ver = item.version != null ? String(item.version).trim() : null;
    out.push({
      ecosystem: eco,
      name: String(item.name).trim(),
      version: ver || null,
      scope: String(item.scope || "runtime").trim().toLowerCase(),
      pinned: typeof item.pinned === "boolean" ? item.pinned : isPinnedVersion(eco, ver),
      vendored: Boolean(item.vendored || item.copiedUpstreamCode),
      replaced_upstream: item.replaced_upstream || item.replacedUpstream || null,
      exec_anchor_sha256:
        typeof (item.exec_anchor_sha256 || item.execAnchorSha256) === "string"
          ? String(item.exec_anchor_sha256 || item.execAnchorSha256).trim().toLowerCase()
          : null,
      status: item.status ? String(item.status).trim().toLowerCase() : null,
      evidence_tier: item.evidence_tier || (item.exec_anchor_sha256 || item.execAnchorSha256 ? "E1-exec" : "E0"),
    });
  }

  if (Array.isArray(input.softwareManifests)) {
    for (const mf of input.softwareManifests) {
      if (!mf || !mf.content) continue;
      out.push(...parseSoftwareManifestText(mf.type || mf.format, mf.content));
    }
  }
  return out;
}

function buildWatchlistIndex(watchlist = {}, upstream2HopAudit = null) {
  const retractedDois = new Map();
  const correctedDois = new Map();
  const retractedIds = new Map();
  const archivedPackages = new Map(BUILTIN_ARCHIVED_PACKAGES);

  const addRetraction = (entry) => {
    if (!entry) return;
    if (typeof entry === "string") {
      const d = normalizeDoiKey(entry);
      if (d) retractedDois.set(d, { doi: d, reason: "Listed on local offline retraction watchlist" });
      return;
    }
    const d = normalizeDoiKey(entry.doi);
    const reason = entry.reason || entry.note || "Listed on local offline retraction watchlist";
    if (d) retractedDois.set(d, { doi: d, reason, noticeUrl: entry.noticeUrl || null });
    for (const key of [normalizeArxivKey(entry.arxiv_id || entry.arxivId), normalizePmcKey(entry.pmcid), normalizeOpenAlexKey(entry.openalex_id || entry.openalexId)]) {
      if (key) retractedIds.set(key, { id: key, reason, noticeUrl: entry.noticeUrl || null });
    }
  };

  const addCorrection = (entry) => {
    if (!entry) return;
    if (typeof entry === "string") {
      const d = normalizeDoiKey(entry);
      if (d) correctedDois.set(d, { doi: d, reason: "Listed on local offline correction/erratum watchlist" });
      return;
    }
    const d = normalizeDoiKey(entry.doi);
    if (d) correctedDois.set(d, { doi: d, reason: entry.reason || entry.note || "Correction / erratum issued", noticeUrl: entry.noticeUrl || null });
  };

  for (const r of watchlist.retractedDois || watchlist.retracted || []) addRetraction(r);
  for (const c of watchlist.correctedDois || watchlist.corrected || []) addCorrection(c);
  for (const p of watchlist.archivedPackages || []) {
    if (!p || !p.name) continue;
    const eco = String(p.ecosystem || "cran").trim().toLowerCase();
    const key = `${eco}:${String(p.name).trim().toLowerCase()}`;
    archivedPackages.set(key, {
      ecosystem: eco,
      name: String(p.name).trim(),
      status: p.status || "archived",
      note: p.note || p.reason || "Listed on local offline archived/deprecated package watchlist",
    });
  }

  // Fold in any 2-hop upstream retraction alerts if already computed in this session
  if (upstream2HopAudit && Array.isArray(upstream2HopAudit.auditedCorePrecursors)) {
    for (const prec of upstream2HopAudit.auditedCorePrecursors) {
      if (prec.retracted || prec.isRetracted) {
        addRetraction({
          doi: prec.doi,
          arxiv_id: prec.arxiv_id,
          pmcid: prec.pmcid,
          openalex_id: prec.openalex_id,
          reason: "Detected as retracted during local 2-hop upstream audit (O -> A -> B)",
        });
      }
      for (const b of prec.retractedUpstreamB || []) {
        addRetraction({
          doi: b.doi,
          openalex_id: b.openalex_id || b.id,
          reason: `Upstream retracted dependency B cited by core precursor ${prec.title || prec.id}`,
        });
      }
    }
  }

  return { retractedDois, correctedDois, retractedIds, archivedPackages };
}

/**
 * Build a deterministic, RFC-8785-hashed draft LineageCard (+L) JSON directly from a manuscript spec.
 * Safe for BOTH unpublished drafts and published papers (strictly local, zero network calls).
 */
export function buildDraftLineageCard(spec = {}, auditReport = null, options = {}) {
  const ticCfg = spec.ticLineage || {};
  const rawCiting = ticCfg.citingWork || {};
  const pubStatus = String(
    options.publicationStatus || ticCfg.publicationStatus || rawCiting.publicationStatus || "unpublished"
  )
    .trim()
    .toLowerCase();

  const textStr = String(spec.text || "");
  const manuscriptSha256 =
    spec.provenance?.actualContentSha256 && SHA256_HEX_RE.test(String(spec.provenance.actualContentSha256))
      ? String(spec.provenance.actualContentSha256).toLowerCase()
      : sha256Hex(Buffer.from(textStr, "utf8"));

  const extracted = extractE1FromManuscript(spec);
  const rawBibById = new Map();
  const rawBibList =
    Array.isArray(ticCfg.citedWorks) && ticCfg.citedWorks.length
      ? ticCfg.citedWorks
      : spec.citationsAndIdeas?.bibliography || [];
  for (const r of rawBibList) {
    if (r && r.id !== undefined && r.id !== null) rawBibById.set(String(r.id), r);
  }

  const humanByRefId = new Map();
  for (const att of ticCfg.humanAttestations || []) {
    if (att && att.citedRefId !== undefined && att.citedRefId !== null) {
      humanByRefId.set(String(att.citedRefId), att);
    }
  }

  const lineageLinks = extracted.map((rec) => {
    const rawRef = rawBibById.get(String(rec.ref_id)) || {};
    const att = humanByRefId.get(String(rec.ref_id)) || null;
    const isMethod = rec.method_mentions >= 1;
    const isGrayZone = !isMethod && rec.total_mentions >= 1 && rec.substantive_mentions >= 1;
    const isUnlocated = rec.total_mentions === 0;

    let role = "background_only";
    let evidenceTier = "E1-text";
    if (isUnlocated) {
      role = "unlocated";
      evidenceTier = "R1";
    } else if (isMethod) {
      role = "core_method";
      evidenceTier = "E1-text";
    } else if (isGrayZone) {
      role = "ambiguous";
      evidenceTier = "E1-text";
    }

    if (att) {
      if (att.verdict === "E2_CORE_METHOD") {
        role = "core_method";
        evidenceTier = att.secondIndependentReviewerConfirmed ? "E2" : "E1-p";
      } else if (att.verdict === "E2_BACKGROUND_ONLY") {
        role = "background_only";
        evidenceTier = att.secondIndependentReviewerConfirmed ? "E2" : "E1-p";
      } else if (att.verdict === "ABSTAIN_NEED_FULLTEXT") {
        role = "ambiguous";
        evidenceTier = "R1";
      }
    }

    return {
      ref_id: String(rec.ref_id),
      cited_id: rec.cited_work.id,
      cited_title: rec.cited_work.title || "",
      cited_year: rec.cited_work.year ?? null,
      doi: rec.cited_work.doi || null,
      arxiv_id: rec.cited_work.arxiv_id || null,
      pmcid: rec.cited_work.pmcid || null,
      openalex_id: rec.cited_work.openalex_id || null,
      role,
      evidence_tier: evidenceTier,
      total_mentions: rec.total_mentions,
      method_mentions: rec.method_mentions,
      substantive_mentions: rec.substantive_mentions,
      sections_cited: rec.sections_cited,
      needs_author_disambiguation: isGrayZone && !att,
      chronology_inverted: rec.chronology_inverted,
      quote_sha256: rec.quote_sha256 || null,
      retracted: Boolean(rawRef.retracted || rawRef.isRetracted),
      corrected: Boolean(rawRef.corrected || rawRef.hasErratum),
    };
  });

  const softwareDeps = normalizeSoftwareDependencies(spec);

  const canonicalBody = {
    schema: LINEAGECARD_SCHEMA,
    protocol_baseline: "TIC-RFC-0001-v1.2.1",
    publication_status: pubStatus,
    manuscript: {
      title: pubStatus === "published" || pubStatus === "preprint" ? String(rawCiting.title || "").trim() : null,
      year: Number.isInteger(Number(rawCiting.year)) ? Number(rawCiting.year) : null,
      doi: normalizeDoiKey(rawCiting.doi || spec.provenance?.doi),
      arxiv_id: normalizeArxivKey(rawCiting.arxiv_id || rawCiting.arxivId || spec.provenance?.arxivId),
      pmcid: normalizePmcKey(rawCiting.pmcid || spec.provenance?.pmcid),
      openalex_id: normalizeOpenAlexKey(rawCiting.openalex_id || rawCiting.openalexId || spec.provenance?.openalexId),
      content_sha256: manuscriptSha256,
    },
    exemption: {
      declared: Boolean(spec.lineageCardExemption?.declared),
      reason: spec.lineageCardExemption?.reason || null,
      justification_note: spec.lineageCardExemption?.justificationNote || null,
    },
    nda_escrow_ready: Boolean(
      spec.lineageCardPolicy?.ndaEscrowReady ??
        (lineageLinks.length > 0 || softwareDeps.length > 0 || spec.lineageCardExemption?.declared)
    ),
    archive_target_repositories: Array.isArray(spec.lineageCardPolicy?.archiveTargets) && spec.lineageCardPolicy.archiveTargets.length
      ? spec.lineageCardPolicy.archiveTargets.map((s) => String(s))
      : ["https://triza.cn/tic/", "https://zenodo.org/"],
    retention_years: Number.isInteger(Number(spec.lineageCardPolicy?.retentionYears))
      ? Number(spec.lineageCardPolicy.retentionYears)
      : 5,
    commit_receipt: spec.lineageCommitReceipt || null,
    lineage_links: lineageLinks,
    software_dependencies: softwareDeps.map((d) => ({
      ecosystem: d.ecosystem,
      name: d.name,
      version: d.version,
      scope: d.scope,
      pinned: d.pinned,
      vendored: d.vendored,
      replaced_upstream: d.replaced_upstream,
      exec_anchor_sha256: d.exec_anchor_sha256,
      evidence_tier: d.evidence_tier,
    })),
    source_audit_digest: auditReport?.auditDigest || null,
  };

  const cardCanonicalSha256 = sha256Hex(Buffer.from(`TIC-LINEAGECARD-V1\n${jcsDumps(canonicalBody)}`, "utf8"));

  return {
    ...canonicalBody,
    card_canonical_sha256: cardCanonicalSha256,
  };
}

function validateCommitReceiptStructure(receipt, findings) {
  if (!receipt || typeof receipt !== "object") return { present: false, valid: false, status: "none" };
  const schema = String(receipt.schema || "");
  if (schema !== "tic.commit_receipt.v1.2.1" && schema !== "tic.anchor_receipt.v1.2.1") {
    findings.push({
      code: "INVALID_COMMIT_RECEIPT_SCHEMA",
      severity: "WARN",
      category: "provenance",
      target: "commit_receipt",
      message: `Attached commit_receipt uses unsupported schema '${schema || "(missing)"}' (expected tic.commit_receipt.v1.2.1 or tic.anchor_receipt.v1.2.1).`,
      remediation: "Re-generate the commitment receipt using TIC-RFC-0001 v1.2.1 compliant tooling.",
    });
    return { present: true, valid: false, status: "invalid_schema" };
  }
  const requiredHex = ["salted_commitment_sha256", "chain_hash"];
  for (const field of requiredHex) {
    if (!SHA256_HEX_RE.test(String(receipt[field] || ""))) {
      findings.push({
        code: "INVALID_COMMIT_RECEIPT_DIGEST",
        severity: "HARD",
        category: "provenance",
        target: `commit_receipt.${field}`,
        message: `Attached ${schema} has malformed 64-hex digest in '${field}'.`,
        remediation: "Verify receipt integrity with verify-commit before submission.",
      });
      return { present: true, valid: false, status: "invalid_digest" };
    }
  }
  if (schema === "tic.anchor_receipt.v1.2.1") {
    const hasIndependentWitness =
      Array.isArray(receipt.witnesses) &&
      receipt.witnesses.some((w) => w && w.witness_class === "operator_independent_witness");
    if (!hasIndependentWitness) {
      findings.push({
        code: "ANCHOR_RECEIPT_MISSING_INDEPENDENT_WITNESS",
        severity: "WARN",
        category: "provenance",
        target: "commit_receipt.witnesses",
        message: "Anchor receipt claims tic.anchor_receipt.v1.2.1 without an operator_independent_witness entry (TIC-RFC-0001 v1.2.1 §2.2 forbids claiming externally_anchored on same-operator witnesses alone).",
        remediation: "Downgrade status to tic_received until at least one operator_independent_witness (e.g., RFC 3161 .tsr or independent institutional witness) is attached.",
      });
      return { present: true, valid: false, status: "missing_independent_witness" };
    }
    return { present: true, valid: true, status: "externally_anchored" };
  }
  return { present: true, valid: true, status: "tic_received" };
}

/**
 * Run 100% offline 6-dimension Pre-Submission LineageCard (+L) Triage on EITHER:
 *  - a standalone LineageCard (+L) JSON (`schema === "tic.lineage_card.v1"`), OR
 *  - a standard `triza-paper-audit` manuscript spec + optional auditReport.
 */
export function triageLineageCard(input = {}, options = {}) {
  const isStandaloneCard = input && input.schema === LINEAGECARD_SCHEMA;
  const auditReport = options.auditReport || null;
  const watchlist = buildWatchlistIndex(
    options.watchlist || input.retractionWatchlist || input.watchlist || {},
    options.upstream2HopAudit || auditReport?.upstream2HopAudit || null
  );

  const findings = [];
  const card = isStandaloneCard
    ? input
    : input.lineageCard && input.lineageCard.schema === LINEAGECARD_SCHEMA
      ? input.lineageCard
      : buildDraftLineageCard(input, auditReport, options);

  // 1. Verify canonical card hash if present (tamper detection!)
  let tamperedOrInvalidHashes = 0;
  if (card.card_canonical_sha256) {
    if (!SHA256_HEX_RE.test(String(card.card_canonical_sha256))) {
      tamperedOrInvalidHashes += 1;
      findings.push({
        code: "LINEAGECARD_HASH_MALFORMED",
        severity: "HARD",
        category: "integrity",
        target: "card_canonical_sha256",
        message: "LineageCard (+L) card_canonical_sha256 is not a valid 64-character lowercase SHA-256 hex digest.",
        remediation: "Regenerate card_canonical_sha256 via RFC 8785 JCS without editing fields manually.",
      });
    } else {
      const bodyCopy = { ...card };
      delete bodyCopy.card_canonical_sha256;
      try {
        const recomputed = sha256Hex(Buffer.from(`TIC-LINEAGECARD-V1\n${jcsDumps(bodyCopy)}`, "utf8"));
        if (recomputed !== card.card_canonical_sha256) {
          tamperedOrInvalidHashes += 1;
          findings.push({
            code: "LINEAGECARD_HASH_TAMPERED",
            severity: "HARD",
            category: "integrity",
            target: "card_canonical_sha256",
            message: `LineageCard (+L) canonical hash mismatch: expected ${recomputed.slice(0, 12)}..., got ${String(card.card_canonical_sha256).slice(0, 12)}... (card modified after sealing).`,
            remediation: "Re-export an unmodified LineageCard (+L) directly from source text and re-run triage.",
          });
        }
      } catch (err) {
        tamperedOrInvalidHashes += 1;
        findings.push({
          code: "LINEAGECARD_JCS_INVALID",
          severity: "HARD",
          category: "integrity",
          target: "card",
          message: `LineageCard (+L) violates TIC-RFC-0001 JCS integer-only subset: ${err.message}`,
          remediation: "Replace floating-point values inside canonical fields with exact integers or strings.",
        });
      }
    }
  }

  // 2. Audit every cited lineage link
  const links = Array.isArray(card.lineage_links) ? card.lineage_links : [];
  let e1TextMethodLinks = 0;
  let grayZoneUsageOutsideMethods = 0;
  let e1BackgroundLinks = 0;
  let r1UnlocatedLinks = 0;
  let e2VerifiedLinks = 0;
  let retractedCoreLinks = 0;
  let retractedBackgroundLinks = 0;
  let correctedLinks = 0;
  let missingPersistentIdOnCore = 0;
  let chronologyInversions = 0;
  let missingEvidenceAnchors = 0;

  for (const link of links) {
    const label = `${link.ref_id || link.cited_id || "unknown"}${link.cited_title ? ` (${String(link.cited_title).slice(0, 52)})` : ""}`;
    const tier = String(link.evidence_tier || "E0");
    if (!VALID_EVIDENCE_TIERS.has(tier)) {
      findings.push({
        code: "INVALID_EVIDENCE_TIER",
        severity: "WARN",
        category: "schema",
        target: label,
        message: `Link uses unrecognized evidence_tier '${tier}' (allowed: E0, E1-p, E1-text, E1-record, E1-exec, E2, R1).`,
        remediation: "Map evidence_tier to the canonical TIC six-tier + R1 ladder.",
      });
    }

    const isCore = link.role === "core_method";
    if (tier === "E2") e2VerifiedLinks += 1;
    if (link.role === "unlocated" || tier === "R1") {
      r1UnlocatedLinks += 1;
      findings.push({
        code: "R1_UNLOCATED_BIBLIOGRAPHY_LINK",
        severity: "WARN",
        category: "evidence_gap",
        target: label,
        message: `Bibliography item '${label}' could not be located in body text (R1 abstain / uncited reference).`,
        remediation: "Verify in-text citation marker formatting or remove uncited bibliography padding before submission.",
      });
    } else if (isCore) {
      e1TextMethodLinks += 1;
    } else if (link.needs_author_disambiguation || (link.role === "ambiguous" && Number(link.substantive_mentions || 0) >= 1)) {
      grayZoneUsageOutsideMethods += 1;
      findings.push({
        code: "GRAY_ZONE_USAGE_OUTSIDE_METHODS",
        severity: "WARN",
        category: "evidence_gap",
        target: label,
        message: `Cited outside Methods/Experiments yet carries method-usage phrasing (${link.substantive_mentions || 1} substantive mention(s)); in TIC's benchmark, 20/59 such links were actual methodological borrowing.`,
        remediation: "Explicitly confirm in LineageCard (+L) whether this source is core_method or background_only, or cite it clearly inside Methods.",
      });
    } else {
      e1BackgroundLinks += 1;
    }

    // Core method link MUST carry both a verifiable persistent ID and a passage/exec anchor
    const normDoi = normalizeDoiKey(link.doi);
    const normArxiv = normalizeArxivKey(link.arxiv_id);
    const normPmc = normalizePmcKey(link.pmcid);
    const normOa = normalizeOpenAlexKey(link.openalex_id);

    if (link.doi && !normDoi) {
      findings.push({
        code: "MALFORMED_DOI_IDENTIFIER",
        severity: "WARN",
        category: "identifier",
        target: label,
        message: `Malformed DOI '${link.doi}' on cited link '${label}'.`,
        remediation: "Fix DOI syntax (must match 10.<prefix>/<suffix>) so downstream verifiers and retraction checks can resolve it.",
      });
    }

    if (isCore && !normDoi && !normArxiv && !normPmc && !normOa) {
      missingPersistentIdOnCore += 1;
      findings.push({
        code: "CORE_METHOD_MISSING_PERSISTENT_ID",
        severity: "WARN",
        category: "identifier",
        target: label,
        message: `Core methodological dependency '${label}' lacks a verifiable persistent identifier (DOI, arXiv ID, PMCID, or OpenAlex ID).`,
        remediation: "Attach a persistent DOI/arXiv/PMCID identifier to prevent orphan lineage nodes and enable automated retraction screening.",
      });
    }

    if (isCore && tier !== "E1-exec" && tier !== "E1-record") {
      if (!link.quote_sha256 || !SHA256_HEX_RE.test(String(link.quote_sha256))) {
        missingEvidenceAnchors += 1;
        findings.push({
          code: "CORE_METHOD_MISSING_QUOTE_ANCHOR",
          severity: "WARN",
          category: "evidence_gap",
          target: label,
          message: `Core methodological claim '${label}' lacks a valid 64-hex E1-text quote_sha256 passage anchor.`,
          remediation: "Attach verbatim section anchor and quote_sha256 so reviewers can verify where and how the method was used.",
        });
      }
    }

    if (link.chronology_inverted || (link.cited_year && card.manuscript?.year && Number(link.cited_year) > Number(card.manuscript.year))) {
      chronologyInversions += 1;
      findings.push({
        code: "CHRONOLOGY_INVERSION",
        severity: "WARN",
        category: "provenance",
        target: label,
        message: `Cited work year (${link.cited_year}) is later than citing manuscript year (${card.manuscript?.year}).`,
        remediation: "Check publication year typo or clarify preprint vs journal version date.",
      });
    }

    // Retraction & correction screening (offline watchlist + embedded flags)
    const watchRetracted =
      (normDoi && watchlist.retractedDois.get(normDoi)) ||
      (normArxiv && watchlist.retractedIds.get(normArxiv)) ||
      (normPmc && watchlist.retractedIds.get(normPmc)) ||
      (normOa && watchlist.retractedIds.get(normOa)) ||
      (link.retracted ? { reason: "Flagged as retracted in manuscript/upstream metadata" } : null);

    if (watchRetracted) {
      if (isCore) {
        retractedCoreLinks += 1;
        findings.push({
          code: "RETRACTED_CORE_METHOD_DEPENDENCY",
          severity: "HARD",
          category: "retraction",
          target: label,
          message: `CRITICAL: Core methodological dependency '${label}' is RETRACTED (${watchRetracted.reason}).`,
          remediation: "Stop submission immediately: verify whether conclusions/methods depend on the retracted paper, replace or re-validate independently, and document the audit trail.",
        });
      } else {
        retractedBackgroundLinks += 1;
        findings.push({
          code: "RETRACTED_BACKGROUND_REFERENCE",
          severity: "WARN",
          category: "retraction",
          target: label,
          message: `Cited background reference '${label}' is RETRACTED (${watchRetracted.reason}).`,
          remediation: "Remove this citation or explicitly note its retracted status if cited strictly as a negative example.",
        });
      }
    }

    const watchCorrected =
      (normDoi && watchlist.correctedDois.get(normDoi)) ||
      (link.corrected ? { reason: "Flagged as corrected/erratum in metadata" } : null);
    if (watchCorrected) {
      correctedLinks += 1;
      findings.push({
        code: "UPSTREAM_CORRECTION_OR_ERRATUM",
        severity: "WARN",
        category: "retraction",
        target: label,
        message: `Cited work '${label}' has an issued correction/erratum (${watchCorrected.reason}).`,
        remediation: "Check whether the correction alters formulas, parameters, or baselines adopted in your manuscript.",
      });
    }
  }

  // 3. Audit software dependencies & E1-exec vendoring hygiene
  const swDeps = Array.isArray(card.software_dependencies) ? card.software_dependencies : [];
  let e1ExecSoftwareLinks = 0;
  let archivedSoftwareDeps = 0;
  let unpinnedSoftwareDeps = 0;

  for (const dep of swDeps) {
    const depLabel = `${dep.ecosystem}:${dep.name}${dep.version ? `@${dep.version}` : ""}`;
    const hasValidExecAnchor = Boolean(dep.exec_anchor_sha256 && SHA256_HEX_RE.test(String(dep.exec_anchor_sha256)));
    if (hasValidExecAnchor || dep.evidence_tier === "E1-exec") {
      e1ExecSoftwareLinks += 1;
    }

    if (!dep.pinned) {
      unpinnedSoftwareDeps += 1;
      findings.push({
        code: "UNPINNED_SOFTWARE_DEPENDENCY",
        severity: "WARN",
        category: "software_lineage",
        target: depLabel,
        message: `Software dependency '${depLabel}' lacks an exact version pin (weak E0 reproducibility).`,
        remediation: "Pin exact released versions (e.g., ==x.y.z) or attach lockfile SHA-256 to prevent silent upstream semantic drift.",
      });
    }

    const archivedHit = watchlist.archivedPackages.get(`${String(dep.ecosystem || "").toLowerCase()}:${String(dep.name || "").toLowerCase()}`);
    if (archivedHit || dep.status === "archived") {
      archivedSoftwareDeps += 1;
      findings.push({
        code: "ARCHIVED_UPSTREAM_PACKAGE",
        severity: hasValidExecAnchor ? "WARN" : "WARN",
        category: "software_lineage",
        target: depLabel,
        message: `Upstream package '${depLabel}' is archived/retired (${archivedHit ? archivedHit.note : "marked archived"}). Static manifests hide vendoring or behavior changes after archival.`,
        remediation: "Verify whether code was vendored inline or migrated to a replacement library, and attach an E1-exec regression diff SHA-256.",
      });
    }

    if (dep.vendored && !hasValidExecAnchor) {
      missingEvidenceAnchors += 1;
      findings.push({
        code: "VENDORED_CODE_MISSING_EXEC_ANCHOR",
        severity: "WARN",
        category: "software_lineage",
        target: depLabel,
        message: `Vendored/copied upstream code from '${depLabel}' is declared without a 64-hex E1-exec source/test diff anchor.`,
        remediation: "Record original upstream version, copied file hash, and numeric regression test digest (`exec_anchor_sha256`).",
      });
    }
  }

  // 4. Commit-Now, Reveal-Later receipt validation (if attached)
  const commitReceiptCheck = validateCommitReceiptStructure(card.commit_receipt, findings);

  // 5. Exemption validation & 3-level journal policy readiness (aligned with Paper 1 §Policy)
  const exemptionDeclared = Boolean(card.exemption?.declared);
  let validExemption = false;
  if (exemptionDeclared) {
    if (VALID_EXEMPTION_REASONS.has(String(card.exemption?.reason || ""))) {
      validExemption = true;
    } else {
      findings.push({
        code: "INVALID_EXEMPTION_REASON",
        severity: "WARN",
        category: "policy",
        target: "exemption.reason",
        message: `Declared LineageCard (+L) exemption uses unsupported reason '${card.exemption?.reason || "(missing)"}'.`,
        remediation: `Use one of: ${[...VALID_EXEMPTION_REASONS].join(", ")}.`,
      });
    }
  }

  const hardFindings = findings.filter((f) => f.severity === "HARD").length;
  const warnFindings = findings.filter((f) => f.severity === "WARN").length;

  const hasStructuredContent = links.length > 0 || swDeps.length > 0;
  const level1 = (hasStructuredContent || validExemption) && tamperedOrInvalidHashes === 0;
  const hasLocatedEvidence =
    e1TextMethodLinks > 0 ||
    e1BackgroundLinks > 0 ||
    grayZoneUsageOutsideMethods > 0 ||
    e1ExecSoftwareLinks > 0;
  const level2 =
    level1 &&
    hardFindings === 0 &&
    Boolean(card.nda_escrow_ready) &&
    (validExemption || (missingEvidenceAnchors === 0 && hasLocatedEvidence));
  const hasPublicArchiveTarget =
    Array.isArray(card.archive_target_repositories) &&
    card.archive_target_repositories.length >= 1 &&
    Number(card.retention_years || 0) >= 5;
  const hasPublicManuscriptId = Boolean(
    card.manuscript?.doi || card.manuscript?.arxiv_id || card.manuscript?.pmcid || card.manuscript?.openalex_id
  );
  const level3 =
    level2 &&
    hasPublicArchiveTarget &&
    (validExemption ||
      ((card.publication_status === "published" || card.publication_status === "preprint") &&
        hasPublicManuscriptId &&
        missingPersistentIdOnCore === 0 &&
        retractedBackgroundLinks === 0));

  const highestLevelMet = level3 ? 3 : level2 ? 2 : level1 ? 1 : 0;

  let status = "PASS_READY";
  if (hardFindings > 0) status = "BLOCK_CRITICAL_RISK";
  else if (warnFindings > 0 || highestLevelMet < 2) status = "WARN_GAPS_FOUND";

  const counts = {
    total_cited_links: links.length,
    e1_text_method_links: e1TextMethodLinks,
    gray_zone_usage_outside_methods: grayZoneUsageOutsideMethods,
    e1_background_links: e1BackgroundLinks,
    r1_unlocated_links: r1UnlocatedLinks,
    e1_exec_software_links: e1ExecSoftwareLinks,
    e2_verified_links: e2VerifiedLinks,
    retracted_core_links: retractedCoreLinks,
    retracted_background_links: retractedBackgroundLinks,
    corrected_links: correctedLinks,
    missing_persistent_id_on_core: missingPersistentIdOnCore,
    chronology_inversions: chronologyInversions,
    archived_software_deps: archivedSoftwareDeps,
    unpinned_software_deps: unpinnedSoftwareDeps,
    missing_evidence_anchors: missingEvidenceAnchors,
    tampered_or_invalid_hashes: tamperedOrInvalidHashes,
    hard_findings: hardFindings,
    warn_findings: warnFindings,
  };

  // 6. Build Zero-PII, Zero-Unpublished-Leak Public-Safe Verifiable Receipt (RFC 8785 JCS)
  const pubVisibility =
    card.publication_status === "published" || card.publication_status === "preprint"
      ? card.publication_status
      : "unpublished_blind_hash_only";

  const manuscriptAnchor =
    pubVisibility === "unpublished_blind_hash_only"
      ? {
          visibility: pubVisibility,
          manuscript_sha256: card.manuscript?.content_sha256 || null,
          card_canonical_sha256: card.card_canonical_sha256 || null,
        }
      : {
          visibility: pubVisibility,
          doi: card.manuscript?.doi || null,
          arxiv_id: card.manuscript?.arxiv_id || null,
          pmcid: card.manuscript?.pmcid || null,
          openalex_id: card.manuscript?.openalex_id || null,
          manuscript_sha256: card.manuscript?.content_sha256 || null,
          card_canonical_sha256: card.card_canonical_sha256 || null,
        };

  const receiptPayload = {
    schema: TRIAGE_RECEIPT_SCHEMA,
    auditor_version: TRIAGE_VERSION,
    offline_only: true,
    triage_status: status,
    highest_policy_level_met: highestLevelMet,
    policy_readiness: {
      level1_disclosure_or_exemption: level1,
      level2_nda_peer_review_escrow: level2,
      level3_open_5yr_archive: level3,
    },
    manuscript_anchor: manuscriptAnchor,
    commit_receipt_status: commitReceiptCheck.status,
    counts,
    finding_codes: [...new Set(findings.map((f) => f.code))].sort(),
    generated_at_utc: options.generatedAtUtc || new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  };

  const receiptJcs = jcsDumps(receiptPayload);
  const receiptSha256 = sha256Hex(Buffer.from(`TRIZA-TRIAGE-RECEIPT-V1\n${receiptJcs}`, "utf8"));
  let publicReceipt = {
    schema: TRIAGE_RECEIPT_SCHEMA,
    receipt_payload: receiptPayload,
    receipt_sha256: receiptSha256,
    privacy_attestation: "zero_manuscript_text_zero_pii_jcs_rfc8785_offline_verifiable",
  };

  const piiHits = scanForPiiOrSecrets(publicReceipt);
  if (piiHits.length > 0) {
    publicReceipt = null;
    findings.push({
      code: "RECEIPT_PII_REDACTION_BLOCKED",
      severity: "HARD",
      category: "privacy",
      target: "publicReceipt",
      message: `Fail-closed PII/secret scanner blocked public receipt emission (${piiHits.map((h) => h.code).join(", ")}).`,
      remediation: "Remove emails, secrets, or local filesystem paths from public identifier fields before emitting a shareable receipt.",
    });
  }

  const summaryMarkdown = formatLineageTriageMarkdown({
    status,
    highestLevelMet,
    level1,
    level2,
    level3,
    counts,
    findings,
    card,
    publicReceipt,
  });

  return {
    schema: TRIAGE_REPORT_SCHEMA,
    version: TRIAGE_VERSION,
    offlineOnly: true,
    status,
    journalPolicyReadiness: {
      level1_disclosure_or_exemption: level1,
      level2_nda_peer_review_escrow: level2,
      level3_open_5yr_archive: level3,
      highestLevelMet,
    },
    commitReceiptCheck,
    counts,
    findings,
    draftLineageCard: card,
    publicReceipt,
    summaryMarkdown,
  };
}

/**
 * Pure offline verifier for `triza.lineage_triage_receipt.v1` (Node.js / Browser compatible).
 * Designed to drop directly into `https://triza.cn/tic/` zero-upload frontend verification page.
 */
export function verifyTriageReceipt(receiptObj) {
  const errors = [];
  if (!receiptObj || typeof receiptObj !== "object") {
    return { valid: false, expected_sha256: null, provided_sha256: null, pii_clean: false, errors: ["Receipt is not an object"] };
  }
  if (receiptObj.schema !== TRIAGE_RECEIPT_SCHEMA) {
    errors.push(`Unexpected receipt schema: ${receiptObj.schema}`);
  }
  if (!receiptObj.receipt_payload || typeof receiptObj.receipt_payload !== "object") {
    errors.push("Missing receipt_payload");
  }
  const provided = String(receiptObj.receipt_sha256 || "");
  if (!SHA256_HEX_RE.test(provided)) {
    errors.push("Malformed receipt_sha256 (must be 64-char lowercase hex)");
  }
  let expected = null;
  if (receiptObj.receipt_payload && typeof receiptObj.receipt_payload === "object") {
    try {
      const jcs = jcsDumps(receiptObj.receipt_payload);
      expected = sha256Hex(Buffer.from(`TRIZA-TRIAGE-RECEIPT-V1\n${jcs}`, "utf8"));
      if (provided && expected !== provided) {
        errors.push(`Digest mismatch: expected ${expected}, provided ${provided}`);
      }
    } catch (err) {
      errors.push(`JCS canonicalization failed: ${err.message}`);
    }
  }
  const piiHits = scanForPiiOrSecrets(receiptObj);
  if (piiHits.length > 0) {
    errors.push(`PII/secret leak detected: ${piiHits.map((h) => h.code).join(", ")}`);
  }
  return {
    valid: errors.length === 0 && Boolean(expected) && expected === provided,
    expected_sha256: expected,
    provided_sha256: provided || null,
    pii_clean: piiHits.length === 0,
    errors,
  };
}

export function formatLineageTriageMarkdown(ctx) {
  const lines = [];
  const badge =
    ctx.status === "PASS_READY"
      ? "✅ PASS_READY（通过预检）"
      : ctx.status === "BLOCK_CRITICAL_RISK"
        ? "🛑 BLOCK_CRITICAL_RISK（检出致命风险，暂缓投稿）"
        : "⚠️ WARN_GAPS_FOUND（存在待补证据缺口/提醒）";

  lines.push("## 投稿前血脉体检与 `LineageCard (+L)` 就绪度回执（100% 本地离线）");
  lines.push("");
  lines.push(`- **预检结论**：${badge}`);
  lines.push(
    `- **三阶期刊政策就绪度**：最高达标 **Level ${ctx.highestLevelMet} / 3**（Level 1 披露/豁免：${ctx.level1 ? "✅" : "❌"} · Level 2 审稿 NDA 托管：${ctx.level2 ? "✅" : "❌"} · Level 3 发表后 ≥5 年开放归档：${ctx.level3 ? "✅" : "❌"}）`
  );
  lines.push(
    `- **血脉结构汇总**：总引文边 **${ctx.counts.total_cited_links}**（方法段 ` +
      `\`E1-text\` **${ctx.counts.e1_text_method_links}** · 方法段外含用法词灰区 **${ctx.counts.gray_zone_usage_outside_methods}** · 背景 **${ctx.counts.e1_background_links}** · 未定位 \`R1\` **${ctx.counts.r1_unlocated_links}**）· 软件依赖 \`E1-exec\` **${ctx.counts.e1_exec_software_links}** · 已撤稿核心依赖 **${ctx.counts.retracted_core_links}**`
  );
  if (ctx.publicReceipt) {
    lines.push(
      `- **零泄露可验真回执摘要（RFC 8785 JCS SHA-256）**：\`${ctx.publicReceipt.receipt_sha256}\`（可见性：\`${ctx.publicReceipt.receipt_payload.manuscript_anchor.visibility}\`，**0 稿件正文 / 0 PII**，可离线发给期刊编辑部或粘贴至 \`https://triza.cn/tic/\` 验真）`
    );
  }

  if (ctx.findings.length > 0) {
    lines.push("");
    lines.push("| 级别 | 类别 | 对象 | 检出问题 | 投稿前建议修复动作 |");
    lines.push("|---|---|---|---|---|");
    for (const f of ctx.findings.slice(0, 20)) {
      const sev = f.severity === "HARD" ? "🛑 HARD" : "⚠️ WARN";
      const esc = (s) => String(s || "").replace(/\|/g, "\\|").replace(/\n/g, " ");
      lines.push(`| ${sev} | \`${esc(f.code)}\` | ${esc(f.target)} | ${esc(f.message)} | ${esc(f.remediation)} |`);
    }
    if (ctx.findings.length > 20) {
      lines.push(`| … | — | 其余 ${ctx.findings.length - 20} 条 | 完整清单见 JSON 报告 \`lineageTriage.findings\` | — |`);
    }
  } else {
    lines.push("");
    lines.push("- 🎉 未检出撤稿依赖、证据锚点缺失或软件版本漂移风险，`LineageCard (+L)` 可直接附于稿件附录或审稿 NDA 托管通道。");
  }
  return lines.join("\n");
}
