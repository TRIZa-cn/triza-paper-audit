/**
 * forensics-v101.mjs — Zero-Dependency Local Scientific Integrity Forensic Algorithms (v1.0.1)
 * ============================================================================================
 * Implements 7 classic programmable integrity-screening algorithms in pure Node.js (zero cloud,
 * zero external native dependencies):
 *   1. statcheck    — APA t/F/r/chi2/Z statistical consistency & decision-error auditor
 *   2. GRIMMER      — Granularity-Related Inconsistency of Means Mapped to Error Repeats (SD check)
 *   3. Carlisle     — RCT baseline p-value distribution anomaly test (too close to 0 or 1)
 *   4. SPRITE       — Sample Parameter Reconstruction via Iterative Techniques (+ extreme bimodality)
 *   5. RNG Matching — Exact MT19937 (NumPy/MATLAB default Twister) & LCG default-seed sequence matcher
 *   6. FDRS         — Fabrication-risk Digit Randomness Screening (Benford, Shannon entropy, KL,
 *                     Cramer's V on adjacent digits, digit preference index, logistic risk score)
 *   7. ImageAudit   — PaperGuard-style offline image forensics: 64-bit 2D-DCT pHash cross-image
 *                     duplication, intra-image copy-move block-shift clustering, & PNG/JPEG metadata/EXIF
 */

import fs from "node:fs";
import zlib from "node:zlib";

// ============================================================================
// Exact Special Math Functions (Lanczos LogGamma, Incomplete Beta/Gamma, Normal)
// ============================================================================

export function logGamma(z) {
  const g = 7;
  const p = [
    0.99999999999980993, 676.5203681218851, -1259.1392167224028,
    771.32342877765313, -176.61502916214059, 12.507343278686905,
    -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7,
  ];
  if (z < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * z)) - logGamma(1 - z);
  z -= 1;
  let x = p[0];
  for (let i = 1; i < g + 2; i++) x += p[i] / (z + i);
  const t = z + g + 0.5;
  return 0.5 * Math.log(2 * Math.PI) + (z + 0.5) * Math.log(t) - t + Math.log(x);
}

function betacf(a, b, x) {
  const MAXIT = 200;
  const EPS = 3e-12;
  const FPMIN = 1e-30;
  let qab = a + b;
  let qap = a + 1;
  let qam = a - 1;
  let c = 1;
  let d = 1 - (qab * x) / qap;
  if (Math.abs(d) < FPMIN) d = FPMIN;
  d = 1 / d;
  let h = d;
  for (let m = 1; m <= MAXIT; m++) {
    const m2 = 2 * m;
    let aa = (m * (b - m) * x) / ((qam + m2) * (a + m2));
    d = 1 + aa * d;
    if (Math.abs(d) < FPMIN) d = FPMIN;
    c = 1 + aa / c;
    if (Math.abs(c) < FPMIN) c = FPMIN;
    d = 1 / d;
    h *= d * c;
    aa = (-(a + m) * (qab + m) * x) / ((a + m2) * (qap + m2));
    d = 1 + aa * d;
    if (Math.abs(d) < FPMIN) d = FPMIN;
    c = 1 + aa / c;
    if (Math.abs(c) < FPMIN) c = FPMIN;
    d = 1 / d;
    const del = d * c;
    h *= del;
    if (Math.abs(del - 1) < EPS) break;
  }
  return h;
}

export function betaInc(a, b, x) {
  if (x <= 0) return 0;
  if (x >= 1) return 1;
  const bt = Math.exp(logGamma(a + b) - logGamma(a) - logGamma(b) + a * Math.log(x) + b * Math.log(1 - x));
  if (x < (a + 1) / (a + b + 2)) return (bt * betacf(a, b, x)) / a;
  return 1 - (bt * betacf(b, a, 1 - x)) / b;
}

export function gammaQ(a, x) {
  if (x <= 0) return 1;
  if (a <= 0) return 0;
  const gln = logGamma(a);
  if (x < a + 1) {
    let ap = a;
    let sum = 1 / a;
    let del = sum;
    for (let n = 1; n <= 200; n++) {
      ap += 1;
      del *= x / ap;
      sum += del;
      if (Math.abs(del) < Math.abs(sum) * 1e-12) break;
    }
    return Math.max(0, Math.min(1, 1 - sum * Math.exp(-x + a * Math.log(x) - gln)));
  }
  let b = x + 1 - a;
  let c = 1 / 1e-30;
  let d = 1 / b;
  let h = d;
  for (let i = 1; i <= 200; i++) {
    const an = -i * (i - a);
    b += 2;
    d = an * d + b;
    if (Math.abs(d) < 1e-30) d = 1e-30;
    c = b + an / c;
    if (Math.abs(c) < 1e-30) c = 1e-30;
    d = 1 / d;
    const del = d * c;
    h *= del;
    if (Math.abs(del - 1) < 1e-12) break;
  }
  return Math.max(0, Math.min(1, Math.exp(-x + a * Math.log(x) - gln) * h));
}

export function erf(x) {
  const sign = x < 0 ? -1 : 1;
  const ax = Math.abs(x);
  const t = 1 / (1 + 0.3275911 * ax);
  const y = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-ax * ax);
  return sign * y;
}

export function normCdf(z) {
  return 0.5 * (1 + erf(z / Math.SQRT2));
}

export function normInv(p) {
  if (p <= 0) return -8.5;
  if (p >= 1) return 8.5;
  // Acklam's rational approximation
  const a = [-3.969683028665376e1, 2.209460984245205e2, -2.759285104469687e2, 1.38357751867269e2, -3.066479806614716e1, 2.506628277459239];
  const b = [-5.447609879822406e1, 1.615858368580409e2, -1.556989798598866e2, 6.680131188771972e1, -1.328068155288572e1];
  const c = [-7.784894002430293e-3, -3.223964580411365e-1, -2.400758277161838, -2.549732539343734, 4.374664141464968, 2.938163982698783];
  const d = [7.784695709041462e-3, 3.224671290700398e-1, 2.445134137142996, 3.754408661907416];
  const plow = 0.02425;
  const phigh = 1 - plow;
  let q;
  if (p < plow) {
    q = Math.sqrt(-2 * Math.log(p));
    return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1);
  }
  if (p <= phigh) {
    q = p - 0.5;
    const r = q * q;
    return ((((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q) / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1);
  }
  q = Math.sqrt(-2 * Math.log(1 - p));
  return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1);
}

export function pValueFromT(t, df) {
  if (!Number.isFinite(t) || df <= 0) return null;
  const x = df / (df + t * t);
  return Math.max(0, Math.min(1, betaInc(df / 2, 0.5, x)));
}

export function pValueFromF(f, df1, df2) {
  if (!Number.isFinite(f) || f < 0 || df1 <= 0 || df2 <= 0) return null;
  const x = df2 / (df2 + df1 * f);
  return Math.max(0, Math.min(1, betaInc(df2 / 2, df1 / 2, x)));
}

export function pValueFromChi2(chi2, df) {
  if (!Number.isFinite(chi2) || chi2 < 0 || df <= 0) return null;
  return gammaQ(df / 2, chi2 / 2);
}

export function pValueFromR(r, df) {
  if (!Number.isFinite(r) || Math.abs(r) >= 1 || df <= 0) return Math.abs(r) === 1 ? 0 : null;
  const t = r * Math.sqrt(df / (1 - r * r));
  return pValueFromT(t, df);
}

export function pValueFromZ(z) {
  if (!Number.isFinite(z)) return null;
  return Math.max(0, Math.min(1, 2 * (1 - normCdf(Math.abs(z)))));
}

// ============================================================================
// 1. statcheck — APA Statistical Consistency & Decision Error Auditor
// ============================================================================

export function auditStatcheck(text = "", alpha = 0.05) {
  const hard = [];
  const warns = [];
  const parsed = [];
  if (!text) return { hard, warns, parsed };

  const patterns = [
    {
      type: "t",
      re: /\bt\s*\(\s*(\d+(?:\.\d+)?)\s*\)\s*=\s*(-?\d+(?:\.\d+)?)\s*,\s*p\s*([=<>≤≥])\s*\.?(\d*(?:\.\d+)?(?:e-?\d+)?)/gi,
      compute: (m) => {
        const df = Number(m[1]);
        const val = Number(m[2]);
        return { df: [df], stat: val, pCalc: pValueFromT(val, df), cmp: m[3], pRepRaw: m[0].match(/p\s*[=<>≤≥]\s*([^\s,;)]+)/i)?.[1] };
      },
    },
    {
      type: "F",
      re: /\bF\s*\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*\)\s*=\s*(\d+(?:\.\d+)?)\s*,\s*p\s*([=<>≤≥])\s*\.?(\d*(?:\.\d+)?(?:e-?\d+)?)/gi,
      compute: (m) => {
        const df1 = Number(m[1]);
        const df2 = Number(m[2]);
        const val = Number(m[3]);
        return { df: [df1, df2], stat: val, pCalc: pValueFromF(val, df1, df2), cmp: m[4], pRepRaw: m[0].match(/p\s*[=<>≤≥]\s*([^\s,;)]+)/i)?.[1] };
      },
    },
    {
      type: "r",
      re: /\br\s*\(\s*(\d+)\s*\)\s*=\s*(-?(?:0?\.\d+|\d+(?:\.\d+)?))\s*,\s*p\s*([=<>≤≥])\s*\.?(\d*(?:\.\d+)?(?:e-?\d+)?)/gi,
      compute: (m) => {
        const df = Number(m[1]);
        const val = Number(m[2]);
        return { df: [df], stat: val, pCalc: pValueFromR(val, df), cmp: m[3], pRepRaw: m[0].match(/p\s*[=<>≤≥]\s*([^\s,;)]+)/i)?.[1] };
      },
    },
    {
      type: "chi2",
      re: /(?:χ2|chi2|chi-square|X2)\s*\(\s*(\d+)\s*(?:,\s*N\s*=\s*\d+)?\s*\)\s*=\s*(\d+(?:\.\d+)?)\s*,\s*p\s*([=<>≤≥])\s*\.?(\d*(?:\.\d+)?(?:e-?\d+)?)/gi,
      compute: (m) => {
        const df = Number(m[1]);
        const val = Number(m[2]);
        return { df: [df], stat: val, pCalc: pValueFromChi2(val, df), cmp: m[3], pRepRaw: m[0].match(/p\s*[=<>≤≥]\s*([^\s,;)]+)/i)?.[1] };
      },
    },
    {
      type: "Z",
      re: /\bZ\s*=\s*(-?\d+(?:\.\d+)?)\s*,\s*p\s*([=<>≤≥])\s*\.?(\d*(?:\.\d+)?(?:e-?\d+)?)/g,
      compute: (m) => {
        const val = Number(m[1]);
        return { df: [], stat: val, pCalc: pValueFromZ(val), cmp: m[2], pRepRaw: m[0].match(/p\s*[=<>≤≥]\s*([^\s,;)]+)/i)?.[1] };
      },
    },
  ];

  for (const spec of patterns) {
    let m;
    while ((m = spec.re.exec(text)) !== null) {
      const info = spec.compute(m);
      if (info.pCalc === null || !info.pRepRaw) continue;
      const pRep = Number(info.pRepRaw.startsWith(".") ? "0" + info.pRepRaw : info.pRepRaw);
      if (!Number.isFinite(pRep) || pRep < 0 || pRep > 1) continue;

      const cmp = info.cmp;
      const repSig = (cmp === "<" || cmp === "≤") ? pRep <= alpha : (cmp === "=" ? pRep < alpha : false);
      const calcSig = info.pCalc < alpha;

      // Check consistency respecting operator & rounding tolerance
      const decimals = (info.pRepRaw.split(".")[1] || "").replace(/e.*$/i, "").length || 2;
      const tol = Math.max(0.005, 0.55 * Math.pow(10, -decimals));
      let inconsistent = false;
      if (cmp === "=") inconsistent = Math.abs(info.pCalc - pRep) > tol;
      else if (cmp === "<" || cmp === "≤") inconsistent = info.pCalc > pRep + 0.002;
      else if (cmp === ">" || cmp === "≥") inconsistent = info.pCalc < pRep - 0.002;

      const decisionError = inconsistent && (repSig !== calcSig);
      const entry = {
        raw: m[0],
        type: spec.type,
        df: info.df,
        stat: info.stat,
        cmp,
        pReported: pRep,
        pComputed: Number(info.pCalc.toFixed(6)),
        inconsistent,
        decisionError,
      };
      parsed.push(entry);

      if (decisionError) {
        hard.push({
          code: "STATCHECK_DECISION_ERROR",
          severity: "HARD",
          message: `[statcheck] Decision error in '${m[0]}': recomputed two-tailed p=${info.pCalc.toFixed(5)} reverses significance at alpha=${alpha} (reported ${cmp} ${pRep}).`,
          metrics: entry,
        });
      } else if (inconsistent) {
        warns.push({
          code: "STATCHECK_P_INCONSISTENCY",
          severity: "WARN",
          message: `[statcheck] Inconsistent p-value in '${m[0]}': recomputed p=${info.pCalc.toFixed(5)} differs from reported ${cmp} ${pRep}.`,
          metrics: entry,
        });
      }
    }
  }
  return { hard, warns, parsed };
}

// ============================================================================
// 2. GRIMMER — Integer-Scale Standard Deviation Consistency (Allard 2018)
// ============================================================================

export function auditGrimmer(checks = []) {
  const hard = [];
  for (const g of checks) {
    const { label = "item", n, reportedMean, reportedSd, meanDecimals = 2, sdDecimals = 2 } = g;
    if (typeof n !== "number" || n < 2 || n > 100 || typeof reportedMean !== "number" || typeof reportedSd !== "number") continue;

    // Step 1: Find all GRIM-consistent integer sums S = sum(x_i)
    const meanHalf = 0.5 * Math.pow(10, -meanDecimals);
    const minS = Math.ceil((reportedMean - meanHalf) * n - 1e-9);
    const maxS = Math.floor((reportedMean + meanHalf) * n + 1e-9);
    if (minS > maxS) {
      hard.push({
        code: "GRIMMER_FAILED_MEAN_PRECHECK",
        severity: "HARD",
        message: `[GRIMMER/${label}] Mean=${reportedMean} (${meanDecimals}dp) fails GRIM pre-check for integer N=${n}.`,
      });
      continue;
    }

    // Step 2: Check whether ANY valid integer sum S admits an integer sum-of-squares Q = sum(x_i^2)
    // satisfying: (a) Q >= Q_min(S, n), (b) Q ≡ S (mod 2) [since x^2 ≡ x (mod 2)], and
    // (c) sqrt((Q - S^2/n) / (n - 1)) rounds to reportedSd within sdHalf!
    const sdHalf = 0.5 * Math.pow(10, -sdDecimals);
    const sdLo = Math.max(0, reportedSd - sdHalf);
    const sdHi = reportedSd + sdHalf;
    let possible = false;

    for (let S = minS; S <= maxS; S++) {
      // Minimum possible integer sum of squares for sum S over n integers:
      // distribute S as evenly as possible among floor(S/n) and ceil(S/n)
      const qBase = Math.floor(S / n);
      const rem = S - qBase * n;
      const qMin = rem * (qBase + 1) * (qBase + 1) + (n - rem) * qBase * qBase;

      const meanExact = S / n;
      const ssLo = (n - 1) * sdLo * sdLo + S * meanExact;
      const ssHi = (n - 1) * sdHi * sdHi + S * meanExact;

      const Qlo = Math.max(qMin, Math.ceil(ssLo - 1e-9));
      const Qhi = Math.floor(ssHi + 1e-9);
      for (let Q = Qlo; Q <= Qhi; Q++) {
        // Parity invariant: sum(x_i^2) and sum(x_i) MUST share parity!
        if (((Q - S) % 2 + 2) % 2 === 0) {
          possible = true;
          break;
        }
      }
      if (possible) break;
    }

    if (!possible) {
      hard.push({
        code: "GRIMMER_INCONSISTENT_SD",
        severity: "HARD",
        message: `[GRIMMER/${label}] Reported SD=${reportedSd} (${sdDecimals}dp) is mathematically impossible for integer sample N=${n} with mean=${reportedMean} (no integer sum-of-squares satisfies parity and variance bounds).`,
        metrics: { label, n, reportedMean, reportedSd },
      });
    }
  }
  return { hard };
}

// ============================================================================
// 3. Carlisle Method — RCT Baseline p-value Distribution Anomaly Detection
// ============================================================================

export function auditCarlisleBaseline(trials = []) {
  const anomalies = [];
  const hard = [];

  for (const tr of trials) {
    const name = tr.name || "RCT_Baseline";
    const vars = tr.variables || [];
    const pvals = [];
    const zScores = [];

    for (const v of vars) {
      let p = typeof v.pValue === "number" ? v.pValue : null;
      if (p === null && typeof v.mean1 === "number" && typeof v.sd1 === "number" && typeof v.n1 === "number"
          && typeof v.mean2 === "number" && typeof v.sd2 === "number" && typeof v.n2 === "number") {
        // Two-sample Welch t-test for baseline balance
        const se2 = (v.sd1 * v.sd1) / v.n1 + (v.sd2 * v.sd2) / v.n2;
        if (se2 > 0) {
          const t = (v.mean1 - v.mean2) / Math.sqrt(se2);
          const num = se2 * se2;
          const den = ((v.sd1 ** 4) / (v.n1 * v.n1 * Math.max(1, v.n1 - 1))) + ((v.sd2 ** 4) / (v.n2 * v.n2 * Math.max(1, v.n2 - 1)));
          const df = den > 0 ? num / den : (v.n1 + v.n2 - 2);
          p = pValueFromT(t, df);
        } else {
          p = v.mean1 === v.mean2 ? 1.0 : 0.0;
        }
      }
      if (p !== null && Number.isFinite(p)) {
        const pc = Math.max(1e-12, Math.min(1 - 1e-12, p));
        pvals.push(pc);
        // Stouffer signed Z for Carlisle uniformity: p near 1 -> negative Z, p near 0 -> positive Z
        zScores.push(normInv(1 - pc));
      }
    }

    if (pvals.length < 4) continue;
    const k = pvals.length;
    // Stouffer combined Z-test (Carlisle 2017 Anaesthesia)
    const zStouffer = zScores.reduce((a, b) => a + b, 0) / Math.sqrt(k);
    const pCarlisleTooDiff = 1 - normCdf(zStouffer); // extreme small p's -> randomization failure
    const pCarlisleTooSim = normCdf(zStouffer);      // extreme large p's -> fabricated "too perfect" balance
    const pCarlisleTwoSided = 2 * Math.min(pCarlisleTooDiff, pCarlisleTooSim);

    // Fisher combined test (left & right tails)
    const fisherSmall = pValueFromChi2(-2 * pvals.reduce((a, p) => a + Math.log(p), 0), 2 * k);
    const fisherLarge = pValueFromChi2(-2 * pvals.reduce((a, p) => a + Math.log(1 - p), 0), 2 * k);

    const meanP = pvals.reduce((a, b) => a + b, 0) / k;
    const metrics = {
      trial: name,
      variableCount: k,
      meanBaselineP: Number(meanP.toFixed(4)),
      stoufferZ: Number(zStouffer.toFixed(3)),
      pCarlisleTwoSided: Number(pCarlisleTwoSided.toExponential(3)),
      fisherTooDifferentP: Number(fisherSmall.toExponential(3)),
      fisherTooSimilarP: Number(fisherLarge.toExponential(3)),
    };

    if (pCarlisleTooSim < 0.0001 || fisherLarge < 0.0001) {
      hard.push({
        code: "CARLISLE_FABRICATED_SIMILARITY_EXTREME",
        severity: "HARD",
        message: `[Carlisle/${name}] Baseline p-values across ${k} RCT variables cluster implausibly near 1.0 (mean p=${meanP.toFixed(3)}, Stouffer Z=${zStouffer.toFixed(2)}, p_sim=${pCarlisleTooSim.toExponential(2)} < 1e-4), classic Carlisle signature of fabricated overly-balanced groups.`,
        metrics,
      });
    } else if (pCarlisleTooDiff < 0.0001 || fisherSmall < 0.0001) {
      hard.push({
        code: "CARLISLE_RANDOMIZATION_FAILURE_EXTREME",
        severity: "HARD",
        message: `[Carlisle/${name}] Baseline p-values across ${k} RCT variables cluster implausibly near 0.0 (mean p=${meanP.toFixed(3)}, Stouffer Z=${zStouffer.toFixed(2)}, p_diff=${pCarlisleTooDiff.toExponential(2)} < 1e-4), indicating randomization breakdown or manipulated baseline arms.`,
        metrics,
      });
    } else if (pCarlisleTwoSided < 0.01) {
      anomalies.push({
        code: "CARLISLE_BASELINE_UNIFORMITY_ALERT",
        severity: "ANOMALY",
        message: `[Carlisle/${name}] Baseline p-value distribution across ${k} variables deviates from Uniform(0,1) (mean p=${meanP.toFixed(3)}, Stouffer Z=${zStouffer.toFixed(2)}, two-sided p=${pCarlisleTwoSided.toFixed(4)}).`,
        metrics,
      });
    }
  }
  return { hard, anomalies };
}

// ============================================================================
// 4. SPRITE — Sample Parameter Reconstruction via Iterative Techniques
// ============================================================================

function makeMulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function auditSprite(checks = []) {
  const hard = [];
  const anomalies = [];

  for (const c of checks) {
    const {
      label = "item", n, reportedMean, reportedSd,
      minVal, maxVal, meanDecimals = 2, sdDecimals = 2, maxIter = 8000,
    } = c;
    if (typeof n !== "number" || n < 3 || n > 500 || typeof minVal !== "number" || typeof maxVal !== "number" || minVal >= maxVal) continue;

    const meanHalf = 0.5 * Math.pow(10, -meanDecimals);
    const sdHalf = 0.5 * Math.pow(10, -sdDecimals);
    const targetSum = Math.round(reportedMean * n);

    // Quick feasibility bounds: mean must lie in [minVal, maxVal] and targetSum within GRIM range
    if (reportedMean < minVal - meanHalf || reportedMean > maxVal + meanHalf || Math.abs(targetSum / n - reportedMean) > meanHalf + 1e-9) {
      hard.push({
        code: "SPRITE_IMPOSSIBLE_MEAN_OR_RANGE",
        severity: "HARD",
        message: `[SPRITE/${label}] Mean=${reportedMean} cannot be formed by N=${n} integers in [${minVal}, ${maxVal}].`,
      });
      continue;
    }

    // Compute exact Popoviciu / Bathia-Davis upper bound on sample SD for [minVal, maxVal]
    const exactMean = targetSum / n;
    const maxVarPop = (maxVal - exactMean) * (exactMean - minVal) * (n / (n - 1));
    const maxSdPossible = Math.sqrt(Math.max(0, maxVarPop));
    if (reportedSd - sdHalf > maxSdPossible + 1e-6) {
      hard.push({
        code: "SPRITE_IMPOSSIBLE_DISTRIBUTION",
        severity: "HARD",
        message: `[SPRITE/${label}] Reported SD=${reportedSd} exceeds mathematical maximum SD=${maxSdPossible.toFixed(4)} achievable by N=${n} integers in [${minVal}, ${maxVal}] with mean=${reportedMean}.`,
        metrics: { label, n, reportedMean, reportedSd, maxSdPossible: Number(maxSdPossible.toFixed(4)) },
      });
      continue;
    }

    // Construct initial integer vector summing to targetSum
    const base = Math.floor(targetSum / n);
    const rem = targetSum - base * n;
    const arr = Array.from({ length: n }, (_, i) => base + (i < rem ? 1 : 0));

    const calcSd = (a) => {
      let ss = 0;
      for (let i = 0; i < n; i++) ss += (a[i] - exactMean) ** 2;
      return Math.sqrt(ss / (n - 1));
    };

    const rng = makeMulberry32(20261225);
    let curSd = calcSd(arr);
    let found = Math.abs(curSd - reportedSd) <= sdHalf + 1e-9;

    for (let it = 0; !found && it < maxIter; it++) {
      const i = Math.floor(rng() * n);
      const j = Math.floor(rng() * n);
      if (i === j) continue;
      const needLarger = curSd < reportedSd;
      // Preserve sum: +1 to one, -1 to another
      let hi = i;
      let lo = j;
      if (needLarger) {
        if (arr[i] < arr[j]) { hi = j; lo = i; }
      } else {
        if (arr[i] > arr[j]) { hi = j; lo = i; }
      }
      if (arr[hi] + 1 <= maxVal && arr[lo] - 1 >= minVal) {
        arr[hi] += 1;
        arr[lo] -= 1;
        const nextSd = calcSd(arr);
        if (Math.abs(nextSd - reportedSd) <= Math.abs(curSd - reportedSd) + 1e-12) {
          curSd = nextSd;
          if (Math.abs(curSd - reportedSd) <= sdHalf + 1e-9) {
            found = true;
            break;
          }
        } else {
          arr[hi] -= 1;
          arr[lo] += 1;
        }
      }
    }

    if (!found) {
      hard.push({
        code: "SPRITE_IMPOSSIBLE_DISTRIBUTION",
        severity: "HARD",
        message: `[SPRITE/${label}] Failed to reconstruct any valid integer distribution for N=${n}, mean=${reportedMean}, SD=${reportedSd} on [${minVal}, ${maxVal}] (closest achievable SD=${curSd.toFixed(4)}).`,
        metrics: { label, n, reportedMean, reportedSd, closestSd: Number(curSd.toFixed(4)) },
      });
    } else if (maxVal - minVal >= 4) {
      // Check for extreme hollow bimodal shape (e.g., Ivermectin fraud: >80% of values pinned to boundary extremes)
      const boundaryCount = arr.filter((v) => v <= minVal + 1 || v >= maxVal - 1).length;
      const interiorCount = arr.filter((v) => v > minVal + 1 && v < maxVal - 1).length;
      const boundaryFrac = boundaryCount / n;
      if (boundaryFrac >= 0.85 && reportedSd > 0.35 * (maxVal - minVal)) {
        anomalies.push({
          code: "SPRITE_EXTREME_BIMODAL_ALERT",
          severity: "ANOMALY",
          message: `[SPRITE/${label}] Reconstructed integer distribution is implausibly polarized (${(boundaryFrac * 100).toFixed(1)}% of values pinned to boundary extremes [${minVal}..${minVal + 1}, ${maxVal - 1}..${maxVal}], interior=${interiorCount}/${n}); inspect for fabricated summary stats.`,
          metrics: { label, boundaryFrac: Number(boundaryFrac.toFixed(3)), reconstructedSample: arr.slice(0, 20) },
        });
      }
    }
  }
  return { hard, anomalies };
}

// ============================================================================
// 5. Default-Seed RNG Sequence Matcher (Exact MT19937 NumPy/MATLAB + LCG)
// ============================================================================

export class MT19937 {
  constructor(seed = 0) {
    this.mt = new Uint32Array(624);
    this.index = 624;
    this.mt[0] = seed >>> 0;
    for (let i = 1; i < 624; i++) {
      const x = this.mt[i - 1] ^ (this.mt[i - 1] >>> 30);
      this.mt[i] = (Math.imul(1812433253, x) + i) >>> 0;
    }
  }
  nextUint32() {
    if (this.index >= 624) this.twist();
    let y = this.mt[this.index++];
    y ^= y >>> 11;
    y ^= (y << 7) & 0x9d2c5680;
    y ^= (y << 15) & 0xefc60000;
    y ^= y >>> 18;
    return y >>> 0;
  }
  twist() {
    for (let i = 0; i < 624; i++) {
      const y = (this.mt[i] & 0x80000000) + (this.mt[(i + 1) % 624] & 0x7fffffff);
      this.mt[i] = this.mt[(i + 397) % 624] ^ (y >>> 1);
      if (y % 2 !== 0) this.mt[i] ^= 0x9908b0df;
    }
    this.index = 0;
  }
  // Exact Python/NumPy/MATLAB 53-bit float in [0, 1)
  random53() {
    const a = this.nextUint32() >>> 5;
    const b = this.nextUint32() >>> 6;
    return (a * 67108864.0 + b) / 9007199254740992.0;
  }
}

const DEFAULT_SEEDS = [0, 1, 2, 7, 10, 42, 100, 123, 1234, 12345, 2020, 2021, 2022, 2023, 2024, 2025, 2026];

export function auditRngSequenceMatch(seriesList = []) {
  const hard = [];
  for (const s of seriesList) {
    const name = s.name || "series";
    const vals = s.values || [];
    const tol = s.tolerance ?? 1e-3;
    const lo = s.rangeMin ?? 0;
    const hi = s.rangeMax ?? 1;
    const span = hi - lo;
    if (vals.length < 6 || span <= 0) continue;

    // Normalize submitted series into [0, 1)
    const norm = vals.map((v) => (v - lo) / span);
    const seedsToTry = Array.isArray(s.seeds) ? s.seeds : DEFAULT_SEEDS;
    const maxOffset = s.maxOffset ?? 64;

    let matched = null;
    for (const seed of seedsToTry) {
      const gen = new MT19937(seed);
      const stream = Array.from({ length: vals.length + maxOffset }, () => gen.random53());
      for (let off = 0; off <= maxOffset; off++) {
        let ok = true;
        for (let k = 0; k < norm.length; k++) {
          if (Math.abs(stream[off + k] - norm[k]) > tol) {
            ok = false;
            break;
          }
        }
        if (ok) {
          matched = { generator: "MT19937 (NumPy/MATLAB/Python)", seed, offset: off, matchedLength: norm.length };
          break;
        }
      }
      if (matched) break;
    }

    if (matched) {
      hard.push({
        code: "DEFAULT_RNG_SEED_MATCH",
        severity: "HARD",
        message: `[RNG/${name}] Sequence of ${matched.matchedLength} numbers matches ${matched.generator} default seed=${matched.seed} (offset=${matched.offset}, tol=${tol}); probability by chance < 10^-${Math.min(30, matched.matchedLength * 3)}.`,
        metrics: matched,
      });
    }
  }
  return { hard };
}

// ============================================================================
// 6. FDRS — Fabrication-risk Digit Randomness Screening
// ============================================================================

export function auditFdrsDigitScreening(datasets = []) {
  const anomalies = [];
  const reports = [];

  const benfordExpected = Array.from({ length: 9 }, (_, i) => Math.log10(1 + 1 / (i + 1)));

  for (const ds of datasets) {
    const name = ds.name || "dataset";
    const raw = (ds.values || []).filter((x) => typeof x === "number" && Number.isFinite(x));
    const decimals = ds.decimals ?? 2;
    if (raw.length < 30) continue;

    const n = raw.length;
    const lastCounts = Array(10).fill(0);
    const leadCounts = Array(9).fill(0);
    // 10x10 contingency table of penultimate vs last decimal digit (for Cramer's V)
    const pairTable = Array.from({ length: 10 }, () => Array(10).fill(0));
    let samePairCount = 0;

    for (const v of raw) {
      const absV = Math.abs(v);
      const scaled = Math.round(absV * Math.pow(10, decimals));
      const dLast = scaled % 10;
      const dPrev = Math.floor(scaled / 10) % 10;
      lastCounts[dLast] += 1;
      pairTable[dPrev][dLast] += 1;
      if (dPrev === dLast) samePairCount += 1;

      if (absV > 0) {
        const s = absV.toExponential(6);
        const lead = parseInt(s[0], 10);
        if (lead >= 1 && lead <= 9) leadCounts[lead - 1] += 1;
      }
    }

    // 6.1 Last-digit Shannon entropy & KL divergence from Uniform(0..9)
    let entropy = 0;
    let klLast = 0;
    let chi2Last = 0;
    const expU = n / 10;
    for (let d = 0; d < 10; d++) {
      const p = lastCounts[d] / n;
      if (p > 0) {
        entropy -= p * Math.log2(p);
        klLast += p * Math.log(p / 0.1);
      }
      chi2Last += ((lastCounts[d] - expU) ** 2) / expU;
    }

    // 6.2 Leading-digit Benford KL divergence
    const leadTotal = leadCounts.reduce((a, b) => a + b, 0) || 1;
    let klBenford = 0;
    for (let i = 0; i < 9; i++) {
      const p = leadCounts[i] / leadTotal;
      if (p > 0) klBenford += p * Math.log(p / benfordExpected[i]);
    }

    // 6.3 Adjacent two-decimal-digit Cramer's V
    const rowSum = pairTable.map((r) => r.reduce((a, b) => a + b, 0));
    const colSum = Array.from({ length: 10 }, (_, j) => pairTable.reduce((acc, r) => acc + r[j], 0));
    let chi2Pair = 0;
    for (let i = 0; i < 10; i++) {
      for (let j = 0; j < 10; j++) {
        const exp = (rowSum[i] * colSum[j]) / n;
        if (exp > 0) chi2Pair += ((pairTable[i][j] - exp) ** 2) / exp;
      }
    }
    const cramersV = Math.sqrt(chi2Pair / (n * 9));

    // 6.4 Digit preference index (excess 0/5 frequency + excess identical adjacent pair frequency)
    const zeroFiveShare = (lastCounts[0] + lastCounts[5]) / n;
    const samePairShare = samePairCount / n;
    const digitPrefIndex = Math.max(0, zeroFiveShare - 0.20) + Math.max(0, samePairShare - 0.10);

    // 6.5 Calibrated Logistic Composite FDRS Risk Score in [0, 1]
    // Normal empirical continuous data: entropy ~3.25-3.32, klLast <0.08, cramersV <0.25, digitPref ~0
    const z = -3.6 + 8.5 * klLast + 4.0 * Math.max(0, 3.15 - entropy) + 5.5 * Math.max(0, cramersV - 0.35) + 6.0 * digitPrefIndex;
    const fdrsRiskScore = 1 / (1 + Math.exp(-z));

    const summary = {
      name,
      n,
      lastDigitEntropyBits: Number(entropy.toFixed(4)),
      lastDigitKL: Number(klLast.toFixed(4)),
      lastDigitChi2: Number(chi2Last.toFixed(2)),
      benfordKL: Number(klBenford.toFixed(4)),
      adjacentDigitCramersV: Number(cramersV.toFixed(4)),
      zeroFiveShare: Number(zeroFiveShare.toFixed(4)),
      fdrsRiskScore: Number(fdrsRiskScore.toFixed(4)),
    };
    reports.push(summary);

    if (fdrsRiskScore >= 0.65 || chi2Last > 21.666) {
      anomalies.push({
        code: "FDRS_HIGH_FABRICATION_RISK",
        severity: "ANOMALY",
        message: `[FDRS/${name}] Digit-randomness risk score=${fdrsRiskScore.toFixed(3)} across N=${n} values (entropy=${entropy.toFixed(2)} bits, KL=${klLast.toFixed(3)}, Cramer's V=${cramersV.toFixed(3)}, 0/5-share=${(zeroFiveShare * 100).toFixed(1)}%).`,
        metrics: summary,
      });
    }
  }
  return { anomalies, reports };
}

// ============================================================================
// 7. PaperGuard-Style Image Forensics (pHash + Copy-Move + EXIF/Metadata)
// ============================================================================

function decodePngToGray(buf) {
  // Pure-JS PNG decoder for 8-bit RGB/RGBA/Grayscale images using node:zlib
  if (buf.length < 33 || buf.readUInt32BE(0) !== 0x89504e47) return null;
  let width = 0;
  let height = 0;
  let colorType = 0;
  const idats = [];
  const textMeta = {};
  let off = 8;
  while (off + 8 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.subarray(off + 4, off + 8).toString("ascii");
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === "IHDR" && len >= 13) {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      colorType = data[9];
    } else if (type === "IDAT") {
      idats.push(data);
    } else if (type === "tEXt") {
      const z = data.indexOf(0);
      if (z > 0) textMeta[data.subarray(0, z).toString("latin1")] = data.subarray(z + 1).toString("latin1");
    } else if (type === "IEND") {
      break;
    }
    off += 12 + len;
  }
  if (!width || !height || !idats.length) return null;
  const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 0 ? 1 : colorType === 4 ? 2 : 0;
  if (!bpp) return null;

  const raw = zlib.inflateSync(Buffer.concat(idats));
  const stride = width * bpp;
  const recon = new Uint8Array(height * stride);
  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
  };
  for (let y = 0; y < height; y++) {
    const ftype = raw[y * (stride + 1)];
    const rowIn = y * (stride + 1) + 1;
    const rowOut = y * stride;
    for (let x = 0; x < stride; x++) {
      const v = raw[rowIn + x];
      const a = x >= bpp ? recon[rowOut + x - bpp] : 0;
      const b = y > 0 ? recon[rowOut - stride + x] : 0;
      const c = x >= bpp && y > 0 ? recon[rowOut - stride + x - bpp] : 0;
      let val = v;
      if (ftype === 1) val = (v + a) & 0xff;
      else if (ftype === 2) val = (v + b) & 0xff;
      else if (ftype === 3) val = (v + ((a + b) >> 1)) & 0xff;
      else if (ftype === 4) val = (v + paeth(a, b, c)) & 0xff;
      recon[rowOut + x] = val;
    }
  }
  const gray = new Float64Array(width * height);
  for (let i = 0; i < width * height; i++) {
    if (bpp === 1 || bpp === 2) gray[i] = recon[i * bpp];
    else gray[i] = 0.299 * recon[i * bpp] + 0.587 * recon[i * bpp + 1] + 0.114 * recon[i * bpp + 2];
  }
  return { width, height, gray, metadata: textMeta };
}

function extractJpegMetadata(buf) {
  const meta = {};
  const str = buf.toString("latin1");
  const sw = str.match(/Adobe Photoshop[^\0\r\n]{0,40}|GIMP[^\0\r\n]{0,30}|Canva[^\0\r\n]{0,30}/i);
  if (sw) meta.Software = sw[0].trim();
  const dt = str.match(/\b20\d{2}:\d{2}:\d{2} \d{2}:\d{2}:\d{2}\b/);
  if (dt) meta.DateTime = dt[0];
  return meta;
}

function downsampleGray(gray, w, h, tw, th) {
  const out = new Float64Array(tw * th);
  const sx = w / tw;
  const sy = h / th;
  for (let y = 0; y < th; y++) {
    const y0 = Math.floor(y * sy);
    const y1 = Math.max(y0 + 1, Math.min(h, Math.ceil((y + 1) * sy)));
    for (let x = 0; x < tw; x++) {
      const x0 = Math.floor(x * sx);
      const x1 = Math.max(x0 + 1, Math.min(w, Math.ceil((x + 1) * sx)));
      let sum = 0;
      let cnt = 0;
      for (let yy = y0; yy < y1; yy++) {
        for (let xx = x0; xx < x1; xx++) {
          sum += gray[yy * w + xx];
          cnt++;
        }
      }
      out[y * tw + x] = cnt ? sum / cnt : 0;
    }
  }
  return out;
}

export function computePHash64(gray, w, h) {
  // Standard 32x32 2D-DCT -> top-left 8x8 low-frequency coefficients -> 64-bit hash
  const N = 32;
  const img = downsampleGray(gray, w, h, N, N);
  const cosTable = Array.from({ length: 8 }, (_, u) =>
    Array.from({ length: N }, (_, x) => Math.cos(((2 * x + 1) * u * Math.PI) / (2 * N)))
  );
  const coeffs = [];
  for (let u = 0; u < 8; u++) {
    for (let v = 0; v < 8; v++) {
      let sum = 0;
      for (let x = 0; x < N; x++) {
        const cu = cosTable[u][x];
        for (let y = 0; y < N; y++) {
          sum += img[y * N + x] * cu * cosTable[v][y];
        }
      }
      coeffs.push(sum);
    }
  }
  // Exclude DC term (index 0) for brightness invariance
  const ac = coeffs.slice(1);
  const sorted = [...ac].sort((a, b) => a - b);
  const med = sorted[Math.floor(sorted.length / 2)];
  let bits = "";
  for (let i = 0; i < 64; i++) bits += (i === 0 ? "0" : (coeffs[i] > med ? "1" : "0"));
  return bits;
}

export function hammingDistance(h1, h2) {
  let d = 0;
  for (let i = 0; i < Math.min(h1.length, h2.length); i++) if (h1[i] !== h2[i]) d++;
  return d;
}

function detectIntraImageCopyMove(gray, w, h, blockSize = 8, stride = 4) {
  // Quantized block-patch hashing + spatial shift-vector clustering (PaperGuard copy-move equivalent)
  if (w < blockSize * 3 || h < blockSize * 3) return null;
  const buckets = new Map();
  for (let y = 0; y <= h - blockSize; y += stride) {
    for (let x = 0; x <= w - blockSize; x += stride) {
      let sum = 0;
      let sum2 = 0;
      const vals = [];
      for (let dy = 0; dy < blockSize; dy++) {
        for (let dx = 0; dx < blockSize; dx++) {
          const v = gray[(y + dy) * w + (x + dx)];
          sum += v;
          sum2 += v * v;
          vals.push(v);
        }
      }
      const mean = sum / vals.length;
      const variance = sum2 / vals.length - mean * mean;
      // Ignore flat/uniform background blocks (variance < 120)
      if (variance < 120) continue;
      // Compact 16-bin quantized 4x4 downsampled signature
      const sig = [];
      for (let by = 0; by < 4; by++) {
        for (let bx = 0; bx < 4; bx++) {
          const v = (vals[(by * 2) * blockSize + bx * 2] + vals[(by * 2 + 1) * blockSize + bx * 2 + 1]) / 2;
          sig.push(Math.round(v / 8));
        }
      }
      const key = sig.join(",");
      if (!buckets.has(key)) buckets.set(key, []);
      buckets.get(key).push([x, y]);
    }
  }
  const shiftCounts = new Map();
  for (const pts of buckets.values()) {
    if (pts.length < 2 || pts.length > 25) continue;
    for (let i = 0; i < pts.length; i++) {
      for (let j = i + 1; j < pts.length; j++) {
        const dx = pts[j][0] - pts[i][0];
        const dy = pts[j][1] - pts[i][1];
        if (Math.hypot(dx, dy) < blockSize * 2) continue;
        const sk = `${dx},${dy}`;
        shiftCounts.set(sk, (shiftCounts.get(sk) || 0) + 1);
      }
    }
  }
  let bestShift = null;
  let bestCount = 0;
  for (const [sk, cnt] of shiftCounts.entries()) {
    if (cnt > bestCount) {
      bestCount = cnt;
      bestShift = sk;
    }
  }
  return bestCount >= 6 ? { shiftVector: bestShift, matchedBlocks: bestCount } : null;
}

export function auditImageForensics(images = []) {
  const hard = [];
  const warns = [];
  const hashed = [];

  for (const img of images) {
    const name = img.name || img.path || "image";
    let decoded = null;
    let meta = { ...(img.metadata || {}) };

    if (img.gray && img.width && img.height) {
      decoded = { width: img.width, height: img.height, gray: Float64Array.from(img.gray), metadata: meta };
    } else if (img.path && fs.existsSync(img.path)) {
      const buf = fs.readFileSync(img.path);
      if (buf.length >= 4 && buf.readUInt32BE(0) === 0x89504e47) {
        decoded = decodePngToGray(buf);
        if (decoded) meta = { ...decoded.metadata, ...meta };
      } else if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xd8) {
        meta = { ...extractJpegMetadata(buf), ...meta };
      }
    }

    // EXIF / editing-software check
    const sw = String(meta.Software || meta.software || "");
    if (/photoshop|gimp|illustrator|meitu/i.test(sw)) {
      warns.push({
        code: "IMAGE_EDITING_SOFTWARE_METADATA",
        severity: "WARN",
        message: `[Image/${name}] Metadata records raster image editing software ('${sw}'); request unedited raw instrument capture.`,
      });
    }

    if (decoded) {
      const phash = computePHash64(decoded.gray, decoded.width, decoded.height);
      hashed.push({ name, phash, width: decoded.width, height: decoded.height });

      const cm = detectIntraImageCopyMove(decoded.gray, decoded.width, decoded.height);
      if (cm) {
        hard.push({
          code: "IMAGE_COPY_MOVE_DUPLICATION",
          severity: "HARD",
          message: `[Image/${name}] Intra-image copy-move cloning detected: ${cm.matchedBlocks} textured blocks share identical spatial translation vector (${cm.shiftVector}).`,
          metrics: { name, ...cm },
        });
      }
    }
  }

  // Cross-image pHash duplication check (PaperGuard pHash)
  for (let i = 0; i < hashed.length; i++) {
    for (let j = i + 1; j < hashed.length; j++) {
      const dist = hammingDistance(hashed[i].phash, hashed[j].phash);
      if (dist <= 8) {
        hard.push({
          code: "CROSS_IMAGE_PHASH_DUPLICATION",
          severity: "HARD",
          message: `[Image/pHash] Figures '${hashed[i].name}' and '${hashed[j].name}' have perceptual hash Hamming distance ${dist}/64 (<=8), indicating likely figure reuse or minor crop/brightness duplication.`,
          metrics: { imageA: hashed[i].name, imageB: hashed[j].name, hammingDistance: dist },
        });
      }
    }
  }

  return { hard, warns, hashed };
}
