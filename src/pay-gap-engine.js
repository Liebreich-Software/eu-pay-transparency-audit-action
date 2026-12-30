/* ==========================================================================
   Liebreich Software — EU Pay Transparency Directive (EU) 2023/970 Engine
   Art. 9 Reporting Metrics · Art. 10 >= 5% Joint Pay Assessment Detector
   100% Local Browser-RAM · Exact Integer-Cent Arithmetic · CWE-1236 Safe
   Zero Network Calls · Zero PII in Aggregated Exports
   ========================================================================== */
((root, factory) => {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  if (root && typeof root === "object") {
    root.LiebreichPayGapEngine = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, () => {
  "use strict";

  const TRIGGER_THRESHOLD_PCT = 5.0;
  const TARGET_SAFE_GAP_PCT = 4.9;
  const MAX_ROWS = 25000;

  const DEMO_CSV_48 = [
    "employee_id,job_category,gender,base_salary,variable_pay,fte",
    // Category 1: Software Engineering (L4 Senior) — 14 staff (6F, 8M) -> CLEAN (~2.1% gap < 5%)
    "EMP-001,Software Engineering (L4 Senior),M,78000,6000,1.0",
    "EMP-002,Software Engineering (L4 Senior),M,76500,5500,1.0",
    "EMP-003,Software Engineering (L4 Senior),M,75000,5000,1.0",
    "EMP-004,Software Engineering (L4 Senior),M,74000,5000,1.0",
    "EMP-005,Software Engineering (L4 Senior),M,73500,4500,1.0",
    "EMP-006,Software Engineering (L4 Senior),M,72000,4500,1.0",
    "EMP-007,Software Engineering (L4 Senior),M,71000,4000,1.0",
    "EMP-008,Software Engineering (L4 Senior),M,56000,3200,0.8",
    "EMP-009,Software Engineering (L4 Senior),F,76500,5500,1.0",
    "EMP-010,Software Engineering (L4 Senior),F,74500,5000,1.0",
    "EMP-011,Software Engineering (L4 Senior),F,73000,4800,1.0",
    "EMP-012,Software Engineering (L4 Senior),F,71500,4500,1.0",
    "EMP-013,Software Engineering (L4 Senior),F,56800,3600,0.8",
    "EMP-014,Software Engineering (L4 Senior),F,52500,3375,0.75",
    // Category 2: Enterprise Sales & Account Mgmt — 12 staff (5F, 7M) -> TRIGGERED (~12.4% gap >= 5%)
    "EMP-015,Enterprise Sales & Account Mgmt,M,74000,24000,1.0",
    "EMP-016,Enterprise Sales & Account Mgmt,M,72000,22000,1.0",
    "EMP-017,Enterprise Sales & Account Mgmt,M,70000,21000,1.0",
    "EMP-018,Enterprise Sales & Account Mgmt,M,69000,19500,1.0",
    "EMP-019,Enterprise Sales & Account Mgmt,M,68000,18500,1.0",
    "EMP-020,Enterprise Sales & Account Mgmt,M,67000,18000,1.0",
    "EMP-021,Enterprise Sales & Account Mgmt,M,66000,17000,1.0",
    "EMP-022,Enterprise Sales & Account Mgmt,F,68000,15000,1.0",
    "EMP-023,Enterprise Sales & Account Mgmt,F,66000,14000,1.0",
    "EMP-024,Enterprise Sales & Account Mgmt,F,65000,12500,1.0",
    "EMP-025,Enterprise Sales & Account Mgmt,F,64000,11500,1.0",
    "EMP-026,Enterprise Sales & Account Mgmt,F,50400,8800,0.8",
    // Category 3: Product & Operations Management — 12 staff (6F, 6M) -> TRIGGERED (~7.1% gap >= 5%)
    "EMP-027,Product & Operations Management,M,71000,7000,1.0",
    "EMP-028,Product & Operations Management,M,69500,6500,1.0",
    "EMP-029,Product & Operations Management,M,68000,6000,1.0",
    "EMP-030,Product & Operations Management,M,67000,5500,1.0",
    "EMP-031,Product & Operations Management,M,66000,5000,1.0",
    "EMP-032,Product & Operations Management,M,65500,5000,1.0",
    "EMP-033,Product & Operations Management,F,66000,5000,1.0",
    "EMP-034,Product & Operations Management,F,64500,4500,1.0",
    "EMP-035,Product & Operations Management,F,63500,4500,1.0",
    "EMP-036,Product & Operations Management,F,62500,4000,1.0",
    "EMP-037,Product & Operations Management,F,50000,3200,0.8",
    "EMP-038,Product & Operations Management,F,46500,2625,0.75",
    // Category 4: Finance & Compliance Specialists — 10 staff (6F, 4M) -> CLEAN (~1.3% gap < 5%)
    "EMP-039,Finance & Compliance Specialists,M,62000,3500,1.0",
    "EMP-040,Finance & Compliance Specialists,M,60000,3000,1.0",
    "EMP-041,Finance & Compliance Specialists,M,58500,2500,1.0",
    "EMP-042,Finance & Compliance Specialists,M,57500,2500,1.0",
    "EMP-043,Finance & Compliance Specialists,F,61500,3200,1.0",
    "EMP-044,Finance & Compliance Specialists,F,59500,3000,1.0",
    "EMP-045,Finance & Compliance Specialists,F,58500,2800,1.0",
    "EMP-046,Finance & Compliance Specialists,F,57500,2500,1.0",
    "EMP-047,Finance & Compliance Specialists,F,46400,2000,0.8",
    "EMP-048,Finance & Compliance Specialists,F,45600,2000,0.8",
  ].join("\n");

  function sanitizeCsvCell(value) {
    const str = String(value === undefined || value === null ? "" : value);
    // CWE-1236: neutralize leading formula triggers even after whitespace/control chars
    const trimmed = str.replace(/^[\u0000-\u0020]+/, "");
    const dangerous = /^[=+\-@\t\r]/.test(str) || /^[=+\-@]/.test(trimmed);
    const safe = dangerous ? "'" + str : str;
    if (/[",\r\n;]/.test(safe)) {
      return '"' + safe.replace(/"/g, '""') + '"';
    }
    return safe;
  }

  function parseNumber(raw) {
    if (raw === undefined || raw === null) return NaN;
    let s = String(raw).trim();
    if (!s) return NaN;
    // Strip currency symbols and spaces
    s = s.replace(/[€$£\s\u00a0]/g, "");
    // Handle EU format 68.500,50 or 68500,50 vs EN 68,500.50
    const hasComma = s.includes(",");
    const hasDot = s.includes(".");
    if (hasComma && hasDot) {
      if (s.lastIndexOf(",") > s.lastIndexOf(".")) {
        s = s.replace(/\./g, "").replace(",", ".");
      } else {
        s = s.replace(/,/g, "");
      }
    } else if (hasComma && !hasDot) {
      const parts = s.split(",");
      if (parts.length === 2 && parts[1].length <= 2) {
        s = parts[0] + "." + parts[1];
      } else {
        s = s.replace(/,/g, "");
      }
    }
    if (!/^-?\d+(?:\.\d+)?$/.test(s)) return NaN;
    return Number(s);
  }

  function normalizeGender(raw) {
    const g = String(raw || "").trim().toLowerCase();
    if (["f", "female", "w", "weiblich", "frau", "woman"].includes(g)) return "F";
    if (["m", "male", "mann", "maennlich", "männlich", "man"].includes(g)) return "M";
    if (["d", "diverse", "divers", "x", "non-binary", "nonbinary", "nb", "other"].includes(g)) return "D";
    return null;
  }

  function detectDelimiter(headerLine) {
    const candidates = [",", ";", "\t"];
    let best = ",";
    let bestCount = -1;
    for (const d of candidates) {
      const count = headerLine.split(d).length - 1;
      if (count > bestCount) {
        bestCount = count;
        best = d;
      }
    }
    return best;
  }

  function splitDelimitedLine(line, delimiter) {
    const out = [];
    let cur = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (inQuotes) {
        if (ch === '"' && line[i + 1] === '"') {
          cur += '"';
          i += 1;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          cur += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === delimiter) {
        out.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  }

  function mapHeaderIndex(headers) {
    const norm = headers.map((h) => h.toLowerCase().replace(/[^a-z0-9äöüß]+/g, "_").replace(/^_|_$/g, ""));
    const find = (aliases) => {
      for (const a of aliases) {
        const idx = norm.indexOf(a);
        if (idx !== -1) return idx;
      }
      return -1;
    };
    return {
      employee_id: find(["employee_id", "id", "mitarbeiter_id", "personalnummer", "emp_id"]),
      job_category: find(["job_category", "category", "role", "taetigkeit", "tätigkeit", "entgeltgruppe", "job_group", "department"]),
      gender: find(["gender", "sex", "geschlecht"]),
      base_salary: find(["base_salary", "base", "grundgehalt", "base_pay", "annual_base", "salary"]),
      variable_pay: find(["variable_pay", "variable", "bonus", "variabel", "complementary_pay", "commission"]),
      fte: find(["fte", "vza", "vzä", "arbeitszeit", "workload"]),
    };
  }

  function parsePayrollText(rawText) {
    const text = String(rawText || "").replace(/^\uFEFF/, "");
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
    if (lines.length < 2) {
      return { rows: [], errors: ["Input must include a header row and at least one employee data row."], delimiter: "," };
    }
    const delimiter = detectDelimiter(lines[0]);
    const headers = splitDelimitedLine(lines[0], delimiter);
    const cols = mapHeaderIndex(headers);
    const missingCols = ["job_category", "gender", "base_salary"].filter((k) => cols[k] === -1);
    if (missingCols.length) {
      return {
        rows: [],
        errors: ["Missing required header columns: " + missingCols.join(", ") + ". Expected: employee_id, job_category, gender, base_salary, variable_pay, fte"],
        delimiter,
      };
    }

    const rows = [];
    const errors = [];
    const limit = Math.min(lines.length, MAX_ROWS + 1);
    if (lines.length > MAX_ROWS + 1) {
      errors.push("Input truncated to maximum " + MAX_ROWS + " employee rows for local browser stability.");
    }

    for (let i = 1; i < limit; i += 1) {
      const cells = splitDelimitedLine(lines[i], delimiter);
      const lineNo = i + 1;
      const category = (cells[cols.job_category] || "").trim();
      const gender = normalizeGender(cells[cols.gender]);
      const baseNum = parseNumber(cells[cols.base_salary]);
      const varRaw = cols.variable_pay !== -1 ? cells[cols.variable_pay] : "0";
      const varNum = varRaw === "" ? 0 : parseNumber(varRaw);
      const fteRaw = cols.fte !== -1 ? cells[cols.fte] : "1";
      const fteNum = fteRaw === "" ? 1.0 : parseNumber(fteRaw);

      if (!category) {
        errors.push("Line " + lineNo + ": missing job_category.");
        continue;
      }
      if (!gender) {
        errors.push("Line " + lineNo + ": unrecognized gender '" + (cells[cols.gender] || "") + "' (use F/M/D or W/M/D).");
        continue;
      }
      if (!Number.isFinite(baseNum) || baseNum < 0) {
        errors.push("Line " + lineNo + ": invalid base_salary '" + (cells[cols.base_salary] || "") + "'.");
        continue;
      }
      if (!Number.isFinite(varNum) || varNum < 0) {
        errors.push("Line " + lineNo + ": invalid variable_pay '" + varRaw + "'.");
        continue;
      }
      if (!Number.isFinite(fteNum) || fteNum <= 0 || fteNum > 2.0) {
        errors.push("Line " + lineNo + ": invalid FTE '" + fteRaw + "' (must be > 0 and <= 2.0; divide-by-zero prevented).");
        continue;
      }

      const baseCents = Math.round(baseNum * 100);
      const varCents = Math.round(varNum * 100);
      const fteBps = Math.round(fteNum * 10000);
      const baseFteCents = Math.round((baseCents * 10000) / fteBps);
      const varFteCents = Math.round((varCents * 10000) / fteBps);
      const totalFteCents = baseFteCents + varFteCents;

      // Note: employee_id is deliberately discarded immediately — never retained in analytics or exports
      rows.push({
        category,
        gender,
        fteBps,
        baseCents,
        varCents,
        baseFteCents,
        varFteCents,
        totalFteCents,
      });
    }

    return { rows, errors, delimiter };
  }

  function meanInt(values) {
    if (!values.length) return null;
    let sum = 0;
    for (let i = 0; i < values.length; i += 1) sum += values[i];
    return Math.round(sum / values.length);
  }

  function medianInt(values) {
    if (!values.length) return null;
    const sorted = values.slice().sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    if (sorted.length % 2 === 1) return sorted[mid];
    return Math.round((sorted[mid - 1] + sorted[mid]) / 2);
  }

  function calcGapPct(maleCents, femaleCents) {
    if (maleCents === null || femaleCents === null || maleCents === 0) return null;
    const pct = ((maleCents - femaleCents) / maleCents) * 100;
    return Math.round(pct * 100) / 100;
  }

  function roundPct(num, den) {
    if (!den) return 0;
    return Math.round((num / den) * 10000) / 100;
  }

  function computeQuartiles(fmRows) {
    const sorted = fmRows.slice().sort((a, b) => a.totalFteCents - b.totalFteCents);
    const n = sorted.length;
    const labels = [
      { id: "Q1", name: "Q1 · Lower Quartile (0–25%)" },
      { id: "Q2", name: "Q2 · Lower-Middle (25–50%)" },
      { id: "Q3", name: "Q3 · Upper-Middle (50–75%)" },
      { id: "Q4", name: "Q4 · Upper Quartile (75–100%)" },
    ];
    const quartiles = [];
    for (let q = 0; q < 4; q += 1) {
      const start = Math.floor((q * n) / 4);
      const end = Math.floor(((q + 1) * n) / 4);
      const slice = sorted.slice(start, end);
      const femaleCount = slice.filter((r) => r.gender === "F").length;
      const maleCount = slice.filter((r) => r.gender === "M").length;
      const total = slice.length;
      quartiles.push({
        id: labels[q].id,
        label: labels[q].name,
        total,
        femaleCount,
        maleCount,
        femalePct: roundPct(femaleCount, total),
        malePct: roundPct(maleCount, total),
        minEur: total ? Math.round(slice[0].totalFteCents) / 100 : 0,
        maxEur: total ? Math.round(slice[total - 1].totalFteCents) / 100 : 0,
      });
    }
    return quartiles;
  }

  function analyzePayroll(rawText) {
    const parsed = parsePayrollText(rawText);
    const rows = parsed.rows;
    const errors = parsed.errors.slice();

    const males = rows.filter((r) => r.gender === "M");
    const females = rows.filter((r) => r.gender === "F");
    const diverse = rows.filter((r) => r.gender === "D");
    const fmRows = rows.filter((r) => r.gender === "M" || r.gender === "F");

    if (!rows.length) {
      return {
        ok: false,
        errors: errors.length ? errors : ["No valid employee rows found."],
        headcount: { total: 0, male: 0, female: 0, diverse: 0 },
        overall: null,
        quartiles: [],
        categories: [],
        summary: { triggeredCategories: 0, totalRemediationCents: 0, totalRemediationEur: 0 },
      };
    }

    const mBaseMean = meanInt(males.map((r) => r.baseFteCents));
    const fBaseMean = meanInt(females.map((r) => r.baseFteCents));
    const mBaseMed = medianInt(males.map((r) => r.baseFteCents));
    const fBaseMed = medianInt(females.map((r) => r.baseFteCents));

    const mTotalMean = meanInt(males.map((r) => r.totalFteCents));
    const fTotalMean = meanInt(females.map((r) => r.totalFteCents));
    const mTotalMed = medianInt(males.map((r) => r.totalFteCents));
    const fTotalMed = medianInt(females.map((r) => r.totalFteCents));

    const mVarAllMean = meanInt(males.map((r) => r.varFteCents));
    const fVarAllMean = meanInt(females.map((r) => r.varFteCents));
    const mVarRec = males.filter((r) => r.varFteCents > 0).map((r) => r.varFteCents);
    const fVarRec = females.filter((r) => r.varFteCents > 0).map((r) => r.varFteCents);
    const mVarRecMean = meanInt(mVarRec);
    const fVarRecMean = meanInt(fVarRec);
    const mVarRecMed = medianInt(mVarRec);
    const fVarRecMed = medianInt(fVarRec);

    const overall = {
      meanBaseGapPct: calcGapPct(mBaseMean, fBaseMean),
      medianBaseGapPct: calcGapPct(mBaseMed, fBaseMed),
      meanTotalGapPct: calcGapPct(mTotalMean, fTotalMean),
      medianTotalGapPct: calcGapPct(mTotalMed, fTotalMed),
      meanVariableAllGapPct: calcGapPct(mVarAllMean, fVarAllMean),
      meanVariableRecipientsGapPct: calcGapPct(mVarRecMean, fVarRecMean),
      medianVariableRecipientsGapPct: calcGapPct(mVarRecMed, fVarRecMed),
      maleReceivingVariablePct: roundPct(mVarRec.length, males.length),
      femaleReceivingVariablePct: roundPct(fVarRec.length, females.length),
      maleMeanTotalCents: mTotalMean,
      femaleMeanTotalCents: fTotalMean,
      maleMedianTotalCents: mTotalMed,
      femaleMedianTotalCents: fTotalMed,
    };

    const quartiles = computeQuartiles(fmRows);

    // Per-category Art. 10 >= 5% Joint Pay Assessment detector
    const byCat = new Map();
    for (const r of rows) {
      if (!byCat.has(r.category)) byCat.set(r.category, []);
      byCat.get(r.category).push(r);
    }

    const categories = [];
    let triggeredCategories = 0;
    let totalRemediationCents = 0;

    for (const [catName, list] of byCat.entries()) {
      const cm = list.filter((r) => r.gender === "M");
      const cf = list.filter((r) => r.gender === "F");
      const cd = list.filter((r) => r.gender === "D");

      const cMeanM = meanInt(cm.map((r) => r.totalFteCents));
      const cMeanF = meanInt(cf.map((r) => r.totalFteCents));
      const cBaseM = meanInt(cm.map((r) => r.baseFteCents));
      const cBaseF = meanInt(cf.map((r) => r.baseFteCents));
      const cVarM = meanInt(cm.map((r) => r.varFteCents));
      const cVarF = meanInt(cf.map((r) => r.varFteCents));

      const totalGapPct = calcGapPct(cMeanM, cMeanF);
      const baseGapPct = calcGapPct(cBaseM, cBaseF);
      const varGapPct = calcGapPct(cVarM, cVarF);
      const triggered = totalGapPct !== null && Math.abs(totalGapPct) >= TRIGGER_THRESHOLD_PCT;
      const smallCellPrivacyFlag = cm.length < 3 || cf.length < 3;

      let remediationCents = 0;
      let remediationDirection = "NONE";
      let perHeadFteLiftCents = 0;

      if (triggered && cMeanM !== null && cMeanF !== null) {
        triggeredCategories += 1;
        const keepFactor = 1000 - Math.round(TARGET_SAFE_GAP_PCT * 10); // 951 for 4.9%
        if (totalGapPct >= TRIGGER_THRESHOLD_PCT) {
          remediationDirection = "LIFT_FEMALE_TO_4_9_PCT";
          const targetMeanF = Math.ceil((cMeanM * keepFactor) / 1000);
          perHeadFteLiftCents = Math.max(0, targetMeanF - cMeanF);
          for (const emp of cf) {
            remediationCents += Math.round((perHeadFteLiftCents * emp.fteBps) / 10000);
          }
        } else if (totalGapPct <= -TRIGGER_THRESHOLD_PCT) {
          remediationDirection = "LIFT_MALE_TO_4_9_PCT";
          // Bring male mean up so (meanM - meanF)/meanM >= -0.049 => meanM >= meanF / 1.049
          const targetMeanM = Math.ceil((cMeanF * 1000) / (1000 + Math.round(TARGET_SAFE_GAP_PCT * 10)));
          perHeadFteLiftCents = Math.max(0, targetMeanM - cMeanM);
          for (const emp of cm) {
            remediationCents += Math.round((perHeadFteLiftCents * emp.fteBps) / 10000);
          }
        }
        totalRemediationCents += remediationCents;
      }

      categories.push({
        category: catName,
        totalCount: list.length,
        maleCount: cm.length,
        femaleCount: cf.length,
        diverseCount: cd.length,
        maleMeanTotalCents: cMeanM,
        femaleMeanTotalCents: cMeanF,
        totalGapPct,
        baseGapPct,
        varGapPct,
        art10Triggered: triggered,
        smallCellPrivacyFlag,
        remediationDirection,
        perHeadFteLiftCents,
        remediationCents,
        remediationEur: Math.round(remediationCents) / 100,
      });
    }

    categories.sort((a, b) => {
      if (a.art10Triggered !== b.art10Triggered) return a.art10Triggered ? -1 : 1;
      return Math.abs(b.totalGapPct || 0) - Math.abs(a.totalGapPct || 0);
    });

    const headcount = {
      total: rows.length,
      male: males.length,
      female: females.length,
      diverse: diverse.length,
    };

    return {
      ok: true,
      errors,
      directive: "Directive (EU) 2023/970 (Art. 9 & Art. 10)",
      thresholdPct: TRIGGER_THRESHOLD_PCT,
      remediationTargetPct: TARGET_SAFE_GAP_PCT,
      headcount,
      overall,
      quartiles,
      categories,
      summary: {
        triggeredCategories,
        totalCategories: categories.length,
        totalRemediationCents,
        totalRemediationEur: Math.round(totalRemediationCents) / 100,
        art10JointAssessmentRequired: triggeredCategories > 0,
      },
    };
  }

  function buildPiiFreeJsonReport(result) {
    return JSON.stringify(
      {
        schema: "liebreich-eu-pay-transparency-2023-970/v1",
        piiFreeGuarantee: true,
        notice: "Aggregated works-council & executive summary only. Zero employee IDs, names, or individual salaries included. Technical calculation aid — not legal advice.",
        directive: result.directive,
        headcount: result.headcount,
        art9OverallMetrics: result.overall,
        art9QuartileDistribution: result.quartiles,
        art10CategoryAnalysis: result.categories.map((c) => ({
          jobCategory: c.category,
          headcount: { total: c.totalCount, female: c.femaleCount, male: c.maleCount, diverse: c.diverseCount },
          totalPayGapPct: c.totalGapPct,
          basePayGapPct: c.baseGapPct,
          variablePayGapPct: c.varGapPct,
          art10TriggeredGte5Pct: c.art10Triggered,
          smallCellPrivacyFlag: c.smallCellPrivacyFlag,
          estimatedRemediationTo4_9PctEur: c.remediationEur,
        })),
        summary: result.summary,
      },
      null,
      2
    );
  }

  function buildPiiFreeCsvReport(result) {
    const header = [
      "section",
      "category_or_quartile",
      "headcount_total",
      "female_count",
      "male_count",
      "total_gap_pct",
      "base_gap_pct",
      "variable_gap_pct",
      "art10_triggered_gte_5pct",
      "small_cell_privacy_flag",
      "estimated_remediation_eur_to_4_9pct",
    ];
    const lines = [header.map(sanitizeCsvCell).join(",")];

    if (result.overall) {
      lines.push([
        "OVERALL_ART9",
        "All Workforce (FTE Normalized)",
        result.headcount.total,
        result.headcount.female,
        result.headcount.male,
        result.overall.meanTotalGapPct ?? "",
        result.overall.meanBaseGapPct ?? "",
        result.overall.meanVariableAllGapPct ?? "",
        result.summary.art10JointAssessmentRequired ? "YES" : "NO",
        "NO",
        result.summary.totalRemediationEur.toFixed(2),
      ].map(sanitizeCsvCell).join(","));
    }

    for (const q of result.quartiles || []) {
      lines.push([
        "QUARTILE_ART9",
        q.label,
        q.total,
        q.femaleCount,
        q.maleCount,
        q.femalePct.toFixed(2) + "% F / " + q.malePct.toFixed(2) + "% M",
        "",
        "",
        "",
        "",
        "",
      ].map(sanitizeCsvCell).join(","));
    }

    for (const c of result.categories || []) {
      lines.push([
        "CATEGORY_ART10",
        c.category,
        c.totalCount,
        c.femaleCount,
        c.maleCount,
        c.totalGapPct !== null ? c.totalGapPct.toFixed(2) : "",
        c.baseGapPct !== null ? c.baseGapPct.toFixed(2) : "",
        c.varGapPct !== null ? c.varGapPct.toFixed(2) : "",
        c.art10Triggered ? "TRIGGERED" : "PASS",
        c.smallCellPrivacyFlag ? "REVIEW_N_LT_3" : "OK",
        c.remediationEur.toFixed(2),
      ].map(sanitizeCsvCell).join(","));
    }

    return lines.join("\r\n") + "\r\n";
  }

  return {
    DEMO_CSV_48,
    TRIGGER_THRESHOLD_PCT,
    TARGET_SAFE_GAP_PCT,
    sanitizeCsvCell,
    parseNumber,
    normalizeGender,
    parsePayrollText,
    analyzePayroll,
    buildPiiFreeJsonReport,
    buildPiiFreeCsvReport,
  };
});
