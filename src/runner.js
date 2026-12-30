"use strict";

const fs = require("node:fs");
const path = require("node:path");
const engine = require("./pay-gap-engine.js");

function parseBool(val, defaultValue) {
  if (val === undefined || val === null || String(val).trim() === "") return defaultValue;
  const s = String(val).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(s)) return true;
  if (["false", "0", "no", "off"].includes(s)) return false;
  return defaultValue;
}

function fmtPct(v, locale) {
  if (v === null || v === undefined || Number.isNaN(v)) return "n/a";
  const sign = v > 0 ? "+" : "";
  const formatted = v.toFixed(2);
  return locale === "de" ? `${sign}${formatted.replace(".", ",")} %` : `${sign}${formatted}%`;
}

function fmtEur(v, locale) {
  const num = Number(v || 0);
  if (locale === "de") {
    const [whole, dec] = num.toFixed(2).split(".");
    const withSep = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ".");
    return `${withSep},${dec} €`;
  }
  const [whole, dec] = num.toFixed(2).split(".");
  const withSep = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `€${withSep}.${dec}`;
}

function escapeMd(val) {
  return String(val === undefined || val === null ? "" : val)
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

function buildMarkdownSummary(result, locale) {
  const isDe = locale === "de";
  const o = result.overall;
  const s = result.summary;
  const lines = [];

  if (isDe) {
    lines.push("## EU-Entgelttransparenzrichtlinie (EU) 2023/970 — Art. 9 & Art. 10 Prüfergebnis");
    lines.push("");
    lines.push(
      s.art10JointAssessmentRequired
        ? `> **Art.-10-Auslöser aktiv:** **${s.triggeredCategories} von ${s.totalCategories}** Entgeltgruppen überschreiten die **5,0-%-Schwelle** (geschätztes Anpassungsbudget auf 4,9 %: **${fmtEur(s.totalRemediationEur, "de")}** / Jahr).`
        : `> **Konform (< 5,0 %):** **0 von ${s.totalCategories}** Entgeltgruppen lösen eine gemeinsame Entgeltbewertung nach Art. 10 aus.`
    );
    lines.push("");
    lines.push("| Kennzahl (Art. 9 Abs. 1, VZÄ-bereinigt) | Wert |");
    lines.push("|---|---:|");
    lines.push(`| Ausgewertete Beschäftigte (W / M / D) | ${result.headcount.total} (${result.headcount.female} / ${result.headcount.male} / ${result.headcount.diverse}) |`);
    lines.push(`| Ø Gesamt-Entgeltlücke (Mean Total Gap) | **${fmtPct(o.meanTotalGapPct, "de")}** |`);
    lines.push(`| Median Gesamt-Entgeltlücke | ${fmtPct(o.medianTotalGapPct, "de")} |`);
    lines.push(`| Ø Grundgehalt-Lücke | ${fmtPct(o.meanBaseGapPct, "de")} |`);
    lines.push(`| Ø Variable Vergütung (alle Beschäftigte) | ${fmtPct(o.meanVariableAllGapPct, "de")} |`);
    lines.push(`| Art.-10-Auslöser (>= 5,0 %) | **${s.triggeredCategories} / ${s.totalCategories}** |`);
    lines.push(`| Geschätztes Anpassungsbudget (auf 4,9 %) | **${fmtEur(s.totalRemediationEur, "de")}** |`);
    lines.push("");
    lines.push("### Entgeltgruppen (Art. 10 5-%-Prüfung)");
    lines.push("| Entgeltgruppe | Köpfe (W/M) | Gesamt-Gap | Grundgehalt | Variabel | Status | Datenschutz | Budget (4,9 %) |");
    lines.push("|---|---:|---:|---:|---:|---|---|---:|");
    for (const c of result.categories) {
      lines.push(
        `| ${escapeMd(c.category)} | ${c.totalCount} (${c.femaleCount}/${c.maleCount}) | ${fmtPct(c.totalGapPct, "de")} | ${fmtPct(c.baseGapPct, "de")} | ${fmtPct(c.varGapPct, "de")} | ${c.art10Triggered ? "AUSGELÖST (>=5 %)" : "OK (<5 %)"} | ${c.smallCellPrivacyFlag ? "Kleinzelle prüfen" : "OK"} | ${fmtEur(c.remediationEur, "de")} |`
      );
    }
    lines.push("");
    lines.push("_100 % lokal im Runner (Zero-Egress) · 0 Personen-IDs oder Einzelgehälter im Bericht · Technische Rechenhilfe, keine Rechtsberatung (§ 2 RDG). Interaktiver Browser-Prüfer & Vorstands-Export: [liebreichsoftware.com/de/entgelttransparenz-5-prozent-pruefer/](https://liebreichsoftware.com/de/entgelttransparenz-5-prozent-pruefer/)_");
  } else {
    lines.push("## EU Pay Transparency Directive (EU) 2023/970 — Art. 9 & Art. 10 Audit");
    lines.push("");
    lines.push(
      s.art10JointAssessmentRequired
        ? `> **Art. 10 Trigger Active:** **${s.triggeredCategories} of ${s.totalCategories}** job categories breach the **>= 5.0%** threshold (estimated remediation budget to 4.9%: **${fmtEur(s.totalRemediationEur, "en")}** / yr).`
        : `> **Pass (< 5.0%):** **0 of ${s.totalCategories}** job categories trigger an Art. 10 Joint Pay Assessment.`
    );
    lines.push("");
    lines.push("| Art. 9(1) Metric (FTE-Normalized, Integer-Cent Exact) | Value |");
    lines.push("|---|---:|");
    lines.push(`| Evaluated Headcount (F / M / D) | ${result.headcount.total} (${result.headcount.female} / ${result.headcount.male} / ${result.headcount.diverse}) |`);
    lines.push(`| Mean Total Gender Pay Gap | **${fmtPct(o.meanTotalGapPct, "en")}** |`);
    lines.push(`| Median Total Gender Pay Gap | ${fmtPct(o.medianTotalGapPct, "en")} |`);
    lines.push(`| Mean Base Salary Pay Gap | ${fmtPct(o.meanBaseGapPct, "en")} |`);
    lines.push(`| Mean Variable Pay Gap (All Workforce) | ${fmtPct(o.meanVariableAllGapPct, "en")} |`);
    lines.push(`| Art. 10 Triggered Categories (>= 5.0%) | **${s.triggeredCategories} / ${s.totalCategories}** |`);
    lines.push(`| Estimated Remediation Budget (to 4.9%) | **${fmtEur(s.totalRemediationEur, "en")}** |`);
    lines.push("");
    lines.push("### Job Category Breakdown (Art. 10 >= 5% Detector)");
    lines.push("| Job Category | Headcount (F/M) | Total Gap | Base Gap | Variable Gap | Art. 10 Status | Privacy | Remediation (4.9%) |");
    lines.push("|---|---:|---:|---:|---:|---|---|---:|");
    for (const c of result.categories) {
      lines.push(
        `| ${escapeMd(c.category)} | ${c.totalCount} (${c.femaleCount}/${c.maleCount}) | ${fmtPct(c.totalGapPct, "en")} | ${fmtPct(c.baseGapPct, "en")} | ${fmtPct(c.varGapPct, "en")} | ${c.art10Triggered ? "TRIGGERED (>=5%)" : "PASS (<5%)"} | ${c.smallCellPrivacyFlag ? "REVIEW_SMALL_CELL" : "OK"} | ${fmtEur(c.remediationEur, "en")} |`
      );
    }
    lines.push("");
    lines.push("_100% local zero-egress execution · Zero employee IDs or individual salaries exported · Technical calculation aid, not legal advice. Interactive browser-RAM audit & board pack: [liebreichsoftware.com/tools/eu-pay-transparency-gap-audit/](https://liebreichsoftware.com/tools/eu-pay-transparency-gap-audit/)_");
  }

  return lines.join("\n") + "\n";
}

function writeGithubOutput(outputFile, kv) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(kv)) {
    const val = String(v === undefined || v === null ? "" : v).replace(/\r?\n/g, " ");
    lines.push(`${k}=${val}`);
  }
  fs.appendFileSync(outputFile, lines.join("\n") + "\n", "utf8");
}

function runAudit(options) {
  const inputFile = options.inputFile;
  const outputDir = options.outputDir || "pay-transparency-audit";
  const failOnArt10Trigger = parseBool(options.failOnArt10Trigger, true);
  const minCellSize = Math.max(1, parseInt(String(options.minCellSize || "3"), 10) || 3);
  const writeSummary = parseBool(options.writeSummary, true);
  const locale = String(options.locale || "en").trim().toLowerCase() === "de" ? "de" : "en";
  const githubOutputPath = options.githubOutputPath || process.env.GITHUB_OUTPUT || "";
  const githubSummaryPath = options.githubSummaryPath || process.env.GITHUB_STEP_SUMMARY || "";

  let rawText = options.rawText;
  if (rawText === undefined) {
    if (!inputFile || !fs.existsSync(inputFile)) {
      return {
        exitCode: 2,
        error: `Input file not found: ${inputFile || "(empty)"}`,
      };
    }
    rawText = fs.readFileSync(inputFile, "utf8");
  }

  const result = engine.analyzePayroll(rawText);
  if (!result.ok) {
    return {
      exitCode: 2,
      error: `Payroll validation failed: ${(result.errors || []).join(" | ")}`,
      result,
    };
  }

  // Apply configurable GDPR small-cell privacy threshold
  for (const c of result.categories) {
    c.smallCellPrivacyFlag = c.maleCount < minCellSize || c.femaleCount < minCellSize;
  }

  fs.mkdirSync(outputDir, { recursive: true });
  const jsonPath = path.join(outputDir, "eu-pay-transparency-report.json");
  const csvPath = path.join(outputDir, "eu-pay-transparency-report.csv");
  const mdPath = path.join(outputDir, "eu-pay-transparency-summary.md");

  const jsonContent = engine.buildPiiFreeJsonReport(result) + "\n";
  const csvContent = engine.buildPiiFreeCsvReport(result);
  const mdContent = buildMarkdownSummary(result, locale);

  fs.writeFileSync(jsonPath, jsonContent, "utf8");
  fs.writeFileSync(csvPath, csvContent, "utf8");
  fs.writeFileSync(mdPath, mdContent, "utf8");

  const outputs = {
    "art10-triggered": result.summary.art10JointAssessmentRequired ? "true" : "false",
    "triggered-categories": String(result.summary.triggeredCategories),
    "total-categories": String(result.summary.totalCategories),
    "mean-total-gap-pct": result.overall.meanTotalGapPct !== null ? result.overall.meanTotalGapPct.toFixed(2) : "",
    "median-total-gap-pct": result.overall.medianTotalGapPct !== null ? result.overall.medianTotalGapPct.toFixed(2) : "",
    "total-remediation-eur": result.summary.totalRemediationEur.toFixed(2),
    "json-report-path": jsonPath,
    "csv-report-path": csvPath,
  };

  writeGithubOutput(githubOutputPath, outputs);
  if (writeSummary && githubSummaryPath) {
    fs.appendFileSync(githubSummaryPath, mdContent, "utf8");
  }

  const exitCode = failOnArt10Trigger && result.summary.art10JointAssessmentRequired ? 1 : 0;
  return {
    exitCode,
    result,
    outputs,
    jsonPath,
    csvPath,
    mdPath,
    markdown: mdContent,
  };
}

module.exports = {
  parseBool,
  buildMarkdownSummary,
  runAudit,
};
