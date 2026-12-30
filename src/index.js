"use strict";

const { runAudit } = require("./runner.js");

function getInput(name, fallback = "") {
  const key = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const altKey = "INPUT_" + name.replace(/[- ]/g, "_").toUpperCase();
  if (process.env[key] !== undefined && process.env[key] !== "") return process.env[key].trim();
  if (process.env[altKey] !== undefined && process.env[altKey] !== "") return process.env[altKey].trim();
  return fallback;
}

function main() {
  const outcome = runAudit({
    inputFile: getInput("input-file"),
    outputDir: getInput("output-dir", "pay-transparency-audit"),
    failOnArt10Trigger: getInput("fail-on-art10-trigger", "true"),
    minCellSize: getInput("min-cell-size", "3"),
    writeSummary: getInput("write-summary", "true"),
    locale: getInput("locale", "en"),
  });

  if (outcome.error) {
    console.error(`::error::${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  const s = outcome.result.summary;
  const o = outcome.result.overall;
  console.log(
    `EU Pay Transparency (EU) 2023/970 Audit complete: headcount=${outcome.result.headcount.total}, ` +
      `mean_total_gap=${o.meanTotalGapPct}%, art10_triggered=${s.triggeredCategories}/${s.totalCategories}, ` +
      `remediation_eur=${s.totalRemediationEur.toFixed(2)}`
  );
  console.log(`PII-free JSON: ${outcome.jsonPath}`);
  console.log(`CWE-1236 CSV : ${outcome.csvPath}`);

  if (outcome.exitCode !== 0) {
    console.error(
      `::error::Directive (EU) 2023/970 Art. 10 threshold breached: ${s.triggeredCategories} job category(ies) >= 5.0% pay gap ` +
        `(estimated remediation to 4.9%: EUR ${s.totalRemediationEur.toFixed(2)}).`
    );
    process.exit(outcome.exitCode);
  }
}

main();
