#!/usr/bin/env node
"use strict";

const path = require("node:path");
const engine = require("./pay-gap-engine.js");
const { runAudit } = require("./runner.js");

function parseArgs(argv) {
  const args = {
    inputFile: "",
    outputDir: "pay-transparency-audit",
    failOnArt10Trigger: "true",
    minCellSize: "3",
    locale: "en",
    demoEn: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") args.help = true;
    else if (a === "--demo-en") args.demoEn = true;
    else if (a === "--input" || a === "-i") args.inputFile = argv[++i] || "";
    else if (a === "--output-dir" || a === "-o") args.outputDir = argv[++i] || "pay-transparency-audit";
    else if (a === "--fail-on-trigger") args.failOnArt10Trigger = argv[++i] || "true";
    else if (a === "--no-fail") args.failOnArt10Trigger = "false";
    else if (a === "--min-cell-size") args.minCellSize = argv[++i] || "3";
    else if (a === "--locale") args.locale = argv[++i] || "en";
    else if (!a.startsWith("-") && !args.inputFile) args.inputFile = a;
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || (!args.inputFile && !args.demoEn)) {
    console.log(
      [
        "eu-pay-gap-audit — Zero-Egress EU Pay Transparency Directive (EU) 2023/970 CLI",
        "",
        "Usage:",
        "  eu-pay-gap-audit --input <payroll.csv> [--output-dir <dir>] [--fail-on-trigger true|false] [--min-cell-size 3] [--locale en|de]",
        "  eu-pay-gap-audit --demo-en [--no-fail] [--output-dir <dir>]",
        "",
        "Exit codes: 0 = pass (< 5.0% or --no-fail), 1 = Art. 10 >= 5.0% trigger breached, 2 = invalid input.",
      ].join("\n")
    );
    process.exit(args.help ? 0 : 2);
  }

  const outcome = runAudit({
    inputFile: args.demoEn ? undefined : path.resolve(args.inputFile),
    rawText: args.demoEn ? engine.DEMO_CSV_48 : undefined,
    outputDir: args.outputDir,
    failOnArt10Trigger: args.failOnArt10Trigger,
    minCellSize: args.minCellSize,
    writeSummary: false,
    locale: args.locale,
  });

  if (outcome.error) {
    console.error(`ERROR: ${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  process.stdout.write(outcome.markdown);
  process.exit(outcome.exitCode);
}

main();
