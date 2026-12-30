import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const engine = require(path.join(ROOT, "src", "pay-gap-engine.js"));
const { runAudit } = require(path.join(ROOT, "src", "runner.js"));

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("1. GREEN: Exact Art. 9(1) & Art. 10 integer-cent math on 48-employee EN demo", () => {
  const tmp = mkTmp("paygap-en-");
  const outDir = path.join(tmp, "out");
  const ghOut = path.join(tmp, "gh_out.txt");
  const ghSum = path.join(tmp, "gh_sum.md");

  const res = runAudit({
    inputFile: path.join(ROOT, "examples", "demo_en_48.csv"),
    outputDir: outDir,
    failOnArt10Trigger: "true",
    writeSummary: "true",
    locale: "en",
    githubOutputPath: ghOut,
    githubSummaryPath: ghSum,
  });

  // RED gate fires cleanly (exitCode=1) when Art. 10 >= 5% is breached
  assert.equal(res.exitCode, 1);
  assert.equal(res.result.headcount.total, 48);
  assert.equal(res.result.overall.meanTotalGapPct, 8.94);
  assert.equal(res.result.overall.meanVariableAllGapPct, 34.88);
  assert.equal(res.result.summary.triggeredCategories, 2);
  assert.equal(res.result.summary.totalCategories, 4);
  assert.equal(res.result.summary.totalRemediationEur, 46627.49);

  // Verify GitHub Action outputs & summary
  const ghOutText = fs.readFileSync(ghOut, "utf8");
  assert.match(ghOutText, /art10-triggered=true/);
  assert.match(ghOutText, /triggered-categories=2/);
  assert.match(ghOutText, /mean-total-gap-pct=8\.94/);
  assert.match(ghOutText, /total-remediation-eur=46627\.49/);
  assert.ok(fs.readFileSync(ghSum, "utf8").includes("Art. 10 Trigger Active"));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("2. GREEN: German semicolon/comma Mittelstand CSV produces exact bit-for-bit math parity", () => {
  const tmp = mkTmp("paygap-de-");
  const res = runAudit({
    inputFile: path.join(ROOT, "examples", "demo_de_48.csv"),
    outputDir: path.join(tmp, "out"),
    failOnArt10Trigger: "false",
    locale: "de",
  });

  assert.equal(res.exitCode, 0);
  assert.equal(res.result.headcount.total, 48);
  assert.equal(res.result.overall.meanTotalGapPct, 8.94);
  assert.equal(res.result.overall.meanVariableAllGapPct, 34.88);
  assert.equal(res.result.summary.triggeredCategories, 2);
  assert.equal(res.result.summary.totalRemediationEur, 46627.49);
  assert.ok(res.markdown.includes("Art.-10-Auslöser aktiv"));
  assert.ok(res.markdown.includes("46.627,49 €"));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("3. RED -> GREEN: Zero PII employee IDs leaked anywhere in JSON, CSV, or Markdown", () => {
  const tmp = mkTmp("paygap-pii-");
  const resEn = runAudit({
    inputFile: path.join(ROOT, "examples", "demo_en_48.csv"),
    outputDir: path.join(tmp, "en"),
    failOnArt10Trigger: "false",
  });
  const resDe = runAudit({
    inputFile: path.join(ROOT, "examples", "demo_de_48.csv"),
    outputDir: path.join(tmp, "de"),
    failOnArt10Trigger: "false",
    locale: "de",
  });

  for (const p of [resEn.jsonPath, resEn.csvPath, resEn.mdPath]) {
    const content = fs.readFileSync(p, "utf8");
    assert.equal(/EMP-\d{3}/.test(content), false, `Employee ID leaked in ${p}`);
  }
  for (const p of [resDe.jsonPath, resDe.csvPath, resDe.mdPath]) {
    const content = fs.readFileSync(p, "utf8");
    assert.equal(/MA-\d{3}/.test(content), false, `Personalnummer leaked in ${p}`);
  }
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("4. GREEN: Clean passing 24-employee payroll passes CI gate with exitCode=0", () => {
  const tmp = mkTmp("paygap-pass-");
  const res = runAudit({
    inputFile: path.join(ROOT, "examples", "clean_passing_24.csv"),
    outputDir: path.join(tmp, "out"),
    failOnArt10Trigger: "true",
  });
  assert.equal(res.exitCode, 0);
  assert.equal(res.result.summary.triggeredCategories, 0);
  assert.equal(res.result.summary.art10JointAssessmentRequired, false);
  assert.equal(res.outputs["art10-triggered"], "false");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("5. RED -> GREEN: CWE-1236 formula injection neutralized in CSV export", () => {
  const tmp = mkTmp("paygap-cwe-");
  const evilCsv = [
    "employee_id,job_category,gender,base_salary,variable_pay,fte",
    "E1,=CMD|' /C calc'!A0,M,60000,0,1.0",
    "E2,=CMD|' /C calc'!A0,M,60000,0,1.0",
    "E3,=CMD|' /C calc'!A0,M,60000,0,1.0",
    "E4,=CMD|' /C calc'!A0,F,58000,0,1.0",
    "E5,=CMD|' /C calc'!A0,F,58000,0,1.0",
    "E6,=CMD|' /C calc'!A0,F,58000,0,1.0",
  ].join("\n");
  const res = runAudit({
    rawText: evilCsv,
    outputDir: path.join(tmp, "out"),
    failOnArt10Trigger: "false",
  });
  const csvOut = fs.readFileSync(res.csvPath, "utf8");
  assert.ok(csvOut.includes("'=CMD|' /C calc'!A0"), "Formula cell must be single-quote neutralized");
  assert.equal(/,=CMD\|/.test(csvOut), false, "Raw unescaped =CMD| must never appear");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("6. RED: Missing columns, divide-by-zero FTE, and missing file fail closed (exitCode=2)", () => {
  const tmp = mkTmp("paygap-err-");
  const missing = runAudit({ inputFile: path.join(tmp, "nope.csv"), outputDir: path.join(tmp, "o1") });
  assert.equal(missing.exitCode, 2);

  const badCols = runAudit({ rawText: "a,b,c\n1,2,3\n", outputDir: path.join(tmp, "o2") });
  assert.equal(badCols.exitCode, 2);

  const divZero = runAudit({
    rawText: "employee_id,job_category,gender,base_salary,variable_pay,fte\nE1,Eng,M,70000,0,0\n",
    outputDir: path.join(tmp, "o3"),
  });
  assert.equal(divZero.exitCode, 2);
  assert.ok((divZero.error || "").includes("divide-by-zero"));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("7. RED -> GREEN: Custom min-cell-size flags small GDPR cells accurately", () => {
  const tmp = mkTmp("paygap-cell-");
  const res = runAudit({
    inputFile: path.join(ROOT, "examples", "demo_en_48.csv"),
    outputDir: path.join(tmp, "out"),
    failOnArt10Trigger: "false",
    minCellSize: "6",
  });
  // Enterprise Sales has 5F, Finance has 4M -> both flagged when minCellSize=6
  const flagged = res.result.categories.filter((c) => c.smallCellPrivacyFlag).map((c) => c.category);
  assert.equal(flagged.length, 2);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("8. GREEN: CLI end-to-end exit codes (pass=0, triggered=1, --no-fail=0)", () => {
  const tmp = mkTmp("paygap-cli-");
  const cli = path.join(ROOT, "src", "cli.js");

  // Passing file -> exit 0
  const outPass = execFileSync(process.execPath, [
    cli,
    "--input",
    path.join(ROOT, "examples", "clean_passing_24.csv"),
    "--output-dir",
    path.join(tmp, "pass"),
  ], { encoding: "utf8" });
  assert.ok(outPass.includes("Pass (< 5.0%)"));

  // Triggered file with default fail-on-trigger -> exit 1
  let failedCode = 0;
  try {
    execFileSync(process.execPath, [
      cli,
      "--input",
      path.join(ROOT, "examples", "demo_en_48.csv"),
      "--output-dir",
      path.join(tmp, "fail"),
    ], { encoding: "utf8", stdio: "pipe" });
  } catch (err) {
    failedCode = err.status;
  }
  assert.equal(failedCode, 1);

  // Triggered file with --no-fail -> exit 0
  const outNoFail = execFileSync(process.execPath, [
    cli,
    "--input",
    path.join(ROOT, "examples", "demo_en_48.csv"),
    "--no-fail",
    "--output-dir",
    path.join(tmp, "nofail"),
  ], { encoding: "utf8" });
  assert.ok(outNoFail.includes("Art. 10 Trigger Active"));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("9. RED -> GREEN: Zero-egress static audit (0 network APIs in src/)", () => {
  const srcDir = path.join(ROOT, "src");
  for (const f of fs.readdirSync(srcDir)) {
    const code = fs.readFileSync(path.join(srcDir, f), "utf8");
    for (const forbidden of [/\bfetch\s*\(/, /node:https?/, /require\(["']https?["']\)/, /XMLHttpRequest/, /net\.connect/]) {
      assert.equal(forbidden.test(code), false, `Forbidden network primitive ${forbidden} in src/${f}`);
    }
  }
  assert.equal(engine.TRIGGER_THRESHOLD_PCT, 5.0);
});
