# EU Pay Transparency 2023/970 Audit — Zero-Egress GitHub Action & CLI

[![CI — EU Pay Transparency 2023/970 Audit Action](https://github.com/Liebreich-Software/eu-pay-transparency-audit-action/actions/workflows/ci.yml/badge.svg)](https://github.com/Liebreich-Software/eu-pay-transparency-audit-action/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Install%20Action-238636.svg)](https://github.com/marketplace/actions/eu-pay-transparency-2023-970-audit)

> **Directive (EU) 2023/970 (Transposition Deadline: 7 June 2026 · First Mandatory Reporting Wave: 2027)**
> Automated **Art. 9(1)** gender pay gap metrics and **Art. 10 (`>= 5.0%` Joint Pay Assessment)** CI gate — **100% local zero-egress Node.js 20**, **zero runtime npm dependencies**, **exact integer-cent arithmetic**, **CWE-1236 safe CSV**, and **zero employee PII in exported reports**.

- **Interactive Zero-Egress Browser Tool (EN, `connect-src 'none'`):** [liebreichsoftware.com/tools/eu-pay-transparency-gap-audit/](https://liebreichsoftware.com/tools/eu-pay-transparency-gap-audit/)
- **Deutscher Entgelttransparenz 5-%-Prüfer (DE, Betriebsrat & Vorstand):** [liebreichsoftware.com/de/entgelttransparenz-5-prozent-pruefer/](https://liebreichsoftware.com/de/entgelttransparenz-5-prozent-pruefer/)
- **Audit-Ready Board & Works Council Compliance Pack (`€290` / `€790` · Final Prices per § 19 UStG):** Instant self-serve checkout on both pages above.

---

## Why Teams Run This Locally in CI (Zero Payroll Egress)

HR, People Analytics, and Works Councils (`Betriebsrat`) cannot upload raw payroll tables containing employee IDs and salaries to third-party cloud SaaS platforms. This action solves that structurally:

1. **Zero Egress / Zero Dependencies:** Runs purely inside your own GitHub Actions runner or local Node.js 20 shell (`0` external npm packages, `0` outbound HTTP calls).
2. **Immediate PII Destruction in RAM:** `employee_id` / `Personalnummer` is discarded during line parsing — never stored in analytics structs or written to JSON, CSV, or `$GITHUB_STEP_SUMMARY`.
3. **Exact Integer-Cent & FTE-Normalized Math:** Avoids IEEE-754 floating-point drift on euro/cent payroll sums and normalizes part-time staff (`0.5`, `0.75`, `0.8` FTE/VZÄ) with strict divide-by-zero protection.
4. **Native EN & DE Payroll Parsing:** Handles both English comma/dot CSV (`68,500.00`, `F/M/D`) and German semicolon/comma exports (`Personalnummer;Entgeltgruppe;Geschlecht;Grundgehalt;Variabel;VZÄ`, `68.500,00`, `0,8`, `W/M/D`).
5. **OWASP CWE-1236 Neutralization & GDPR Small-Cell Flags:** Escapes spreadsheet formula injection (`=`, `+`, `-`, `@`) in CSV exports and flags job categories with `< min-cell-size` (default: `3`) employees per gender.

---

## Quick Start (GitHub Actions)

```yaml
name: EU Pay Transparency Audit (Art. 9 & Art. 10)

on:
  workflow_dispatch:

jobs:
  pay-gap-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Directive (EU) 2023/970 Art. 9 & Art. 10 Audit
        id: paygap
        uses: Liebreich-Software/eu-pay-transparency-audit-action@v1
        with:
          input-file: examples/demo_en_48.csv
          output-dir: pay-transparency-audit
          fail-on-art10-trigger: "true"   # set "false" for report-only mode
          min-cell-size: "3"
          locale: en                      # or "de" for German Betriebsrat summary

      - name: Upload PII-free JSON & CSV reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: eu-pay-transparency-audit-reports
          path: pay-transparency-audit/
```

---

## Local CLI Usage (No Network, No Install Required)

```bash
# Run on the built-in 48-employee EN synthetic payroll
node src/cli.js --input examples/demo_en_48.csv --no-fail

# Run on German Mittelstand semicolon/comma payroll (Betriebsrat summary)
node src/cli.js --input examples/demo_de_48.csv --locale de --no-fail

# Run strict Art. 10 CI gate (exits 1 if any category >= 5.0%, 0 if clean)
node src/cli.js --input examples/clean_passing_24.csv
```

---

## Inputs & Outputs

### Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `input-file` | Yes | — | Path to payroll CSV/TSV/semicolon file (EN or DE headers & decimals). |
| `output-dir` | No | `pay-transparency-audit` | Directory for PII-free JSON, CWE-1236 CSV, and Markdown summary. |
| `fail-on-art10-trigger` | No | `true` | Exit code `1` when any job category breaches `|total_pay_gap| >= 5.0%`. |
| `min-cell-size` | No | `3` | Minimum male/female headcount per category before setting `smallCellPrivacyFlag`. |
| `write-summary` | No | `true` | Append executive & works-council Markdown table to `$GITHUB_STEP_SUMMARY`. |
| `locale` | No | `en` | Report language: `en` (English) or `de` (German Betriebsrat / Vorstand). |

### Outputs

| Output | Description |
|---|---|
| `art10-triggered` | `'true'` if at least one category breaches `>= 5.0%`, else `'false'`. |
| `triggered-categories` | Count of categories triggering an Art. 10 Joint Pay Assessment. |
| `total-categories` | Total number of evaluated job categories. |
| `mean-total-gap-pct` | Overall FTE-normalized mean total remuneration gender pay gap (`%`). |
| `median-total-gap-pct` | Overall FTE-normalized median total remuneration gender pay gap (`%`). |
| `total-remediation-eur` | Estimated annual remediation budget (`EUR`) to reduce all triggered categories to `4.9%`. |
| `json-report-path` | Path to generated PII-free `eu-pay-transparency-report.json`. |
| `csv-report-path` | Path to generated PII-free, CWE-1236-safe `eu-pay-transparency-report.csv`. |

---

## Need Executive Board & Works-Council Documentation?

- **Browser-RAM Audit + Printable A4 Board & Works-Council Report (EN):** [liebreichsoftware.com/tools/eu-pay-transparency-gap-audit/](https://liebreichsoftware.com/tools/eu-pay-transparency-gap-audit/)
- **Deutscher 5-%-Prüfer für HR, Geschäftsführung & Betriebsrat (DE):** [liebreichsoftware.com/de/entgelttransparenz-5-prozent-pruefer/](https://liebreichsoftware.com/de/entgelttransparenz-5-prozent-pruefer/)
- **Liebreich Pay Transparency Audit Pack (`€290` Single Entity / `€790` Multi-Entity Group):** Final prices pursuant to § 19 UStG (no VAT charged).

---

## Legal & Technical Notice

This open-source GitHub Action and CLI is a deterministic technical calculation aid implementing the arithmetic formulas of **Directive (EU) 2023/970 (Art. 9 & Art. 10)**. It does **not** constitute legal, employment-law, or tax advice (§ 2 RDG). Licensed under [Apache-2.0](LICENSE).
