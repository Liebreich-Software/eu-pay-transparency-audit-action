# Security & Data Privacy Policy

## Zero-Egress & Zero-PII Architecture
- `eu-pay-transparency-audit-action` runs **100% locally** inside your GitHub Actions runner or local Node.js 20 runtime with **zero runtime npm dependencies** and **zero outbound network calls**.
- Individual employee identifiers (`employee_id` / `Personalnummer`) are **discarded immediately during parsing** and are never retained in memory structs or written to JSON, CSV, or `$GITHUB_STEP_SUMMARY` artifacts.
- All CSV outputs neutralize spreadsheet formula injection (`OWASP CWE-1236`).
- Categories with fewer than `min-cell-size` (default: `3`) male or female employees are automatically flagged `smallCellPrivacyFlag: true` for GDPR review before publication.

## Reporting a Vulnerability
Please report security vulnerabilities responsibly to `support@liebreichsoftware.com`.
We acknowledge reports within 48 hours.
