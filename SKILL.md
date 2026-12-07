---
name: security-scan
description: >-
  Run a safe, non-destructive security scan over the CURRENT project (and
  optionally a STAGING web URL). Catches leaked secrets, vulnerable
  dependencies, insecure code patterns, and basic web misconfig using
  maintained scanners. Works in any project — JavaScript/TypeScript, Python,
  Go, and more. Use before any launch or production/App Store submission, or
  when the user asks to "run a security scan", "vuln scan", "check for leaked
  keys", or "audit dependencies". This skill never attacks a live system and
  never touches production.
---

# Security scan (global)

A safe, reusable pre-launch security gate for any project. It is
**passive/observational**: it reads code, dependencies and config, and (only
when you explicitly point it at a staging URL) does a non-attacking web crawl.
It does **not** exploit, write, or delete anything, and must **never** be
pointed at production.

This is deliberately NOT an offensive/autonomous pentest agent. It is the
every-launch default: cheap, repeatable, safe to run on any project you own.

## When to use
- Before shipping a site/app or submitting to an app store.
- Routinely, whenever dependencies or secrets config change.
- When the user asks to scan for secrets, audit dependencies, or check web headers.

## What it checks
1. **Secrets** — leaked API keys / tokens committed to the tree (Supabase
   `service_role` JWTs, `sk-`/`sk-ant-`, AWS `AKIA…`, Stripe, Resend, Mapbox,
   GitHub tokens, private keys). Uses `gitleaks` if installed, else a built-in grep.
2. **Dependencies** — known-CVE packages. `npm/pnpm/yarn audit` for JS (all
   workspaces); `osv-scanner` across every ecosystem if installed; `pip-audit`
   (Python) and `govulncheck` (Go) if installed.
3. **Code (SAST)** — insecure patterns via `semgrep --config auto` if installed.
4. **Config / IaC** — `trivy config` over Dockerfiles & compose if installed.
5. **Web (staging only, opt-in)** — OWASP ZAP *baseline* (passive crawl, no
   attack) against a staging URL, only when `--staging <url>` is passed and the
   URL is clearly non-production.

## How to run
From the project root you want to scan:

```bash
~/.claude/skills/security-scan/scan.sh
```

Scan a different folder, or add a staging web check (never production):

```bash
~/.claude/skills/security-scan/scan.sh /path/to/other/project
~/.claude/skills/security-scan/scan.sh . --staging https://staging.example.com
```

Reports are written to `~/.security-reports/<project>-<timestamp>.md` — outside
the scanned repo, so it never dirties the project or risks committing findings.

## Workflow for Claude when invoked
1. Run `scan.sh` with the target directory (default: the current project).
   Append `--staging <url>` only if the user gave a staging URL and confirmed it
   is not production.
2. If a scanner is missing, the script prints a one-line install hint. Relay it;
   do not auto-install without asking.
3. Read the generated report. Summarize findings by severity, most serious first.
4. For each real finding, point to the file/line and give the concrete fix. Treat
   any surfaced secret as live: advise rotating it, not just deleting it.
5. Do not mark a codebase "clean" — say "no issues surfaced by these scanners,"
   which is not a guarantee of zero vulnerabilities.

## Hard rules
- Never run against production hosts, live databases, or payment providers.
- `--staging` is for crawl/baseline only; never enable ZAP active-scan here.
- Never commit the report or any secret value into a repo.
