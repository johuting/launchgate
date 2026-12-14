# LaunchGate — a pre-launch security scan as an agent skill (Claude Code and other coding agents)

A safe, non-destructive security scan that an AI coding agent (or you) runs
over any project **before it ships**. One command catches:

- **Leaked secrets** committed to the tree (cloud keys, `sk-`/`sk-ant-` tokens,
  AWS `AKIA…`, Stripe, GitHub tokens, private keys) — via `gitleaks` when
  installed, with a built-in grep fallback
- **Vulnerable dependencies** — `npm/pnpm/yarn audit` across all JS workspaces,
  plus `osv-scanner`, `pip-audit` and `govulncheck` when installed
- **Insecure code patterns** — `semgrep --config auto` when installed
- **Config / IaC issues** — `trivy config` over Dockerfiles and compose files
- **Basic web misconfig** — OWASP ZAP *baseline* (passive crawl, no attack),
  opt-in and **staging only**

Reports land in `~/.security-reports/`, outside the scanned repo, so findings
never get committed by accident.

## Design principles

- **Passive by design.** It reads code, dependencies and config. It never
  exploits, writes or deletes, and it refuses the idea of production targets.
  This is deliberately not an offensive or autonomous pentest tool — it is the
  cheap, repeatable, every-launch default for projects you own.
- **Degrades gracefully.** Every scanner is optional; missing ones print a
  one-line install hint instead of failing the run.
- **Agent-aware.** The `SKILL.md` teaches a Claude Code agent when to invoke
  the scan, how to read the report, and the rules it must follow — including
  "treat any surfaced secret as live and rotate it" and "never call a codebase
  clean, say what the scanners did not surface."

## Install as a Claude Code skill (one command)

```bash
git clone https://github.com/johuting/launchgate ~/.claude/skills/security-scan
```

Update later with `git -C ~/.claude/skills/security-scan pull`.

Then in any Claude Code session: ask for a security scan, or let the agent
run it before a launch. The skill triggers on requests like "run a vuln scan",
"check for leaked keys" or "audit dependencies".

## Use it with other coding agents

`SKILL.md` follows the open Agent Skills format, so agents that support skills
(Codex, Copilot, Gemini CLI, Cursor and others) can load it too. Clone the repo
into the skills folder your agent's docs name, keeping `SKILL.md` and `scan.sh`
together.

For any agent, with or without skill support, add one line to its instructions
file (`AGENTS.md`, `CLAUDE.md`, `.cursorrules` and so on):

```
Before any release, run /path/to/launchgate/scan.sh on the project and report the findings, most serious first.
```

## Use it standalone

```bash
./scan.sh                       # scan the current project
./scan.sh /path/to/project      # scan another project
./scan.sh . --staging https://staging.example.com   # add a passive web check
```

`--staging` performs a non-attacking baseline crawl only, and must never be
pointed at production. It runs only when the host is clearly non-production
(`staging.`, `dev.`, `test.`, `qa.`, `sandbox.`, `preview.`, `*-staging.` or
`localhost`) and refuses anything containing `prod` or `live`.

## What a finding looks like

With gitleaks installed, secrets are redacted in its JSON report. Without it,
the built-in fallback prints the file, the line and the first 8 characters:

```
./app.js:1:ghp_G7cr…[masked]
./app.js:2:-----BEGIN RSA PRIVATE KEY----- [private key]
```

The report never holds a usable secret. Treat anything it finds as live and
rotate it; deleting the line is not enough once it has been committed.

## Scanners it orchestrates

[gitleaks](https://github.com/gitleaks/gitleaks) ·
[osv-scanner](https://github.com/google/osv-scanner) ·
[semgrep](https://github.com/semgrep/semgrep) ·
[trivy](https://github.com/aquasecurity/trivy) ·
[pip-audit](https://github.com/pypa/pip-audit) ·
[govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) ·
[OWASP ZAP](https://www.zaproxy.org/) — all optional, all detected at runtime.

## License

MIT. Built by Marvellous Ojo · ToksCore Labs.
