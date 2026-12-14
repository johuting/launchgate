#!/usr/bin/env bash
# Global security scan — safe, non-destructive, works in any project.
# Never attacks a live system. Never touches production.
set -uo pipefail

# ---- target project (arg 1, default: current dir) ----
TARGET="."
STAGING_URL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --staging) STAGING_URL="${2:-}"; shift 2 ;;
    -h|--help) echo "usage: scan.sh [project-dir] [--staging <non-production-url>]"; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) TARGET="$1"; shift ;;
  esac
done
cd "$TARGET" 2>/dev/null || { echo "no such directory: $TARGET" >&2; exit 2; }
ROOT="$(pwd)"
PROJECT="$(basename "$ROOT")"

TS="$(date +%Y%m%d-%H%M%S)"
OUT_DIR="$HOME/.security-reports"
REPORT="$OUT_DIR/${PROJECT}-$TS.md"
mkdir -p "$OUT_DIR"

c_info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
c_ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
c_warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }

{
  echo "# Security scan — $PROJECT — $TS"
  echo
  echo "Project: \`$ROOT\`"
  echo
  echo "Non-destructive scan. 'No issues surfaced' is not a guarantee of zero vulnerabilities."
} > "$REPORT"

section(){ echo -e "\n## $1\n" >> "$REPORT"; c_info "$1"; }

COMMON_EXCLUDES=(--exclude-dir=.git --exclude-dir=node_modules --exclude-dir=.security-reports
  --exclude-dir=dist --exclude-dir=build --exclude-dir=.next --exclude-dir=vendor
  --exclude-dir=.venv --exclude-dir=venv --exclude-dir=target --exclude='*.lock')

# ----------------------------------------------------------------------
section "1. Secret scan"
# Use gitleaks only inside a real git repo (fast, scans tracked files, skips node_modules).
# Otherwise fall back to a grep with clean excludes (gitleaks --no-git scans node_modules = noise).
if have gitleaks && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  gitleaks detect --source "$ROOT" --no-banner --no-color --log-level warn --redact \
    -r "$OUT_DIR/${PROJECT}-gitleaks-$TS.json" 2>>"$REPORT" \
    && echo "gitleaks: no leaks found in tracked files" >> "$REPORT" \
    || echo "gitleaks: findings written to ~/.security-reports/${PROJECT}-gitleaks-$TS.json (review + ROTATE any key)" >> "$REPORT"
else
  have gitleaks && c_info "not a git repo — using grep secret scan (clean excludes)" \
    || c_warn "gitleaks not installed — using grep fallback (install: brew install gitleaks)"
  echo "_Grep secret scan (gitleaks unused: not a git repo, or not installed)._" >> "$REPORT"
  echo '```' >> "$REPORT"
  # High-signal secret VALUES only (not role names / config keys).
  # Prints file:line plus the first 8 characters of each match; the rest is masked
  # so the report itself never holds a usable secret.
  grep -rInoE \
    'eyJhbGciOiJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|[sr]k_live_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|re_[A-Za-z0-9]{20,}|sk\.eyJ[A-Za-z0-9._-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' \
    "${COMMON_EXCLUDES[@]}" . 2>/dev/null \
    | sed -E 's/^([^:]+:[0-9]+:)(-----BEGIN[^-]*PRIVATE KEY-----)$/\1\2 [private key]/; t
              s/^([^:]+:[0-9]+:)(.{8}).*/\1\2…[masked]/' \
    | head -100 >> "$REPORT" \
    || echo "(no high-signal secret patterns matched)" >> "$REPORT"
  echo '```' >> "$REPORT"
  echo "_Note: .env files are expected to hold secrets — the concern is secrets committed to tracked source. Confirm .env* is gitignored._" >> "$REPORT"
fi

# ----------------------------------------------------------------------
section "2. Dependency audit"
# JS/TS — npm/pnpm/yarn audit per package.json (pick the manager by lockfile)
JS_DIRS=()
while IFS= read -r p; do JS_DIRS+=("$(dirname "$p")"); done < <(
  find . -name package.json -not -path '*/node_modules/*' -not -path '*/.next/*' 2>/dev/null
)
if [ "${#JS_DIRS[@]}" -gt 0 ]; then
  echo "### JavaScript / TypeScript" >> "$REPORT"
  for d in "${JS_DIRS[@]}"; do
    mgr="npm"; auditcmd="npm audit --omit=dev"
    [ -f "$d/pnpm-lock.yaml" ] && { mgr="pnpm"; auditcmd="pnpm audit --prod"; }
    [ -f "$d/yarn.lock" ] && { mgr="yarn"; auditcmd="yarn npm audit --environment production"; }
    echo -e "\n**$d** ($mgr)\n\`\`\`" >> "$REPORT"
    ( cd "$d" && eval "$auditcmd" 2>&1 | sed -n '1,250p' ) >> "$REPORT" 2>&1 \
      || echo "(audit returned issues or no lockfile — see above)" >> "$REPORT"
    echo '```' >> "$REPORT"
  done
fi
# Cross-ecosystem
if have osv-scanner; then
  echo -e "\n### osv-scanner (all ecosystems)\n\`\`\`" >> "$REPORT"
  osv-scanner scan --recursive . 2>&1 | tail -80 >> "$REPORT"
  echo '```' >> "$REPORT"
elif [ "${#JS_DIRS[@]}" -eq 0 ]; then
  echo "_No package.json found and osv-scanner not installed. For Python/Go/Rust/etc. install osv-scanner: \`brew install osv-scanner\`_" >> "$REPORT"
fi
# Python
if ls requirements*.txt pyproject.toml >/dev/null 2>&1; then
  if have pip-audit; then
    echo -e "\n### Python (pip-audit)\n\`\`\`" >> "$REPORT"; pip-audit 2>&1 | tail -60 >> "$REPORT"; echo '```' >> "$REPORT"
  else
    echo "_Python project detected — install \`pip-audit\` (pipx install pip-audit) or osv-scanner for dependency CVEs._" >> "$REPORT"
  fi
fi
# Go
if [ -f go.mod ]; then
  if have govulncheck; then
    echo -e "\n### Go (govulncheck)\n\`\`\`" >> "$REPORT"; govulncheck ./... 2>&1 | tail -60 >> "$REPORT"; echo '```' >> "$REPORT"
  else
    echo "_Go module detected — install govulncheck: \`go install golang.org/x/vuln/cmd/govulncheck@latest\`_" >> "$REPORT"
  fi
fi

# ----------------------------------------------------------------------
section "3. Static analysis (SAST)"
if have semgrep; then
  echo '```' >> "$REPORT"
  semgrep --config auto --error --quiet \
    --exclude node_modules --exclude .next --exclude dist --exclude build --exclude vendor . 2>&1 \
    | tail -120 >> "$REPORT"
  echo '```' >> "$REPORT"
else
  c_warn "semgrep not installed (install: brew install semgrep)"
  echo "_semgrep not installed — SAST skipped. Install: \`brew install semgrep\`_" >> "$REPORT"
fi

# ----------------------------------------------------------------------
section "4. Config / container scan"
if have trivy; then
  echo '```' >> "$REPORT"
  trivy config --quiet . 2>&1 | tail -80 >> "$REPORT"
  echo '```' >> "$REPORT"
else
  c_warn "trivy not installed (install: brew install trivy) — config scan skipped"
  echo "_trivy not installed — IaC/config scan skipped. Install: \`brew install trivy\`_" >> "$REPORT"
fi

# ----------------------------------------------------------------------
section "5. Web baseline (staging only)"
if [ -z "$STAGING_URL" ]; then
  echo "_Skipped — no --staging URL given. This step is opt-in and staging-only._" >> "$REPORT"
else
  case "$STAGING_URL" in
    *prod*|*live*)
      c_warn "Refusing: '$STAGING_URL' looks like production."
      echo "**Refused** — \`$STAGING_URL\` looks like production. Point this only at a disposable staging host." >> "$REPORT" ;;
    http://localhost*|http://127.0.0.1*|https://localhost*|https://127.0.0.1*|\
    http*://staging.*|http*://staging-*|http*://stage.*|http*://dev.*|http*://dev-*|http*://test.*|\
    http*://qa.*|http*://sandbox.*|http*://preview.*|http*://*.staging.*|http*://*-staging.*|\
    http*://*.dev.*|http*://*.test/*|http*://*.test|http*://*.localhost*)
      if have docker; then
        c_info "Running OWASP ZAP baseline (passive crawl, no attack) against $STAGING_URL"
        echo '```' >> "$REPORT"
        docker run --rm -t ghcr.io/zaproxy/zaproxy:stable \
          zap-baseline.py -t "$STAGING_URL" 2>&1 | tail -120 >> "$REPORT"
        echo '```' >> "$REPORT"
      else
        c_warn "docker not available — ZAP baseline skipped"
        echo "_docker not available — ZAP baseline skipped._" >> "$REPORT"
      fi ;;
    *)
      c_warn "Refusing: '$STAGING_URL' is not clearly a staging host (use staging./dev./test./qa./preview. or localhost)."
      echo "**Refused** — \`$STAGING_URL\` is not clearly a staging host. Use a host labelled staging, dev, test, qa, sandbox or preview, or localhost." >> "$REPORT" ;;
  esac
fi

echo -e "\n---\n_Report: ${REPORT}_" >> "$REPORT"
c_ok "Report written: $REPORT"
echo "$REPORT"
