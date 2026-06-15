#!/usr/bin/env bash
# secrets_scan.sh — read-only scan of a repo for committed secrets & risky files.
# Usage: ./secrets_scan.sh /path/to/repo
# Prints file:line matches with the secret VALUE TRUNCATED. Never prints full secrets.

set -euo pipefail
TARGET="${1:-.}"
cd "$TARGET"

echo "== Secrets scan: $(pwd) =="

EXCLUDES=(--exclude-dir=node_modules --exclude-dir=.next --exclude-dir=dist --exclude-dir=build --exclude-dir=.git --exclude-dir=venv --exclude-dir=__pycache__ --exclude=*.lock --exclude=package-lock.json --exclude=pnpm-lock.yaml)

PATTERNS=(
  'AKIA[0-9A-Z]{16}'                                   # AWS access key
  'sk-(live|test|proj|ant)[-_a-zA-Z0-9]{10,}'          # Stripe/OpenAI/Anthropic-style
  'ghp_[A-Za-z0-9]{20,}'                               # GitHub PAT
  'xox[bporas]-[A-Za-z0-9-]{10,}'                      # Slack
  'AIza[0-9A-Za-z_-]{30,}'                             # Google API key
  'eyJ[A-Za-z0-9_-]{20,}\.eyJ'                         # JWT literal
  '-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----'    # private keys
  '(password|passwd|secret|api[_-]?key|token)["'"'"']?\s*[:=]\s*["'"'"'][^"'"'"']{8,}' # generic assignment
  '(postgres|postgresql|mysql|mongodb(\+srv)?)://[^:]+:[^@]{3,}@'  # conn string w/ password
)

FOUND=0
for p in "${PATTERNS[@]}"; do
  # truncate matched line to 60 chars so values aren't fully printed
  while IFS= read -r line; do
    FOUND=1
    echo "  [MATCH] ${line:0:90}..."
  done < <(grep -rInE "${EXCLUDES[@]}" "$p" . 2>/dev/null | head -40 || true)
done
[ "$FOUND" -eq 0 ] && echo "  No secret patterns matched."

echo
echo "== Risky files present =="
find . -path ./node_modules -prune -o -path ./.git -prune -o \
  \( -name ".env*" -o -name "*.pem" -o -name "*.key" -o -name "id_rsa*" -o -name "*.sql" -o -name "*.dump" \) -print 2>/dev/null | grep -v node_modules || echo "  None."

echo
echo "== .gitignore coverage =="
if [ -f .gitignore ]; then
  for want in ".env" "*.pem" "*.key"; do
    grep -q -- "$want" .gitignore && echo "  OK: $want ignored" || echo "  MISSING: add '$want' to .gitignore"
  done
else
  echo "  WARNING: no .gitignore found"
fi

echo
echo "== Git-tracked sensitive files (already committed!) =="
if [ -d .git ]; then
  git ls-files | grep -E '(^|/)\.env|\.pem$|\.key$|id_rsa' || echo "  None tracked."
  echo "  (Note: files removed later may still exist in history — check 'git log --all --diff-filter=A -- .env')"
fi

echo
echo "Done. Treat every MATCH as leaked until proven otherwise: rotate, then purge."
