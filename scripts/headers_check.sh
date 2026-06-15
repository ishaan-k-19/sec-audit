#!/usr/bin/env bash
# headers_check.sh — grade security headers of a site YOU OWN.
# Usage: ./headers_check.sh https://example.com

set -euo pipefail
URL="${1:?Usage: headers_check.sh <url>}"

echo "== Security headers: $URL =="
HDRS=$(curl -sSI -m 15 -L "$URL" | tr -d '\r')

check() {
  local name="$1"; local sev="$2"
  if echo "$HDRS" | grep -qi "^$name:"; then
    echo "  [OK]      $name: $(echo "$HDRS" | grep -i "^$name:" | head -1 | cut -d' ' -f2- | cut -c1-80)"
  else
    echo "  [$sev] MISSING $name"
  fi
}

check "Strict-Transport-Security" "HIGH"
check "Content-Security-Policy"   "MED "
check "X-Content-Type-Options"    "MED "
check "X-Frame-Options"           "MED "
check "Referrer-Policy"           "LOW "
check "Permissions-Policy"        "LOW "

echo
echo "== Information disclosure =="
for h in Server X-Powered-By X-AspNet-Version; do
  if echo "$HDRS" | grep -qi "^$h:"; then
    echo "  [INFO] $h present: $(echo "$HDRS" | grep -i "^$h:" | head -1)"
  fi
done

echo
echo "== Cookies =="
echo "$HDRS" | grep -i '^set-cookie:' | while read -r c; do
  flags=""
  echo "$c" | grep -qi httponly || flags+=" -HttpOnly"
  echo "$c" | grep -qi secure   || flags+=" -Secure"
  echo "$c" | grep -qi samesite || flags+=" -SameSite"
  name=$(echo "$c" | sed 's/^[Ss]et-[Cc]ookie: *//' | cut -d= -f1)
  if [ -n "$flags" ]; then echo "  [WARN] $name missing:$flags"; else echo "  [OK] $name"; fi
done
[ -z "$(echo "$HDRS" | grep -i '^set-cookie:')" ] && echo "  No cookies set on this response."

echo
echo "Done."
