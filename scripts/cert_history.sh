#!/usr/bin/env bash
# cert_history.sh — TLS certificate issuance history for a domain
#
# Usage: ./cert_history.sh <domain>
#
# Every publicly trusted TLS certificate is logged in public Certificate
# Transparency logs. Checking two independent CT log sources (crt.sh and
# CertSpotter) guards against one of them being temporarily overloaded
# or rate-limiting your request and silently returning nothing.

set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <domain>" >&2
  exit 1
fi

DOMAIN="$1"

echo "=== crt.sh: $DOMAIN ==="
RESP=$(curl -s --max-time 30 -H "User-Agent: Mozilla/5.0" "https://crt.sh/?q=${DOMAIN}&output=json")
if echo "$RESP" | jq -e 'type == "array"' >/dev/null 2>&1; then
  echo "$RESP" | jq -r '.[] | "\(.not_before)  \(.name_value)"' | sort -u
else
  echo "  [crt.sh returned non-JSON — may be overloaded, retry later]"
fi

echo
echo "=== CertSpotter: $DOMAIN ==="
curl -s --max-time 30 "https://api.certspotter.com/v1/issuances?domain=${DOMAIN}&include_subdomains=true&expand=dns_names" \
  | jq -r '.[]? | "\(.not_before) → \(.not_after)  [\(.dns_names | join(", "))]"' | sort -u
