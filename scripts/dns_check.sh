#!/usr/bin/env bash
# dns_check.sh — current resolution state of a domain, across multiple resolvers
#
# Usage: ./dns_check.sh <domain>
#
# Checking more than one public resolver matters: a domain under active
# evasion can return different answers from different resolvers, or
# toggle between resolving and empty over short time windows. A single
# query gives you a snapshot; querying several gives you a sanity check.

set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <domain>" >&2
  exit 1
fi

DOMAIN="$1"
RESOLVERS=(1.1.1.1 8.8.8.8 9.9.9.9)

echo "=== A records across resolvers: $DOMAIN ==="
for r in "${RESOLVERS[@]}"; do
  printf '%-12s %s\n' "@$r" "$(dig -4 "@$r" +short A "$DOMAIN" | tr '\n' ' ')"
done

echo
echo "=== NS records ==="
dig -4 @1.1.1.1 +short NS "$DOMAIN"

echo
echo "=== MX / TXT (useful for checking if a domain can send email) ==="
echo "MX: $(dig -4 @1.1.1.1 +short MX "$DOMAIN" | tr '\n' ' ')"
echo "TXT: $(dig -4 @1.1.1.1 +short TXT "$DOMAIN" | tr '\n' ' ')"

echo
echo "=== SOA (zone's own last-edit timestamp) ==="
SOA=$(dig -4 @1.1.1.1 +short SOA "$DOMAIN")
echo "$SOA"
SERIAL=$(echo "$SOA" | awk '{print $3}')
if [ -n "${SERIAL:-}" ] && [[ "$SERIAL" =~ ^[0-9]{10}$ ]]; then
  # Only decode as a Unix timestamp if it looks like one (10 digits) —
  # some registrars use YYYYMMDDnn-style serials instead, which this
  # check will correctly skip rather than misinterpret.
  echo "If this serial is a Unix timestamp: $(date -u -d "@$SERIAL" 2>/dev/null || echo 'not a valid timestamp')"
fi
