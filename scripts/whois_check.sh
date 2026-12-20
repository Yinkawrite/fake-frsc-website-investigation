#!/usr/bin/env bash
# whois_check.sh — registration details for a domain
#
# Usage: ./whois_check.sh <domain>
#
# Surfaces the fields that matter most for phishing-infrastructure work:
# registrar, creation/update dates, nameservers, and current status flags
# (e.g. clientHold / serverHold, which indicate a suspension).

set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <domain>" >&2
  exit 1
fi

DOMAIN="$1"

echo "=== WHOIS: $DOMAIN ==="
whois "$DOMAIN" | grep -iE \
  'Creation Date|Updated Date|Registry Expiry|Registrar:|Registrar IANA|Domain Status|Name Server|Registrant (Name|Organization|Country)|Abuse Contact'
