#!/usr/bin/env bash
# hosting_lookup.sh — who actually owns and routes a given IP address
#
# Usage: ./hosting_lookup.sh <ip-address>
#
# A domain's registrar and a domain's actual hosting provider are
# frequently different companies. This script answers "who is really
# running the server," which is usually the more useful abuse-report
# target, and surfaces the autonomous system (ASN) info needed to spot
# shared infrastructure across seemingly unrelated domains.

set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <ip-address>" >&2
  exit 1
fi

IP="$1"

echo "=== WHOIS / RDAP: $IP ==="
whois "$IP" | grep -iE 'netname|orgname|org-name|descr|country|abuse'

echo
echo "=== PTR (reverse DNS) ==="
dig -4 @1.1.1.1 -x "$IP" +short || echo "  [no PTR record]"

echo
echo "=== Routing / ASN info (RIPEstat, no auth required) ==="
curl -s --max-time 20 "https://stat.ripe.net/data/network-info/data.json?resource=${IP}" \
  | jq -r '.data | "ASN: \(.asns | join(", "))\nPrefix: \(.prefix)"' 2>/dev/null || echo "  [RIPEstat lookup failed]"

echo
echo "To look up an ASN's holder name and abuse contact once you have the number:"
echo "  curl -s \"https://stat.ripe.net/data/as-overview/data.json?resource=AS<number>\" | jq '.data.holder'"
echo "  curl -s \"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=AS<number>\" | jq '.data.abuse_contacts'"
echo "  curl -s \"https://rdap.arin.net/registry/autnum/<number>\" | grep -oiE '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}' | sort -u"
