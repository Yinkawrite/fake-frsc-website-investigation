#!/usr/bin/env bash
# urlscan_submit.sh — submit a URL to urlscan.io for sandboxed scanning
#
# Usage: URLSCAN_KEY=your-key ./urlscan_submit.sh https://suspicious-site.example/path
#
# urlscan.io loads the page in an isolated, sandboxed browser and records
# what it sees — screenshot, page title, resolved IP, every request made —
# without you ever visiting the real site yourself. This submits the scan;
# use urlscan_result.sh afterward (wait ~30-60s) to retrieve the findings.
#
# Get a free API key at https://urlscan.io/user/signup/
# NEVER commit your key or paste it into a chat log. Export it as an
# environment variable in your own shell session instead.

set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: URLSCAN_KEY=your-key $0 <url>" >&2
  exit 1
fi

if [ -z "${URLSCAN_KEY:-}" ]; then
  echo "Error: URLSCAN_KEY environment variable is not set." >&2
  echo "Get a free key at https://urlscan.io/user/signup/ and export it:" >&2
  echo "  export URLSCAN_KEY='your-key-here'" >&2
  exit 1
fi

URL="$1"

RESP=$(curl -s -w "\n%{http_code}" -X POST "https://urlscan.io/api/v1/scan/" \
  -H "API-Key: $URLSCAN_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"url\": \"${URL}\", \"visibility\": \"public\"}")

HTTP_CODE=$(echo "$RESP" | tail -n1)
BODY=$(echo "$RESP" | sed '$d')

echo "Submission HTTP $HTTP_CODE"
echo "$BODY" | jq -c '.' 2>/dev/null || echo "$BODY"

UUID=$(echo "$BODY" | jq -r '.uuid // empty' 2>/dev/null)
if [ -z "$UUID" ]; then
  echo "No UUID returned — submission failed, see response above." >&2
  exit 1
fi

echo
echo "Scan submitted. UUID: $UUID"
echo "Wait 30-60 seconds, then run:"
echo "  ./urlscan_result.sh $UUID"
