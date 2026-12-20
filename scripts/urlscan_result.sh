#!/usr/bin/env bash
# urlscan_result.sh — retrieve results and page content for a completed scan
#
# Usage: URLSCAN_KEY=your-key ./urlscan_result.sh <uuid> [output-file.html]
#
# Pulls both the scan's metadata (resolved IP, ASN, page title, safe
# browsing verdict) and the full rendered page source, so you can inspect
# the actual phishing kit's code without visiting the live site.
#
# Important: the DOM endpoint returns gzip-compressed content. This script
# decompresses it automatically — if you write your own variant, remember
# to add --compressed to curl, or you'll silently grep binary data.

set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: URLSCAN_KEY=your-key $0 <uuid> [output-file.html]" >&2
  exit 1
fi

if [ -z "${URLSCAN_KEY:-}" ]; then
  echo "Error: URLSCAN_KEY environment variable is not set." >&2
  exit 1
fi

UUID="$1"
OUTFILE="${2:-${UUID}_dom.html}"

echo "=== Scan metadata ==="
curl -s -H "API-Key: $URLSCAN_KEY" "https://urlscan.io/api/v1/result/${UUID}/" \
  | jq '{url: .page.url, title: .page.title, ip: .page.ip, asn: .page.asn, country: .page.country, malicious: .verdicts.overall.malicious}'

echo
echo "=== Fetching rendered page content (decompressed) ==="
curl -s --compressed -H "API-Key: $URLSCAN_KEY" "https://urlscan.io/dom/${UUID}/" -o "$OUTFILE"

SIZE=$(wc -c < "$OUTFILE")
echo "Saved to $OUTFILE ($SIZE bytes)"

if [ "$SIZE" -lt 1000 ]; then
  echo "WARNING: file is suspiciously small for real page content." >&2
  echo "Check its contents before trusting any grep results against it:" >&2
  echo "  head -c 300 $OUTFILE" >&2
fi

echo
echo "Screenshot (view in browser):"
echo "  https://urlscan.io/screenshots/${UUID}.png"
