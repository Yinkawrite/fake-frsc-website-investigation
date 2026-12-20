#!/usr/bin/env bash
# monitor.sh — track a list of domains' DNS resolution over time
#
# Usage: ./monitor.sh domains.txt /path/to/monitor.log
#
# domains.txt should contain one hostname per line. Intended to be run
# on a schedule (e.g. via cron every 15 minutes) to catch domains that
# toggle between resolving and empty — a pattern associated with
# deliberate evasion of one-time automated scanners.
#
# Example crontab entry:
#   */15 * * * * /path/to/monitor.sh /path/to/domains.txt /path/to/monitor.log

set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <domains-file> <log-file>" >&2
  exit 1
fi

DOMAINS_FILE="$1"
LOG_FILE="$2"
STAMP=$(date -u +%FT%TZ)

if [ ! -f "$DOMAINS_FILE" ]; then
  echo "Error: $DOMAINS_FILE not found." >&2
  exit 1
fi

while IFS= read -r DOMAIN; do
  [ -z "$DOMAIN" ] && continue
  case "$DOMAIN" in \#*) continue ;; esac
  A=$(dig -4 @1.1.1.1 +short A "$DOMAIN" | tr '\n' ' ')
  printf '%s %-30s %s\n' "$STAMP" "$DOMAIN" "${A:-<no-A>}" >> "$LOG_FILE"
done < "$DOMAINS_FILE"
