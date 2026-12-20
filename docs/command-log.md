# FRSC Phishing Investigation — Command Log

Every command used in the investigation, in the order of the work, with the failures and their fixes recorded at the end. It exists so the findings in the report can be reproduced and checked.

**How to read this file**

- Everything here is passive and read-only: public registries, public DNS, certificate transparency logs, public APIs, and sandboxed scans through urlscan.io. No credentials or form data were submitted to any phishing page, and no backend system was queried beyond confirming it exists.
- All timestamps are UTC.
- Commands are shown in their working (corrected) form. Where a first attempt failed, the failure and the fix are in [Section 11](#11-what-went-wrong-and-how-it-was-fixed).
- Findings are noted in `# Finding:` comments with the date observed. Registrations, DNS state, and suspensions change quickly, so re-running a command later may give different results. That is itself evidence of how fast this infrastructure moves.
- **Scrubbed from this file:** API keys (several were exposed during the work and have been revoked), the Supabase project reference, and all identifying details of the unresolved contact lead (a phone number, a first name, and two third-party websites). Placeholders appear as `<angle-brackets>`. Replace them with real values before running; the commands will not work with the brackets left in.
- Do not paste markdown-formatted links such as `[www.example.com](https://www.example.com)` into a terminal. Several early commands failed because of this (see Section 11).

---

## 0. Setup

```bash
# Case folder structure
mkdir -p ~/cases/frsc-phish/{00-notes,01-whois,02-dns,03-content,03-historical-ip,04-siblings,05-recon,06-images,bin}
cd ~/cases/frsc-phish

# urlscan.io key: free account, read from the environment, never typed into a command or a chat.
# Confirm it is set and clean BEFORE use (an empty or malformed key caused several failures).
export URLSCAN_KEY='<your-key>'
echo "$URLSCAN_KEY"     # should print only the key: no '<', quotes, or spaces
```

---

## 1. Registration records (WHOIS)

```bash
# Core domains: registrar, dates, nameservers, status flags
for d in frscgov.top frscgov.org fctevreg.cam apcoa-pl.sbs frsc-gov.sbs; do
  echo "===== $d"
  whois "$d" | grep -iE 'Creation Date|Updated Date|Registrar:|Domain Status|Name Server'
done | tee 04-siblings/whois_core.txt

# .ng registry (timed out repeatedly; recorded as "no result")
whois -h whois.nic.net.ng drtsgov.ng

# Is a suspension in force? (serverHold / clientHold in the status list)
whois apcoa-pl.sbs | grep -iE 'Domain Status|Updated Date'
whois frsc-gov.sbs | grep -iE 'Domain Status|Updated Date'

# Parent registry for the free-subdomain service (fegw is a subdomain, not a registration)
whois eu.cc | grep -iE 'Registrar|Creation|Name Server'
```

```text
# Finding: frscgov.top created 2026-09-16T09:47:53Z (NameSilo; ns1-3.dnsowl.com)
# Finding: frsc-gov.sbs created 2026-09-16T04:04:24Z (NameSilo; ns1-3.dnsowl.com)
# Finding: apcoa-pl.sbs created 2026-09-14T09:32:29Z (NameSilo; ns1-3.dnsowl.com)
# Finding: fctevreg.cam created 2026-09-15T14:10:00Z (Gname.com; no registrant data shown)
# Finding: frscgov.org created 2026-03-29T11:54:41Z (Namecheap)
# Finding: eu.cc is a genuine, decades-old free-subdomain service (registrar SevenX LLC, created 1997)
```

Domain-name pattern search (web interface, not a command): a reverse-WHOIS / similar-domain search for the string `frscgov` surfaced `frscgov.org`. It was **not** found via any victim's SMS.

---

## 2. DNS

### 2.1 Resolver sweep (several resolvers, because answers can differ)

```bash
for h in frscgov.top www.frscgov.top ng.frscgov.top frscgov.org www.frscgov.org \
         fctevreg.cam www.fctevreg.cam apcoa-pl.sbs www.apcoa-pl.sbs; do
  printf '%-22s 1.1.1.1: %s | 8.8.8.8: %s | 9.9.9.9: %s\n' "$h" \
    "$(dig -4 @1.1.1.1 +short A "$h" | tr '\n' ' ')" \
    "$(dig -4 @8.8.8.8 +short A "$h" | tr '\n' ' ')" \
    "$(dig -4 @9.9.9.9 +short A "$h" | tr '\n' ' ')"
done | tee 02-dns/resolver_sweep_$(date -u +%F_%H%M).txt
```

### 2.2 Ask the authoritative nameserver directly

```bash
dig -4 @ns1.dnsowl.com +short A www.frscgov.top
dig -4 @ns1.dnsowl.com +short A ng.frscgov.top
dig -4 @ns1.dnsowl.com +short A www.apcoa-pl.sbs
dig -4 @1.1.1.1 frscgov.top A +noall +comments +answer +authority   # status line + SOA in authority
```

### 2.3 Zone creation time from the SOA serial (the "82 seconds" finding)

dnsowl's SOA serials are Unix timestamps. Decode them:

```bash
for d in frscgov.top apcoa-pl.sbs; do
  s=$(dig -4 @ns1.dnsowl.com "$d" SOA +short | awk '{print $3}')
  printf '%-14s serial=%s  last-edit=%s\n' "$d" "$s" "$(date -u -d "@$s")"
done | tee 02-dns/soa_serials_$(date -u +%F_%H%M).txt

# Gap between WHOIS creation and DNS zone creation
python3 - << 'EOF'
from datetime import datetime, timezone
reg  = datetime.fromisoformat("2026-09-16T09:47:53+00:00")           # WHOIS creation
zone = datetime.fromtimestamp(1789552155, tz=timezone.utc)           # SOA serial
print("zone created:", zone.isoformat())
print("gap:", (zone - reg).total_seconds(), "seconds")
EOF
```

```text
# Finding: frscgov.top SOA serial 1789552155 = 2026-09-16T09:49:15Z -> 82.0 seconds after registration
# Finding: apcoa-pl.sbs SOA serial 1789734922 = 2026-09-18T12:35:22Z -> zone re-edited two days after serverHold
```

### 2.4 Mail records (can the domain send/receive email?)

```bash
for d in frscgov.org fctevreg.cam frscgov.top; do
  echo "== $d"
  printf '  MX : %s\n' "$(dig -4 @1.1.1.1 +short MX $d | tr '\n' ' ')"
  printf '  TXT: %s\n' "$(dig -4 @1.1.1.1 +short TXT $d | tr '\n' ' ')"
done | tee 03-historical-ip/mail_records.txt
# Finding: frscgov.org has MX (registrar-servers.com forwarders) and an SPF record
```

### 2.5 Reverse DNS (PTR)

```bash
for r in 1.1.1.1 8.8.8.8 9.9.9.9; do
  echo "== @$r"; dig -4 @$r -x 192.25.102.213 +short +time=5 +tries=1
done
# Finding: no PTR record exists for 192.25.102.213 (clean negative on all three resolvers)
```

### 2.6 Continuous monitoring (catches domains toggling on and off)

```bash
# Run every 15 minutes via cron. (The first version pointed at a script path that did not exist
# and failed silently for days; this inline form fixed it.)
crontab -l | grep -v monitor2.sh | { cat; echo '*/15 * * * * for h in apcoa-pl.sbs www.apcoa-pl.sbs frscgov.org www.frscgov.org finessa.xcvz.cam; do a=$(dig +short A "$h" @1.1.1.1 | grep -E "^[0-9]" | tr "\n" " "); echo "$(date -u +%FT%TZ) $h ${a:-no-A}" >> $HOME/cases/frsc-phish/02-dns/monitor.log; done'; } | crontab -
crontab -l      # verify the entry is present
tail -n 20 ~/cases/frsc-phish/02-dns/monitor.log
```

```text
# Finding: ng.frscgov.top resolved to 192.25.102.213 at 2026-09-16T22:54:37Z and was empty at 23:14:13Z
```

---

## 3. Certificate transparency (when did a site get its padlock?)

```bash
# crt.sh, with a guard: it often returns an HTML error page instead of JSON when overloaded
for d in frscgov.org fctevreg.cam; do
  echo "===== $d"
  resp=$(curl -s --max-time 90 -H "User-Agent: Mozilla/5.0" "https://crt.sh/?q=${d}&output=json")
  if echo "$resp" | jq -e 'type == "array"' >/dev/null 2>&1; then
    echo "$resp" | jq -r '.[] | "\(.not_before)  \(.name_value)"' | sort -u
  else
    echo "  [crt.sh returned non-JSON - overloaded, retry later]"
  fi
  sleep 5
done | tee 04-siblings/crtsh_retry.txt

# CertSpotter, a second independent CT source (expand=dns_names is required to see hostnames)
for d in apcoa-pl.sbs fctevreg.cam frsc-gov.sbs ak.fegw.eu.cc; do
  echo "== $d"
  curl -s "https://api.certspotter.com/v1/issuances?domain=${d}&include_subdomains=true&expand=dns_names" \
    | jq -r '.[] | "\(.not_before) -> \(.not_after)  [\(.dns_names | join(", "))]"' | sort -u
done
```

```text
# Finding: frscgov.org certs on 2026-03-29, 05-30, 07-31 (poc.frscgov.org tracks them within ~1-2 days)
# Finding: frsc-gov.sbs cert 2026-09-16T06:12:08Z (about 2h08m after registration)
# Finding: ak.fegw.eu.cc certs 2026-08-26T12:35:03Z and 2026-09-16T11:42:56Z
# Note: certificates can appear to predate registration by under an hour. CAs routinely backdate
#       the "not before" field to tolerate clock skew, so this is not an anomaly.
```

---

## 4. IP ownership, routing, and abuse contacts

```bash
# Full registry chain for the shared IP block (shows the reassignment history)
whois 192.25.102.213 | tee 03-historical-ip/whois_192.25.102.213.txt
whois -h whois.arin.net "! NET-192-25-102-0-4"          # the final /24 reassignment
whois -h whois.radb.net 192.25.102.213                   # routing objects, origin ASNs, RPKI state

# Other hosting IPs: short ownership summary
for ip in 43.165.173.182 43.157.53.226 43.160.195.61 47.245.131.133 64.29.17.1 216.198.79.1; do
  echo "== $ip"; whois "$ip" | grep -iE 'netname|orgname|org-name|descr|country|abuse' | head -8
done

# Who holds each ASN, and who handles abuse reports
for asn in AS8796 AS395886; do
  echo "== $asn"
  curl -s "https://stat.ripe.net/data/as-overview/data.json?resource=$asn" | jq '.data.holder'
  curl -s "https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=$asn" | jq '.data.abuse_contacts'
done

# Abuse addresses straight from the ARIN RDAP record (worked where RIPEstat returned null)
curl -s "https://rdap.arin.net/registry/autnum/395886" \
  | grep -oiE '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}' | sort -u
```

```text
# Finding: 192.25.102.0/23: HPE (1986) -> IPXO LLC (2026-04-03) -> Internet Utilities NA (2026-04-04)
#          -> /24 reassigned 2026-07-07 to "Private Customer, Private Residence, Auckland, NZ"
# Finding: announced by AS8796 (Fastnet Data Inc.) and AS395886 (Kurun Cloud Inc.), both RPKI-valid
# Finding: 43.165.173.182 / 43.157.53.226 / 43.160.195.61 -> Aceville Pte. Ltd. (Tencent Cloud), AS132203
# Finding: 47.245.131.133 -> Alibaba Cloud LLC (AL-3)
# Finding: 64.29.17.x / 216.198.79.x -> Vercel, Inc.
```

---

## 5. urlscan.io (sandboxed scans: see a page without visiting it)

```bash
# 5.1 What else has been seen on a given IP? (public search, no key needed)
curl -s "https://urlscan.io/api/v1/search/?q=ip:192.25.102.213&size=50" \
  | tee 03-historical-ip/urlscan_ip_search_evidence.json \
  | jq -r '.results[] | "\(.task.time)  \(.page.url)"'

# 5.2 All scans of one domain, with scan IDs
curl -s "https://urlscan.io/api/v1/search/?q=domain:apcoa-pl.sbs&size=10" \
  | jq -r '.results[] | [.task.time, .page.url, ._id] | @tsv' | tee 05-recon/apcoa_scans.txt

# 5.3 What the scanner itself recorded (IP, ASN) for a specific scan, authenticated
for u in 01a09fae-ab32-77fd-910c-f89b5c221d39 01a0a039-f45d-75ff-b723-756685b25dd6; do
  curl -s -H "API-Key: $URLSCAN_KEY" "https://urlscan.io/api/v1/result/$u/" \
    | jq '{url: .page.url, ip: .page.ip, asn: .page.asn, country: .page.country}'
done | tee 03-historical-ip/apcoa_scan_ip_confirmation.txt

# 5.4 Submit a new scan, checking the HTTP status instead of trusting piped jq output
resp=$(curl -s -w "\n%{http_code}" -X POST "https://urlscan.io/api/v1/scan/" \
  -H "API-Key: $URLSCAN_KEY" -H "Content-Type: application/json" \
  -d '{"url": "https://www.frscgov.org/", "visibility": "public"}')
http_code=$(echo "$resp" | tail -n1); body=$(echo "$resp" | sed '$d')
echo "HTTP $http_code"; echo "$body" | jq -c '.'
uuid=$(echo "$body" | jq -r '.uuid // empty')
[ -z "$uuid" ] && { echo "no UUID: submission failed"; exit 1; }
sleep 45        # scans are asynchronous; results are empty until processing finishes
curl -s "https://urlscan.io/api/v1/result/${uuid}/" | jq '{status: .page.status, url: .page.url, title: .page.title, ip: .page.ip}'

# 5.5 Fetch the rendered page source. --compressed matters: the response is gzip.
curl -s --compressed -H "API-Key: $URLSCAN_KEY" "https://urlscan.io/dom/<scan-uuid>/" \
  -o 05-recon/<name>_dom.html
wc -c 05-recon/<name>_dom.html     # a real page is tens of KB; ~40-200 bytes means an error response

# 5.6 Find other sites with the same page title (candidate kit family; verify each one before calling it malicious)
curl -s "https://urlscan.io/api/v1/search/?q=page.title:%22Fines%20SA%22&size=100" \
  | jq -r '.results[] | [.task.time, .page.domain] | @tsv' | sort -u | tee 05-recon/fines_sa_family.txt
```

```text
# Finding: both 14 Sep scans of apcoa-pl.sbs recorded ip 192.25.102.213, AS8796
# Finding: https://www.frsc-gov.sbs/ng/ scanned 2026-09-17T01:03:53Z on 192.25.102.213, title "FRSC"
# Finding: the page title "Fines SA" appears on finessa.co.za (scans from 2026-05-09 onward), finessazoen.cc,
#          finessa.xcvz.cam, stoverf.cfd, asepolice.buzz and frsc-gov.sbs.
# UNRESOLVED: whether finessa.co.za is itself a scam site, or a legitimate business that the others copy.
#          A shared title shows copying, not who copied whom. Until that is verified, treat finessa.co.za
#          as a possible impersonation victim, not as scam infrastructure.
# Note: a scan of a domain that does not resolve is refused ("DNS Error - Could not resolve domain").
#       That refusal is itself a status check.
```

---

## 6. Reading the page code

```bash
# Decode a gzip-saved file if `file` says "gzip compressed data"
file 05-recon/<name>_dom.html
zcat 05-recon/<name>_dom.html > 05-recon/<name>_dom.dec.html

f=05-recon/poc_frscgov_org_dom.dec.html

# What the page is
grep -o -iE '<title>[^<]*|<h[12][^>]*>[^<]{0,100}|<button[^>]*>[^<]{0,60}' "$f"

# What it collects, and where it sends it
grep -o -iE '<form[^>]{0,300}' "$f"
grep -o -iE '<input[^>]{0,160}' "$f"
grep -o -E  'action="[^"]{0,150}"' "$f" | sort -u

# Every external URL the page references
grep -oE 'https?://[A-Za-z0-9./_?=&%~-]+' "$f" | sort | uniq -c | sort -rn | head -40

# Keyword sweep (payment processors, exfiltration channels, analytics IDs).
# Use word boundaries for short terms: a plain "nin" matched "logged in".
printf '%s\n' paystack flutterwave monnify remita api.telegram webhook whatsapp 'mailto:' 'tel:' \
  gmail yahoo 'GTM-' 'AW-' fbq firebase supabase herokuapp onrender netlify frsc evas licence license \
  'plate number' '\<nin\>' > 05-recon/patterns.txt
grep -iof 05-recon/patterns.txt "$f" | sort | uniq -c | sort -rn
```

### 6.1 Are two deployments the same file?

```bash
md5sum 05-recon/poc_frscgov_org_dom.html 05-recon/www_frscgov_org_dom.html
# Finding: identical hashes -> poc.frscgov.org and www.frscgov.org serve the same deployment
```

### 6.2 Are two kits the same build? (styling classes and build-chunk filenames)

```bash
grep -o 'class="[^"]*"' 05-recon/poc_frscgov_org_dom.dec.html | sort -u > 05-recon/evas_classes.txt
grep -o 'class="[^"]*"' 05-recon/apcoa_01a0a48b_dom.html      | sort -u > 05-recon/apcoa_classes.txt
comm -12 05-recon/evas_classes.txt 05-recon/apcoa_classes.txt          # shared classes
comm -23 05-recon/evas_classes.txt 05-recon/apcoa_classes.txt | wc -l  # EVAS-only
comm -13 05-recon/evas_classes.txt 05-recon/apcoa_classes.txt | wc -l  # APCOA-only

grep -oE '_next/static/chunks/[a-f0-9]+\.(js|css)' 05-recon/poc_frscgov_org_dom.dec.html | sort -u
grep -oE '_next/static/chunks/[a-f0-9]+\.(js|css)' 05-recon/apcoa_01a0a48b_dom.html      | sort -u
# Finding: no shared classes, no shared chunk hashes. Next.js generates new hashed filenames on every
#          build, so this rules out an identical deployment but does not prove separate authors.
```

### 6.3 Confirming the "Fines SA" template under the FRSC branding

```bash
grep -o '<title>[^<]*' 05-recon/frsc-gov_sbs_dom.html
grep -ioE 'fines sa|south africa|EVAS' 05-recon/frsc-gov_sbs_dom.html
curl -s "http://archive.org/wayback/available?url=frsc-gov.sbs" | jq '.'
# Finding: embedded title "Check, Manage And Pay Traffic Fines Online In SA | Fines SA" (WordPress/Astra/Elementor)
# Finding: no Wayback Machine snapshot of frsc-gov.sbs exists
```

---

## 7. Backend reachability check (existence only, no data access)

```bash
# One unauthenticated GET to the public API root, status code only. Nothing else is requested:
# no tables, no rows, no keys. If you find an exposed backend, report it to the provider's
# abuse team and stop.
curl -s -o /dev/null -w '%{http_code}\n' "https://<supabase-project-ref>.supabase.co/rest/v1/"
# Finding: 401 (a live project that requires credentials)
```

---

## 8. Kit-family hosting (the "Fines SA" domains)

```bash
for d in finessazoen.cc finessa.xcvz.cam stoverf.cfd asepolice.buzz; do
  echo "===== $d"
  whois "$d" | grep -iE 'Creation Date|Updated Date|Registrar:|Domain Status|Name Server'
done | tee 04-siblings/whois_sa_wave.txt

for h in finessazoen.cc finessa.xcvz.cam stoverf.cfd asepolice.buzz; do
  printf '%-20s %s\n' "$h" "$(dig -4 @1.1.1.1 +short A "$h" | tr '\n' ' ')"
done | tee 02-dns/sa_wave_current.txt

# Hosting as recorded by the scanner (older scans may predate authentication; search fresh)
curl -s "https://urlscan.io/api/v1/search/?q=domain:finessa.xcvz.cam&size=10" | jq -r '.results[]._id' | head -1 \
  | xargs -I{} curl -s -H "API-Key: $URLSCAN_KEY" "https://urlscan.io/api/v1/result/{}/" \
  | jq '{domain: .page.domain, ip: .page.ip, asn: .page.asn}'
```

```text
# Finding: finessa.xcvz.cam -> 43.160.195.61, AS132203 (the same Aceville/Tencent ASN as fctevreg.cam)
# Finding: finessazoen.cc -> Cloudflare (AS13335); a reverse proxy, so it says nothing about the real host
# Finding: stoverf.cfd and asepolice.buzz -> no A record; both under serverHold
```

---

## 9. Contact-lead fingerprint comparison (anonymized)

A contact link was found in the footer of the `frscgov.org` login page. These commands tested whether the phishing kit shared any build fingerprint with websites publicly associated with that contact. **The identifying values are replaced with placeholders on purpose.** The result was negative in every test, and a negative result neither implicates nor clears anyone. This lead is unresolved and is not attribution.

```bash
# Locate the widget in the phishing page
grep -o -E '.{0,250}wa\.me.{0,80}' 05-recon/poc_frscgov_org_dom.dec.html

# Compare against each of the contact's own public sites (fetch the DOM first, as in 5.5)
for site in <contact-site-A> <contact-site-B>; do
  f=05-recon/${site}_dom.html
  echo "== $site"
  grep -c 'wa.me/<phone-number>' "$f"                                      # same widget?
  grep -o '797e433ab948586e[^"]*\|caa3a2e1cccd8315[^"]*' "$f"              # same font build hashes?
  grep -o 'fade-in-down mx-auto[^"]*' "$f"                                  # same distinctive classes?
  grep -o 'ded6790351e10084\.js\|d0b6c77a95242b66\.css' "$f"                # same Next.js chunks?
done
# Finding: no shared widget, hashes, classes, or chunks on any site checked.
```

---

## 10. Evidence preservation

```bash
cd ~ && zip -r frsc-phish-case_$(date -u +%F).zip cases/frsc-phish \
  && sha256sum frsc-phish-case_$(date -u +%F).zip | tee frsc-phish-case_$(date -u +%F).sha256
# Record the hash somewhere separate from the archive. It proves the files were not altered later.
```

---

## 11. What went wrong, and how it was fixed

Most of the dead ends in this investigation were tooling mistakes, not missing evidence. Each one is listed here because each could silently produce a wrong answer.

| Symptom | Cause | Fix |
|---|---|---|
| `bash: command not found` / `syntax error near unexpected token '('` | A markdown link, e.g. `[www.x.com](https://www.x.com)`, or a pasted `←` annotation was run as a command | Paste plain text only; keep annotations in `#` comments |
| `date: invalid date '@'` | `date -u -d @"$serial"` with an empty or misquoted variable | `date -u -d "@$serial"`, and check `$serial` is non-empty |
| All-`null` output from `jq` | `jq` returns `null` for missing fields instead of erroring, which hides failed requests | Print `%{http_code}` and the raw body first; apply `jq` filters afterward |
| `jq: error: _id/0 is not defined` | Field accessed as `_id` | Use `._id`; inside string interpolation write `\(._id)` |
| `<new-uuid>` / `<IP-FROM-STEP-1>` caused errors | Placeholder text run literally | Capture values into variables (`uuid=$(...)`) |
| `401 No API key supplied` | `$URLSCAN_KEY` was empty in that shell session | `echo "$URLSCAN_KEY"` before use |
| `400 Invalid API key format` | A stray `<` pasted at the start of the key | Strip the `<`; keys are plain UUIDs |
| `400 ... "country" ... not part of the available scanning locations` | `"country": "ng"` is not a valid urlscan scan location | Omit the `country` parameter |
| `{"warning": "You're not logged in!"}` / HTTP 403 saved as the "DOM" | `/dom/` needs authentication | Send the `API-Key` header |
| 40-, 133-, and 192-byte "pages", and unreadable binary | Error bodies, or gzip content saved without decompression | `curl --compressed`, or `zcat`; always check `wc -c` and `head -c 300` |
| `jq: parse error` on crt.sh | crt.sh returned an HTML error page when overloaded | Test `jq -e 'type == "array"'` first and retry |
| Certspotter returned `null` for dns_names | Missing `expand=dns_names` | Add `&expand=dns_names` |
| A grep for `nin` "matched" | Substring match inside "logged in" | Use word boundaries, `\<nin\>` |
| `result/<uuid>` returned nulls right after a scan | Scan still processing (asynchronous) | Wait 30-60 s and re-query; read `.message` |
| `q=uuid:<id>` search returned nothing | Wrong lookup route | Fetch `/api/v1/result/<id>/` directly |
| cron mail: `monitor2.sh: not found` every 10 min | Crontab pointed at a script path that did not exist | Replace with the inline command in 2.6; confirm with `crontab -l` |
| `tee: No such file or directory` | Output folder did not exist | `mkdir -p` first |
| `fctevreg.cam` / `frsc-gov.sbs` scan: "DNS Error" | The domain had stopped resolving | Not a bug; record it as a status finding |
| `date`/`whois` on a hostname with `https://` | Scheme included in the query | Query bare hostnames only |

### Lessons that generalize

1. **Check the status code and the raw response before filtering it.** A filtered empty result looks identical to a failed request.
2. **Re-verify "shared IP" claims at the time of writing.** `apcoa-pl.sbs` shared `192.25.102.213` on 14 September, then moved to different hosting on 18 September. Timestamp every infrastructure claim.
3. **Say how a domain was found.** Three domains came from victims' own SMS messages. `frscgov.org` came from a name-pattern search. Those carry different evidentiary weight.
4. **A technical artifact is not an identification.** A contact link in a template, a matching name, or a shared tool does not show who built or ran a scam. Test it, report the result honestly, seek comment, and refer unresolved leads to law enforcement.
5. **A shared page title or template does not make every site that carries it malicious.** The business being imitated carries it too. Establish which site is the original before listing any of them as scam infrastructure.
6. **Never reuse or re-paste an API key once it has been visible anywhere.** Rotate it.
