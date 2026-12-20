# Phishing Infrastructure OSINT Toolkit

A small collection of shell scripts for passively investigating phishing campaign infrastructure — domains, DNS, hosting providers, and certificate history — using only public, open-source data sources. Built and used during an investigation into a phishing campaign impersonating Nigeria's Federal Road Safety Corps (FRSC), which was also found to share infrastructure with campaigns impersonating a European parking company and a South African traffic-fine service.

## What this toolkit does

Given a suspicious domain name, these scripts help answer the questions that typically matter most in a phishing infrastructure investigation:

- **Who registered it, and when?** (`whois_check.sh`)
- **Where does it actually point, right now, and has that changed?** (`dns_check.sh`)
- **When did it get a security certificate, and is that consistent with other domains in the same campaign?** (`cert_history.sh`)
- **Who really owns the server behind it — and is that server shared with other scam domains?** (`hosting_lookup.sh`)
- **What does the page actually look like and contain, without visiting it directly in a browser?** (`urlscan_submit.sh`, `urlscan_result.sh`)
- **Is the infrastructure stable, or does it change over time (a sign of evasion)?** (`monitor.sh`)

## Scope and ethics — read this before using these scripts

These tools are built for **passive, read-only reconnaissance only**:

- They query public registries, public DNS resolvers, public certificate transparency logs, and a sandboxed third-party scanning service (urlscan.io).
- **None of these scripts submit credentials, payment information, or any form data to a suspected phishing site.** Never modify them to do so.
- **None of these scripts attempt to access, query, or exfiltrate data from a scam's backend systems** (databases, admin panels, etc.) beyond confirming whether a public-facing endpoint exists and is reachable. If you find a live backend (e.g., an exposed database API), report it to the hosting provider's abuse team — do not query it further.
- Investigating a domain is not authorization to interact with it beyond observation. Submitting real personal or financial information to a suspected phishing page, even "to see what happens," is not something this toolkit supports or condones.
- If your investigation surfaces a lead pointing toward a specific individual, treat it with real caution. A technical artifact (a contact link, a name in a footer, a reused template) is not proof of involvement. Seek comment from anyone you plan to name, document their response (or lack of one) fairly, and when evidence is inconclusive, hand the lead to law enforcement rather than publishing an accusation.
- Report confirmed malicious infrastructure to the relevant abuse contacts (see `hosting_lookup.sh` output) rather than only documenting it.

## Repository layout

```
.
├── README.md
├── LICENSE
├── scripts/                  reusable, parameterized tools (take a domain or IP as an argument)
│   ├── whois_check.sh
│   ├── dns_check.sh
│   ├── cert_history.sh
│   ├── hosting_lookup.sh
│   ├── urlscan_submit.sh
│   ├── urlscan_result.sh
│   └── monitor.sh
├── examples/
│   └── domains.example.txt   sample input file for monitor.sh
└── docs/
    └── command-log.md        every command used in the original investigation, in order,
                              with findings and a table of mistakes and their fixes
```

## Documentation

- **[`docs/command-log.md`](docs/command-log.md)** is the full record of the investigation this toolkit came from: each command in the order it was run, what it found, and an 18-row table of the ways commands failed silently (empty API keys, gzip responses saved without decompression, `jq` turning failed requests into `null`) and how each was fixed. Read its Section 11 before adapting any of these scripts to a new case.
- Identifying details of an unresolved lead (a phone number and two third-party websites) and a live backend's project ID are replaced with placeholders in the log on purpose. Do the same in your own write-ups unless you have strong corroboration and have given the person a chance to respond.

## Requirements

- `dig` (DNS lookups)
- `whois`
- `curl` and `jq`
- A free [urlscan.io](https://urlscan.io) account and API key, for the `urlscan_*.sh` scripts only
- Optionally, `cron`, for `monitor.sh`

## Quick start

```bash
chmod +x scripts/*.sh

./scripts/whois_check.sh suspicious-domain.com
./scripts/dns_check.sh suspicious-domain.com
./scripts/cert_history.sh suspicious-domain.com
./scripts/hosting_lookup.sh 192.0.2.1   # IP address, not domain

export URLSCAN_KEY="your-key-here"      # keep this out of version control and chat logs
./scripts/urlscan_submit.sh https://suspicious-domain.com/
./scripts/urlscan_result.sh <uuid-returned-above>
```

## A note on API keys

**Never commit an API key to this repository, and never paste one into a chat log, issue, or commit message.** If a key is ever exposed, rotate it immediately — treat it as compromised the moment it's visible anywhere outside your own terminal, regardless of whether it was actually misused. Every script here reads its key from an environment variable (`URLSCAN_KEY`) for exactly this reason.

## Methodology notes from the original investigation

A few hard-won lessons, worth keeping in mind when adapting these scripts to a new case:

- **Query multiple DNS resolvers**, not just one — a domain under active evasion can return different answers depending on which resolver you ask, and this is itself a useful signal.
- **Decompress urlscan.io's DOM responses** before grepping them (`curl --compressed`); otherwise you'll silently grep binary data and get false "no matches found" results.
- **Check HTTP status codes and raw response bodies**, not just piped `jq` output — a failed request often still produces valid-looking (but empty) JSON when piped through a `jq` filter, masking the failure.
- **A shared IP address is not permanent evidence** — infrastructure gets reassigned, domains get moved to new hosts after takedown action, and a snapshot of "shared IP" should be timestamped and re-verified, not treated as a static fact.
- **Searching a scan index by page title** can surface a much larger, older campaign than the one you started investigating. Always check whether a suspicious domain is a fresh build or a reskinned, pre-existing kit.
