# How Scammers Built, Deployed Fake Version of Nigeria's Traffic Agency

**Investigation:** [How scammers built, deployed fake version of Nigeria's traffic agency — Economy Post](https://economypost.ng/technology/how-scammers-built-deployed-fake-version-of-nigerias-traffic-agency/2026/11/13/)

This repository contains the Bash scripts and technical documentation used to support an open-source intelligence (OSINT) investigation into fraudulent websites impersonating Nigeria's Federal Road Safety Corps (FRSC).

The investigation examined domain registration records, DNS infrastructure, hosting providers, certificate history and related phishing websites. It also traced technical overlaps between websites targeting motorists in Nigeria, Poland and South Africa.

The scripts in this repository were developed and used during the investigation. They are provided as practical examples of how publicly available technical information can support digital investigations.

## What the scripts do

The scripts help examine different parts of a suspicious website's infrastructure:

| Script | Purpose |
|---|---|
| `whois_check.sh` | Retrieves domain registration information, including available registrar and registration dates. |
| `dns_check.sh` | Checks DNS records and resolves domain names to their associated infrastructure. |
| `cert_history.sh` | Examines certificate transparency records and certificate history. |
| `hosting_lookup.sh` | Looks up IP address and hosting information to help identify infrastructure overlaps. |
| `urlscan_submit.sh` | Submits a URL to urlscan.io for a remote scan. |
| `urlscan_result.sh` | Retrieves the results of a urlscan.io submission. |
| `monitor.sh` | Monitors changes in selected domain infrastructure over time. |

These scripts collect technical information from public sources. They do not independently establish who operates a website or prove that two websites are controlled by the same person.

## Repository structure

```text
.
├── README.md
├── LICENSE
├── .gitignore
├── scripts/
│   ├── whois_check.sh
│   ├── dns_check.sh
│   ├── cert_history.sh
│   ├── hosting_lookup.sh
│   ├── urlscan_submit.sh
│   ├── urlscan_result.sh
│   └── monitor.sh
├── examples/
│   └── domains.example.txt
└── docs/
    └── command-log.md
```

## Documentation

**`docs/command-log.md`**

This document records the commands used during the original investigation, in the order they were run, alongside their outputs, findings and troubleshooting notes.

It also includes an 18-row table documenting errors encountered during the investigation and how they were resolved. These include empty API keys, compressed responses that were not decompressed and failed requests that produced misleading `jq` output.

Read Section 11 before adapting the scripts to another investigation.

Some identifying details relating to an unresolved lead, including a phone number and two third-party websites, have been replaced with placeholders. A live backend project ID has also been redacted.

## Requirements

The scripts require:

- `dig` for DNS lookups.
- `whois` for domain registration information.
- `curl` for HTTP requests.
- `jq` for processing JSON responses.
- A free [urlscan.io](https://urlscan.io) account and API key for the `urlscan_*.sh` scripts.
- Optionally, `cron` for scheduled monitoring with `monitor.sh`.

## Quick start

Make the scripts executable:

```bash
chmod +x scripts/*.sh
```

Run individual checks:

```bash
./scripts/whois_check.sh suspicious-domain.com

./scripts/dns_check.sh suspicious-domain.com

./scripts/cert_history.sh suspicious-domain.com

./scripts/hosting_lookup.sh 192.0.2.1
```

The hosting lookup script expects an IP address, not a domain name.

For urlscan.io, first set your API key as an environment variable:

```bash
export URLSCAN_KEY="your-key-here"
```

Then submit a URL for scanning:

```bash
./scripts/urlscan_submit.sh https://suspicious-domain.com/
```

Retrieve the scan results using the UUID returned by the submission:

```bash
./scripts/urlscan_result.sh <uuid-returned-above>
```

## API key security

**Never commit an API key to this repository or paste one into a chat, issue or commit message.**

If a key is exposed, rotate it immediately and treat it as compromised.

The urlscan scripts read the API key from the `URLSCAN_KEY` environment variable. This avoids hardcoding credentials in the scripts.

## Methodology notes

The original investigation produced several practical lessons worth considering when using these scripts:

- **Query multiple DNS resolvers.** A domain under active evasion may return different results depending on the resolver. Differences can provide useful investigative leads.
- **Decompress urlscan.io DOM responses.** Use `curl --compressed` before searching or extracting information from responses. Otherwise, compressed data may be mistaken for missing content.
- **Check HTTP status codes and raw response bodies.** A failed request can produce output that looks like valid JSON when passed through `jq`, potentially concealing the failure.
- **Treat shared IP addresses cautiously.** Hosting infrastructure can be reassigned or changed. Record when an observation was made and verify it again before relying on it.
- **Investigate the history of scanned pages.** Searching a scan index by page title can reveal older campaigns or reused phishing templates. Establish whether a website is a new build or a reworked version of an existing one.

## Scope and ethical considerations

These scripts are intended for passive, read-only reconnaissance using publicly available information.

They query public registries, DNS resolvers, certificate transparency records and urlscan.io.

They are not designed to:

- Submit credentials, payment information or personal information to suspected phishing websites.
- Access or extract information from private databases or backend systems.
- Bypass authentication or security controls.
- Establish the identity of a website operator solely from technical infrastructure.

Technical overlaps such as shared IP addresses, hosting providers, registrars or website templates should be treated as investigative leads, not conclusive proof of common ownership or control.

Where evidence points towards an identifiable individual or organisation, further corroboration and a fair opportunity to respond are essential before making an allegation.

## Disclaimer

This repository is published for investigative, educational and research purposes. The scripts are provided as they were developed for the investigation and may require modification for other environments or cases.

Users are responsible for ensuring that their use of these tools complies with applicable laws, service terms and ethical standards.

## Author

**Olayinka Shehu**

Investigative journalist and digital researcher working across OSINT, cyber-enabled crime, disinformation and data journalism.

- Portfolio: https://yinkawrite.github.io
- GitHub: https://github.com/Yinkawrite
