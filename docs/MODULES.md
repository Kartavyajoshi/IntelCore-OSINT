# IntelCore OSINT Modules, Probes and External Tools

This reference lists the execution units the platform can dispatch: the built-in
modules in `functions/`, the eight extra probes in `probes_extra.py`, and the 26
external tool specs in `external_tools.py` with their native fallbacks. It uses
the actual result keys produced by the orchestrator and wrapper, notes which
inputs require an API key, and explains how a missing tool binary changes the
execution mode rather than the coverage.

## How module names are registered

There are three related name spaces, and they are not interchangeable:

| Namespace | Defined in | Example |
|---|---|---|
| CLI `module` choices | `cli.MODULE_NAMES` | `ip_intel`, `whois`, `cloud`, `takeover` |
| Orchestrator result keys | `ScanOrchestrator.free_modules` / `_setup_modules` | `ip_intelligence`, `whois_extended`, `cloud_buckets`, `subdomain_takeover` |
| Wrapper catalog ids | `wrapper.BUILTIN_MODULES` | `ip_intel`, `whois`, `cloud`, `takeover`, each with a canonical `key` |

A wrapper built-in runs through `cli._run_module(entry["id"], target)` and stores
the returned payload under `entry["key"]`. The tables below give both names.

## Built-in modules

`Default` means the module is part of the standard domain/URL `free` scan
(`run_free_osint_scan` without `selected_modules`). Every module is also
reachable through `python cli.py module <name> <target>`, and all 23 are in the
wrapper catalog.

| Result key | `module` name | File | Collects | Default | API key |
|---|---|---|---|---|---|
| `google_dorking` | `dorking` | `google_dorking_osint.py` | Dork corpus for exposed files, subdomains, cached pages, emails, credentials and admin paths; a DuckDuckGo liveness request; ready-to-use search URLs | yes | None |
| `wayback` | `wayback` | `wayback_machine_analyzer.py` | Archive.org snapshots, timeline, content changes and discovered URLs | yes | None |
| `dns_enum` | `dns_enum` | `dns_enum_advanced.py` | Typed DNS records, wildcard-aware brute force, AXFR attempt, passive CT merge | yes | None |
| `technology` | `technology` | `technology_detection.py` | CMS, frameworks, server software and JavaScript libraries from headers and HTML | yes | None |
| `certificate` | `certificate` | `certificate_analysis_free.py` | TLS handshake and chain, verification result, SANs, CT-log records | yes | None |
| `http_headers` | `http_headers` | `http_headers_analysis.py` | Response headers, redirect chain, cookie flags, robots/sitemap, meta tags | yes | None |
| `ip_intelligence` | `ip_intel` | `ip_intelligence_free.py` | Geolocation, ASN/ISP, reverse DNS and RDAP allocation for the resolved address | yes | None |
| `whois_extended` | `whois` | `whois_extended.py` | RDAP and registry/registrar WHOIS: dates, status flags, registrant disclosure, nameservers | yes | None |
| `github_osint` | `github` | `github_osint.py` | Attributed GitHub org/repos, keyword matches, `/.git/HEAD` exposure | yes | Optional `GITHUB_TOKEN` |
| `cloud_buckets` | `cloud` | `cloud_bucket_enum.py` | AWS S3 / GCS / Azure bucket candidates with `confirmed` / `probable` / `unverified` attribution evidence | yes | None |
| `js_endpoints` | `js` | `js_endpoint_scanner.py` | Same-origin JavaScript bundles, API route strings, hardcoded secret regexes | yes | None |
| `bgp_asn` | `bgp` | `bgp_asn_intel.py` | Team Cymru origin ASN and prefix, RDAP netblock, reverse DNS | yes | None |
| `dns_security` | `dns_security` | `dns_security_analyzer.py` | SPF, DMARC, DKIM, CAA, MTA-STS, DNSSEC and a security grade; distinguishes absent records from failed lookups | yes | None |
| `subdomain_takeover` | `takeover` | `subdomain_takeover_scanner.py` | Dangling CNAME chains and provider unclaimed-service fingerprints; verdicts `CONFIRMED`, `DANGLING`, `AT_RISK`, `NONE` | yes | None |
| `threat_intel` | `threat_intel` | `threat_intel_lookup.py` | DNSBL/URIBL/SURBL, OTX, URLhaus, ThreatFox and AbuseIPDB with per-source verdicts `listed` / `clean` / `refused` / `unavailable` | yes | Optional `ABUSECH_AUTH_KEY`, `ABUSEIPDB_API_KEY` |
| `knowledge_sources` | `knowledge` | `knowledge_sources.py` | Shodan InternetDB (passive ports/CVEs), RIPEstat (BGP/RPKI/abuse), GreyNoise Community, SANS DShield, PeeringDB and Tor DNSEL | yes | None |
| `domain_intel` | `domain_intel` | `domain_intel.py` | RDAP registry data (registrar, dates, age, status, nameservers) and crt.sh CT subdomains | yes | None |
| `port_scan` | `ports` | `network_scanner_free.py` | TCP connect scan and service detection; the CLI `module ports` path scans a fixed 18-port list with a 2 s timeout | no | None |
| `waf_detection` | `waf` | `detect_waf.py` | WAF fingerprints from headers/cookies plus one provocation request | no | None |
| `metadata` | `metadata` | `metadata_extractor.py` | EXIF and document metadata from public files, including embedded GPS | no | None |
| `leak_check` | `leaks` | `public_leak_checker.py` | Public breach and paste exposure through free services | no | None |
| `email_osint` | `email` | `email_osint_platform.py` | Format/MX validation, Gravatar, platform presence and an HIBP breach check | no | None; HIBP's public endpoint can rate-limit |
| `phone_osint` | `phone` | `phone_osint_platform.py` | Number validation, carrier and line type, spam reports | no | None |
| `social_media` | `username` | `social_media_enum.py` | Handle presence across public platforms | no | None |

`port_scan`, `waf_detection`, `metadata` and `leak_check` are added to a free scan
only when their keys appear in `selected_modules` (the auto `--deep` plan and the
dashboard's custom/deep presets do this). The identity modules are planned by
`auto` for email, phone and username targets.

### Other modules registered by the full scan

`run_full_scan()` uses `_setup_modules()` rather than the free-scan dictionary, so
its result keys differ for shared functionality and add premium modules:
`google_dorking`, `wayback_analysis`, `dns_enum`, `technology`,
`certificates_free`, `http_headers`, `ip_intelligence`, `whois_extended`,
`social_media`, `leak_check`, `port_scan`, `subdomain_takeover`, `dns_security`,
`threat_intel`, `domain_intel`, `metadata`, `certificates`, `dns`, `whois`,
`waf`, `directories`, `forensics`, `email_enumeration` and `breaches`, plus
`crawler`, `credential_intel` and `gov_data` in phase 2.

Two keyed modules are defined but only registered when keys are passed:
`check_shodan_enhanced.get_shodan_profile` (`SHODAN_API_KEY`) and
`check_virustotal_advanced.check_virustotal_critical` (`VT_API_KEY`). The GUI
full-scan panel supplies them; `cli.py scan --mode full` and `/api/scan` do not.

### Key semantics

An unset optional key is reported as `unavailable`, not as a clean result. The
mechanisms differ by module:

- `github_osint` works unauthenticated but has lower rate limits; it warns when
  the limit is hit.
- `threat_intel_lookup` marks URLhaus/ThreatFox `unavailable` without
  `ABUSECH_AUTH_KEY` and AbuseIPDB `unavailable` without `ABUSEIPDB_API_KEY`.
- `cloud_bucket_enum` needs no key; only `confirmed` buckets are scored as
  exposures, while `probable` buckets become one low-confidence lead.
- `email_osint` needs no key, but its HIBP call uses HIBP's public endpoint and
  can return `checked: false` when rate-limited; findings then say the breach
  status is unverified.

## Extra probes (`functions/probes_extra.py`)

`PROBES` is a list of eight dictionaries with `id`, `label`, `category`, `kinds`,
`cost`, `method`, `func` and `needs_network`. Every function follows the same
contract:

```python
func(target: str, ctx: dict) -> {
    "status": "ok" | "empty" | "error" | "unavailable",
    "confidence": "high" | "medium" | "low",
    "warnings": [str, ...],
    "data": {...},
    "findings_seed": [...]   # optional
}
```

`ctx` may carry `url`, `domain`, `timeout`, `port` and an optional `session`. The
module's design rules are enforced in code: absence is not a vulnerability, TLS
verification stays enabled, no probe raises, and a finding is only seeded when
the observation itself is the evidence.

| Probe id | Category | Target kinds | Cost | What it checks | Findings it can seed |
|---|---|---|---|---|---|
| `security_txt` | `web` | domain, url | fast | `/.well-known/security.txt` and `/security.txt`, RFC 9116 fields | Expired `Expires` → `MEDIUM`; missing `Expires` → `INFO` |
| `robots_sitemap` | `web` | domain, url | slow | `robots.txt` rules and up to three declared sitemaps (or `/sitemap.xml`) | Sensitive `Disallow` paths → `LOW` |
| `http_methods` | `web` | domain, url | fast | `OPTIONS` and `TRACE`, `Allow` header interpretation | TRACE enabled / echoed → `MEDIUM`; advertised `PUT`/`DELETE` → `LOW` |
| `cors_policy` | `web` | domain, url | fast | Requests with `Origin: https://evil.example` and `Origin: null` | Reflected origin with credentials → `HIGH`; reflected without credentials → `LOW`; wildcard is data/warning only |
| `favicon_fingerprint` | `web` | domain, url | fast | SHA-256 of `/favicon.ico` for pivoting | None; data only |
| `tls_san_enum` | `tls` | domain, ip | fast | Verified TLS handshake, SANs, issuer, expiry | Expired → `MEDIUM`; expiring in <3 days → `MEDIUM`; <14 days → `LOW` |
| `mail_extra_records` | `mail` | domain | fast | BIMI, SMTP TLS-RPT, MTA-STS DNS record and policy file | MTA-STS `mode: testing` → `LOW`; no TLS-RPT record → `INFO` |
| `js_sourcemaps` | `web` | domain, url | slow | Up to eight same-origin `<script>` URLs for adjacent `.map` files | Served JSON source map → finding seeded from the map URL and source count |

Caps and limits are constants in the module: `MAX_SCRIPTS = 8`,
`MAX_SITEMAPS = 3`, `MAX_FAVICON = 128 KiB`, `MAX_TEXT = 200000` characters,
`DEFAULT_TIMEOUT = 8` seconds. A sitemap count above three produces a warning.

Because these probes are keyless, the wrapper includes them in every profile
except `quick`. They contribute `data` and `entities` in the wrapper report, and
their `findings_seed` entries are merged into `report["findings"]` with
`source: "probe:<id>"`.

## External tools (`functions/external_tools.py`)

`TOOL_SPECS` defines 26 tools. A tool runs as a binary only when the binary is on
`PATH` and, where `binary_hints` are present, its version banner matches the
expected product. Otherwise `run_tool()` uses the native fallback, so the method
is still executed. The envelope returned by `run_tool()` is:

```python
{
    "status": "ok" | "unavailable" | "error" | "timeout" | "blocked",
    "tool": "<id>", "name": "<display name>",
    "mode": "binary" | "native" | None,
    "command": ["..."] | None,
    "exit_code": int | None,
    "duration": float,
    "data": <parsed output or native payload>,
    "raw_excerpt": "<capped evidence>",
    "error": str | None,
    "warnings": [str, ...],
    "confidence": "high" | "medium" | "low"
}
```

| Tool id | Binary | Native fallback | Method |
|---|---|---|---|
| `subfinder` | `subfinder` | Certificate transparency via `domain_intel.crt_sh_subdomains` plus DNS A resolution | Passive subdomain discovery |
| `amass` | `amass` | CT subdomains plus `dns_client` NS/SOA records | Passive attack-surface mapping |
| `dnsx` | `dnsx` | `dns_client` typed A/AAAA/CNAME/NS/TXT/MX/CAA/SOA records | Typed DNS resolution |
| `dig` | `dig` | Typed records plus PTR for IP targets | DNS answer dump |
| `nslookup` | `nslookup` | `dns_client` A and PTR lookups | Forward/reverse resolution |
| `nmap` | `nmap` | `network_scanner_free` TCP connect scan of `TOP_100_PORTS` | Open TCP service discovery |
| `naabu` | `naabu` | The same top-100 scan, reported as `{host, port}` | Fast TCP port discovery |
| `httpx` | `httpx` | `requests` GET: status, final URL, title, server, content type, redirects | HTTP fingerprint |
| `whatweb` | `whatweb` | `technology_detection` | Web-stack fingerprint |
| `wafw00f` | `wafw00f` | `detect_waf` | WAF identification |
| `sslscan` | `sslscan` | `certificate_analysis_free` handshake summary | TLS protocol/cipher/certificate inventory |
| `openssl` | `openssl` | `certificate_analysis_free` handshake summary | Certificate chain and protocol inspection |
| `whois` | `whois` | `whois_extended` | Registry/registrar data |
| `gau` | `gau` | `wayback_machine_analyzer` discovered URLs | Archived URL collection |
| `waybackurls` | `waybackurls` | `wayback_machine_analyzer` snapshot URLs | Wayback CDX URL collection |
| `katana` | `katana` | `web_crawler` link extraction plus `js_endpoint_scanner` | Crawl and endpoint collection |
| `theHarvester` | `theHarvester` | `extract_forensic_details` email/metadata extraction plus dork generation | Public email/host harvesting |
| `subzy` | `subzy` | `subdomain_takeover_scanner` | Takeover candidate detection |
| `dnsrecon` | `dnsrecon` | `dns_enum_advanced` in passive mode | DNS enumeration |
| `gobuster` | `gobuster` | `enumerate_directories_optimized` with its curated list | Content discovery |
| `nuclei` | `nuclei` | none | Template-based vulnerability matching |
| `massdns` | `massdns` | none | Mass resolution |
| `shuffledns` | `shuffledns` | none | Wildcard-filtered mass resolution |
| `shodan` | `shodan` | none | Internet-wide host search |
| `spiderfoot` | `spiderfoot` | none | Multi-module orchestration platform |
| `recon-ng` | `recon-ng` | none | Interactive recon framework |

### Native-fallback behaviour

`run_tool()` prefers the binary, then falls back to the native implementation in
these cases:

1. the binary is not installed;
2. the binary exists but the spec has no safe single-target command builder
   (`gobuster`, `shodan`, `spiderfoot`, `recon-ng`);
3. the command builder raises, or the binary fails to start;
4. the binary times out, exits non-zero, or produces no stdout;
5. the binary's version banner does not identify the expected product
   (`httpx` is guarded against the Python `httpx` client).

The fallback result carries `mode: "native"`. A successful binary run carries
`mode: "binary"` and confidence `high` when a parser was applied; a successful
native run carries confidence `medium`; failures carry `low`. If no native
fallback exists, the envelope reports `unavailable` (or `timeout`/`error` when a
binary was attempted) with the spec's `unavailable_reason`; it never fabricates
output.

Execution safety and limits are part of the layer:

- Commands are `list[str]` and run with `subprocess.run(..., shell=False)`;
  `waybackurls` is fed through stdin rather than a shell pipe.
- Targets are validated before they reach argv: at most 253 characters, no
  whitespace, only `[A-Za-z0-9._:/@-]`, and no leading `-`. A rejected target
  returns `status: "blocked"` without executing anything.
- Actions are read-only. For example `nmap` runs
  `nmap -sT -Pn --top-ports 100 --open -oX - <host>`; `gobuster` has no command
  builder because this layer does not bundle a wordlist.
- `raw_excerpt` is capped at 2000 characters and parsed lists at 500 entries;
  truncation is appended to `warnings`.
- The effective timeout is `min(requested, spec["timeout"])`, with a floor of one
  second. The wrapper passes its `per_probe_timeout` (120 s by default).

The wrapper's `summary` separates tools that used a real binary
(`external_installed`) from tools that used the native path
(`external_native`), and `tool_inventory` records each tool's `installed` flag,
path, version and method.
