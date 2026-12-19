<p align="center">
  <img src="docs/whodis_logo.png" width="150" alt="Whodis logo">
</p>

<h1 align="center">WHODIS: Web Host Observatory Domain Investigation Suite</h1>

<p align="center">
  <img src="docs/whodis_preview.png" alt="WHODIS preview">
</p>

<p align="center">
  <strong>A full, evidence-backed domain investigation suite.</strong><br>
  Find out who operates a domain and what is behind it: registration, DNS &amp; DNSSEC,
  delegation, infrastructure, TLS &amp; mail diagnostics, web technology, offline pivots,
  evidence bundles, and change monitoring.
</p>

<p align="center">
  <a href="https://github.com/masterhej/whodis/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/masterhej/whodis/ci.yml?branch=main&amp;style=flat&amp;label=build" alt="Build status"></a>
  <a href="https://github.com/masterhej/whodis/releases/latest"><img src="https://img.shields.io/github/v/release/masterhej/whodis?display_name=tag&amp;style=flat&amp;color=14b8a6" alt="Latest release"></a>
  <a href="https://github.com/masterhej/whodis/releases"><img src="https://img.shields.io/github/downloads/masterhej/whodis/total?style=flat&amp;color=0ea5e9" alt="Release downloads"></a>
  <a href="#go-sdk-and-report-schema"><img src="https://img.shields.io/badge/schema-v6-0f766e?style=flat" alt="Report Schema v6"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat" alt="MIT license"></a>
  <a href="#install"><img src="https://img.shields.io/badge/Linux%20%7C%20macOS%20%7C%20Windows-111827?style=flat" alt="Install Whodis on Linux, macOS, or Windows"></a>
</p>

<p align="center">
  <a href="https://cyberbrand.net/whodis/">Homepage</a> ·
  <a href="https://github.com/masterhej/whodis/releases/latest">Download</a> ·
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#whats-new-in-v26">What's new</a> ·
  <a href="#native-desktop-workbench">Desktop app</a> ·
  <a href="#go-sdk-and-report-schema">Go SDK</a> ·
  <a href="https://github.com/masterhej/whodis/issues">Issues</a>
</p>

<p align="center"><strong>One engine. Use it your way.</strong></p>

<table>
  <tr>
    <th width="52%">Terminal</th>
    <th width="48%">Native desktop</th>
  </tr>
  <tr>
    <td><img src="docs/whodis-cli.png" alt="Whodis terminal dashboard showing an automatic RDAP lookup for cyberbrand.net"></td>
    <td><img src="docs/whodis-gui-registration.png" alt="Whodis v2.6 native Qt 6 desktop multi-tab overview with synthetic example.com data"></td>
  </tr>
  <tr>
    <td>Fast in shells, scripts, SSH sessions, CI pipelines, and servers.</td>
    <td>Multi-tab Qt 6 workbench on Linux, Windows, and macOS.</td>
  </tr>
</table>

`whodis cyberbrand.net` discovers the authoritative source automatically and
turns the result into a readable terminal workspace. The separately packaged
desktop application presents the same normalized investigation engine through
focused native views. Start with the original question; go deeper when you
need the whole story.

## Video showcase

- **[Watch the 64-second v2.6 real-footage showcase (1080p60)](https://github.com/masterhej/whodis/releases/download/v2.6.0/Whodis-Showcase-1080p60.mp4)**
  ([9:16 vertical reel](https://github.com/masterhej/whodis/releases/download/v2.6.0/Whodis-Showcase-9x16-1080x1920-60fps.mp4))
  — real CLI captures and live Qt 6 desktop walkthroughs covering automatic
  RDAP/DNSSEC, deep diagnostics, technology evidence, side-by-side tab
  comparison, `Ctrl+K` Command Palette, streaming batch, offline pivoting, and
  evidence bundles.
- **[Compact 14-second in-repo demo](docs/media/whodis-demo-14s.mp4)** —
  [video provenance and music license](docs/media/whodis-demo-14s.md).

## What's new in v2.6

Whodis v2.6 introduces **Report Schema v6**, **Desktop Engine Protocol v6**,
cryptographic DNSSEC denial proofs, deeper email/TLS/web diagnostics, offline
pivoting, evidence bundles, and a multi-tab Qt 6 workbench:

| Area | Highlights |
|---|---|
| **DNSSEC & Delegation** | Local cryptographic **NSEC and NSEC3** NXDOMAIN/NODATA validation against embedded IANA root anchors, **RDAP ↔ DNS DS/CDS** consistency cross-checks, **IPv4/IPv6 root delegation health**, and shared **TCP/DoT/DoQ connection pools** |
| **Deep Diagnostics** | Bounded **recursive SPF** evaluation (10-lookup RFC 7208 tree + void-lookup count), **DMARC** external reporting auth, **MTA-STS**, **DANE TLSA** rollover & match checks, **TLS certificate metadata even on chain/hostname failure** + **OCSP/SCT**, RFC 9116 **`security.txt`**, and **FCrDNS** |
| **Opt-in Attribution & Enrichers** | Default-OFF **Cloud/CDN IP ranges** (`--cloud-ranges`, `whodis data status\|refresh\|import`) plus explicit **`--enrich rpki,ct,otx`** (RIPEstat RPKI ROAs, crt.sh Certificate Transparency, AlienVault OTX) |
| **Investigative CLI** | **`whodis explain` / `--why`** finding explanations, **`whodis pivot`** offline relationship clustering, **`-F`** dot-path projections, **`--bundle <dir\|zip>`** SHA-256 evidence packages, **`--redact`** privacy export, and **`--resume`** streaming batches |
| **Multi-Tab Qt 6 Workbench** | Tabs + **Back/Forward** history, **inline DNS Query bar**, **`Ctrl+K` Command Palette**, **Side-by-Side Tab Comparison**, **Snapshots / Diff / Policy Check** dialogs, and streaming **Batch Lookup** with search, status filters, and privacy-redacted export |

## One target. The answer you need

Whodis accepts a domain, IP address, network, or ASN. Registration identity is
the effortless default; focused operations add DNS, service health,
infrastructure attribution, technology evidence, research pivots, offline
clustering, and change tracking without making the simple lookup complicated.

| Question | Command | What Whodis shows |
|---|---|---|
| Who manages it? | `whodis cyberbrand.net` | Authoritative RDAP, WHOIS, or RWhois registration, status, dates, contacts, and nameservers |
| What is published? | `whodis inspect cyberbrand.net` | Registration plus a practical public-DNS inventory and DNSSEC summary |
| Is it configured and reachable? | `whodis diagnose cyberbrand.net --why` | DNS, NSEC/NSEC3 DNSSEC, delegation, web, TLS (with OCSP/SCT), SMTP, SPF/DMARC/MTA-STS/DANE, `security.txt`, and inline remediation guidance |
| What is behind the site? | `whodis investigate cyberbrand.net` | Hosting and network attribution, FCrDNS, technology stack, homepage observations, research pivots, and inspectable evidence |
| What links a set of domains? | `whodis pivot reports.ndjson` | Offline clusters across shared nameservers, MX hosts, IP prefixes, ASNs, TLS issuers, and registrars |
| How do I preserve proof? | `whodis investigate cyberbrand.net --bundle case.zip` | Reproducible evidence archive with report JSON, raw sources, and SHA-256 `manifest.json` |
| What changed or needs attention? | `whodis diff …` / `whodis check …` | Semantic changes and deterministic policy results for automation or monitoring |

## A full domain investigation suite

- **Registration and identity:** Route domains, IPs, networks, and ASNs to
  the right IANA-published RDAP authority using compiled prefix-indexed caches,
  fall back to WHOIS when appropriate, and follow RWhois referrals without
  making users learn the protocol map.
- **DNS, DNSSEC, and delegation:** Inventory records, query arbitrary types,
  compare resolvers, locally validate positive DNSSEC chains and NSEC/NSEC3
  denial proofs, cross-check RDAP DS against DNS DS/CDS, trace IPv4/IPv6
  delegation from the root, and perform explicit bounded zone transfers.
- **Infrastructure and service diagnostics:** Connect public DNS to network
  ownership, FCrDNS, optional local Cloud/CDN IP ranges, HTTP, TLS (including
  peer certificate chains on failure, OCSP stapling, and SCTs), SMTP, recursive
  SPF, DMARC, MTA-STS, DANE TLSA, RFC 9116 `security.txt`, reachability, and
  advertised services with scoped findings instead of an opaque score.
- **Website technology investigation:** Identify platforms, versions,
  WordPress plugins and themes, commerce, optimization, server and edge
  technology, and homepage delivery signals with confidence and inspectable
  evidence.
- **Research, pivoting, and opt-in enrichment:** Generate curated local pivots
  for public sources, cluster saved reports offline with `whodis pivot`, and —
  only when explicitly requested — add bounded RIPEstat RPKI, crt.sh
  Certificate Transparency, or AlienVault OTX passive-DNS observations without
  presenting historical neighbors as ownership claims.
- **Evidence, privacy, and automation:** Package SHA-256 verified evidence
  bundles, redact personal fields on export, save sanitized observations,
  compare meaningful changes, enforce policy, stream and resume unbounded
  batches, project nested fields with `-F`, and export stable Schema v6 reports.

## Built for terminals, desktops, and automation

- **Responsive terminal dashboard:** A spreadsheet-like panel grid uses the
  available width without repeating contacts, notices, or nameservers, with
  color-coded status, DNSSEC, TLS, mail, and Cloud/CDN sections.
- **Multiple layouts:** Dashboard, semantic tree, retro GeekBoys ASCII,
  and portable plain text are one switch away.
- **Structured output:** Versioned Schema v6 JSON/YAML, formula-safe CSV,
  streaming NDJSON (with `--resume`), dot-path field projections (`-F`), and
  portable Markdown reports.
- **Raw source access:** Preserve the original RDAP JSON, WHOIS, or RWhois
  response when one unmodified registration lookup is what you need.
- **Multi-tab native desktop workbench:** Tabs with Back/Forward history,
  inline DNS Query bar, `Ctrl+K` Command Palette, Side-by-Side Tab Comparison,
  Snapshots/Diff/Policy Check dialogs, and focused Overview, Stack, Research,
  Related, DNS, Compare, Delegation, Services, Findings, Contacts, and Raw
  views without a browser or a separately installed CLI. Columns are adjustable
  and remembered per view, and long values wrap cleanly.
- **Help where you work:** Concise guides ship inside both applications. Use
  `whodis help [topic]` or `whodis explain <finding-id>` in a terminal, or
  press **F1** in the desktop app; neither requires a browser or network
  connection.

<table>
  <tr>
    <th width="50%">Semantic tree</th>
    <th width="50%">GeekBoys retro ASCII</th>
  </tr>
  <tr>
    <td><img src="docs/whodis-cli-tree.png" alt="Whodis semantic tree output for palantir.com"></td>
    <td><img src="docs/whodis-cli-geekboys.png" alt="Whodis GeekBoys ASCII output for geekboys.org"></td>
  </tr>
</table>

## Native desktop workbench

The CLI stays small for shells, scripts, SSH sessions, and servers. The
separately packaged native Qt 6 desktop application exposes the same engine
through a multi-tab workbench with an inline DNS Query strip, `Ctrl+K` Command
Palette, Side-by-Side Tab Comparison, Snapshots/Diff/Policy Check dialogs, and
a streaming Batch Lookup window.

<table>
  <tr>
    <th width="50%">Inline DNS Query workbench</th>
    <th width="50%">Findings &amp; deep diagnostics</th>
  </tr>
  <tr>
    <td><img src="docs/whodis-gui-dns.png" alt="Whodis DNS view with expanded inline DNS Query bar and synthetic example.com records"></td>
    <td><img src="docs/whodis-gui-diagnose.png" alt="Whodis Findings view showing synthetic DNSSEC NSEC3, delegation, TLS 1.3 OCSP/SCT, SPF, DMARC, DANE TLSA, and security.txt checks"></td>
  </tr>
</table>

<table>
  <tr>
    <th width="50%">Technology &amp; cloud-range evidence</th>
    <th width="50%">Local research pivots</th>
  </tr>
  <tr>
    <td><img src="docs/whodis-gui-investigate.png" alt="Whodis Stack master/detail view with synthetic technology and opt-in cloud-range evidence"></td>
    <td><img src="docs/whodis-gui-research.png" alt="Whodis Research view grouped by domain, IPv4, and IPv6 with local manual pivot links"></td>
  </tr>
</table>

<p align="center"><strong>Side-by-side tab comparison</strong> · Highlight Registration, Expiration, DNSSEC, Nameservers, DNS, and Stack diffs across open tabs</p>

![Whodis Side-by-Side Tab Comparison comparing example.com and example.org](docs/whodis-gui-compare.png)

<p align="center"><strong>Streaming batch workbench</strong> · Live filtering, retry-failed, and privacy-redacted export in one run</p>

![Whodis streaming batch lookup showing six synthetic domain checks with search, status filter, and privacy-redact export](docs/whodis-gui-batch.png)

The seven native screenshots were refreshed on 2026-12-19 for Whodis v2.6.0.
They are genuine Qt 6.12.1 widget captures at 2× display scale using synthetic
RFC 2606 / RFC 5737 / RFC 3849 documentation data, not live lookup results.
[Capture provenance details](docs/screenshots.md).

The GUI and every terminal renderer consume the same normalized Schema v6
report. Long registry notices are deduplicated and summarized; `--details`
expands them.

## Install

Whodis releases two independent applications from one codebase:

- `whodis` is the small, pure-Go CLI for shells, scripts, SSH sessions, and servers.
- `whodis-gui` is the native Qt 6 desktop app. It bundles a private Whodis
  engine and does not require the CLI on `PATH`.

### Linux and macOS CLI

```bash
curl -fsSL https://github.com/masterhej/whodis/releases/latest/download/install.sh | sh
```

The installer detects the operating system and CPU, verifies SHA-256 against
the release checksums, and installs `whodis` into `/usr/local/bin`. It asks for
`sudo` only when the destination is not writable.

### Windows CLI

Run this in PowerShell; an administrator window is not required:

```powershell
irm https://github.com/masterhej/whodis/releases/latest/download/install.ps1 | iex
```

The installer verifies the archive, installs under local application data, and
adds the directory to the user `PATH`. Open a new terminal and type `whodis`.

### Go, archives, packages, and container

```bash
go install github.com/Alex9001/whodis/v2/cmd/whodis@latest
```

Prebuilt CLI archives are published for Linux, macOS, Windows, FreeBSD, and
OpenBSD on amd64 and supported arm64 targets. Each release also carries
installable `.deb`, `.rpm`, Alpine Linux `.apk`, and Arch Linux packages, plus
source-built AUR definitions for `whodis` and `whodis-gui` (see the
[AUR publication guide](.github/maintainers/AUR.md)).

An optional non-root multi-architecture container is published to GitHub
Container Registry:

```bash
docker run --rm ghcr.io/masterhej/whodis example.com
```

Checksum-pinned Homebrew, Scoop, and Nix manifest generation is ready for
package-channel publication; see the
[community package guide](.github/maintainers/PACKAGING.md).
The README does not claim a channel is live until its upstream page exists.

### Desktop app

Download `whodis-gui` from the
[latest GitHub Release](https://github.com/masterhej/whodis/releases/latest):

- **Linux:** run `whodis-gui-<version>-x86_64.AppImage` (amd64) or
  `whodis-gui-<version>-aarch64.AppImage` (arm64). A matching `.zsync` file is
  published beside each release asset for external AppImageUpdate-compatible
  tools, which fetch it automatically. Stable packages track the latest stable
  release.
- **Windows:** use the per-user NSIS setup executable or portable ZIP (`amd64` / `arm64`).
- **macOS:** open the universal DMG (`x86_64` + Apple Silicon `arm64`) and drag
  Whodis into Applications.

Desktop packages are not code-signed or notarized. Windows SmartScreen and
macOS Gatekeeper will warn on first launch. Verify the published SHA-256
checksum or GitHub build attestation, then use **More info → Run anyway** on
Windows or **Open Anyway** in macOS Privacy & Security settings.

## Quick start

Registration stays effortless:

```bash
whodis google.com
whodis 8.8.8.8
whodis AS15169
```

Ask for the operation you want when you need more:

```bash
# Registration plus a practical public-DNS inventory, including MX and DNSSEC
whodis inspect example.com

# DNS inventory without registration data
whodis dns inventory example.com

# Arbitrary DNS types or numeric TYPE values, with local NSEC/NSEC3 DNSSEC validation
whodis dns query example.com A AAAA MX HTTPS TYPE257 --dnssec

# Compare normalized answers across recursive and authoritative resolvers
whodis dns compare example.com A

# Follow IPv4/IPv6 delegation iteratively from embedded root hints
whodis dns trace example.com NS

# Deep DNS, delegation, HTTP, TLS (OCSP/SCT), SMTP, SPF/DMARC/MTA-STS/DANE, security.txt checks
whodis diagnose example.com --why

# Explainable technology, provider, FCrDNS, and network attribution from public evidence
whodis investigate example.com

# Enable opt-in local Cloud/CDN IP range attribution (refresh ranges manually first)
whodis data refresh
whodis investigate example.com --cloud-ranges

# Explicitly add opt-in RPKI origin validation, crt.sh CT history, or OTX passive DNS
whodis investigate example.com --enrich rpki,ct
WHODIS_OTX_API_KEY=... whodis investigate example.com --enrich otx

# Package a SHA-256 verified evidence bundle (directory or .zip)
whodis investigate example.com --bundle case-example.zip

# Project arbitrary Schema v6 fields cleanly or export a privacy-redacted report
whodis inspect example.com -F subject.canonical,registration.object.registrar,dns.dnssec.status
whodis investigate example.com --redact --json -o sanitized.json

# Offline relationship pivoting across saved JSON or NDJSON reports
whodis pivot batch-results.ndjson --min-shared 2

# Explain any finding code offline with remediation guidance
whodis explain mail.spf.lookup_limit

# Save a passive observation, compare it later, and enforce health policy
whodis inspect example.com --save --label production
whodis diff production --live
whodis check example.com --scrutiny strict
```

## Help is built in

Run `whodis help` to see command reference and the bundled guide catalog, then
open a focused topic such as `whodis help registration`, `whodis help dns`,
`whodis help investigate`, `whodis help snapshots`, or `whodis help
troubleshooting`. Run `whodis explain <finding-id>` (or pass `--why` to
`diagnose` / `investigate`) for deterministic remediation advice and RFC
context. The native app exposes the same searchable guides through **Help →
Whodis Help** or **F1**, alongside links to the homepage, documentation, and
issue tracker.

## A full DNS client, not a decorative lookup

`whodis dns query` accepts named or numeric record types and classes. Resolver
URIs select the transport explicitly, backed by shared TCP, DoT, and DoQ
connection pools:

| Resolver form | Transport |
|---|---|
| `system`, `1.1.1.1`, `udp://1.1.1.1` | UDP with automatic TCP retry on truncation |
| `tcp://1.1.1.1` | Pooled DNS over TCP |
| `tls://dns.example` or `dot://…` | Pooled DNS over TLS |
| `https://…/dns-query` | DNS over HTTPS |
| `h3://…/dns-query` | DNS over HTTP/3 |
| `doq://dns.example` | Pooled DNS over QUIC |
| `sdns://…` | DNSCrypt stamp |

Responses retain header flags, timing, transport, resolver identity, answer,
authority, additional records, raw wire bytes, EDNS Extended DNS Errors, and a
DNSSEC state. EDNS controls include buffer size, DO, NSID, explicit ECS,
cookie, padding, checking-disabled, and recursion behavior.

```bash
whodis dns query example.com MX TXT --resolver tls://dns.quad9.net --dnssec

whodis dns compare example.com A \
  --resolver https://cloudflare-dns.com/dns-query \
  --resolver tls://dns.google \
  --strategy consensus

whodis dns transfer example.com --ixfr --serial 12345 --tls
```

Compare ignores TTL and answer order when deciding whether resolvers disagree.
Trace follows referrals iteratively from embedded root hints and reports glue,
missing glue, lame delegation, NS serial drift, single-stack IPv4/IPv6
delegation gaps, and DNSSEC delegation state. AXFR and IXFR are always
explicit, bounded by a record safety limit, and support TSIG and TLS.

With `--dnssec`, Whodis locally verifies **both positive signed answer chains
and NSEC/NSEC3 authenticated denial proofs (NXDOMAIN and NODATA)** against
embedded IANA root trust anchors — including NSEC3 iteration-count hardening —
and cross-checks RDAP `secureDNS.dsData` against published DNS DS/CDS records.
It reports `secure`, `insecure`, `bogus`, or `indeterminate` rather than
blindly trusting a resolver's AD bit.

### Optional worldwide DNS views

Globalping is strictly opt-in because it sends the target and location request
to a third-party service and may consume API quota:

```bash
whodis dns query example.com A --globalping --from US --from Europe --limit 3
whodis diagnose example.com --remote
```

Set `GLOBALPING_TOKEN` when using authenticated quota. Whodis has no telemetry,
account system, or background network activity of its own.

## Diagnose without becoming a port scanner

`whodis diagnose` uses only endpoints derived from the target and its published
configuration. Work is time-bounded and capped:

- DNS inventory with local positive + NSEC/NSEC3 DNSSEC validation, RDAP↔DNS DS
  cross-checks, and iterative IPv4/IPv6 delegation tracing
- Representative IPv4 and IPv6 reachability and FCrDNS validation
- Apex and `www` HTTP/HTTPS status, redirect chains, HSTS, and RFC 9116 `security.txt`
- TLS identity, cipher, version, ALPN, OCSP stapling, SCT counts, and full peer
  certificate chain metadata captured **even when TLS verification fails**
- Sampled MX SMTP greeting, EHLO capabilities, STARTTLS, TLS verification, and
  DANE TLSA match/rollover checks
- Bounded recursive SPF evaluation (RFC 7208 10-lookup budget, include tree,
  loop detection, void lookups), DMARC with external report authorization,
  MTA-STS policy fetch and validation, and TLS-RPT discovery
- DNS-advertised SRV, SVCB, and HTTPS service endpoints
- Optional local path trace with `--trace`

Findings are deterministic `pass`, `info`, `warning`, or `error` observations
with structured evidence and optional inline remediation via `--why`. There is
deliberately no opaque overall score and no arbitrary port-range scanner.

## Investigate a site's stack without hand-waving

`whodis investigate` builds on Diagnose and turns bounded public observations
into a quick, renderer-independent stack profile. It combines one homepage
HTTP response, DNS provider patterns, mail records, PTR/FCrDNS names, IP RDAP
registration, and — when explicitly opted in — local Cloud/CDN IP range
datasets. Web fingerprints use the MIT-licensed `wappalyzergo` engine,
augmented with conservative header, cookie-name, generator, asset-path, and
markup signals.

```bash
whodis investigate example.com
whodis investigate example.com --cloud-ranges --markdown -o profile.md
whodis investigate example.com --research-links all
whodis investigate example.com --enrich rpki,ct --json
WHODIS_OTX_API_KEY=... whodis investigate example.com --enrich otx --related-limit 50 --json
```

Each detected component has a category, role, optional version and parent,
descriptive traits, `high`/`medium`/`low` confidence, the basis for that
confidence, and bounded evidence behind it. Known WordPress paths identify
products such as WooCommerce, Gravity Forms, Ninja Forms, ACF, Elementor,
Genesis, and common cache/optimization plugins. Unknown public plugin or theme
slugs are preserved as explicitly unmapped observations instead of being
silently discarded. Whodis deliberately separates a network owner such as
Amazon from a managed hosting provider, and does not call a lone `autodiscover`
record Microsoft 365 or cPanel.

### Opt-in Cloud/CDN IP ranges & external enrichers

Whodis never downloads IP range lists or contacts third-party enrichment APIs
in the background:

- **Cloud/CDN ranges (default OFF):** Manage cached official provider IP range
  files manually with `whodis data status`, `whodis data refresh`, and
  `whodis data import <file> --provider <name>` (or in the desktop **Advanced**
  dialog), then opt in per lookup with `--cloud-ranges` (or the desktop
  checkbox).
- **Manual research links:** Generated completely locally for AlienVault OTX,
  VirusTotal, BuiltWith, urlscan.io, crt.sh, the Wayback Machine, Shodan, and
  Censys (`--research-links all` adds Wappalyzer, Netcraft, GreyNoise,
  AbuseIPDB, BGP.Tools, and IPinfo). No service is contacted until you open a
  link.
- **Active enrichers (per-run opt-in only, never persisted):**
  - `--enrich rpki`: RIPEstat RPKI ROA validity and BGP prefix/origin ASN lookup.
  - `--enrich ct`: crt.sh Certificate Transparency hostname history (checked against live DNS).
  - `--enrich otx`: AlienVault OTX passive-DNS observations (optional key via `WHODIS_OTX_API_KEY` only; never written to config, reports, snapshots, or logs).

`current`, `stale`, and `unknown` describe DNS verification of discovered
hostnames. They do not establish ownership or affiliation.

## Evidence bundles, offline pivoting, and privacy redaction

- **Cryptographic evidence bundles (`--bundle <dir|zip>`):** Write the
  normalized Schema v6 report, preserved raw RDAP/WHOIS/RWhois responses, and a
  SHA-256 `manifest.json` into a clean directory or `.zip` archive in one run:
  ```bash
  whodis investigate example.com --bundle evidence-2026.zip
  ```
- **Offline infrastructure pivoting (`whodis pivot`):** Feed saved JSON or
  NDJSON reports into `whodis pivot` to cluster domains by shared nameservers,
  MX hosts, IP prefixes, ASNs, TLS issuers, or registrars — completely offline:
  ```bash
  whodis diagnose -i portfolio.txt --ndjson -o portfolio.ndjson
  whodis pivot portfolio.ndjson --min-shared 2
  ```
- **Dot-path projections (`-F`) & privacy redaction (`--redact`):** Extract
  exact nested fields across single or batch reports, or strip personal contact
  emails, phone numbers, street addresses, and local host metadata before
  sharing:
  ```bash
  whodis inspect -i domains.txt -F subject.canonical,registration.object.registrar,dns.dnssec.status --csv
  whodis investigate example.com --redact --json -o shareable.json
  ```

## Snapshots, change detection, and policy checks

Eligible local observations can be saved as snapshots. Dedicated API-token and
TSIG-secret fields, raw DNS packets, request IDs, and timings are removed before
storage. Local investigation reports can be saved; runs using third-party
enrichment cannot. Both the CLI and desktop **Tools → Snapshots, Diff & Policy
Check** share the same local snapshot store:

```bash
whodis inspect example.com --save --label production
whodis snapshot list
whodis snapshot show production
whodis diff production --live
```

For safety, a live replay does not activate custom registry servers or DNS
resolver endpoints stored in an imported snapshot. If you created and trust
the snapshot, opt in explicitly with `whodis diff production --live
--allow-snapshot-endpoints`.

Diffs are semantic and deterministic: record ordering and TTL churn are ignored
unless `--include-ttl` is requested. A provider failure makes its section
uncertain instead of manufacturing a removal. Exit status `5` means material
changes were found; `6` means the comparison was incomplete.

`whodis check` turns the same reports into CI- and monitoring-friendly policy
results:

```bash
whodis check example.com
whodis check example.com --active --scrutiny strict
whodis check example.com --against production --policy whodis-policy.yaml --json
whodis check --snapshot production
```

The built-in `basic`, `standard`, and `strict` scrutiny levels cover
registration expiry, nameservers, DNSSEC, diagnostic findings, and TLS expiry.
Strict YAML/JSON policies can require registration states, DNS records,
nameservers, MX values, DNSSEC state, certificate lifetime, or allowed diff
paths. Optional webhooks are sent only for failed or unknown checks; their URL
can be read from an environment variable or file to keep it out of shell
history. Start with [examples/whodis-policy.yaml](examples/whodis-policy.yaml).
Snapshots never run in the background.

## Batch checks, streaming, and resume

Most registration and workstation commands accept multiple targets and preserve
input order while using bounded concurrency. NDJSON and CSV stream incrementally
without buffering unbounded batches in memory, CSV neutralizes spreadsheet
formulas, and `--resume` picks up cleanly where an interrupted run stopped:

```bash
whodis expires google.com yahoo.com
whodis get expiration,registrar,status -i domains.txt -o results.txt
whodis diagnose -i domains.txt --ndjson -o diagnosis.ndjson --resume
printf 'google.com\nyahoo.com\n' | whodis expires
```

Use `--jobs 1` through `--jobs 32` to control concurrency. Individual failures
remain attributed to their input and do not erase successful results. Existing
files are protected unless `--force` (or `--resume`) is supplied. `.json`,
`.ndjson`, `.csv`, `.yaml`, `.md`, and `.txt` output names select their formats
automatically. Use `-f/--format` when an extension should not decide.

## Choose defaults once

Run the interactive wizard:

```bash
whodis config
```

![Whodis interactive configuration wizard showing output format and color choices](docs/whodis-cli-config.png)

It configures output layout, color, notice detail, DNS resolver and DNSSEC
defaults, the manual research-link preset and related-result limit, plus the
scrutiny and passive/active mode used by `whodis check`.
Press Enter to retain a choice or review everything before saving. Direct
commands are available for automation:

```bash
whodis config set format tree
whodis config set resolver 'https://cloudflare-dns.com/dns-query'
whodis config set strategy consensus
whodis config set dnssec on
whodis config set scrutiny strict
whodis config set check-mode passive
whodis config set related-limit 50
whodis config set investigation-link 'https://otx.alienvault.com/indicator/{type}/{value}'
whodis config get resolver
whodis config reset
```

Command-line options always override saved defaults; `--no-dnssec` provides an
explicit one-run override. Generate shell completion with `whodis completion
bash|zsh|fish|powershell`.

## Command shape

```text
whodis <target>
whodis registration <target...>
whodis inspect <domain...>
whodis dns query <name> [TYPE...]
whodis dns inventory <domain...>
whodis dns compare <name> [TYPE...]
whodis dns trace <name> [TYPE]
whodis dns transfer <zone>
whodis diagnose <domain...>
whodis investigate <domain...>
whodis pivot <report.json|reports.ndjson...>
whodis explain <finding-id>
whodis data <status|refresh|import> ...
whodis check <target...>
whodis snapshot <list|show|remove|export|import|path> ...
whodis diff <snapshot> <snapshot>|--live
whodis expires <target...>
whodis get <fields> <target...>
```

Add `-f dashboard|tree|geekboys|plain|json|yaml|csv|ndjson|markdown|raw` to
select output (the equivalent long shortcuts also work). Add `-F <dot.paths>`,
`--why`, `--bundle <dir|zip>`, `--redact`, `--cloud-ranges`, or
`--enrich rpki,ct,otx` where supported. `whodis help dns`, `whodis help
diagnose`, `whodis help investigate`, and `whodis help advanced` document
operation-specific controls. The older `scan` and `axfr` spellings remain
available for compatibility.

## How registration routing works

Whodis caches IANA's RDAP bootstrap registries for domains, IPv4, IPv6, and
ASNs in compiled suffix/prefix/range lookup tables. Domain routes use the
longest registry suffix; IP routes use the longest network prefix; ASN routes
use the published number ranges. HTTPS endpoints are preferred and alternate
endpoints are tried before changing protocol.

When no RDAP service is published, Whodis asks `whois.iana.org` for the
authoritative WHOIS server and follows a bounded referral chain. It follows a
published `rwhois://` referral automatically. A direct authority can be forced
with `whodis rdap|whois|rwhois ... --server`; RWhois direct mode requires the
server because no global RWhois bootstrap exists.

Automatic routing falls back only for an unavailable or unusable service.
Authoritative not-found and rate-limit responses remain visible. `--try-both`
widens diagnostic fallback and `--strict` disables it.

Automatically discovered RDAP URLs require HTTPS, and automatic RDAP,
WHOIS, and RWhois referrals to private, loopback, link-local, documentation, or
other special-use addresses are blocked. Diagnose and Investigate apply the
same rule to target-derived web, TLS, SMTP, MTA-STS, `security.txt`, and
advertised-service destinations, including every HTTP redirect. Explicitly
managed internal infrastructure can opt in per run with `--allow-private`;
automatic HTTP RDAP requires the separate `--allow-insecure-http` exception.

## Go SDK and report schema

The supported public API is renderer-independent. The CLI and GUI both call the
same concurrency-safe `Engine` and provider boundaries:

```go
engine := whodis.NewEngine(whodis.EngineOptions{})
defer engine.Close()

report, err := engine.Run(ctx, whodis.Request{
    Operation: whodis.OperationDNSQuery,
    Target:    "example.com",
    DNS:       whodis.DNSOptions{Types: []string{"A", "AAAA", "MX"}, EDNS: whodis.EDNSOptions{DNSSEC: true}},
})
err = whodis.RenderReport(os.Stdout, report, whodis.FormatJSON, whodis.RenderOptions{})
```

`Report` **schema version 6** keeps registration, DNS, diagnosis, investigation,
findings, and provider-scoped errors independent, so one failed registry,
probe, or enrichment does not erase useful results. Schema v6 extends v5
additively with NSEC/NSEC3 local DNSSEC denial proof details, RDAP↔DNS DS/CDS
consistency, IPv4/IPv6 delegation health, recursive SPF trees, DMARC external
report auth, DANE TLSA rollover/match state, TLS peer cert metadata on failure
plus OCSP/SCT, RFC 9116 `security.txt`, FCrDNS, opt-in Cloud/CDN IP-range
attribution, and opt-in RPKI & Certificate Transparency enrichments. Snapshot
replay continues to read saved schema-v4 and schema-v5 snapshots.

Diagnostic findings are aggregated once at report level instead of being
duplicated inside the diagnosis payload. `Engine.RunBatch` preserves input
order, while `Engine.RunStream` handles input incrementally with bounded work
and progress callbacks. Registration, DNS, Diagnose, Investigation, and named
Enrichment providers are interfaces for embedding and deterministic tests.
`EngineLimits` independently bounds batch size, registration lookups, and
nested diagnostic probes for long-lived or multi-tenant integrations. Engine
instances share the immutable compiled web fingerprint catalog and pooled DNS
transports.

The native GUI's private newline-delimited JSON-RPC protocol is **version 6**
(with v5 negotiation fallback) and carries schema-v6 reports through the same
operation engine as the CLI, plus streaming item notifications, cancellation,
the research-provider catalog, snapshot/diff/check RPCs, manual cloud-range
refresh/import actions, short-lived in-memory result tokens, and privacy-redacted
exports. See [v2 migration guide](docs/MIGRATING_TO_V2.md) when upgrading an
embedded v1 client.

## Development and release integrity

```bash
git clone https://github.com/masterhej/whodis.git
cd whodis
go -C v2 test -race ./...
go -C v2 vet ./...
scripts/check-complexity.sh all
go -C v2 test ./... -run '^$' -bench . -benchtime=100ms
go -C v2 run ./cmd/whodis example.com
```

The Go module uses the standard `v2/` major-version directory. Its public
module path remains `github.com/Alex9001/whodis/v2`.

The desktop build additionally needs CMake, Ninja, Qt 6 Core/Gui/Widgets/Test,
and a C++17 compiler; source builds require Go 1.26 or newer. With Clang and
Clang-Tidy installed, `scripts/check-complexity.sh all` enforces the Go and C++
complexity regression guardrails used by CI. See
[desktop/README.md](desktop/README.md). Tests use fixtures and in-memory
protocol sessions rather than consuming public registry or Globalping quota.

Release automation cross-builds the pure-Go CLI and every native desktop bundle,
runs race, `staticcheck`, `gosec`, and `govulncheck` security scans, verifies
Linux AppImages on Ubuntu 22.04 and 24.04 (X11, Wayland, and upstream AppImage
catalog), tests Windows NSIS fresh installs and upgrades, generates
staged-content SBOMs and SHA-256 checksums, attests the exact release bytes via
GitHub build provenance, and only then publishes them. Releases remain split
into CLI and GUI assets so a server never needs to install Qt.

## Boundaries and honest limitations

- RWhois has no global bootstrap registry. Automatic discovery needs a
  published RDAP `port43` hint or WHOIS `ReferralServer`; otherwise use an
  explicit `rwhois --server` authority.
- DNS inventory checks a maintained set of practical owner names and record
  types; DNS has no universal record-list operation. Only a successful AXFR is
  a complete zone, and most public authoritative servers correctly refuse it.
- Local DNSSEC validation verifies positive signed answer chains and NSEC/NSEC3
  authenticated denial proofs against embedded IANA root trust anchors; exotic
  opt-out or incomplete upstream chains are reported conservatively as
  `indeterminate` rather than overstated as secure.
- Path tracing can require operating-system ICMP permissions. Whodis reports a
  scoped warning when the host does not allow the native probe.
- Diagnose samples bounded representative addresses, MX hosts, and advertised
  services. It is evidence collection, not continuous monitoring or an
  exhaustive security audit.
- Technology fingerprints, opt-in Cloud/CDN ranges, and provider mappings are
  evidence-backed best efforts, not contractual proof. Sites can hide, proxy,
  or spoof headers and infrastructure. The homepage audit is a static,
  single-response observation: it does not execute JavaScript, fetch assets,
  crawl pages, measure browser performance, claim that an unobserved plugin is
  absent, grade a site, or perform a vulnerability assessment. Passive-DNS and
  Certificate Transparency entries are historical observations, not ownership,
  customer, or compromise claims.
- Raw source output is limited to one registration response. Multi-target and
  workstation operations use human-readable or structured report formats.
- The desktop batch workspace accepts up to 1,000 targets and retains recent
  exportable results in a bounded in-memory cache. Use CLI NDJSON streaming
  with `--resume` for unbounded jobs.
- Saved snapshots are local files, not a scheduler or hosted monitoring
  service. Use cron, systemd timers, Task Scheduler, or CI to run checks.
- Authenticated registry accounts, proprietary registry APIs, web scraping,
  generic port scanning, telemetry, mobile apps, and app-store distribution are
  intentionally out of scope.
- Desktop packages are currently unsigned and distributed through GitHub
  Releases; SmartScreen and Gatekeeper may require a deliberate first launch.

## License

MIT © 2026 Aleksandr Oreshkin. See [LICENSE](LICENSE).
