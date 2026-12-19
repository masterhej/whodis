<!-- Update this heading and body before each stable release. The release
workflow uses this file only when the heading matches the tag. -->
# Whodis v2.6.0

Whodis v2.6.0 is a major investigative engine, CLI, and native Qt 6 workbench
milestone introducing **Report Schema v6** and **Desktop Engine Protocol v6**.

## Highlights

### DNS, DNSSEC & Delegation Depth
- **Local NSEC and NSEC3 authenticated denial validation:** `whodis dns query --dnssec`
  now cryptographically verifies NXDOMAIN and NODATA proofs locally against
  embedded IANA root trust anchors (including NSEC3 iteration-count hardening),
  reporting `secure`, `insecure`, `bogus`, or `indeterminate` without trusting
  a resolver's AD bit.
- **RDAP ↔ DNS DS consistency & CDS/CDNSKEY checks:** Cross-checks registry
  `secureDNS.dsData` against published DNS DS/CDS records and warns on
  mismatches.
- **IPv4/IPv6 delegation health:** Detects authoritative NS serial drift,
  glue mismatches, and single-stack IPv4/IPv6 delegation failures across the
  full root trace.
- **Connection pooling & compiled RDAP bootstrap routing:** Shared TCP, DoT,
  and DoQ DNS pools with prefix-indexed RDAP routing and zero-reparse cache
  lookup.

### Deep Email, TLS & Web Security Diagnostics
- **Recursive SPF evaluation:** Bounded 10-lookup RFC 7208 evaluation with
  include-tree resolution, loop detection, and `void_lookups` counting.
- **DMARC, MTA-STS & DANE TLSA:** Verifies external DMARC report authorization
  records, MTA-STS policy alignment, and DANE TLSA rollover/match state for
  both HTTPS and SMTP endpoints.
- **TLS metadata on verification failure + OCSP/SCT:** Captures peer
  certificate chains, subject/issuer, SANs, validity dates, OCSP stapling,
  and SCT counts even when TLS chain or hostname verification fails.
- **RFC 9116 `security.txt` & FCrDNS:** Parses `/.well-known/security.txt`
  (contacts, expiry, encryption, policy) and validates forward-confirmed
  reverse DNS on discovered hosts.

### Opt-In Enrichment & Cloud/CDN Attribution
- **Default-OFF Cloud & CDN IP ranges (`--cloud-ranges`, `whodis data`):**
  Cloud/CDN range attribution is strictly opt-in and never fetches in the
  background. Manage cached official provider range files explicitly with
  `whodis data status`, `whodis data refresh`, and `whodis data import`, or
  through the desktop **Advanced** dialog.
- **Opt-in RPKI & Certificate Transparency enrichers (`--enrich rpki,ct`):**
  Query RIPEstat RPKI origin validation / BGP prefix metadata and crt.sh
  subdomain observations on explicit request only.

### Investigative CLI Workflows
- **Finding explanations (`whodis explain` / `--why`):** Deterministic
  remediation guidance and specification references for every finding code.
- **Offline pivoting (`whodis pivot`):** Build relationship graphs across
  saved JSON/NDJSON reports by shared nameservers, MX hosts, IP prefixes,
  ASNs, TLS issuers, or registrars.
- **Dot-path projections (`-F`):** Select arbitrary nested fields for crisp
  tabular/CSV/JSON extraction.
- **Cryptographic evidence bundles (`--bundle <dir|zip>`):** Package reports,
  raw sources, and a SHA-256 `manifest.json` in one reproducible archive.
- **Privacy redaction & resumable streaming (`--redact`, `--resume`):**
  Redact personal contact details and local host metadata on export, and
  resume large unbounded NDJSON/CSV batch runs cleanly after interruption.

### Multi-Tab Native Qt 6 Desktop Workbench
- **Multi-tab workspace with Back/Forward history** (`Ctrl+T`, `Ctrl+W`,
  `Alt+Left`/`Alt+Right`) and an **inline DNS Query bar** with quick record
  type chips, custom type input, resolver selector, and DNSSEC toggle.
- **`Ctrl+K` Command Palette:** Fuzzy-search operations, tabs, views, and
  tools without leaving the keyboard.
- **Side-by-Side Tab Comparison (`CompareDialog`):** Diff two open domain tabs
  across Registration, Expiration, DNSSEC, Nameservers, Mail/TLS, and Stack
  with highlighted differences.
- **Snapshots, Diff & Policy Check (`SnapshotAuditDialog`):** Save, inspect,
  diff against live targets, and run policy checks natively inside the GUI.
- **Streaming Batch Workbench:** Live search, status filtering
  (`Complete`/`Partial`/`Failed`), progressive row streaming, retry-failed,
  and one-click privacy-redacted exports.
- **Protocol v6 with v5 fallback:** `whodis-gui-engine` negotiates protocol
  v6 cleanly while preserving backwards compatibility.
