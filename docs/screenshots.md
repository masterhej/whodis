# Native screenshot provenance

Captured on 2026-12-20 for Whodis v2.7.0.

The seven `whodis-gui-*.png` screenshots show the unmodified C++20 application
widgets `MainWindow`, `ResultWidget`, `CompareDialog`, and `BatchWindow`.
Nuski v0.1.0 rendered them in dark mode at 2× scale. No image was enlarged
after capture.

| View | Logical size | PNG size at 2× |
|---|---|---|
| Registration, DNS Query, Findings, Stack, Research, and tab comparison | 1280 × 820 | 2560 × 1640 |
| Streaming batch workspace | 1280 × 900 | 2560 × 1800 |

Only the lookup data is synthetic. It uses reserved example domains such as
`example.com` and `example.org` (RFC 2606), IPv4 addresses in `192.0.2.0/24`
(RFC 5737), IPv6 addresses in `2001:db8::/32` (RFC 3849), and documentation
ASN `AS64496`. The registrar, DNS, TLS, mail, technology, and cloud-range
records are fictional. No private domains, customer records, tokens, or
credentials are included. The CLI illustrations are separate from this refresh.

Automatic GitHub Actions triggers are disabled. Refresh and verify screenshots
locally. Hosted workflows require approval.
