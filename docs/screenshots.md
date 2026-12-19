# Native screenshot provenance

Refreshed 2026-12-19 for Whodis v2.6.0.

The seven `whodis-gui-*.png` images render the real Qt 6 application widgets
(`MainWindow`, `ResultWidget`, `CompareDialog`, and `BatchWindow`) using Qt
6.12.1 on Linux with a dark Fusion palette. Main window views use 1280 × 820
logical pixels; the batch workspace uses 1280 × 900. `QT_SCALE_FACTOR=2`
produces 2560 × 1640 and 2560 × 1800 files, respectively. No image was enlarged
after capture.

All input is synthetic RFC 2606 / RFC 5737 / RFC 3849 documentation data:
reserved example domains (`example.com`, `example.org`, `example.net`,
`docs.example`, `mail.example`, `unregistered.example`), the `192.0.2.0/24`
IPv4 documentation range, the `2001:db8::/32` IPv6 documentation range,
documentation ASN `AS64496`, and fictional registrar, DNS, TLS, mail, stack,
and cloud-range records. Technology labels demonstrate the interface; they are
not claims about live websites. No private domains, customer records, tokens,
or credentials are included.

The offscreen capture harness drives the unmodified `MainWindow`,
`CompareDialog`, and `BatchWindow` classes via a local synthetic JSON-RPC
protocol-v6 responder, then grabs the rendered native Qt widgets. It does not
redraw or mock the interface. Multi-tab registration/overview, inline DNS query
workbench, findings, master/detail stack evidence, research pivots, side-by-side
tab comparison, and streaming batch workflows are shown. Native fonts and widget
styles vary by OS. Existing CLI illustrations remain separate from this native
desktop refresh.

Automatic GitHub Actions triggers are disabled. Screenshot refreshes and
verification run locally; do not start hosted workflows without approval.
