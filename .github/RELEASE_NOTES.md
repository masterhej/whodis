<!-- Update this heading and body before each stable release. The release
workflow uses this file only when the heading matches the tag. -->
# Whodis v2.7.0

Whodis replaces Qt 6 with **Nuski v0.1.0** in the native C++20 desktop
workbench. The CLI and desktop app share the WHOIS and network fixes below.
Whodis continues to use Report Schema v6 and Desktop Engine Protocol v6.

## Native desktop workbench

- **Focus rings** appear when you navigate with the keyboard and disappear
  when you click a control with the pointer.
- **Window chrome** gives controls a tactile pressed state. Whodis uses native
  window icons and negotiates system title bars with the window manager.
  Framed modal dialogs stand out from the workbench behind them.
- **Native desktop menus** show right-aligned shortcuts. Submenu corridors
  keep the menu open while you move diagonally toward a nested command.
- **Monospace text** preserves alignment in raw responses, policy YAML, batch
  input, and code examples in Help.
- **GPU rendering** uses Vulkan on Linux, Metal on macOS, and D3D12 on Windows,
  with automatic software fallback. Run `whodis-gui --headless-audit` to check
  UI startup without opening a window.

Whodis links Nuski statically and has no Qt runtime dependencies. Desktop
packages include Linux AppImages, Windows NSIS installers and portable ZIPs,
and a universal macOS DMG for Intel and Apple silicon. The `whodis-gui` AUR
package builds from the same pinned Nuski source. Each desktop package
includes the lookup engine, so the CLI is optional.

## WHOIS and network policy fixes

- **WHOIS referrals** preserve registry data if a later WHOIS lookup fails.
  A notice explains the skipped referral. If no usable registration data
  was returned, the lookup still reports the error.
- **Dual-stack lookups** filter out NAT64 addresses in `64:ff9b::/96` that
  encode public IPv4 destinations. Other permitted addresses remain usable.
  Whodis still blocks responses containing only NAT64 addresses.
- **Abuse contacts** are now extracted as structured entities from registrar
  and organization WHOIS fields. Registrar abuse details stay attached to
  the registrar, and duplicate organization contacts merge by email address.
