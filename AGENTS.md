# AGENTS.md — Sweep

This repository is an Omarchy desktop application built from the `omarchy-make-app` starter scaffold.

## Guiding Rules

1. **Follow the `omarchy-make-app` skill.** Read `/usr/share/omarchy/default/agents/skills/omarchy-make-app/SKILL.md` (and `patterns.md` before laying out multi-pane or expandable views) before writing code.
2. **100% native C++ scanner — never wrap `nmap`, `arp-scan`, `fping`, `snmpwalk`, `tailscale`, or similar CLI tools.** All host discovery, ARP parsing, active ARP framing, OUI vendor lookup, NetBIOS/DNS/mDNS hostname resolution, TCP service probing, Tailscale LocalAPI queries (`/run/tailscale/tailscaled.sock`), TLS/SMB2/UDP DNS & NTP/Netlink IPv6/DHCP auditing, SNMPv2c/v3 walks, SIP ALG probing, and Wake-on-LAN packet transmission must be implemented natively in C++.
   - External programs are only launched when the user explicitly triggers an action on a discovered host (browser for HTTP/HTTPS/IPP, terminal for SSH, Remmina/RDP client for RDP, file manager for SMB), or when the user explicitly enables optional non-interactive key-based SSH loopback fallback (`--loopback-ssh`).
3. **Keep it simple and cohesive.** Follow the architecture and invariants in [docs/architecture.md](docs/architecture.md) and [docs/modules-and-exports.md](docs/modules-and-exports.md).
4. **Stay off the GUI thread.** All network I/O, DNS/mDNS/SNMP lookups, and port probes run on worker threads or non-blocking sockets — never block the Qt GUI thread.
5. **Omarchy conventions:**
   - Follow the Omarchy theme (`Theme`), Hyprland rounding (`theme.radius`), and language (`Translator`) live.
   - Use `QGuiApplication`, Material style, and `xdg-desktop-portal` for save dialogs (4-level CSV/JSON and PDF exports), plus `QPrinter` / `QPrinterInfo` for direct CUPS printing.
   - Keep `src/` flat and compiler warnings clean (`-Wall -Wextra`).
   - Keep `src/i18n/en.json` and `src/i18n/da.json` in sync with all `qsTr()` / `tr()` strings.
6. **No secrets or personal branding in Git.** Never commit personal network captures, real LAN hostnames/MACs/IPs from a user's private network, personal SIP reflector hostnames, company branding/contact/phone numbers, SNMP community strings/passwords, tokens, or credentials. Keep user-specific preferences in local `~/.local/share/sweep/settings.json` and use synthetic RFC 1918 / RFC 5737 test data in tests, docs, and screenshots.
7. **Keep documentation in sync.** Update `README.md`, `docs/architecture.md`, `docs/modules-and-exports.md`, and module header doc comments alongside every functional or UI change so future agents and contributors always have an accurate reference.

## Development & Verification Loop

1. Check QML with `/usr/lib/qt6/bin/qmllint --unqualified disable src/*.qml`.
2. Build and run offscreen tests after each change: `bin/test -V`.
3. Visually inspect the rendered app offscreen in dark, light, narrow tiled, Danish, and Arabic (using `--demo` synthetic fixtures):
   - `omarchy agent look app --keys "Return" -- ./build/sweep --demo`
   - `omarchy agent look app --size 640x680 --keys "Return" -- ./build/sweep --demo`
   - `omarchy agent look app --theme catppuccin-latte -- ./build/sweep --demo`
   - `omarchy agent look app --language da -- ./build/sweep --demo`
   - `omarchy agent look app --language ar -- ./build/sweep --demo`
4. Install locally for launcher testing: `cmake --install build --prefix ~/.local`.
