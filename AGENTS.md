# AGENTS.md — Omalanscan

This repository is an Omarchy desktop application built from the `omarchy-make-app` starter scaffold.

## Guiding Rules

1. **Follow the `omarchy-make-app` skill.** Read `/home/andrew/.gemini/config/skills/omarchy-make-app/SKILL.md` (and `patterns.md` before laying out multi-pane or expandable views) before writing code.
2. **100% native C++ scanner — never wrap `nmap`, `arp-scan`, `fping`, or similar CLI scanners.** All host discovery, ARP parsing, OUI vendor lookup, NetBIOS/DNS hostname resolution, TCP service probing, and Wake-on-LAN packet transmission must be implemented natively in C++.
   - External programs are only launched when the user explicitly triggers an action on a discovered host (browser for HTTP/HTTPS, terminal for SSH, Remmina/RDP client for RDP, file manager for SMB).
3. **Keep it simple and build in milestones.** Implement **v1** cleanly first (see [docs/architecture.md](docs/architecture.md)) before adding v2 features.
4. **Stay off the GUI thread.** All network I/O, DNS lookups, and port probes run on worker threads or non-blocking sockets — never block the Qt GUI thread.
5. **Omarchy conventions:**
   - Follow the Omarchy theme (`Theme`), Hyprland rounding (`theme.radius`), and language (`Translator`) live.
   - Use `QGuiApplication`, Material style, and `xdg-desktop-portal` for save dialogs (e.g., CSV export).
   - Keep `src/` flat and compiler warnings clean.
   - Keep `src/i18n/en.json` and `src/i18n/da.json` in sync with all `qsTr()` / `tr()` strings.
6. **No secrets in Git.** Never commit personal network captures, real LAN hostnames/MACs/IPs from a user's private network, tokens, or credentials. Use synthetic RFC 1918 / RFC 5737 test data in tests and README screenshots.
7. **Keep documentation in sync.** Update `docs/architecture.md`, `README.md`, and module header doc comments alongside every functional or UI change so future agents and contributors always have an accurate reference.

## Development & Verification Loop

1. Check QML with `/usr/lib/qt6/bin/qmllint --unqualified disable src/*.qml`.
2. Build and run offscreen tests after each step: `bin/test -V`.
3. Visually inspect the rendered app offscreen in dark, light, narrow tiled, Danish, and Arabic (using `--demo` synthetic fixtures):
   - `omarchy agent look app --keys "Down Return" -- ./build/omalanscan --demo`
   - `omarchy agent look app --size 640x680 --keys "Down Return" -- ./build/omalanscan --demo`
   - `omarchy agent look app --theme catppuccin-latte -- ./build/omalanscan --demo`
   - `omarchy agent look app --language da -- ./build/omalanscan --demo`
   - `omarchy agent look app --language ar -- ./build/omalanscan --demo`
4. Install locally for launcher testing: `cmake --install build --prefix ~/.local`.
