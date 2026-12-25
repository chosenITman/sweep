# Changelog

All notable changes to **Sweep** are documented in this file.

## [1.2.0] — 2026-12-25

### Added
- **Cross-Distro Linux Packaging (`packaging/`):**
  - Added `packaging/PKGBUILD` for the Arch User Repository (`sweep`, `x86_64`/`aarch64`, offscreen `check()`).
  - Added `packaging/build-appimage.sh` using `linuxdeploy` and `linuxdeploy-plugin-qt` to bundle Qt 6 Core, Gui, Qml, Quick, Svg, Network, PrintSupport, and DBus (plus Wayland EGL client buffer plugins and a headless-only GLVND/X11/font fallback directory) into a compact, standalone `Sweep-x86_64.AppImage`.
  - Added minimal POSIX-compliant `packaging/install.sh` fetching the latest GitHub Release (`chosenITman/sweep`), verifying `SHA256SUMS.txt`, installing to `/usr/local/bin/sweep` (root) or `~/.local/bin/sweep` (non-root) with automatic unprivileged-FUSE detection and extracted-runtime fallback on headless servers/containers, and installing `sweep.desktop` and `sweep.svg`.
- **Automated Release Workflow (`.github/workflows/release.yml`):** Added a GitHub Actions workflow triggered on `v*` tags (and manual `workflow_dispatch`) on `ubuntu-22.04` + Qt 6.8 LTS to run offscreen tests, build `Sweep-x86_64.AppImage` with Release/LTO optimizations, generate `SHA256SUMS.txt`, and attach `Sweep-x86_64.AppImage`, `SHA256SUMS.txt`, and `install.sh` to the GitHub Release.
- **Cross-Distro Desktop Fallbacks (`src/theme.{h,cpp}`, `src/translator.cpp`, `src/backend.cpp`, `src/oui.cpp`):**
  - Added clean Material Dark & Light fallback palettes tracking `QStyleHints::colorScheme()` live on GNOME, KDE, XFCE, Cinnamon, and headless desktops (guarded for Qt < 6.5 compatibility) while keeping full live Omarchy theme and Hyprland rounding integration intact.
  - Added cross-distro SSH terminal fallbacks (`x-terminal-emulator`, `ptyxis`, `kgx`, `gnome-terminal`, `konsole`, `xfce4-terminal`, `mate-terminal`, `alacritty`, `kitty`, `ghostty`, `foot`, `xterm`) after `xdg-terminal-exec` / `$TERMINAL`, and broadened system IEEE OUI lookup paths (`/var/lib/ieee-data/oui.txt`, `/usr/share/misc/oui.txt`).

### Changed
- **Release Binary Size & Code Cleanup (`CMakeLists.txt`, `src/jsonstore.h`, `src/backend.cpp`, `src/printer.cpp`):** Consolidated atomic `QSaveFile` writes into `sweep::saveBytesAtomically()`, enabled hidden symbol visibility (`-fvisibility=hidden -fvisibility-inlines-hidden`), `-Wl,--as-needed`, optional LTO (`SWEEP_ENABLE_LTO=ON`), and optional test building (`SWEEP_BUILD_TESTS=ON`), reducing Release binary size by ~15% (1.8 MB → 1.5 MB).

## [1.1.1] — 2026-12-23

### Security
- **SSH & Launcher Hardening (`src/loopback.cpp`, `src/backend.cpp`):** Validated IPv4 targets, port bounds, and SSH usernames before invoking external tools; added `--` argument terminators and disabled SSH forwarding (`ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`) in opt-in `--loopback-ssh` fallback.
- **CSV Formula Injection Protection (`src/report.cpp`):** Neutralized spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) on untrusted network-derived text cells before RFC 4180 quoting.
- **SIP ALG Reflector Hardening (`server/sip-reflector/`):** Restricted `sip-reflector.py` to valid Sweep SIP `OPTIONS` payloads (`<= 768` bytes, non-privileged source ports != reflector port) with per-IP and global token-bucket rate limiting; hardened `sip-reflector.service` with `DynamicUser=yes` and systemd sandboxing.

### Fixed
- **Concurrency & Stability (`src/backend.{h,cpp}`, `src/scanner.{h,cpp}`, `src/sipalg.{h,cpp}`):** Replaced detached `std::thread` + non-thread-safe `QPointer` in `checkSipAlg` with a joinable cancellable worker thread; added monotonic scan generation IDs so rapid Stop/Scan cannot leak stale queued signals; made `stopScan()` and rapid Stop → Scan restarts fully non-blocking on the GUI thread (using `std::once_flag` for OUI loading); guarded async `FilePicker` callbacks with `QPointer` and switched `PortalFilePicker` to async D-Bus calls + local-URI validation.
- **SNMP, mDNS, NetBIOS, ICMP & Audit Reliability (`src/snmp.cpp`, `src/mdns.cpp`, `src/netbios.cpp`, `src/scanner.cpp`, `src/audit.cpp`, `src/tailscale.cpp`):** Fixed SNMP `udpExchange` timeout/CPU loop, added `SOCK_NONBLOCK`, port/`requestId` matching, C++17 UB-free BER integer codec, and per-walk SNMPv3 key caching; bounded mDNS drain loops and RFC 1035 DNS name lengths; bounded NetBIOS `rdataEnd`, `skipEncodedName()` (255-byte cap & reserved label bit rejection), and `numNames` (`<= 64`) and verified UDP reply source IPs; verified ICMP Echo reply code (`0`) and sequence matching; fixed ICMP checksum endianness, chunked HTTP overflow guard, and NTP port deduplication.
- **Build & CI Hygiene (`CMakeLists.txt`, `.github/workflows/test.yml`):** Removed `-s` from Release link flags so `makepkg` controls binary stripping cleanly; replaced `source` of remote `PKGBUILD` in GitHub Actions with safe dependency-array parsing.
- **Reporting, Printing & CLI Parity (`src/cli.cpp`, `src/printer.cpp`, `src/report.cpp`, `src/backend.cpp`):** Fixed CLI `newlyDiscovered` baseline tracking to match GUI reports; standardized `provenance.snmpVersion` (`v2c`/`v3`/`none`); fixed missing named `--printer` silently falling back to another printer; ensured PDF `generatedAt` matches embedded SHA-256; eliminated chained `.arg()` placeholder collisions; cleared `--demo` state when launching a real scan; debounced live findings evaluation on the GUI thread.
- **UI, Keyboard & Contrast Polish (`src/Main.qml`):** Fixed `Escape` being swallowed inside modal dialogs (`Modules`, `Profiles`, `Print`, `Audit Findings`); added `theme.accentForeground` contrast label to the highlighted `Print` button; widened SIP reflector input (fixing Danish clipping) and shortcuts key column; clamped modal dialog widths for narrow tiled windows; added a visible scrollbar and divider to the `Modules` dialog.

## [1.1.0] — 2026-12-20

### Added
- **Rename to Sweep & Automatic Legacy Migration:** Renamed from **Omalanscan** to **Sweep** (`sweep` binary, `sweep::` namespace, `sweep.desktop`, `sweep.svg`), with automatic non-destructive first-run migration of `favorites.json`, `known-hosts.json`, and `profiles.json` from `~/.local/share/omalanscan/` into `~/.local/share/sweep/`.
- **Per-Network Baselines & Fresh Scan Controls:** Scoped `known-hosts.json` baselines by network identity (`gw:<gateway-MAC>|<subnet>`) with partial-range drift safety so switching sites or scanning a single IP never flags unrelated hosts as missing. Added **Fresh scan** and **Reset baseline** controls in **Modules (`M`)** and `--fresh` / `--reset-baseline` CLI flags.
- **Opt-In Native Tailscale Tailnet Scanning (`src/tailscale.{h,cpp}`):** Queries `/run/tailscale/tailscaled.sock` (`/localapi/v0/status`) natively over `QLocalSocket` when explicitly requested via the **Tailscale** dropdown item, `tailscale`, `100.*`, or `100.64.0.0/10` — using an isolated `"tailscale"` baseline and excluding `tailscale*` interfaces from default LAN detection and client LAN audit context.
- **Flexible Multi-Range & Wildcard Targeting (`src/range.{h,cpp}`):** Added `a.b.c.*` wildcard `/24` shorthand and comma, semicolon, or newline-separated multi-range target lists (`192.168.20.0/24, 10.10.0.10`).
- **Local Settings Persistence (`~/.local/share/sweep/settings.json`):** Added atomic JSON object persistence (`loadJsonObjectFile` / `saveJsonObjectFile`) for the SIP ALG reflector host (now blank by default in clean installs) and optional PDF/Print report branding.
- **Interactive Audit Findings Dialog:** Clicking **`N audit findings`** in the status bar now opens a dedicated **Audit Findings** modal showing `CRITICAL` / `WARNING` / `INFO` badges, finding details, click-to-jump-to-host row expansion, and a direct **Save as PDF…** button.
- **Executive Document-Standard Audit Reports & Local Report Branding:** Upgraded `buildAuditReportHtml()` with an executive masthead, structured metadata bar, **1. Executive Summary** status callout + KPI strip, numbered sections, zebra-striped tables, and SHA-256 verification footer. Added optional local branding (`Company / Organization`, `Prepared by`, `Contact / Website`, `Footer / Confidentiality note`, plus session-only `Client / Site`) in the **Print & Brand Audit Report** dialog (`Ctrl+P`) and CLI (`--brand-company`, `--brand-client`, `--brand-prepared-by`, `--brand-contact`, `--brand-footer`, `--no-branding`).

### Changed
- **UI Polish & Wide-Screen Layout:** Added theme-aware alternating device row shading (`altRowColor`) for dark and light Omarchy themes, tucked `NEW` / `DUP IP` / `LO` badges directly beside hostnames (verified across 1080p, 2K, and 4K), widened the SIP reflector input field, added a Profiles dialog subtitle, and removed the redundant `+ Add` toolbar button.
- **Codebase Slimming:** Removed unused dead code and redundant helpers across `src/` (unused Windows WMI parser, dead IPv6 text parser, 9 unused `HostModel` roles, unsubscribed `Scanner` signals, redundant `Backend`/`HistoryStore`/`DuplicateIpDetector` helpers, and duplicated QML menu/badge blocks).

## [1.0.0] — 2026-12-12

First full production release of Sweep (formerly **Omalanscan**) — a 100% native C++17 / Qt 6 Quick LAN scanner, network diagnostics suite, full network audit engine, and headless CLI for Omarchy. Existing `~/.local/share/omalanscan/` user data (`favorites.json`, `known-hosts.json`, `profiles.json`) is migrated automatically into `~/.local/share/sweep/` on first run.

### Added
- **Wave 1 Network Audit — Security Posture & Baseline Drift:**
  - Native TLS/SSL certificate audit (`QSslSocket`) checking CN, SANs, issuer, expiry countdown, expired/expiring-soon alerts, self-signed certificates, and legacy `TLSv1.0`/`TLSv1.1`.
  - SSH, FTP, and SMTP banner fingerprinting plus native SMB2 Negotiate probing (`445`) for SMB dialect (`2.0.2`–`3.1.1`) and signing requirements.
  - Native UDP DNS (`53`) and SNTP/NTP (`123`, stratum) service probes.
  - Native Linux Netlink `RTM_GETNEIGH` IPv6 neighbor discovery correlated by MAC.
  - Baseline drift tracking (`addedHosts`, `missingHosts`, `changedHosts`), prioritized `critical`/`warning`/`info` executive `findings[]`, and canonical `reportSha256` provenance digest.
- **Wave 2 Network Audit — Infrastructure & Switch Deep Dive:**
  - Default gateway reachability/RTT and DNS resolver health checks (`/etc/resolv.conf`).
  - Native RFC 2131 `DHCPDISCOVER` / `DHCPOFFER` rogue DHCP server detection.
  - SNMP switch CAM port-to-MAC correlation (`Q-BRIDGE-MIB` / `BRIDGE-MIB`), VLAN table discovery, IPv4 routing tables (`RFC1213-MIB`), and Cisco CDP neighbor discovery.
- **Duplicate IP Detection (`src/dupdetect.{h,cpp}`):** Passive ARP multi-row checks, cross-phase live MAC flapping, raw `AF_PACKET` active ARP `who-has` probes, optional subnet ICMP broadcast ping, and optional SNMP switch ARP table walks.
- **Loopback Interface Discovery (`src/loopback.{h,cpp}`):** Native SNMP `IF-MIB` (`ifType == 24`) + `IP-ADDR-MIB` walks, local `QNetworkInterface` inspection, optional key-based SSH fallback (`BatchMode=yes`), and WMI parser.
- **Native SNMPv2c & SNMPv3 Client (`src/snmp.{h,cpp}`):** Zero-dependency ASN.1 BER codec with SNMPv2c communities and SNMPv3 USM discovery + `noAuthNoPriv` / `authNoPriv` (`MD5`, `SHA`, `SHA256`).
- **Hardware, Interface & LLDP Topology Inventory (`src/inventory.{h,cpp}`):** `SNMPv2-MIB::system`, `ENTITY-MIB` model/serial, `IF-MIB` port speeds (`ifSpeed` + `ifHighSpeed`), IEEE 802.1AB LLDP neighbors, and scanner-side LAN context.
- **SIP ALG Detector & Reflector (`src/sipalg.{h,cpp}`, `server/sip-reflector/`):** UDP 5060 SIP `OPTIONS` + SDP passthrough verification with included zero-dependency Python 3 echo reflector and systemd unit.
- **4-Level Export Engine, PDF & Direct Printing (`src/report.{h,cpp}`, `src/printer.{h,cpp}`):**
  - Progressive `Export ▾` dropdown & CLI `--level` (`summary`, `standard`, `diagnostics`, `full` — 6, 11, 15, or 25 CSV columns and Schema v2 JSON).
  - Print-ready landscape PDF export (`5. Audit Report (.pdf)` / `Ctrl+Shift+P` / `--pdf <file>`), written atomically via `QPdfWriter` + `QSaveFile`.
  - Direct CUPS printing (`Print Audit Report…` / `Ctrl+P` / `--print` / `--printer <name>`).
- **Modules Dialog (`M`) & Live Filtering:** Scrollable **Scan Modules & SNMP** dialog with inline contextual help captions, clickable `N audit findings` and `N duplicate IPs` status indicators, and `audit`/`risk`/`warning`/`duplicate`/`loopback`/`new` filter keywords.

## [0.2.0]

- Persistent IPv4-keyed Favorites (`favorites.json`) with offline status and Wake-on-LAN.
- Native RFC 6762 mDNS / Bonjour `.local` hostname and DNS-SD service discovery.
- Scan history & `NEW` newly joined device indicator (`known-hosts.json`).
- Custom TCP port lists & named scan profiles (`profiles.json`, `P`).
- Zero-display headless CLI (`sweep scan`, `subnets`, `wol`, `--help`, `--version`).
- Core multi-threaded native C++17 LAN scanner, `/proc/net/arp`, IEEE OUI lookup, NetBIOS `NBSTAT`, Omarchy theme/language live integration, and offline unit & QML tests.
