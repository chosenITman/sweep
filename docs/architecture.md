# Sweep Architecture & Design Specification (`v1.2.0`)

## Goal

Build a fast, lightweight, keyboard-friendly Linux desktop LAN scanner, network diagnostics suite, and headless audit CLI for Omarchy modeled on Famatech's **Advanced IP Scanner**, implemented entirely in C++17 and Qt 6 Quick with zero external scanner dependencies.

---

## High-Level Shape

Sweep follows the standard Omarchy single-binary layout with a flat `src/` directory compiled into a shared `sweep_core` static library (used by both the `sweep` executable and `sweep_tests`):

- **`src/main.cpp`** — Inspects CLI arguments via `isCliInvocation()` before initializing Qt GUI. Dispatches headless commands on `QCoreApplication` (or an offscreen `QGuiApplication` with `QT_QPA_PLATFORM=offscreen` when `--pdf`, `--print`, or `--printer` is requested — zero X11/Wayland display server required), or launches `QGuiApplication` + Material style, exposing `backend`, `theme`, and `translator` to QML, with `--demo` synthetic RFC 5737 fixtures and `OMARCHY_LOOK_SCREENSHOT` offscreen rendering.
- **`src/cli.{h,cpp}`** — Headless CLI commands (`scan`, `subnets`, `wol`, `--help`, `--version`) supporting `--json`, `--csv`, `--pdf`, `--print`, `--printer`, `--brand-company`, `--brand-client`, `--brand-prepared-by`, `--brand-contact`, `--brand-footer`, `--no-branding`, `--level`, `--audit`, `--[no-]audit-wave1`, `--[no-]audit-wave2`, `--fresh`, `--reset-baseline`, `--ports`, `--profile`, `--no-mdns`, `--no-services`, `--no-names`, Duplicate IP flags, Loopback flags (including SSH fallback), Inventory toggles, SNMPv2c/v3 credentials, and `--arp-table`; exits `0` on success or `1` with diagnostics on `stderr`.
- **`src/backend.{h,cpp}`** — Primary `QObject` exposed to QML as `backend`. Orchestrates off-thread scans, manages persistent Favorites, per-network History baselines, Profiles, local `settings.json` (SIP ALG reflector host + optional report branding), SIP ALG checks, module/SNMP/Wave 1 & Wave 2 audit settings, prioritized `auditFindings` model, filtered host results, external host actions, 4-level atomic CSV/JSON/PDF exports via `FilePicker`, and CUPS printer discovery/printing.
- **`src/scanner.{h,cpp}`** — Multi-phase, multi-threaded native C++ scanning engine (`std::thread` + `std::atomic<bool>` cancellation) running strictly off the GUI thread and emitting incremental `hostFound`, `hostUpdated`, `progressChanged`, and `finished` signals.
- **`src/hostmodel.{h,cpp}`** — `HostModel` (`QAbstractListModel`, sorted ascending by `ipValue` with non-destructive `upsertHost`) and `HostFilterModel` (`QSortFilterProxyModel` supporting `favoritesOnly`, special filter keywords `new`/`duplicate`/`dup`/`conflict`/`loopback`/`lo`/`audit`/`risk`/`warning`, and free-text search across IP, hostname, MAC, vendor, workgroup, services, conflicts, loopbacks, hardware/OS, model/serial, location, LLDP neighbors, TLS certificates, SMB audit, IPv6 addresses, and switch ports).
- **`src/range.{h,cpp}`** — Parses CIDR (`/32`, `/31` RFC 3021, `<= /30`), `a.b.c.*` wildcards, full/short dash ranges, comma/semicolon/newline lists, single IPs, and opt-in Tailscale tokens (`tailscale`, `100.*`, `100.64.0.0/10`) into sorted, deduplicated host-order `quint32` targets (safety cap: 4,096 hosts); auto-detects active physical IPv4 subnets via `QNetworkInterface` (excluding `tailscale*` by default).
- **`src/tailscale.{h,cpp}`** — Native `QLocalSocket` client querying `/run/tailscale/tailscaled.sock` (`/localapi/v0/status`) for opt-in Tailscale tailnet peer discovery without invoking any CLI binary or leaking Tailscale into client LAN scans.
- **`src/arp.{h,cpp}`** — Parses Linux `/proc/net/arp` (`ATF_COM` `0x2` completed entries) with injectable path for offline tests and normalizes MACs to uppercase `AA:BB:CC:DD:EE:FF`.
- **`src/oui.{h,cpp}`** — Streams `/usr/share/hwdata/oui.txt`, `/usr/share/ieee-data/oui.txt`, `/var/lib/ieee-data/oui.txt`, or `/usr/share/misc/oui.txt` directly from raw bytes into a 24-bit integer-keyed `QHash<quint32, QString>` on the worker thread, with an embedded vendor fallback table.
- **`src/netbios.{h,cpp}`** — Raw RFC 1002 UDP/137 `NBSTAT` node status query/parser extracting unique hostnames (`0x00`/`0x20`) and workgroups (group `0x00`).
- **`src/mdns.{h,cpp}`** — Native RFC 6762 mDNS / DNS-SD over POSIX UDP/5353 (using QU unicast-response bit `0x8001` so no root bind is required), parsing compressed `PTR`, `SRV`, and `A` records with pointer-loop guards.
- **`src/wol.{h,cpp}`** — Builds and transmits exact 102-byte Wake-on-LAN magic packets (`6x 0xFF` + `16x MAC`) over UDP broadcast (`SO_BROADCAST`).
- **`src/sipalg.{h,cpp}`** — Sends synthetic UDP 5060 SIP `OPTIONS` + SDP probes to a reflector daemon (`server/sip-reflector/`) and evaluates raw byte equivalence (`Off`, `On`, `Timeout`).
- **`src/snmp.{h,cpp}`** — Native C++17 ASN.1 BER SNMPv2c and SNMPv3 (USM engine discovery + RFC 3414 MD5/SHA/SHA256 key localization & HMAC authentication) `snmpGet` and `snmpWalk` client with monotonic OID guard and row cap.
- **`src/dupdetect.{h,cpp}`** — Duplicate IPv4 conflict detector combining multi-row passive ARP snapshots, cross-phase MAC flapping, raw 42-byte `AF_PACKET` active ARP `who-has`/`is-at` probes, optional subnet ICMP broadcast pings, and SNMP switch/router ARP walks.
- **`src/loopback.{h,cpp}`** — Loopback interface discovery via SNMP `IF-MIB` (`ifType == 24`) + `IP-ADDR-MIB`, local `QNetworkInterface` inspection, and optional key-based non-interactive SSH fallback (`ip addr` / `ifconfig`).
- **`src/inventory.{h,cpp}`** — Remote SNMP hardware/OS/uptime/location (`SNMPv2-MIB::system`), chassis model/serial (`ENTITY-MIB`), interface speeds/MACs (`IF-MIB` `ifSpeed` + `ifHighSpeed`), IEEE 802.1AB LLDP neighbor topology, and local scanner LAN context (`/proc/net/route`, `/etc/resolv.conf`, local NICs, ARP count).
- **`src/audit.{h,cpp}`** — Wave 1 & Wave 2 native network audit engine: TLS certificate inspection (`QSslSocket`), SSH/FTP/SMTP banners, SMB2 Negotiate codec & signing audit, UDP DNS/NTP probes, Linux Netlink `RTM_GETNEIGH` IPv6 neighbor discovery, baseline drift, RFC 2131 DHCP Discover/Offer rogue DHCP probe, gateway/DNS health, SNMP `BRIDGE-MIB`/`Q-BRIDGE-MIB` CAM + VLAN + routing table + Cisco CDP walks, and executive `evaluateAuditFindings()` engine.
- **`src/printer.{h,cpp}`** — Native PDF export (`QPdfWriter` + `QTextDocument` + atomic `QSaveFile`) and CUPS printer discovery/printing (`QPrinterInfo` + `QPrinter`).
- **`src/report.{h,cpp}`** — Shared 4-level report serializer (`Summary`, `Standard`, `Diagnostics`, `Full`) generating RFC 4180 CSV (6, 11, 15, or 25 columns), Schema v2 unified JSON with SHA-256 provenance, and executive document-standard HTML audit reports with optional `ReportBranding`.
- **`src/jsonstore.h` / `src/favorites.{h,cpp}` / `src/history.{h,cpp}` / `src/profiles.{h,cpp}`** — Shared atomic byte & JSON array/object persistence (`saveBytesAtomically`, `QSaveFile`) for `favorites.json`, `known-hosts.json`, `profiles.json`, `settings.json`, CSV/JSON/PDF exports, plus automatic first-run migration from `~/.local/share/omalanscan/`.
- **`src/filepicker.h` / `src/portalfilepicker.{h,cpp}`** — Abstract `FilePicker` and native `org.freedesktop.portal.FileChooser.SaveFile` D-Bus implementation with owner-change cleanup and fake injection for tests.
- **`src/theme.{h,cpp}` / `src/translator.{h,cpp}` / `src/Main.qml`** — Single-window Material UI that tracks the Omarchy theme (`colors.toml`), Hyprland rounding (`theme.radius`), and language (`Translator`: `en.json`, `da.json`) live when present, and falls back gracefully on non-Omarchy/non-Hyprland desktops (GNOME, KDE, XFCE, Cinnamon, headless) to system dark/light Material palettes via `QStyleHints::colorScheme()` with zero runtime errors.

---

## Native Discovery Pipeline (Per Scan)

1. **Target Expansion & Baseline Snapshot:**
   - Parse target CIDR/range into sorted host-order IPv4 addresses (enforcing `kDefaultMaxHosts = 4096`).
   - Load the IEEE OUI database lazily on the worker thread (zero GUI startup stutter).
   - Snapshot `/proc/net/arp` into `DuplicateIpDetector` before probing begins.
2. **Phase 1 — Parallel Host Reachability (up to 64 worker threads):**
   - Attempt unprivileged Linux ICMP echo (`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`), falling back gracefully if `net.ipv4.ping_group_range` disallows it.
   - Run concurrent short-timeout non-blocking TCP connect probes (`80`, `443`, `22`, `445`, `3389`, `139`).
   - Any ICMP reply, TCP connect success, or TCP `ECONNREFUSED` (RST) marks the host alive and populates kernel ARP entries on local subnets even when ICMP is firewalled.
   - Optionally trigger subnet broadcast ICMP echo (`--icmp-broadcast`) to elicit additional local replies.
3. **Phase 2 — ARP, Vendor & Active Duplicate IP Checks:**
   - Re-read `/proc/net/arp` to attach MAC addresses and OUI vendors to discovered hosts (and catch local devices that replied to ARP despite filtered probes).
   - Feed the updated ARP snapshot into `DuplicateIpDetector` (catching both multi-row duplicates and live MAC flapping).
   - When Duplicate IP detection and Active ARP are enabled, send raw `AF_PACKET` Ethernet II + ARP `who-has` probes for targets on local subnets (degrading gracefully if `CAP_NET_RAW` is absent).
4. **Phase 3 — Hostnames, Services, Loopbacks, SNMP Inventory & Wave 1/2 Audits (alive hosts):**
   - Run a LAN-wide RFC 6762 mDNS / DNS-SD sweep in parallel with Phase 1 reachability so it adds zero latency.
   - Resolve reverse DNS (`getnameinfo`), NetBIOS (`NBSTAT` UDP/137), and direct reverse mDNS PTR queries.
   - Run concurrent non-blocking TCP service probes (default 7 ports or custom port list) and bounded HTTP `<title>` / `Server` banner extraction.
   - If SNMP credentials are configured:
     - Walk switch/router ARP tables (`ipNetToMediaPhysAddress` / `ipNetToPhysicalPhysAddress`) into `DuplicateIpDetector`.
     - If **Inventory** is enabled, collect `SNMPv2-MIB::system`, `ENTITY-MIB` model/serial, `IF-MIB` interfaces/speeds, and `LLDP-MIB` neighbors.
     - If **Wave 2 Audit** is enabled, walk `Q-BRIDGE-MIB`/`BRIDGE-MIB` switch CAM tables, VLAN tables, `RFC1213-MIB` IPv4 routing tables, and Cisco CDP neighbors.
   - If **Loopback Detection** is enabled, query each alive host via SNMP (`IF-MIB` `ifType == 24` + `IP-ADDR-MIB`), local `QNetworkInterface` inspection, or optional key-based SSH fallback.
   - If **Wave 1 Audit** is enabled, inspect TLS certificates (`443`, `8443`, `8006`, `9443`, `636`, or services named `HTTPS`/`TLS`), capture SSH/FTP/SMTP banners (`22`, `21`, `25`, `587`), send SMB2 Negotiate probes (`445`), and probe UDP DNS (`53`) and NTP (`123`).
5. **Streaming Updates & Finalization:**
   - Emit incremental `hostFound`, `hostUpdated`, `progressChanged`, and `finished` signals tagged with a monotonic scan generation ID so rows, badges, and progress update live while stale queued signals from cancelled scans are dropped.
   - If **Wave 1 Audit** is enabled, query Linux Netlink `RTM_GETNEIGH` for IPv6 neighbors and correlate them to discovered hosts by MAC.
   - If **Wave 2 Audit** is enabled, probe default gateway/DNS resolver health and RFC 2131 rogue DHCP servers, and attach switch CAM port/VLAN mappings back onto matching endpoint hosts.
   - Re-snapshot `/proc/net/arp` once more at scan end, emit final duplicate IP conflicts with OUI vendors and UTC timestamps, persist newly seen online hosts to `known-hosts.json`, and emit `finished`.

---

## Host Actions & Desktop UI (`src/Main.qml`)

Triggered via expanded drawer buttons, row clicks, or keyboard shortcuts:

- **HTTP / HTTPS / IPP (including custom web ports):** Open URL via `QDesktopServices::openUrl`
- **SSH:** Launch user's terminal (`xdg-terminal-exec`, `$TERMINAL`, or cross-distro fallbacks `x-terminal-emulator`, `ptyxis`, `kgx`, `gnome-terminal`, `konsole`, `xfce4-terminal`, `mate-terminal`, `alacritty`, `kitty`, `ghostty`, `foot`, `xterm`) running `ssh -- <ip>`
- **RDP:** Launch `remmina -c rdp://<ip>` (fallback: `xdg-open rdp://<ip>`)
- **SMB:** Open `smb://<ip>` via `QDesktopServices::openUrl` (opens in Folio / default file manager)
- **Wake-on-LAN (`W`):** Transmit 102-byte UDP magic packet to host MAC (works for offline Favorites too)
- **Copy IP (`C`) / Copy MAC:** Copy to clipboard via `QGuiApplication::clipboard()`
- **Favorites (`S` / `F`):** Pin/unpin devices and filter to Favorites-only
- **Profiles & Custom Ports (`P`):** Modal dialog to save, select, or delete named scan profiles and custom port lists
- **Scan Modules & SNMP (`M`):** Scrollable modal dialog to toggle Duplicate IP, Active ARP, ICMP broadcast, Loopback detection, SSH fallback, SNMP Inventory, Wave 1 Audit, Wave 2 Audit, Fresh scan / Reset baseline, and SNMPv2c/v3 credentials — with inline contextual help captions under every setting
- **Audit Findings Dialog (`N audit findings` status pill):** Interactive popup listing prioritized `CRITICAL`/`WARNING`/`INFO` findings; clicking any host finding closes the dialog, scrolls to the device, and expands its drawer, with a direct **Save as PDF…** button
- **`Export ▾` Menu & Print/Brand Dialog (`Ctrl+E` / `Ctrl+J` / `Ctrl+Shift+P` / `Ctrl+P`):** Opens the native `xdg-desktop-portal` Save dialog for Levels 1–4 CSV/JSON and `5. Audit Report (.pdf)` (all written atomically via `QSaveFile`), or opens **Print & Brand Audit Report** (`printDialog`) to edit optional local company branding + session-only Client/Site name and print to any CUPS printer or save as PDF

Responsive layout invariants:
- `showMacColumn` displays at width `>= 860px`, `showVendorColumn` at `>= 660px`; when hidden in narrow tiled layouts, MAC and Vendor appear inside the expanded drawer.
- Alternating device rows use a subtle theme-aware alpha tint (`altRowColor`) that adapts automatically to dark and light themes.
- All table cells enforce `Layout.minimumWidth: 0`, `clip: true`, and `elide: Text.ElideRight`.
- Status bar displays scan state, `NEW` count, clickable `N audit findings` (opens Audit Findings dialog) and `N duplicate IP(s)` (filters conflicts) indicators, and `? Shortcuts`.

---

## Headless CLI Specification (`src/cli.{h,cpp}`)

Dispatched in `src/main.cpp` via `isCliInvocation(argc, argv)` before constructing a desktop window, so standard CLI commands run purely on `QCoreApplication` and `--pdf`/`--print`/`--printer` run on an offscreen `QGuiApplication` (`QT_QPA_PLATFORM=offscreen`) — all with zero display-server dependency (`DISPLAY` and `WAYLAND_DISPLAY` unset). Exit code is `0` on success and `1` on error (`stderr`).

- **GUI entrypoints:** `sweep`, `sweep open`, `sweep --demo`
- **Info commands:** `sweep --help` / `-h` / `help`, `sweep --version` / `-v`
- **`sweep subnets [--json]`:** Lists active non-loopback IPv4 subnets (`interface`, `cidr`, `address`, `prefixLength`).
- **`sweep scan [range] [options]`:**
  - Positional `[range]` optional (falls back to `--profile` range, then first auto-detected local subnet).
  - Output formats: formatted table (default), `--csv`, `--json` (Schema v2), `--pdf <file>`, and `--print` / `--printer <name>`, with CSV/JSON detail controlled by `--level <summary|standard|diagnostics|full>` (also accepts `1`–`4` or `audit`; default `full`).
  - Report branding: automatically loads locally saved branding from `~/.local/share/sweep/settings.json`; override or omit via `--brand-company`, `--brand-client`, `--brand-prepared-by`, `--brand-contact`, `--brand-footer`, and `--no-branding`.
  - Targeting & baselines: `--ports <spec>`, `--profile <name>`, `--fresh`, `--reset-baseline`, `--no-mdns`, `--no-services`, `--no-names`, `--arp-table <path>`.
  - Modules, Audit & SNMP: `--audit`, `--[no-]audit-wave1`, `--[no-]audit-wave2`, `--[no-]duplicate-ip`, `--[no-]active-arp`, `--icmp-broadcast`, `--[no-]loopback`, `--loopback-ssh`, `--ssh-user <user>`, `--[no-]inventory`, `--snmp-community <str>`, `--snmp-version <2c|3>`, `--snmp-user <user>`, `--snmp-auth-proto <SHA|SHA256|MD5>`, `--snmp-auth-pass <pw>`, `--snmp-port <port>`.
- **`sweep wol <mac> [--broadcast <ip>] [--port <n>] [--json]`:** Sends a 102-byte Wake-on-LAN magic packet (defaults: `255.255.255.255:9`).

See [docs/modules-and-exports.md](modules-and-exports.md) for full CSV columns, Schema v2 JSON structure, and SNMP OID tables.

---

## Build, Installation & Distribution

- **Release optimization (`CMakeLists.txt`):** Release builds compile with `-ffunction-sections -fdata-sections -fvisibility=hidden -fvisibility-inlines-hidden`, enable LTO (`SWEEP_ENABLE_LTO=ON` when supported by the toolchain), and link `sweep` with `-Wl,--gc-sections -Wl,--as-needed` (zero warnings under `-Wall -Wextra`, leaving binary stripping to packagers). `SWEEP_BUILD_TESTS` (default `ON`) lets packagers skip `Qt6::Test` when needed.
- **Local source install:** `bin/build && bin/test && cmake --install build --prefix ~/.local` installs:
  - `~/.local/bin/sweep`
  - `~/.local/share/applications/sweep.desktop`
  - `~/.local/share/icons/hicolor/scalable/apps/sweep.svg`
  - `~/.local/share/licenses/sweep/LICENSE`
- **User state directory (`~/.local/share/sweep/`):** `favorites.json`, `known-hosts.json`, `profiles.json`, and `settings.json` (all written atomically via `src/jsonstore.h`).
- **Cross-distro packaging (`packaging/`):**
  - `packaging/PKGBUILD` — Arch User Repository (`sweep`) recipe building from tagged release tarballs with offscreen `check()` verification.
  - `packaging/build-appimage.sh` — Builds a compact standalone `dist/Sweep-x86_64.AppImage` using `linuxdeploy` and `linuxdeploy-plugin-qt` (bundling Qt 6 Core, Gui, Qml, Quick, Svg, Network, PrintSupport, and DBus; FUSE-free via `APPIMAGE_EXTRACT_AND_RUN=1`).
  - `packaging/install.sh` — Minimal POSIX-compliant universal Linux installer that downloads the latest GitHub Release (`chosenITman/sweep`), verifies `SHA256SUMS.txt`, probes unprivileged FUSE availability (falling back automatically to an extracted runtime in `lib/sweep` + wrapper script on headless servers/containers without `fusermount`), and installs `sweep`, `sweep.desktop`, and `sweep.svg`.

---

## Testing Strategy (`tests/sweep_tests.cpp`)

All offscreen QtTest suites run via `bin/test` (`QT_QPA_PLATFORM=offscreen`) and never touch the user's real LAN:

- **Core primitives:** Range parser (including wildcards, multi-range lists, and Tailscale tokens), Tailscale LocalAPI status JSON parser & client-LAN exclusion, `/proc/net/arp` parser, OUI lookup, NetBIOS `NBSTAT` codec, mDNS/DNS-SD wire parser, Wake-on-LAN 102-byte packet builder, SIP ALG payload builder/evaluator.
- **Persistence & profiles:** Atomic Favorites store, per-network History/`NEW` baseline store (with cross-site isolation & partial-range drift safety), legacy `omalanscan` migration, local `settings.json` persistence (SIP reflector + report branding, session-only client name), custom port list parser, Scan Profile store.
- **Diagnostic & SNMP modules:** ASN.1 BER & OID encode/decode, SNMPv2c/v3 packet builder & response parser, RFC 3414 MD5/SHA/SHA256 key localization, Duplicate IP detector (multi-row passive ARP, live MAC flapping, 42-byte Ethernet/ARP frame build/parse, SNMP ARP table parsing), Loopback detector (SNMP IF-MIB/IP-ADDR-MIB join, `ip addr`/`ifconfig` parser), SNMP Inventory (`SNMPv2-MIB`, `ENTITY-MIB`, `IF-MIB`, `LLDP-MIB`), and local LAN context (`/proc/net/route`, `/etc/resolv.conf`).
- **Wave 1 & Wave 2 Audit & PDF:** SMB2 Negotiate codec, NTP stratum parser, Netlink IPv6 neighbor parsing, baseline drift & risk `findings[]` evaluation, RFC 2131 DHCP Offer parsing, SNMP Bridge/Q-Bridge CAM, VLANs, routing tables, Cisco CDP, executive HTML/PDF report rendering, and optional Report Branding.
- **4-Level Export & CLI:** Level 1–4 CSV & Schema v2 JSON serialization (with `reportSha256`), RFC 4180 escaping, atomic file write via injectable fake `FilePicker`, and headless CLI flag parsing.
- **Real QML window test:** Loads `qrc:/Main.qml` with real `Theme`, `Translator`, and fixture `Backend`; exercises filtering (`new`, `duplicate`, `loopback`, `audit`), drawer expansion, Profiles & Modules dialogs, interactive Audit Findings dialog (including click-to-focus host), Export menu, Print & Brand dialog, shortcuts overlay, and fails on any QML warning.

---

## Implemented Modules (Reference for Agents & Contributors)

All native networking modules live flat in `src/` under `namespace sweep` (auto-discovered by `CMakeLists.txt` via `file(GLOB ...)`):

| Module | Key Types & Functions | Notes / Invariants |
| --- | --- | --- |
| `src/range.{h,cpp}` | `LocalSubnet`, `RangeParseResult`, `ipv4ToString`, `parseIpv4`, `parseTargetRange`, `detectLocalSubnets` | Accepts single IPs, CIDR (`/32`, `/31` RFC 3021, `<= /30`), `a.b.c.*` wildcards, full/short dash ranges, comma/semicolon/newline lists, and opt-in `tailscale`/`100.*`/`100.64.0.0/10` expansion. Excludes `tailscale*` from default LAN detection; enforces `kDefaultMaxHosts` (4096). |
| `src/tailscale.{h,cpp}` | `TailscalePeer`, `isTailscaleTargetToken`, `isTailscaleIpv4`, `isTailscaleSocketAvailable`, `parseTailscaleStatusJson`, `queryTailscalePeers` | Native `QLocalSocket` client for `/run/tailscale/tailscaled.sock` (`/localapi/v0/status`), enabling opt-in Tailscale peer scanning without any external CLI wrapper or client-LAN bleed. |
| `src/arp.{h,cpp}` | `ArpEntry`, `normalizeMac`, `parseArpTableText`, `readSystemArpTable` | Parses `/proc/net/arp`, requires `ATF_COM` (`0x2`) flag and non-zero MAC, normalizes MACs to uppercase `AA:BB:CC:DD:EE:FF`. Path injectable for offline tests. |
| `src/oui.{h,cpp}` | `OuiDatabase` (`loadFromFile`, `loadFromText`, `loadSystemDefault`, `loadBuiltinFallback`, `lookup`) | Streams system IEEE OUI files into a 24-bit integer-keyed `QHash<quint32, QString>` on the worker thread with built-in fallback table. |
| `src/jsonstore.h` | `loadJsonArrayFile`, `saveJsonArrayFile`, `loadJsonObjectFile`, `saveJsonObjectFile`, `migrateLegacyDataDir`, `migrateLegacyAppDataIfNeeded` | Shared atomic JSON array/object persistence (`QSaveFile`, `setDirectWriteFallback(false)`) for `favorites.json`, `known-hosts.json`, `profiles.json`, `settings.json`, and automatic first-run migration from `~/.local/share/omalanscan/`. |
| `src/netbios.{h,cpp}` | `NetBiosInfo`, `buildNetBiosStatusRequest`, `parseNetBiosStatusResponse`, `queryNetBiosName` | 50-byte RFC 1002 wildcard `NBSTAT` UDP/137 query over non-blocking POSIX socket + `poll()`. |
| `src/mdns.{h,cpp}` | `MdnsHostInfo`, `MdnsParseState`, `reverseArpaName`, `buildMdnsQuery`, `decodeDnsName`, `parseMdnsPacket`, `parseMdnsReverseResponse`, `queryMdnsReverseName`, `discoverMdnsHosts` | Native RFC 6762 mDNS / DNS-SD over UDP/5353 (QU unicast-response bit `0x8001`). Compressed `PTR`/`SRV`/`A` decoding with pointer-loop guard. |
| `src/wol.{h,cpp}` | `buildWakeOnLanPacket`, `sendWakeOnLan` | Exact 102-byte magic packet (`6x 0xFF` + `16x MAC`) over UDP `SO_BROADCAST`. |
| `src/sipalg.{h,cpp}` | `SipAlgStatus`, `buildSipOptionsPayload`, `evaluateSipAlgReply`, `checkSipAlg` | UDP 5060 SIP `OPTIONS` + SDP probe against echo reflector (`Off`, `On`, `Timeout`). |
| `src/snmp.{h,cpp}` | `SnmpVersion`, `SnmpCredentials`, `SnmpValue`, `SnmpVarBind`, `SnmpResponse`, `encodeSnmpOid`, `decodeSnmpOid`, `localizeSnmpV3Key`, `buildSnmpV2cRequest`, `buildSnmpV3Request`, `parseSnmpResponse`, `snmpGet`, `snmpWalk` | Native C++17 ASN.1 BER SNMPv2c & SNMPv3 (USM discovery + RFC 3414 MD5/SHA/SHA256 `authNoPriv` / `noAuthNoPriv`) UDP client with monotonic OID guard and row cap. |
| `src/dupdetect.{h,cpp}` | `MacVendorEntry`, `DuplicateIpConflict`, `parseAllArpEntries`, `buildArpRequestFrame`, `parseArpReplyFrame`, `parseSnmpArpTable`, `querySnmpArpTable`, `DuplicateIpDetector`, `probeActiveArp`, `sendSubnetBroadcastPing` | Passive ARP + MAC flapping, raw `AF_PACKET` active ARP `who-has`/`is-at` (graceful fallback without `CAP_NET_RAW`), optional subnet ICMP broadcast, SNMP switch ARP walk. |
| `src/loopback.{h,cpp}` | `LoopbackAddress`, `LoopbackInterface`, `HostLoopbackReport`, `parseSnmpLoopbackMibs`, `queryLoopbacksViaSnmp`, `queryLocalLoopbacks`, `parseLoopbackCommandOutput`, `queryLoopbacksViaSsh`, `detectHostLoopbacks` | SNMP `IF-MIB` (`ifType == 24`) + `IP-ADDR-MIB` join, local `QNetworkInterface` inspection, optional key-based SSH fallback. |
| `src/inventory.{h,cpp}` | `SnmpSystemInfo`, `NetworkInterfaceSummary`, `LldpNeighbor`, `HostInventoryResult`, `LocalInterfaceDetail`, `LanContextInfo`, `formatTimeticks`, `parseSnmpSystemMib`, `parseSnmpInterfacesMib`, `parseLldpMibs`, `queryHostSnmpInventory`, `parseDefaultGatewayFromRouteTable`, `parseResolvConfNameservers`, `collectLanContext` | SNMPv2-MIB `system`, `ENTITY-MIB` model/serial, `IF-MIB` interface speeds/MACs, IEEE 802.1AB LLDP neighbor topology, and local scanner LAN context. |
| `src/audit.{h,cpp}` | `TlsCertInfo`, `SmbAuditInfo`, `Ipv6Neighbor`, `AuditDriftSummary`, `AuditFinding`, `DhcpServerOffer`, `InfrastructureHealth`, `SwitchCamEntry`, `SwitchVlanInfo`, `SnmpRouteEntry`, `CdpNeighbor`, `Wave2InfrastructureAudit`, `AuditProvenance`, `probeTlsCertificate`, `buildSmb2NegotiateRequest`, `parseSmb2NegotiateResponse`, `probeDhcpServers`, `parseSnmpBridgeCamMibs`, `evaluateAuditFindings` | Wave 1 (security posture, drift, IPv6, findings) & Wave 2 (DHCP rogue check, GW/DNS health, SNMP CAM/VLAN/route/CDP) native audit modules. |
| `src/printer.{h,cpp}` | `availablePrinters`, `defaultPrinterName`, `exportAuditPdfToFile`, `printAuditToPrinter` | Native atomic PDF renderer (`QPdfWriter` + `QSaveFile`) and CUPS printer output (`QPrinter` / `QPrinterInfo`). |
| `src/report.{h,cpp}` | `ExportLevel`, `parseExportLevel`, `ReportBranding`, `ReportContext`, `escapeCsvField`, `buildComprehensiveCsv`, `buildUnifiedReportJson`, `buildAuditReportHtml` | Shared 4-level report serializer (`Summary`, `Standard`, `Diagnostics`, `Full`) + executive document-standard HTML audit renderer with optional local branding for GUI, PDF, Printer, and CLI. |
| `src/scanner.{h,cpp}` | `ScanConfig`, `defaultServicePorts`, `probeTcpServices`, `extractHttpSummary`, `Scanner` | Multi-phase, off-GUI-thread worker pool orchestrating discovery, ARP/OUI, mDNS/DNS/NetBIOS, TCP services, Duplicate IP, Loopback, SNMP inventory, and Wave 1/2 audits. |
| `src/favorites.{h,cpp}` | `FavoriteHost`, `FavoritesStore` | Atomic IPv4-keyed Favorites in `~/.local/share/sweep/favorites.json` with offline seeding for Wake-on-LAN. |
| `src/history.{h,cpp}` | `KnownHost`, `buildNetworkKey`, `resolveCurrentNetworkKey`, `HistoryStore` | Atomic per-network host baseline in `~/.local/share/sweep/known-hosts.json` (keyed by gateway MAC + subnet) powering the `NEW` badge, drift auditing, `--fresh`, and baseline reset. |
| `src/profiles.{h,cpp}` | `ScanProfile`, `PortListParseResult`, `defaultPortsSpec`, `parsePortList`, `ProfileStore` | Custom TCP port list parser (`1..65535`) and named scan profile persistence in `~/.local/share/sweep/profiles.json`. |
| `src/cli.{h,cpp}` | `isCliInvocation`, `runCli` | Zero-display CLI (`scan`, `subnets`, `wol`, `--help`, `--version`) on `QCoreApplication` (and offscreen `QGuiApplication` for `--pdf`/`--print`). |
| `src/hostmodel.{h,cpp}` | `ServiceInfo`, `HostRecord`, `HostModel`, `HostFilterModel` | Live-updating sorted host list model + multi-field and keyword proxy filter (`new`, `duplicate`, `loopback`, `audit`). |
| `src/filepicker.h` / `src/portalfilepicker.{h,cpp}` | `FilePicker`, `PortalFilePicker` | Native `org.freedesktop.portal.FileChooser.SaveFile` D-Bus dialog with test fake support. |
| `src/backend.{h,cpp}` | `Backend` | QML facade for scans, modules/SNMP, Wave 1/2 audit, SIP ALG, favorites, profiles, host actions, demo fixtures, 4-level CSV/JSON/PDF export, and CUPS printing. |
| `src/Main.qml` | Single-window Omarchy Material UI | Top scan bar, `Export ▾` menu, filter bar, SIP ALG bar, alternating-row host list & expandable host drawers, `Profiles`, `Modules`, `Print & Brand`, and interactive `Audit Findings` dialogs, status bar (`NEW`, findings & duplicate IP pills), and `?` shortcuts overlay. |

---

## Release History & Roadmap

### v1.2.0 — Current Release
- [x] **Cross-Distro Linux Distribution & Size Optimization:** Decoupled Arch/Omarchy/Hyprland assumptions with live Material Dark/Light fallbacks (`QStyleHints::colorScheme()`) and cross-distro terminal/OUI fallbacks while preserving full Omarchy integration; added Release LTO & hidden visibility optimizations (~15% smaller binary); added `packaging/PKGBUILD`, `packaging/build-appimage.sh` (Wayland EGL + headless fallback libs, 43 MB AppImage), POSIX `packaging/install.sh` (automatic FUSE-less headless extraction), and automated `.github/workflows/release.yml` on Ubuntu 22.04 + Qt 6.8 LTS.

### v1.1.1
- [x] **Security & Stability Hardening:** Hardened `--loopback-ssh` and `openService` launchers against option injection and SSH agent forwarding, added CSV formula injection protection, hardened `server/sip-reflector/` with payload validation + rate limiting + `DynamicUser=yes`, eliminated `checkSipAlg` detached-thread UAF, added scan generation IDs, made `stopScan()` and `PortalFilePicker` non-blocking, fixed SNMP socket/BER/v3 caching and mDNS/NetBIOS bounds, aligned CLI/GUI `newlyDiscovered` & `snmpVersion`, fixed modal `Escape` handling, and resolved UI contrast/clipping/narrow-window dialog issues.

### v1.1.0
- [x] **Core Native Scanner:** Parallel ICMP + non-blocking TCP reachability, `/proc/net/arp`, IEEE OUI lookup, Reverse DNS, NetBIOS (`NBSTAT`), RFC 6762 mDNS/DNS-SD, TCP service probing & HTTP banner grab, Wake-on-LAN
- [x] **Workflow & Headless CLI:** Persistent IPv4-keyed Favorites (`favorites.json`), Scan History & `NEW` badge (`known-hosts.json`), Custom Ports & Scan Profiles (`profiles.json`), zero-display `QCoreApplication` CLI (`scan`, `subnets`, `wol`)
- [x] **Network Diagnostics & SNMP:** SIP ALG Detector + standalone reflector daemon, native ASN.1 BER SNMPv2c/v3 client, Duplicate IP Detection (passive ARP, MAC flapping, `AF_PACKET` active ARP, ICMP broadcast, SNMP ARP walks), Loopback Discovery (SNMP `IF-MIB`/`IP-ADDR-MIB`, local, SSH fallback), Hardware/OS/Interface/LLDP Inventory
- [x] **Wave 1 & Wave 2 Network Audit:** TLS certificate audit, SSH/FTP/SMB2 banners & signing, UDP DNS/NTP, Netlink IPv6 neighbors, baseline drift, prioritized risk `findings[]`, SHA-256 report provenance, gateway/DNS health, RFC 2131 rogue DHCP detection, SNMP switch CAM port-to-MAC, VLANs, IPv4 routing tables, and Cisco CDP
- [x] **Reporting, PDF & Direct Printing:** 4-Level Progressive Export Engine (6/11/15/25-col CSV & Schema v2 JSON), print-ready landscape PDF export (`QPdfWriter` + atomic `QSaveFile`), and direct CUPS printing (`QPrinter` / `Print Audit Report…` dialog + CLI `--pdf` / `--print`)
- [x] **Omarchy Polish & Post-1.0 Enhancements:** Live `Theme`, Hyprland rounding, `Translator` (`en.json`, `da.json`), RTL mirroring, `xdg-desktop-portal` file picker, per-network baselines + fresh scan controls, opt-in native Tailscale peer discovery (`/run/tailscale/tailscaled.sock`), interactive Audit Findings dialog, executive PDF/Print styling + optional local Report Branding, 36/36 offscreen tests passing with zero warnings

### Future Ideas (Not Scheduled)
- Flatpak / native `.deb` & `.rpm` packages
- Upstream publication to `omacom/omarchy-pkgs` and AUR
