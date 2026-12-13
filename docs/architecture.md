# Omalanscan Architecture & Design Specification

## Goal

Build a fast, lightweight, keyboard-friendly Linux desktop LAN scanner, network diagnostics suite, and headless audit CLI for Omarchy modeled on Famatech's **Advanced IP Scanner**, implemented entirely in C++17 and Qt 6 Quick with zero external scanner dependencies.

---

## High-Level Shape

Omalanscan follows the standard Omarchy single-binary layout with a flat `src/` directory compiled into a shared `omalanscan_core` static library (used by both the `omalanscan` executable and `omalanscan_tests`):

- **`src/main.cpp`** — Inspects CLI arguments via `isCliInvocation()` before initializing Qt GUI. Dispatches headless commands on `QCoreApplication` (zero X11/Wayland requirement) or launches `QGuiApplication` + Material style, exposing `backend`, `theme`, and `translator` to QML, with `--demo` synthetic RFC 5737 fixtures and `OMARCHY_LOOK_SCREENSHOT` offscreen rendering.
- **`src/cli.{h,cpp}`** — Headless CLI commands (`scan`, `subnets`, `wol`, `--help`, `--version`) supporting `--json`, `--csv`, `--level`, `--ports`, `--profile`, `--no-mdns`, `--no-services`, `--no-names`, Duplicate IP flags, Loopback flags (including SSH fallback), Inventory toggles, SNMPv2c/v3 credentials, and `--arp-table`; exits `0` on success or `1` with diagnostics on `stderr`.
- **`src/backend.{h,cpp}`** — Primary `QObject` exposed to QML as `backend`. Orchestrates off-thread scans, manages persistent Favorites, History, Profiles, SIP ALG checks, module/SNMP settings, filtered host results, external host actions, and 4-level atomic CSV/JSON exports via `FilePicker`.
- **`src/scanner.{h,cpp}`** — Multi-phase, multi-threaded native C++ scanning engine (`std::thread` + `std::atomic<bool>` cancellation) running strictly off the GUI thread and emitting incremental `hostFound`, `hostUpdated`, `duplicateIpFound`, `loopbacksFound`, `progressChanged`, and `finished` signals.
- **`src/hostmodel.{h,cpp}`** — `HostModel` (`QAbstractListModel`, sorted ascending by `ipValue` with non-destructive `upsertHost`) and `HostFilterModel` (`QSortFilterProxyModel` supporting `favoritesOnly`, special filter keywords `new`/`duplicate`/`dup`/`conflict`/`loopback`/`lo`, and free-text search across IP, hostname, MAC, vendor, workgroup, services, conflicts, loopbacks, hardware/OS, model/serial, location, and LLDP neighbors).
- **`src/range.{h,cpp}`** — Parses CIDR (`/32`, `/31` RFC 3021, `<= /30`), full/short dash ranges, comma lists, and single IPs into sorted, deduplicated host-order `quint32` targets (safety cap: 4,096 hosts); auto-detects active non-loopback IPv4 subnets via `QNetworkInterface`.
- **`src/arp.{h,cpp}`** — Parses Linux `/proc/net/arp` (`ATF_COM` `0x2` completed entries) with injectable path for offline tests and normalizes MACs to uppercase `AA:BB:CC:DD:EE:FF`.
- **`src/oui.{h,cpp}`** — Streams `/usr/share/hwdata/oui.txt` or `/usr/share/ieee-data/oui.txt` directly from raw bytes into a 24-bit integer-keyed `QHash<quint32, QString>` on the worker thread, with an embedded vendor fallback table.
- **`src/netbios.{h,cpp}`** — Raw RFC 1002 UDP/137 `NBSTAT` node status query/parser extracting unique hostnames (`0x00`/`0x20`) and workgroups (group `0x00`).
- **`src/mdns.{h,cpp}`** — Native RFC 6762 mDNS / DNS-SD over POSIX UDP/5353 (using QU unicast-response bit `0x8001` so no root bind is required), parsing compressed `PTR`, `SRV`, and `A` records with pointer-loop guards.
- **`src/wol.{h,cpp}`** — Builds and transmits exact 102-byte Wake-on-LAN magic packets (`6x 0xFF` + `16x MAC`) over UDP broadcast (`SO_BROADCAST`).
- **`src/sipalg.{h,cpp}`** — Sends synthetic UDP 5060 SIP `OPTIONS` + SDP probes to a reflector daemon (`server/sip-reflector/`) and evaluates raw byte equivalence (`Off`, `On`, `Timeout`).
- **`src/snmp.{h,cpp}`** — Native C++17 ASN.1 BER SNMPv2c and SNMPv3 (USM engine discovery + RFC 3414 MD5/SHA/SHA256 key localization & HMAC authentication) `snmpGet` and `snmpWalk` client with monotonic OID guard and row cap.
- **`src/dupdetect.{h,cpp}`** — Duplicate IPv4 conflict detector combining multi-row passive ARP snapshots, cross-phase MAC flapping, raw 42-byte `AF_PACKET` active ARP `who-has`/`is-at` probes, optional subnet ICMP broadcast pings, and SNMP switch/router ARP walks.
- **`src/loopback.{h,cpp}`** — Loopback interface discovery via SNMP `IF-MIB` (`ifType == 24`) + `IP-ADDR-MIB`, local `QNetworkInterface` inspection, optional key-based non-interactive SSH fallback (`ip addr` / `ifconfig`), and WMI output parsing.
- **`src/inventory.{h,cpp}`** — Remote SNMP hardware/OS/uptime/location (`SNMPv2-MIB::system`), chassis model/serial (`ENTITY-MIB`), interface speeds/MACs (`IF-MIB` `ifSpeed` + `ifHighSpeed`), IEEE 802.1AB LLDP neighbor topology, and local scanner LAN context (`/proc/net/route`, `/etc/resolv.conf`, local NICs, ARP count).
- **`src/audit.{h,cpp}`** — Wave 1 & Wave 2 native network audit engine: TLS certificate inspection (`QSslSocket`), SSH/FTP/SMTP banners, SMB2 Negotiate codec & signing audit, UDP DNS/NTP probes, Linux Netlink `RTM_GETNEIGH` IPv6 neighbor discovery, baseline drift, RFC 2131 DHCP Discover/Offer rogue DHCP probe, gateway/DNS health, SNMP `BRIDGE-MIB`/`Q-BRIDGE-MIB` CAM + VLAN + routing table + Cisco CDP walks, and executive `evaluateAuditFindings()` engine.
- **`src/printer.{h,cpp}`** — Native PDF export (`QPdfWriter` + `QTextDocument` + atomic `QSaveFile`) and CUPS printer discovery/printing (`QPrinterInfo` + `QPrinter`).
- **`src/report.{h,cpp}`** — Shared 4-level report serializer (`Summary`, `Standard`, `Diagnostics`, `Full`) generating RFC 4180 CSV (6, 11, 15, or 25 columns), Schema v2 unified JSON with SHA-256 provenance, and print-ready executive HTML audit reports.
- **`src/jsonstore.h` / `src/favorites.{h,cpp}` / `src/history.{h,cpp}` / `src/profiles.{h,cpp}`** — Atomic `QSaveFile` JSON array persistence under `~/.local/share/omalanscan/`.
- **`src/filepicker.h` / `src/portalfilepicker.{h,cpp}`** — Abstract `FilePicker` and native `org.freedesktop.portal.FileChooser.SaveFile` D-Bus implementation with owner-change cleanup and fake injection for tests.
- **`src/theme.{h,cpp}` / `src/translator.{h,cpp}` / `src/Main.qml`** — Single-window Omarchy Material UI tracking `Theme`, Hyprland rounding (`theme.radius`), `Translator` (`en.json`, `da.json`), and RTL layout live.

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
4. **Phase 3 — Hostnames, Services, Loopbacks & SNMP Inventory (alive hosts):**
   - Run a LAN-wide RFC 6762 mDNS / DNS-SD sweep in parallel with per-host enrichment workers.
   - Resolve reverse DNS (`getnameinfo`), NetBIOS (`NBSTAT` UDP/137), and direct reverse mDNS PTR queries.
   - Run concurrent non-blocking TCP service probes (default 7 ports or custom port list) and bounded HTTP `<title>` / `Server` banner extraction.
   - If SNMP credentials are configured:
     - Walk switch/router ARP tables (`ipNetToMediaPhysAddress` / `ipNetToPhysicalPhysAddress`) into `DuplicateIpDetector`.
     - If **Inventory** is enabled, collect `SNMPv2-MIB::system`, `ENTITY-MIB` model/serial, `IF-MIB` interfaces/speeds, and `LLDP-MIB` neighbors.
   - If **Loopback Detection** is enabled, query each alive host via SNMP (`IF-MIB` `ifType == 24` + `IP-ADDR-MIB`), local `QNetworkInterface` inspection, or optional key-based SSH fallback.
5. **Streaming Updates & Finalization:**
   - Emit incremental `hostFound`, `hostUpdated`, `duplicateIpFound`, and `loopbacksFound` signals so rows, badges, and progress update live during the scan.
   - Re-snapshot `/proc/net/arp` once more at scan end, emit final duplicate IP conflicts with OUI vendors and UTC timestamps, persist newly seen online hosts to `known-hosts.json`, and emit `finished`.

---

## Host Actions & Desktop UI (`src/Main.qml`)

Triggered via expanded drawer buttons, row clicks, or keyboard shortcuts:

- **HTTP / HTTPS / IPP (including custom web ports):** Open URL via `QDesktopServices::openUrl`
- **SSH:** Launch user's terminal (`xdg-terminal-exec` or `$TERMINAL`) running `ssh <ip>`
- **RDP:** Launch `remmina -c rdp://<ip>` (fallback: `xdg-open rdp://<ip>`)
- **SMB:** Open `smb://<ip>` via `QDesktopServices::openUrl` (opens in Folio / default file manager)
- **Wake-on-LAN (`W`):** Transmit 102-byte UDP magic packet to host MAC (works for offline Favorites too)
- **Copy IP (`C`) / Copy MAC:** Copy to clipboard via `QGuiApplication::clipboard()`
- **Favorites (`S` / `F`):** Pin/unpin devices and filter to Favorites-only
- **Profiles & Custom Ports (`P`):** Modal dialog to save, select, or delete named scan profiles and custom port lists
- **Scan Modules & SNMP (`M`):** Modal dialog to toggle Duplicate IP, Active ARP, ICMP broadcast, Loopback detection, SSH fallback, SNMP Inventory, and SNMPv2c/v3 credentials — with inline contextual help captions under every setting
- **4-Level `Export ▾` Menu (`Ctrl+E` / `Ctrl+J`):** Opens the native `xdg-desktop-portal` Save dialog and writes atomically via `QSaveFile` (`setDirectWriteFallback(false)`)

Responsive layout invariants:
- `showMacColumn` displays at width `>= 860px`, `showVendorColumn` at `>= 660px`; when hidden in narrow tiled layouts, MAC and Vendor appear inside the expanded drawer.
- All table cells enforce `Layout.minimumWidth: 0`, `clip: true`, and `elide: Text.ElideRight`.
- Status bar displays scan state, `NEW` count, clickable `N duplicate IP(s)` filter pill, and `? Shortcuts`.

---

## Headless CLI Specification (`src/cli.{h,cpp}`)

Dispatched in `src/main.cpp` via `isCliInvocation(argc, argv)` before constructing `QGuiApplication`, so all CLI commands run purely on `QCoreApplication` with zero display-server dependency (`DISPLAY` and `WAYLAND_DISPLAY` unset). Exit code is `0` on success and `1` on error (`stderr`).

- **GUI entrypoints:** `omalanscan`, `omalanscan open`, `omalanscan --demo`
- **Info commands:** `omalanscan --help` / `-h` / `help`, `omalanscan --version` / `-v`
- **`omalanscan subnets [--json]`:** Lists active non-loopback IPv4 subnets (`interface`, `cidr`, `address`, `prefixLength`).
- **`omalanscan scan [range] [options]`:**
  - Positional `[range]` optional (falls back to `--profile` range, then first auto-detected local subnet).
  - Output formats: formatted table (default), `--csv`, or `--json` (Schema v2), all controlled by `--level <summary|standard|diagnostics|full>` (also accepts `1`–`4` or `audit`; default `full`).
  - Targeting & probing: `--ports <spec>`, `--profile <name>`, `--no-mdns`, `--no-services`, `--no-names`, `--arp-table <path>`.
  - Modules & SNMP: `--[no-]duplicate-ip`, `--[no-]active-arp`, `--icmp-broadcast`, `--[no-]loopback`, `--loopback-ssh`, `--ssh-user <user>`, `--[no-]inventory`, `--snmp-community <str>`, `--snmp-version <2c|3>`, `--snmp-user <user>`, `--snmp-auth-proto <SHA|SHA256|MD5>`, `--snmp-auth-pass <pw>`, `--snmp-port <port>`.
- **`omalanscan wol <mac> [--broadcast <ip>] [--port <n>] [--json]`:** Sends a 102-byte Wake-on-LAN magic packet (defaults: `255.255.255.255:9`).

See [docs/modules-and-exports.md](modules-and-exports.md) for full CSV columns, Schema v2 JSON structure, and SNMP OID tables.

---

## Build, Installation & Distribution

- **Release optimization (`CMakeLists.txt`):** Release builds compile with `-ffunction-sections -fdata-sections` and link `omalanscan` with `-Wl,--gc-sections -s` (zero warnings under `-Wall -Wextra`).
- **Local source install:** `bin/build && bin/test && cmake --install build --prefix ~/.local` installs:
  - `~/.local/bin/omalanscan`
  - `~/.local/share/applications/omalanscan.desktop`
  - `~/.local/share/icons/hicolor/scalable/apps/omalanscan.svg`
  - `~/.local/share/licenses/omalanscan/LICENSE`
- **Offline USB transport bundle (outside the Git repo):** Packs `bin/omalanscan`, `share/`, `LICENSE`, `README.md`, `source/omalanscan-0.2.0.tar.gz`, `install-on-omarchy.sh` (prebuilt fast path with automatic offline source-compile fallback if Qt 6 ABI differs), and `uninstall-on-omarchy.sh`.
- **User state directory (`~/.local/share/omalanscan/`):** `favorites.json`, `known-hosts.json`, and `profiles.json` (all written atomically via `src/jsonstore.h`).
- **Packaging invariant:** Per `omarchy-make-app`, no `PKGBUILD` or `bin/install` is committed in this repository; distribution packages belong in `omacom/omarchy-pkgs`.

---

## Testing Strategy (`tests/omalanscan_tests.cpp`)

All 31 offscreen tests run via `bin/test` (`QT_QPA_PLATFORM=offscreen`) and never touch the user's real LAN:

- **Core primitives:** Range parser, `/proc/net/arp` parser, OUI lookup, NetBIOS `NBSTAT` codec, mDNS/DNS-SD wire parser, Wake-on-LAN 102-byte packet builder, SIP ALG payload builder/evaluator.
- **Persistence & profiles:** Atomic Favorites store, History/`NEW` baseline store, custom port list parser, Scan Profile store.
- **Diagnostic & SNMP modules:** ASN.1 BER & OID encode/decode, SNMPv2c/v3 packet builder & response parser, RFC 3414 MD5/SHA/SHA256 key localization, Duplicate IP detector (multi-row passive ARP, live MAC flapping, 42-byte Ethernet/ARP frame build/parse, SNMP ARP table parsing), Loopback detector (SNMP IF-MIB/IP-ADDR-MIB join, `ip addr`/`ifconfig` parser, WMI parser), SNMP Inventory (`SNMPv2-MIB`, `ENTITY-MIB`, `IF-MIB`, `LLDP-MIB`), and local LAN context (`/proc/net/route`, `/etc/resolv.conf`).
- **4-Level Export & CLI:** Level 1–4 CSV & Schema v2 JSON serialization, RFC 4180 escaping, atomic file write via injectable fake `FilePicker`, and headless CLI flag parsing.
- **Real QML window test:** Loads `qrc:/Main.qml` with real `Theme`, `Translator`, and fixture `Backend`; exercises filtering (`new`, `duplicate`, `loopback`), drawer expansion, Profiles & Modules dialogs, Export menu, shortcuts overlay, and fails on any QML warning.

---

## Implemented Modules (Reference for Agents & Contributors)

All native networking modules live flat in `src/` under `namespace omalanscan` (auto-discovered by `CMakeLists.txt` via `file(GLOB ...)`):

| Module | Key Types & Functions | Notes / Invariants |
| --- | --- | --- |
| `src/range.{h,cpp}` | `LocalSubnet`, `RangeParseResult`, `ipv4ToString`, `parseIpv4`, `parseTargetRange`, `detectLocalSubnets` | Accepts single IPs, CIDR (`/32`, `/31` RFC 3021, `<= /30`), full/short dash ranges, comma lists. Returns sorted, deduplicated host-order `quint32` IPs; enforces `kDefaultMaxHosts` (4096). |
| `src/arp.{h,cpp}` | `ArpEntry`, `normalizeMac`, `parseArpTableText`, `readSystemArpTable` | Parses `/proc/net/arp`, requires `ATF_COM` (`0x2`) flag and non-zero MAC, normalizes MACs to uppercase `AA:BB:CC:DD:EE:FF`. Path injectable for offline tests. |
| `src/oui.{h,cpp}` | `OuiDatabase` (`loadFromFile`, `loadFromText`, `loadSystemDefault`, `loadBuiltinFallback`, `lookup`) | Streams system IEEE OUI files into a 24-bit integer-keyed `QHash<quint32, QString>` on the worker thread with built-in fallback table. |
| `src/jsonstore.h` | `loadJsonArrayFile`, `saveJsonArrayFile` | Shared atomic JSON array persistence (`QSaveFile`, `setDirectWriteFallback(false)`) used by `FavoritesStore`, `HistoryStore`, and `ProfileStore`. |
| `src/netbios.{h,cpp}` | `NetBiosInfo`, `buildNetBiosStatusRequest`, `parseNetBiosStatusResponse`, `queryNetBiosName` | 50-byte RFC 1002 wildcard `NBSTAT` UDP/137 query over non-blocking POSIX socket + `poll()`. |
| `src/mdns.{h,cpp}` | `MdnsHostInfo`, `MdnsParseState`, `reverseArpaName`, `buildMdnsQuery`, `decodeDnsName`, `parseMdnsPacket`, `parseMdnsReverseResponse`, `queryMdnsReverseName`, `discoverMdnsHosts` | Native RFC 6762 mDNS / DNS-SD over UDP/5353 (QU unicast-response bit `0x8001`). Compressed `PTR`/`SRV`/`A` decoding with pointer-loop guard. |
| `src/wol.{h,cpp}` | `buildWakeOnLanPacket`, `sendWakeOnLan` | Exact 102-byte magic packet (`6x 0xFF` + `16x MAC`) over UDP `SO_BROADCAST`. |
| `src/sipalg.{h,cpp}` | `SipAlgStatus`, `buildSipOptionsPayload`, `evaluateSipAlgReply`, `checkSipAlg` | UDP 5060 SIP `OPTIONS` + SDP probe against echo reflector (`Off`, `On`, `Timeout`). |
| `src/snmp.{h,cpp}` | `SnmpVersion`, `SnmpCredentials`, `SnmpValue`, `SnmpVarBind`, `SnmpResponse`, `encodeSnmpOid`, `decodeSnmpOid`, `localizeSnmpV3Key`, `buildSnmpV2cRequest`, `buildSnmpV3Request`, `parseSnmpResponse`, `snmpGet`, `snmpWalk` | Native C++17 ASN.1 BER SNMPv2c & SNMPv3 (USM discovery + RFC 3414 MD5/SHA/SHA256 `authNoPriv` / `noAuthNoPriv`) UDP client with monotonic OID guard and row cap. |
| `src/dupdetect.{h,cpp}` | `MacVendorEntry`, `DuplicateIpConflict`, `parseAllArpEntries`, `buildArpRequestFrame`, `parseArpReplyFrame`, `parseSnmpArpTable`, `querySnmpArpTable`, `DuplicateIpDetector`, `probeActiveArp`, `sendSubnetBroadcastPing` | Passive ARP + MAC flapping, raw `AF_PACKET` active ARP `who-has`/`is-at` (graceful fallback without `CAP_NET_RAW`), optional subnet ICMP broadcast, SNMP switch ARP walk. |
| `src/loopback.{h,cpp}` | `LoopbackAddress`, `LoopbackInterface`, `HostLoopbackReport`, `parseSnmpLoopbackMibs`, `queryLoopbacksViaSnmp`, `queryLocalLoopbacks`, `parseLoopbackCommandOutput`, `parseWmiLoopbackOutput`, `queryLoopbacksViaSsh`, `detectHostLoopbacks` | SNMP `IF-MIB` (`ifType == 24`) + `IP-ADDR-MIB` join, local `QNetworkInterface` inspection, optional key-based SSH fallback, WMI parser. |
| `src/inventory.{h,cpp}` | `SnmpSystemInfo`, `NetworkInterfaceSummary`, `LldpNeighbor`, `HostInventoryResult`, `LocalInterfaceDetail`, `LanContextInfo`, `formatTimeticks`, `parseSnmpSystemMib`, `parseSnmpInterfacesMib`, `parseLldpMibs`, `queryHostSnmpInventory`, `parseDefaultGatewayFromRouteTable`, `parseResolvConfNameservers`, `collectLanContext` | SNMPv2-MIB `system`, `ENTITY-MIB` model/serial, `IF-MIB` interface speeds/MACs, IEEE 802.1AB LLDP neighbor topology, and local scanner LAN context. |
| `src/audit.{h,cpp}` | `TlsCertInfo`, `SmbAuditInfo`, `Ipv6Neighbor`, `AuditDriftSummary`, `AuditFinding`, `DhcpServerOffer`, `InfrastructureHealth`, `SwitchCamEntry`, `SwitchVlanInfo`, `SnmpRouteEntry`, `CdpNeighbor`, `Wave2InfrastructureAudit`, `AuditProvenance`, `probeTlsCertificate`, `buildSmb2NegotiateRequest`, `parseSmb2NegotiateResponse`, `probeDhcpServers`, `parseSnmpBridgeCamMibs`, `evaluateAuditFindings` | Wave 1 (security posture, drift, IPv6, findings) & Wave 2 (DHCP rogue check, GW/DNS health, SNMP CAM/VLAN/route/CDP) native audit modules. |
| `src/printer.{h,cpp}` | `availablePrinters`, `defaultPrinterName`, `exportAuditPdfToFile`, `printAuditToPrinter` | Native atomic PDF renderer (`QPdfWriter` + `QSaveFile`) and CUPS printer output (`QPrinter` / `QPrinterInfo`). |
| `src/report.{h,cpp}` | `ExportLevel`, `parseExportLevel`, `ReportContext`, `escapeCsvField`, `buildComprehensiveCsv`, `buildUnifiedReportJson`, `buildAuditReportHtml` | Shared 4-level report serializer (`Summary`, `Standard`, `Diagnostics`, `Full`) + print-ready HTML executive audit renderer for GUI, PDF, Printer, and CLI. |
| `src/scanner.{h,cpp}` | `ScanConfig`, `defaultServicePorts`, `probeTcpServices`, `extractHttpSummary`, `Scanner` | Multi-phase, off-GUI-thread worker pool orchestrating discovery, ARP/OUI, mDNS/DNS/NetBIOS, TCP services, Duplicate IP, Loopback, and SNMP inventory. |
| `src/favorites.{h,cpp}` | `FavoriteHost`, `FavoritesStore` | Atomic IPv4-keyed Favorites in `~/.local/share/omalanscan/favorites.json` with offline seeding for Wake-on-LAN. |
| `src/history.{h,cpp}` | `KnownHost`, `HistoryStore` | Atomic known-host baseline in `~/.local/share/omalanscan/known-hosts.json` powering the `NEW` badge. |
| `src/profiles.{h,cpp}` | `ScanProfile`, `PortListParseResult`, `defaultPortsSpec`, `parsePortList`, `ProfileStore` | Custom TCP port list parser (`1..65535`) and named scan profile persistence in `~/.local/share/omalanscan/profiles.json`. |
| `src/cli.{h,cpp}` | `isCliInvocation`, `runCli` | Zero-display `QCoreApplication` CLI (`scan`, `subnets`, `wol`, `--help`, `--version`). |
| `src/hostmodel.{h,cpp}` | `ServiceInfo`, `HostRecord`, `HostModel`, `HostFilterModel` | Live-updating sorted host list model + multi-field and keyword proxy filter. |
| `src/filepicker.h` / `src/portalfilepicker.{h,cpp}` | `FilePicker`, `PortalFilePicker` | Native `org.freedesktop.portal.FileChooser.SaveFile` D-Bus dialog with test fake support. |
| `src/backend.{h,cpp}` | `Backend` | QML facade for scans, modules/SNMP, SIP ALG, favorites, profiles, host actions, demo fixtures, and 4-level CSV/JSON export. |
| `src/Main.qml` | Single-window Omarchy Material UI | Top scan bar, `Export ▾` menu, filter bar, SIP ALG bar, expandable host drawers, `Profiles` & `Modules` dialogs, status bar, and `?` shortcuts overlay. |

---

## Milestones

### v1 — Lean Daily-Driver Scanner (Complete)
- [x] Core native primitives (`range`, `arp`, `oui`, `netbios`, `wol`) + offline unit tests
- [x] Parallel native scanner (`scanner`), `HostModel`, `Backend`, host actions, CSV export + tests
- [x] Native Omarchy UI (`Main.qml`, `en.json`/`da.json`), portal save dialog, QML & visual look tests
- [x] Desktop entry & radar icon, synthetic demo mode, local launcher install (`~/.local`)

### v2 — Power Features & Network Diagnostics (Complete)
- [x] **v2.1:** Persistent Favorites (`favorites.json`, IPv4-keyed, offline status & Wake-on-LAN, `S`/`F`)
- [x] **v2.2:** Native RFC 6762 mDNS / Bonjour discovery (`src/mdns.{h,cpp}`, `.local` & DNS-SD)
- [x] **v2.3:** Scan history & `NEW` device indicator (`src/history.{h,cpp}`, `known-hosts.json`)
- [x] **v2.4:** Custom TCP port lists & saved scan profiles (`src/profiles.{h,cpp}`, `profiles.json`, `P`)
- [x] **v2.5:** Zero-display Headless CLI (`src/cli.{h,cpp}`, `scan`, `subnets`, `wol`)
- [x] **v2.6:** SIP ALG Detector (`src/sipalg.{h,cpp}`) & standalone reflector daemon (`server/sip-reflector/`)
- [x] **v2.7:** Native SNMPv2c/v3 client (`src/snmp.{h,cpp}`), Duplicate IP Detection (`src/dupdetect.{h,cpp}`), Loopback Discovery (`src/loopback.{h,cpp}`), Hardware/Interface/LLDP Inventory (`src/inventory.{h,cpp}`), `Modules` dialog (`M`) with inline help captions, and 4-Level Progressive Export Engine (`src/report.{h,cpp}`, `Export ▾` & `--level`)
- [x] **v2.8:** Wave 1 & Wave 2 Full Network Audit (`src/audit.{h,cpp}` — TLS cert audit, SSH/FTP/SMB2 banners & signing, UDP DNS/NTP, Netlink IPv6, baseline drift, executive risk `findings[]`, SHA-256 provenance, rogue DHCP probe, gateway/DNS health, SNMP switch CAM/VLAN/route/CDP), plus native PDF export & direct CUPS printing (`src/printer.{h,cpp}`, `Export ▾` → PDF/Print, `Ctrl+P`, `--pdf`, `--print`)

### v3 — Future Ideas (Not Scheduled)
- Cross-distro packaging (AppImage / Flatpak / `.deb` for Ubuntu, Linux Mint, Fedora)
- Optional Tailscale peer discovery via local `tailscaled` status API
- Upstream publication to GitHub and `omacom/omarchy-pkgs`
