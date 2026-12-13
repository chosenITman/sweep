# Omalanscan Architecture & Design Specification

## Goal

Build a fast, lightweight, keyboard-friendly Linux desktop LAN scanner for Omarchy modeled on Famatech's **Advanced IP Scanner**, implemented entirely in C++ and Qt Quick with zero external scanner dependencies.

## High-Level Shape

Follows the standard Omarchy single-binary layout:

- `src/main.cpp` — Dispatches headless CLI commands on `QCoreApplication` (no display server needed) or launches `QGuiApplication` + Material style for the GUI, exposing `backend`, `theme`, and `translator` to QML, with `--demo` synthetic RFC 5737 fixtures and `OMARCHY_LOOK_SCREENSHOT` offscreen rendering.
- `src/cli.{h,cpp}` — Headless CLI commands (`scan`, `subnets`, `wol`, `--help`, `--version`) supporting `--json`, `--ports`, `--profile`, `--no-mdns`, `--no-services`, and `--no-names`; exits 0 on success or 1 with errors on stderr.
- `src/backend.{h,cpp}` — Orchestrates scans, exposes `Q_PROPERTY` state (`scanning`, `progress`, `scannedCount`, `totalCount`, `aliveCount`, `targetRange`, `detectedSubnets`, `filterText`, `lastError`, `noticeKind`, `noticeArg`, `hosts`) and `Q_INVOKABLE` actions (`startScan`, `stopScan`, `toggleScan`, `refreshLocalSubnets`, `sendWakeOnLan`, `copyText`, `openService`, `exportCsv`, `exportCsvToFile`).
- `src/filepicker.h` / `src/portalfilepicker.{h,cpp}` — Abstract save dialog interface and native `org.freedesktop.portal.FileChooser.SaveFile` D-Bus implementation (with owner-change cleanup and fake picker injection for tests).
- `src/hostmodel.{h,cpp}` — `QAbstractListModel` (or `QSortFilterProxyModel` backed) holding discovered hosts with live updates as discovery, ARP, hostname, vendor, and port probes finish.
- `src/range.{h,cpp}` — Parses CIDR (`192.168.1.0/24`), dash ranges (`192.168.1.1-254`), comma-separated targets, and single IPs into an ordered list of IPv4 addresses; auto-detects active non-loopback IPv4 subnets via `QNetworkInterface`.
- `src/scanner.{h,cpp}` — Multi-threaded native C++ scanning engine running off the GUI thread, cleanly cancellable via `std::atomic<bool>`.
- `src/arp.{h,cpp}` — Parses Linux `/proc/net/arp` (and handles interface matching) to resolve IPv4 addresses to MAC addresses.
- `src/oui.{h,cpp}` — Native IEEE OUI manufacturer lookup. Reads system OUI tables when present (e.g., `/usr/share/hwdata/oui.txt` or `/usr/share/ieee-data/oui.txt`) with an optional compact embedded table fallback so lookups work out of the box.
- `src/netbios.{h,cpp}` — Sends raw UDP NetBIOS `NBSTAT` node status requests (port 137) and parses hostnames/workgroups from replies.
- `src/wol.{h,cpp}` — Builds and transmits 102-byte Wake-on-LAN magic packets (`6x 0xFF` + `16x MAC`) over UDP broadcast (`255.255.255.255:9` and directed subnet broadcast when known).
- `src/Main.qml` — Single-window Omarchy Material UI with top scan bar, host list with expandable service rows, action bar/context menu, status bar, and `?` shortcuts overlay.

## Native Discovery Pipeline (Per Scan)

1. **Target expansion:** Parse target CIDR/range into IPv4 list (guard against accidentally scanning huge ranges without confirmation, e.g., warn above `/20`).
2. **Phase 1 — Fast Host Reachability (parallel worker pool, ~64–128 workers):**
   - Attempt unprivileged Linux ICMP echo (`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`). Fall back gracefully if `net.ipv4.ping_group_range` disallows it.
   - In parallel or fallback, run short-timeout non-blocking TCP connect probes on a small set of common ports (`80`, `443`, `22`, `445`, `3389`, `139`).
   - Any ICMP reply, TCP connect success, **or** TCP `ECONNREFUSED` (RST) marks the host alive — and triggers kernel ARP resolution on local subnets even when firewalls drop ICMP.
3. **Phase 2 — ARP & Vendor Enrichment:**
   - Read `/proc/net/arp` after discovery sweeps (and periodically during scan) to attach MAC addresses to alive hosts (and catch local devices that answered ARP even if probes were filtered).
   - Resolve MAC prefix (first 3 octets) via the OUI lookup table.
4. **Phase 3 — Hostnames & Services (alive hosts only):**
   - Resolve reverse DNS (`getnameinfo`) and NetBIOS name (UDP 137 `NBSTAT`).
   - Run non-blocking TCP service probes for `HTTP (80)`, `HTTPS (443)`, `SSH (22)`, `RDP (3389)`, `SMB (445)`, `VNC (5900)`, `FTP (21)`.
   - Optionally grab a short HTTP `<title>` or `Server` header on port 80/443 with a strict timeout and size cap.
5. **Streaming UI updates:** Emit incremental updates to the model so hosts appear live during the 1–3 second scan instead of waiting for completion.

## Host Actions

Triggered via row buttons, right-click context menu, or keyboard shortcuts:

- **HTTP / HTTPS:** Open URL via `QDesktopServices::openUrl`
- **SSH:** Launch user's terminal (`xdg-terminal-exec` or `$TERMINAL`) running `ssh <ip>`
- **RDP:** Launch `remmina -c rdp://<ip>` (or fall back to `xdg-open rdp://<ip>`)
- **SMB:** Open `smb://<ip>` via `QDesktopServices::openUrl` (opens in Folio / default file manager)
- **Wake-on-LAN:** Send native UDP magic packet to host's MAC address and show confirmation in the status bar
- **Copy IP / Copy MAC / Copy Row:** Copy to clipboard via `QGuiApplication::clipboard()`
- **Export CSV:** Save via `xdg-desktop-portal` (`PortalFilePicker` behind `FilePicker`) using atomic `QSaveFile` (`setDirectWriteFallback(false)`)

## Headless CLI Specification (`src/cli.{h,cpp}`)

Dispatched in `src/main.cpp` via `isCliInvocation(argc, argv)` **before** constructing `QGuiApplication`, so all CLI commands run purely on `QCoreApplication` with zero display-server dependency (`DISPLAY` and `WAYLAND_DISPLAY` unset). Exit code is `0` on success and `1` on error (messages on `stderr`).

- **GUI entrypoints:** `omalanscan`, `omalanscan open`, `omalanscan --demo`
- **Info commands:** `omalanscan --help` / `-h` / `help`, `omalanscan --version` / `-v`
- **`omalanscan subnets [--json]`:** Lists active non-loopback IPv4 subnets (`interface`, `cidr`, `address`, `prefixLength`).
- **`omalanscan scan [range] [options]`:**
  - Positional `[range]` optional (falls back to `--profile` range, then first auto-detected local subnet).
  - `--json`: Outputs `{ range, totalTargets, aliveCount, hosts: [{ ip, hostname, mac, vendor, workgroup, latencyMs, services: [{ name, port, detail }] }] }`.
  - `--ports <spec>`: Custom TCP port list parsed by `parsePortList()`.
  - `--profile <name>`: Loads saved `targetRange` and `portsSpec` from `ProfileStore` (explicit CLI `[range]` / `--ports` take precedence).
  - `--no-mdns`, `--no-services`, `--no-names`: Disable respective Phase 3 enrichment steps.
  - Standard shell redirection (`>`, `>>`, `| tee`) writes formatted tables or JSON cleanly to `.txt`/`.log`/`.json` files.
- **`omalanscan wol <mac> [--broadcast <ip>] [--port <n>] [--json]`:** Sends a 102-byte Wake-on-LAN magic packet (defaults: `255.255.255.255:9`).

## Build, Installation & Distribution

- **Release optimization (`CMakeLists.txt`):** Release builds compile with `-ffunction-sections -fdata-sections` and link the `omalanscan` executable with `-Wl,--gc-sections -s` (keeping the standalone binary ~632 KB with zero warnings under `-Wall -Wextra`).
- **Local source install:** `bin/build && bin/test && cmake --install build --prefix ~/.local` installs:
  - `~/.local/bin/omalanscan`
  - `~/.local/share/applications/omalanscan.desktop`
  - `~/.local/share/icons/hicolor/scalable/apps/omalanscan.svg`
  - `~/.local/share/licenses/omalanscan/LICENSE`
- **Offline USB transport bundle (outside the Git repo):** Packs `bin/omalanscan`, `share/`, `LICENSE`, `README.md`, `source/omalanscan-0.2.0.tar.gz` (`git archive`), `install-on-omarchy.sh` (prebuilt fast path with automatic offline source-compile fallback if Qt 6 ABI differs), and `uninstall-on-omarchy.sh`.
- **User state directory (`~/.local/share/omalanscan/`):** `favorites.json`, `known-hosts.json`, and `profiles.json` (all written atomically through `src/jsonstore.h`).
- **Packaging invariant:** Per `omarchy-make-app`, no `PKGBUILD` or `bin/install` is committed in this repository; distribution packages belong in `omacom/omarchy-pkgs`.

## Testing Strategy

All tests must run offscreen with `bin/test` and must never touch the user's real LAN:

- **Range parser tests:** CIDR, dash ranges, single IP, invalid input, large-range caps.
- **ARP parser tests:** Parse fixture `/proc/net/arp` files (valid entries, incomplete `00:00:00:00:00:00` entries, malformed lines).
- **OUI lookup tests:** Format normalization (`aa:bb:cc`, `AA-BB-CC`), known vendor match, unknown vendor fallback.
- **NetBIOS packet tests:** Request packet construction and synthetic `NBSTAT` response decoding.
- **Wake-on-LAN tests:** Exact 102-byte magic packet verification and invalid MAC rejection.
- **CSV export tests:** Proper quoting/escaping and atomic write to temp directory.
- **Real QML window test:** Load `qrc:/Main.qml` with real `Theme`, `Translator`, and a fake/fixture `Backend`; drive filter, expand, copy, shortcuts overlay, and fail on any QML warning.

## Implemented Modules (Reference for Agents & Contributors)

All native networking modules live flat in `src/` under `namespace omalanscan` (auto-picked up by `CMakeLists.txt` via `file(GLOB ...)`):

| Module | Status | Key Types & Functions | Notes / Invariants |
| --- | --- | --- | --- |
| `src/range.{h,cpp}` | Implemented (Step 1) | `LocalSubnet`, `RangeParseResult`, `ipv4ToString`, `parseIpv4`, `parseTargetRange`, `detectLocalSubnets` | Accepts single IPs, CIDR (`/32`, `/31` RFC 3021, `<= /30` skipping net/bcast), full/short dash ranges, comma lists. Returns sorted, deduplicated host-order `quint32` IPs; enforces `kDefaultMaxHosts` (4096). |
| `src/arp.{h,cpp}` | Implemented (Step 1) | `ArpEntry`, `normalizeMac`, `parseArpTableText`, `readSystemArpTable` | Parses `/proc/net/arp`, requires `ATF_COM` (`0x2`) flag and non-zero MAC, normalizes MACs to uppercase `AA:BB:CC:DD:EE:FF`. Path is injectable for offline tests. |
| `src/oui.{h,cpp}` | Implemented (Step 1) | `OuiDatabase` (`loadFromFile`, `loadFromText`, `loadSystemDefault`, `loadBuiltinFallback`, `lookup`) | Streams `/usr/share/hwdata/oui.txt` (or `/usr/share/ieee-data/oui.txt`) directly from raw bytes into a 24-bit integer-keyed `QHash<quint32, QString>` (loaded on the worker thread to avoid GUI stutter) with a built-in vendor fallback table. |
| `src/jsonstore.h` | Implemented | `loadJsonArrayFile`, `saveJsonArrayFile` | Shared atomic JSON array persistence helper (`QSaveFile`, `setDirectWriteFallback(false)`) used by `FavoritesStore`, `HistoryStore`, and `ProfileStore`. |
| `src/netbios.{h,cpp}` | Implemented (Step 1) | `NetBiosInfo`, `buildNetBiosStatusRequest`, `parseNetBiosStatusResponse`, `queryNetBiosName` | 50-byte RFC 1002 wildcard `NBSTAT` UDP/137 query over non-blocking POSIX socket + `poll()`. Extracts unique `0x00`/`0x20` host name and group `0x00` workgroup. |
| `src/mdns.{h,cpp}` | Implemented (v2.2) | `MdnsHostInfo`, `MdnsParseState`, `reverseArpaName`, `buildMdnsQuery`, `decodeDnsName`, `parseMdnsPacket`, `parseMdnsReverseResponse`, `queryMdnsReverseName`, `discoverMdnsHosts` | 100% native RFC 6762 mDNS / DNS-SD over POSIX UDP/5353 (with QU unicast-response bit `0x8001` so no root/5353 bind is required). Parses compressed `PTR`, `SRV`, and `A` records with pointer-loop guard; resolves `.local` hostnames and advertised services (`HTTP`, `HTTPS`, `SSH`, `SMB`, `VNC`, `FTP`, `IPP`). |
| `src/wol.{h,cpp}` | Implemented (Step 1) | `buildWakeOnLanPacket`, `sendWakeOnLan` | Builds exact 102-byte magic packet (`6x 0xFF` + `16x MAC`), broadcasts over POSIX UDP socket with `SO_BROADCAST` (default `255.255.255.255:9`). |
| `src/sipalg.{h,cpp}` | Implemented | `SipAlgStatus`, `buildSipOptionsPayload`, `evaluateSipAlgReply`, `checkSipAlg` | Sends a mock UDP 5060 SIP OPTIONS + SDP packet to a reflector host and detects NAT/SIP ALG payload rewriting (`Off`, `On`, `Timeout`). |
| `src/snmp.{h,cpp}` | Implemented | `SnmpVersion`, `SnmpCredentials`, `SnmpValue`, `SnmpVarBind`, `SnmpResponse`, `encodeSnmpOid`, `decodeSnmpOid`, `localizeSnmpV3Key`, `buildSnmpV2cRequest`, `buildSnmpV3Request`, `parseSnmpResponse`, `snmpWalk` | 100% native C++17 ASN.1 BER SNMPv2c and SNMPv3 (USM engine discovery + RFC 3414 MD5/SHA/SHA256 key localization & HMAC auth) UDP client with monotonic OID guard and walk row cap. |
| `src/dupdetect.{h,cpp}` | Implemented | `MacVendorEntry`, `DuplicateIpConflict`, `parseAllArpEntries`, `buildArpRequestFrame`, `parseArpReplyFrame`, `parseSnmpArpTable`, `querySnmpArpTable`, `DuplicateIpDetector`, `probeActiveArp`, `sendSubnetBroadcastPing` | Detects duplicate IPv4 claims via multi-row passive ARP + live MAC flapping across scan phases, native Linux `AF_PACKET` active ARP `who-has`/`is-at` probes (degrading gracefully without `CAP_NET_RAW`), optional subnet ICMP broadcast ping, and optional SNMP `ipNetToMediaPhysAddress`/`ipNetToPhysicalPhysAddress` walks. |
| `src/loopback.{h,cpp}` | Implemented | `LoopbackAddress`, `LoopbackInterface`, `HostLoopbackReport`, `parseSnmpLoopbackMibs`, `queryLoopbacksViaSnmp`, `queryLocalLoopbacks`, `parseLoopbackCommandOutput`, `parseWmiLoopbackOutput`, `queryLoopbacksViaSsh`, `detectHostLoopbacks` | Walks SNMP IF-MIB (`1.3.6.1.2.1.2.2`, filtering `ifType == 24` `softwareLoopback`) and IP-ADDR-MIB (`1.3.6.1.2.1.4.20`) to extract `ifDescr`, `ifOperStatus`, and bound IPs/masks; also supports local `QNetworkInterface` inspection, optional non-interactive SSH fallback (`ip addr` / `ifconfig`), and WMI loopback output parsing. |
| `src/inventory.{h,cpp}` | Implemented | `SnmpSystemInfo`, `NetworkInterfaceSummary`, `LldpNeighbor`, `HostInventoryResult`, `LocalInterfaceDetail`, `LanContextInfo`, `formatTimeticks`, `parseSnmpSystemMib`, `parseSnmpInterfacesMib`, `parseLldpMibs`, `queryHostSnmpInventory`, `parseDefaultGatewayFromRouteTable`, `parseResolvConfNameservers`, `collectLanContext` | Collects SNMPv2-MIB `system` (OS/firmware/uptime/location), ENTITY-MIB model/serial, IF-MIB interface speeds/MACs (`ifSpeed` + `ifHighSpeed`), IEEE 802.1AB LLDP neighbor topology, and local scanner LAN context (`/proc/net/route` gateway, `/etc/resolv.conf` DNS, local interfaces, ARP count). |
| `src/report.{h,cpp}` | Implemented | `ReportContext`, `escapeCsvField`, `buildComprehensiveCsv`, `buildUnifiedReportJson` | Shared report serializer used by both the desktop GUI (`Export CSV` / `Export JSON`) and headless CLI (`--csv` / `--json`) to produce a 21-column CSV or schema-v2 unified JSON LAN audit report. |
| `src/scanner.{h,cpp}` | Implemented (Step 2, v2.2) | `ScanConfig`, `defaultServicePorts`, `probeTcpServices`, `extractHttpSummary`, `Scanner` | Off-GUI-thread 3-phase worker pool (`std::thread` + `std::atomic<bool>` cancel): unprivileged ICMP echo + concurrent non-blocking TCP reachability (`poll()`), `/proc/net/arp` + OUI enrichment, LAN-wide mDNS sweep + reverse DNS + NetBIOS + direct reverse mDNS + multi-port TCP service probes + HTTP `<title>`/`Server` banner grab. |
| `src/favorites.{h,cpp}` | Implemented (v2.1) | `FavoriteHost`, `FavoritesStore` (`load`, `save`, `isFavorite`, `toggle`, `updateSeen`) | Persists pinned devices atomically to `~/.local/share/omalanscan/favorites.json` via `QSaveFile`. Keyed by IPv4 address so multi-IP / aliased servers sharing a single MAC (e.g. NAS VIPs, bridges) remain distinct entries. Seeds offline favorites at startup and scan start so WoL works even when powered off. |
| `src/history.{h,cpp}` | Implemented (v2.3) | `KnownHost`, `HistoryStore` (`load`, `save`, `beginScan`, `isNewHost`, `recordScanResults`) | Persists previously seen online hosts atomically to `~/.local/share/omalanscan/known-hosts.json`. Establishes baseline silently on the first scan ever; subsequent scans flag hosts whose IP and normalized MAC were not in the baseline as `NEW` (filtering by `new` matches them). |
| `src/profiles.{h,cpp}` | Implemented (v2.4) | `ScanProfile`, `PortListParseResult`, `defaultPortsSpec`, `parsePortList`, `ProfileStore` | Parses custom TCP port lists (`80, 443, Proxmox:8006, Forgejo:3000`, deduplicated, validated `1..65535`) and persists named scan profiles atomically to `~/.local/share/omalanscan/profiles.json`. |
| `src/cli.{h,cpp}` | Implemented (v2.5) | `isCliInvocation`, `runCli` (`scan`, `subnets`, `wol`, `--help`, `--version`) | Headless CLI running on `QCoreApplication` (zero display dependency) for scripts and AI agents; supports `--json`, `--ports`, `--profile`, `--no-mdns`, `--no-services`, `--no-names`, and exits `0`/`1` with errors on stderr. |
| `src/hostmodel.{h,cpp}` | Implemented (Step 2, v2.1, v2.3) | `ServiceInfo`, `HostRecord` (`online`, `favorite`, `newlyDiscovered`), `HostModel`, `HostFilterModel` (`filterText`, `favoritesOnly`) | `QAbstractListModel` sorted ascending by `ipValue` with non-destructive `upsertHost` merging; `HostFilterModel` filters by text (including `"new"`) and `favoritesOnly`. |
| `src/filepicker.h` / `src/portalfilepicker.{h,cpp}` | Implemented (Step 3) | `FilePicker`, `PortalFilePicker` | Native `org.freedesktop.portal.FileChooser.SaveFile` D-Bus picker with owner-change cleanup and injectable test fake. |
| `src/backend.{h,cpp}` | Implemented (Steps 2–3, v2.1) | `Backend` (`scanning`, `progress`, `scannedCount`, `totalCount`, `aliveCount`, `favoriteCount`, `favoritesOnly`, `targetRange`, `detectedSubnets`, `filterText`, `lastError`, `noticeKind`, `noticeArg`, `hosts`; `startScan`, `stopScan`, `toggleScan`, `refreshLocalSubnets`, `toggleFavorite`, `toggleFavoritesOnly`, `sendWakeOnLan`, `copyText`, `openService`, `exportCsv`, `exportCsvToFile`, `loadFixtureHosts`, `loadDemoFixtures`) | Exposed to QML as `backend`. Launches external apps only on explicit user action (`QDesktopServices`, `remmina -c rdp://`, `xdg-terminal-exec ssh`). Writes CSV atomically via `QSaveFile` (`setDirectWriteFallback(false)`). Supports `--demo` CLI flag in `main.cpp` using an isolated temp favorites path. |
| `src/Main.qml` | Implemented (Steps 3–4, v2.1) | Single-window Omarchy Material UI + Favorites toggle (`F`/`S`) + expandable host drawers + `?` shortcuts overlay | Follows `Theme` palette, Hyprland rounding (`theme.radius`), `Translator` live (`en.json`, `da.json`), and RTL mirroring. Responsive tiled table (`showMacColumn` >= 860px, `showVendorColumn` >= 660px; hidden MAC/Vendor shown in expanded drawer; all cells use `Layout.minimumWidth: 0`, `clip: true`, `elide: Text.ElideRight`; regular-weight `Services` text). Offline favorites render with hollow status dot and `Offline` label while keeping Wake-on-LAN active. |

## Milestones

### v1 — Lean Daily-Driver Scanner (Complete)
- [x] **Step 1:** Core native primitives (`range`, `arp`, `oui`, `netbios`, `wol`) + offline unit tests
- [x] **Step 2:** Parallel native scanner (`scanner`), `HostModel`, `Backend`, host actions, CSV export + tests
- [x] **Step 3:** Native Omarchy UI (`Main.qml`, `en.json`/`da.json`), portal CSV picker, QML & visual look tests
- [x] **Step 4:** Desktop entry & radar icon, synthetic README screenshot, local launcher install (`~/.local`)

### v2 — Power Features (Complete)
- [x] **v2.1:** Persistent Favorites / saved hosts (`favorites.json`, IPv4-keyed for multi-IP/shared-MAC support, offline status & Wake-on-LAN, `S`/`F` shortcuts)
- [x] **v2.2:** Native mDNS / Bonjour discovery (`src/mdns.{h,cpp}`, UDP 5353 `PTR`/`SRV`/`A` wire codec, `.local` hostnames + DNS-SD services including `IPP`)
- [x] **v2.3:** Scan history & newly joined device indicator (`src/history.{h,cpp}`, `known-hosts.json`, `NEW` badge & status summary, filterable by `new`)
- [x] **v2.4:** Custom port lists & saved scan profiles (`src/profiles.{h,cpp}`, `profiles.json`, `P` Profiles & Ports dialog, custom web port launching)
- [x] **v2.5:** Headless CLI (`src/cli.{h,cpp}`, `omalanscan scan <range> --json`, `subnets`, `wol`, `--help`, `--version`)

### v3 — Future Ideas (Not Scheduled)
- Cross-distro packaging (AppImage / Flatpak / `.deb` for Ubuntu, Linux Mint, Fedora)
- Optional Tailscale peer discovery via local `tailscaled` status API
- Upstream publication to GitHub and `omacom/omarchy-pkgs`
