# Omalanscan Architecture & Design Specification

## Goal

Build a fast, lightweight, keyboard-friendly Linux desktop LAN scanner for Omarchy modeled on Famatech's **Advanced IP Scanner**, implemented entirely in C++ and Qt Quick with zero external scanner dependencies.

## High-Level Shape

Follows the standard Omarchy single-binary layout:

- `src/main.cpp` — `QGuiApplication`, Material style, exposes `backend`, `theme`, and `translator` to QML, supports `OMARCHY_LOOK_SCREENSHOT` offscreen rendering.
- `src/backend.{h,cpp}` — Orchestrates scans, exposes `Q_PROPERTY` state (`scanning`, `progress`, `targetRange`, `filterText`, `statusMessage`, host model) and `Q_INVOKABLE` actions (`startScan`, `stopScan`, `detectLocalSubnets`, `sendWakeOnLan`, `openService`, `exportCsv`).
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
- **Export CSV:** Save via `xdg-desktop-portal` (`PortalFilePicker` from Omacut) using atomic `QSaveFile` (`setDirectWriteFallback(false)`)

## Testing Strategy

All tests must run offscreen with `bin/test` and must never touch the user's real LAN:

- **Range parser tests:** CIDR, dash ranges, single IP, invalid input, large-range caps.
- **ARP parser tests:** Parse fixture `/proc/net/arp` files (valid entries, incomplete `00:00:00:00:00:00` entries, malformed lines).
- **OUI lookup tests:** Format normalization (`aa:bb:cc`, `AA-BB-CC`), known vendor match, unknown vendor fallback.
- **NetBIOS packet tests:** Request packet construction and synthetic `NBSTAT` response decoding.
- **Wake-on-LAN tests:** Exact 102-byte magic packet verification and invalid MAC rejection.
- **CSV export tests:** Proper quoting/escaping and atomic write to temp directory.
- **Real QML window test:** Load `qrc:/Main.qml` with real `Theme`, `Translator`, and a fake/fixture `Backend`; drive filter, expand, copy, shortcuts overlay, and fail on any QML warning.

## Milestones

### v1 — Lean Daily-Driver Scanner
- Auto-detected local subnets + custom CIDR/range input
- Native parallel ICMP + TCP reachability scanner
- Native `/proc/net/arp` MAC lookup + OUI manufacturer table
- Native reverse DNS + UDP NetBIOS name resolution
- Common service detection (`HTTP`, `HTTPS`, `SSH`, `RDP`, `SMB`, `VNC`, `FTP`)
- Expandable host rows + one-click/keyboard launchers + Wake-on-LAN
- Live search filter + CSV export
- Full unit + offscreen UI test suite, verified with `omarchy agent look app`
- Installed in Omarchy app launcher (`cmake --install build --prefix ~/.local`)

### v2 — Power Features
- Persistent Favorites / saved hosts (with offline status and WoL)
- Custom port lists & saved scan profiles
- Scan history & newly joined device indicator
- mDNS / Bonjour discovery (UDP 5353)
- Headless CLI (`omalanscan scan 192.168.1.0/24 --json`)
