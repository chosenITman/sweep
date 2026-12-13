# Omalanscan

**A fast, 100% native Linux LAN scanner, network diagnostics suite, and headless CLI audit tool for [Omarchy](https://omarchy.org).**

Inspired by Famatech's **Advanced IP Scanner** and built in C++17 + Qt 6 Quick into a single standalone binary — **not** a wrapper around `nmap`, `arp-scan`, `fping`, or external CLI scanners. Omalanscan follows your Omarchy theme, Hyprland rounding, and language live while delivering deep Layer 2/3 diagnostics, SNMPv2c/v3 hardware & LLDP topology inventory, SIP ALG testing, and progressive 4-level CSV/JSON reporting.

![Omalanscan scanning a synthetic RFC 5737 subnet with expanded hardware, loopback, and LLDP drawer alongside Duplicate IP, Loopback, Favorite, Offline, and NEW host indicators](docs/screenshot.png)

---

## Highlights at a Glance

| Area | Capabilities |
| --- | --- |
| **Core LAN Discovery** | Multi-threaded native ICMP + non-blocking TCP reachability, `/proc/net/arp` MAC resolution, IEEE OUI vendor lookup, Reverse DNS, NetBIOS (`NBSTAT` UDP 137), and RFC 6762 mDNS / Bonjour (`UDP 5353`) |
| **Service & Port Probing** | Concurrent TCP probes (`HTTP`, `HTTPS`, `SSH`, `RDP`, `SMB`, `VNC`, `FTP`, plus mDNS `IPP`), HTTP `<title>` / `Server` banner grab, custom port lists & saved scan profiles |
| **Duplicate IP Detection** | Passive ARP table inspection, cross-phase MAC flapping detection, native Linux `AF_PACKET` active ARP `who-has` probes, optional subnet ICMP broadcast ping, and optional SNMP switch/router ARP table walks |
| **Loopback Discovery** | Native SNMPv2c/v3 `IF-MIB` (`ifType == 24`) & `IP-ADDR-MIB` walker, local `QNetworkInterface` inspection, optional key-based SSH fallback (`ip addr` / `ifconfig`), and WMI output parsing |
| **LAN & Hardware Inventory** | Native SNMPv2-MIB `system` (OS/firmware, uptime, location, contact), `ENTITY-MIB` model & serial number, `IF-MIB` port speeds (10M to 10G+ `ifHighSpeed`), IEEE 802.1AB LLDP neighbor topology, plus scanner-side LAN context |
| **SIP ALG Detector** | Built-in UDP 5060 SIP `OPTIONS` + SDP probe with an included zero-dependency reflector daemon (`server/sip-reflector/`) to verify whether NAT routers rewrite SIP headers |
| **4-Level Export Engine** | Progressive `Export ▾` menu & CLI `--level` flag: `1. Quick Summary (.csv)`, `2. Standard Scan (.csv)`, `3. Network Diagnostics (.csv)`, and `4. Full LAN Audit (.json)` (Schema v2) |
| **Desktop & Headless CLI** | Keyboard-driven Omarchy Material UI + full zero-display `QCoreApplication` CLI (`scan`, `subnets`, `wol`) for SSH sessions, cron jobs, scripts, and AI agents |

---

## Full Feature Breakdown

### 1. Fast Native LAN Discovery
- **Automatic subnet detection & flexible targeting:** Auto-detects active non-loopback IPv4 subnets and accepts CIDR notation (`192.168.1.0/24`), full or short dash ranges (`192.168.1.1-254`), comma-separated lists, and single IPv4 hosts (safety cap: 4,096 targets per scan).
- **Unprivileged reachability sweep:** Up to 64 worker threads combine Linux unprivileged `SOCK_DGRAM` ICMP echo sockets with concurrent non-blocking TCP probes (`80`, `443`, `22`, `445`, `3389`, `139`). Even firewalled hosts that drop ICMP are detected via TCP replies/RSTs and kernel ARP resolution.
- **MAC & IEEE OUI vendor resolution:** Reads `/proc/net/arp` natively and resolves manufacturers against the system IEEE OUI database (`/usr/share/hwdata/oui.txt` or `/usr/share/ieee-data/oui.txt`) with an embedded fallback table.
- **Multi-protocol name resolution:** Resolves hostnames via Reverse DNS (`getnameinfo`), native RFC 1002 UDP 137 NetBIOS `NBSTAT` (hostname + workgroup), and native RFC 6762 mDNS / DNS-SD (`.local` hostnames and advertised services over UDP 5353 without requiring root).
- **Service probing & banner summary:** Probes default or custom TCP ports concurrently and grabs short HTTP `<title>` or `Server` headers with strict size and timeout bounds.

### 2. Duplicate IP Detection
Flags multiple MAC addresses claiming the same IPv4 address with colliding MACs, resolved OUI vendors, detection method, and UTC timestamp (`DUP IP` pill + clickable status-bar alert):
- **Passive ARP & live MAC flapping:** Snapshots `/proc/net/arp` across scan phases to catch multi-row duplicates and live IP-to-MAC flips.
- **Active ARP `who-has` probes:** Sends raw 42-byte Ethernet II + ARP requests over `AF_PACKET` to solicit multiple `is-at` replies (uses `CAP_NET_RAW` if granted; degrades cleanly to passive/SNMP detection without root).
- **Optional ICMP subnet broadcast ping:** Sends a directed subnet broadcast echo (`SO_BROADCAST`) to stimulate responses from silent hosts.
- **Optional switch/router SNMP ARP walk:** Walks `ipNetToMediaPhysAddress` (`1.3.6.1.2.1.4.22.1.2`) and `ipNetToPhysicalPhysAddress` (`1.3.6.1.2.1.4.35.1.4`) on managed switches and routers when SNMP credentials are configured.

### 3. Loopback Interface Discovery
Standard LAN sweeps cannot see internal host loopbacks (`127.0.0.0/8`, `lo`, `lo0`, `Loopback0`, router `/32` management loopbacks). Omalanscan queries hosts directly (`LO` badge + full breakdown in the expanded drawer):
- **Native SNMPv2c & SNMPv3 client:** Walks `IF-MIB` (`1.3.6.1.2.1.2.2`, filtering `ifType == 24` `softwareLoopback`) and `IP-ADDR-MIB` (`1.3.6.1.2.1.4.20`) to extract interface name (`ifDescr`), operational status (`ifOperStatus`), and bound IPs/netmasks. Supports SNMPv2c communities and SNMPv3 USM discovery + `noAuthNoPriv` / `authNoPriv` (`MD5`, `SHA`, `SHA256`).
- **Local host inspection:** Automatically inspects the scanning machine's own loopback interfaces via `QNetworkInterface`.
- **Optional non-interactive SSH fallback:** Queries remote Linux/BSD/network hosts via key-based SSH (`BatchMode=yes`, `ip addr show` / `ifconfig`) when SNMP is unavailable.

### 4. Hardware, Interface & LLDP Topology Inventory
When SNMP credentials are configured and Inventory is enabled, Omalanscan enriches every SNMP-capable switch, router, NAS, hypervisor, or server:
- **System & chassis identity:** `SNMPv2-MIB::system` (`sysDescr`, `sysObjectID`, `sysUpTime`, `sysContact`, `sysName`, `sysLocation`) plus `ENTITY-MIB` (`entPhysicalModelName`, `entPhysicalSerialNum`).
- **Interface inventory:** `IF-MIB` interface counts, operational up/down status, MACs, and link speeds (supporting both `ifSpeed` and 10G+ `ifHighSpeed`).
- **LLDP neighbor topology:** IEEE 802.1AB `LLDP-MIB` (`1.0.8802.1.1.2`) local-to-remote switch port links, neighbor system names, port descriptions, and chassis IDs.
- **Scanner-side LAN context:** Captures the scanning workstation's hostname, OS, default gateway (`/proc/net/route`), DNS servers (`/etc/resolv.conf`), local NICs (IPv4/IPv6/MAC/MTU), and ARP cache count for full audit reports.

### 5. SIP ALG Detector & Reflector Daemon
Test whether your gateway/router has a broken **SIP ALG** rewriting VoIP packets:
- Enter a reflector IP or hostname in the SIP ALG bar and click **Check SIP ALG**.
- Sends a synthetic UDP 5060 SIP `OPTIONS` + SDP payload and compares the echoed bytes to report **`SIP ALG: OFF`** (clean passthrough), **`SIP ALG: ON`** (payload rewritten), or **`SIP ALG: TIMEOUT`**.
- Includes a ready-to-deploy zero-dependency Python 3 reflector + systemd unit in [server/sip-reflector/](server/sip-reflector/README.md).

### 6. Desktop Workflow, Favorites, Profiles & Live Filtering
- **Persistent Favorites (`S` / `F`):** Pin important devices (`~/.local/share/omalanscan/favorites.json`, IPv4-keyed for multi-IP/VIP hosts). Favorites remain visible as `Offline` when powered down so **Wake-on-LAN** (`W`) works anytime.
- **New Device History (`NEW` badge):** Tracks known hosts (`~/.local/share/omalanscan/known-hosts.json`) and badges newly joined devices automatically.
- **Custom Ports & Scan Profiles (`P`):** Save named target ranges and custom TCP port lists (e.g., `80, 443, 22, Proxmox:8006, Forgejo:3000`) to `~/.local/share/omalanscan/profiles.json`.
- **Scan Modules & SNMP Dialog (`M`):** Configure Duplicate IP, Loopback, Inventory, SSH fallback, and SNMPv2c/v3 settings with inline contextual help captions under every option.
- **One-click host actions:** Open HTTP/HTTPS/IPP (including custom web ports) in your browser, launch SSH in your terminal, open RDP in Remmina, mount SMB shares in your file manager, copy IP/MAC, or send a 102-byte Wake-on-LAN magic packet.
- **Rich live filter (`/`):** Filter instantaneously by IP, hostname, MAC, vendor, workgroup, service, hardware/OS, model/serial, location, LLDP neighbor, or special keywords: `new`, `duplicate` / `dup` / `conflict`, and `loopback` / `lo`.

---

## 4-Level Progressive Export Engine

Both the desktop **`Export ▾`** dropdown menu and the headless CLI (`--level`) share the same 4-level report serializer (`src/report.{h,cpp}`):

| Level | GUI Menu Item | CLI `--level` | Format | What's Included |
| --- | --- | --- | --- | --- |
| **1** | `1. Quick Summary (.csv)` | `summary` / `1` | 6-col CSV (or minimal JSON) | `IP`, `Status`, `Hostname`, `MAC`, `Vendor`, `LatencyMs` |
| **2** | `2. Standard Scan (.csv)` | `standard` / `2` | 11-col CSV (or standard JSON) | Level 1 + `Workgroup`, `New`, `Favorite`, `Services`, `ServiceDetails` (HTTP titles/banners) |
| **3** | `3. Network Diagnostics (.csv)` | `diagnostics` / `3` | 15-col CSV (or diagnostics JSON) | Level 2 + `DuplicateIP`, `DuplicateMethod`, `DuplicateTimestamp`, `Loopbacks` (+ top-level `duplicateIps[]` & `loopbacks[]` in JSON) |
| **4** | `4. Full LAN Audit (.json)` | `full` / `audit` / `4` | Schema v2 JSON (or 21-col CSV) | Level 3 + `HardwareOS`, `ModelSerial`, `Uptime`, `Interfaces`, `LldpNeighbors`, `Location`, plus scanner `lanContext`, `sipAlg`, and `lldpTopology[]` in JSON |

Keyboard shortcuts `Ctrl+E` (21-column full CSV) and `Ctrl+J` (Level 4 full JSON) open the native `xdg-desktop-portal` Save dialog and write files atomically via `QSaveFile`.

For full column definitions, JSON Schema v2 structure, and SNMP OID tables, see [docs/modules-and-exports.md](docs/modules-and-exports.md).

---

## Headless CLI (No Display Required)

Every CLI subcommand runs purely on `QCoreApplication` with zero X11/Wayland requirement — ideal for SSH sessions, cron jobs, pipelines, and AI agents. Commands exit `0` on success or `1` with diagnostics on `stderr`.

### Commands

| Command | Description |
| --- | --- |
| `omalanscan` | Launch the desktop UI |
| `omalanscan open` | Launch the desktop UI explicitly |
| `omalanscan --demo` | Launch the desktop UI with synthetic RFC 5737 hosts |
| `omalanscan scan [range] [options]` | Scan a subnet or IP range headlessly (defaults to active local subnet) |
| `omalanscan subnets [--json]` | List active non-loopback IPv4 subnets |
| `omalanscan wol <mac> [options]` | Send a 102-byte Wake-on-LAN magic packet |
| `omalanscan --help` / `-h` / `help` | Show CLI usage and options |
| `omalanscan --version` / `-v` | Print version (`omalanscan 0.2.0`) |

### `scan` Options

| Option | Default | Description |
| --- | --- | --- |
| `--json` | off | Output unified Schema v2 JSON report |
| `--csv` | off | Output RFC 4180 CSV report |
| `--level <lvl>` | `full` | Detail level: `summary` (`1`), `standard` (`2`), `diagnostics` (`3`), or `full` (`4`) |
| `--ports <spec>` | default 7 ports | Custom TCP ports (e.g., `"22, 80, Proxmox:8006, Forgejo:3000"`) |
| `--profile <name>` | none | Load range and custom ports from `~/.local/share/omalanscan/profiles.json` |
| `--no-mdns` | mDNS on | Skip RFC 6762 mDNS / Bonjour discovery |
| `--no-services` | services on | Skip TCP service port probing |
| `--no-names` | names on | Skip reverse DNS and NetBIOS hostname resolution |
| `--duplicate-ip` / `--no-duplicate-ip` | on | Enable or disable Duplicate IP detection |
| `--active-arp` / `--no-active-arp` | on | Enable or disable `AF_PACKET` active ARP probes (degrades gracefully without `CAP_NET_RAW`) |
| `--icmp-broadcast` | off | Send optional subnet broadcast ICMP echo probe |
| `--loopback` / `--no-loopback` | off | Enable or disable Loopback interface detection |
| `--loopback-ssh` | off | Enable Loopback detection with key-based SSH fallback (`BatchMode=yes`) |
| `--ssh-user <user>` | current user | SSH username for optional Loopback SSH fallback |
| `--inventory` / `--no-inventory` | on (when SNMP set) | Enable or disable SNMP hardware, OS, interface & LLDP inventory |
| `--snmp-community <str>` | none | SNMPv2c community string (automatically selects SNMPv2c) |
| `--snmp-version <2c\|3>` | none | SNMP protocol version (`2c` or `3`) |
| `--snmp-user <user>` | none | SNMPv3 USM username (automatically selects SNMPv3) |
| `--snmp-auth-proto <alg>` | none | SNMPv3 auth algorithm: `SHA`, `SHA256`, or `MD5` |
| `--snmp-auth-pass <pw>` | none | SNMPv3 auth passphrase (omit for `noAuthNoPriv`) |
| `--snmp-port <port>` | `161` | SNMP UDP port |
| `--arp-table <path>` | `/proc/net/arp` | Override ARP table path (useful for offline testing/fixtures) |

### `wol` Options

| Option | Default | Description |
| --- | --- | --- |
| `--broadcast <ip>` | `255.255.255.255` | Destination IPv4 broadcast address |
| `--port <port>` | `9` | Destination UDP port |
| `--json` | off | Output machine-readable JSON (`ok`, `mac`, `broadcast`, `port`) |

### CLI Examples

```bash
# List active local subnets
omalanscan subnets --json

# Quick formatted table scan of your active subnet
omalanscan scan

# Level 1 lightweight CSV inventory
omalanscan scan 192.168.1.0/24 --csv --level summary > inventory.csv

# Level 3 network diagnostics (Duplicate IPs + Loopbacks via SNMPv2c)
omalanscan scan 192.168.1.0/24 --loopback --snmp-community public --csv --level diagnostics > diag.csv

# Level 4 full LAN audit with SNMPv3 (hardware, interfaces, LLDP, LAN context)
omalanscan scan 192.168.1.0/24 \
  --loopback --inventory \
  --snmp-version 3 --snmp-user netaudit --snmp-auth-proto SHA256 --snmp-auth-pass 'readonly-pass' \
  --json --level full > lan-audit.json

# Loopback discovery via key-based SSH fallback on a homelab subnet
omalanscan scan --profile Homelab --loopback-ssh --ssh-user admin --json

# Custom TCP port scan
omalanscan scan 192.168.1.0/24 --ports "22, 80, 443, Proxmox:8006, Forgejo:3000"

# Wake a sleeping host over UDP
omalanscan wol AA:BB:CC:DD:EE:FF --broadcast 192.168.1.255 --port 9 --json
```

---

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Space` | Start / stop scan |
| `/` | Focus live filter bar |
| `Up` / `Down` | Move host selection |
| `Enter` | Expand / collapse selected host drawer |
| `S` | Pin / unpin selected host in Favorites |
| `F` | Toggle Favorites-only view |
| `P` | Open Scan Profiles & Custom Ports dialog |
| `M` | Open Scan Modules & SNMP dialog |
| `W` | Send Wake-on-LAN to selected host |
| `C` | Copy selected IP address |
| `Ctrl+E` | Export full 21-column CSV report |
| `Ctrl+J` | Export full Schema v2 JSON LAN audit report |
| `Escape` | Unfocus input / collapse drawer / clear filter |
| `?` | Show or hide keyboard shortcuts overlay |
| `Q` | Quit |

*(Single-key shortcuts automatically pause while typing in any input field or modal dialog.)*

---

## Demo Mode (Synthetic Data)

Preview the desktop UI or capture screenshots using synthetic RFC 5737 hosts (`192.0.2.0/24`) without touching your real LAN or user data:

```bash
./build/omalanscan --demo
```

---

## Build, Test & Installation

### 1. Build & Install from Source (Omarchy / Arch)

Omarchy ships all required build and runtime dependencies (`base-devel`, `cmake`, `qt6-base`, `qt6-declarative`, `qt6-svg`, `qt6-wayland`):

```bash
bin/build
bin/test
cmake --install build --prefix ~/.local
```

This installs the single standalone binary (`~/.local/bin/omalanscan`), desktop entry (`~/.local/share/applications/omalanscan.desktop`), radar icon (`~/.local/share/icons/hicolor/scalable/apps/omalanscan.svg`), and license so **Omalanscan** appears in the Omarchy app launcher (`Super + Space`) and on your `PATH`.

Optional capability for raw `AF_PACKET` active ARP probing (passive ARP, MAC flapping, SNMP ARP walks, and all other features work unprivileged without this):

```bash
sudo setcap cap_net_raw+ep ~/.local/bin/omalanscan
```

To uninstall a local source install later:

```bash
xargs rm -f < build/install_manifest.txt
```

### 2. Offline USB Transfer (Other Omarchy Machines)

To install on another Omarchy PC without Git or network access, use an offline USB bundle (`omalanscan-0.2.0-omarchy-usb.tar.gz`):

```bash
tar -xzf omalanscan-0.2.0-omarchy-usb.tar.gz
./omalanscan-0.2.0-omarchy-usb/install-on-omarchy.sh
```

- **Fast path (~1s):** Installs the prebuilt Release binary directly into `~/.local`.
- **Automatic offline fallback (~15s):** If the target machine runs a different Qt 6 ABI, `install-on-omarchy.sh` automatically compiles from the bundled source tarball and installs into `~/.local`.
- **Uninstall:** Run `./omalanscan-0.2.0-omarchy-usb/uninstall-on-omarchy.sh` (preserves saved user data).

### 3. System Package (Future)

When packaged upstream for Omarchy, the `PKGBUILD` lives in `omacom/omarchy-pkgs` rather than inside this repository. Remove any `~/.local` install first (`xargs rm -f < build/install_manifest.txt`) so the local `.desktop` entry does not shadow `/usr/share/applications/omalanscan.desktop`.

---

## Local User Data

All user state is written atomically via `QSaveFile` under `~/.local/share/omalanscan/`:

| File | Purpose |
| --- | --- |
| `favorites.json` | Pinned LAN devices (keyed by IPv4 for multi-IP / VIP host support) |
| `known-hosts.json` | Previously observed online hosts used for the `NEW` device badge |
| `profiles.json` | Saved scan profiles and custom TCP port lists |

---

## Documentation

- **[docs/modules-and-exports.md](docs/modules-and-exports.md)** — Detailed user & technical guide to Duplicate IP Detection, Loopback Detection, SNMPv2c/v3 configuration & OID reference, Hardware/LLDP Inventory, SIP ALG testing, and the 4-level CSV / Schema v2 JSON export formats.
- **[docs/architecture.md](docs/architecture.md)** — Complete C++17 / Qt 6 architecture, multi-phase native discovery pipeline, module inventory, invariants, testing strategy, and roadmap.
- **[server/sip-reflector/README.md](server/sip-reflector/README.md)** — Setup guide for the zero-dependency UDP 5060 SIP ALG echo reflector daemon.
- **[AGENTS.md](AGENTS.md)** — Contributor and AI-agent coding conventions and offscreen verification loop.

## License

MIT — see [LICENSE](LICENSE).
