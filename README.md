# Sweep `v1.2.0`

**A fast, 100% native Linux LAN scanner, full network audit suite, and headless CLI tool — built for [Omarchy](https://omarchy.org) and cross-distro Linux desktops (Ubuntu, Debian, Fedora, Linux Mint, Arch).**

**Website & Downloads:** [syslinktx.com/sweep](https://syslinktx.com/sweep/)

Inspired by Famatech's **Advanced IP Scanner** and built in C++17 + Qt 6 Quick into a single standalone binary — **not** a wrapper around `nmap`, `arp-scan`, `fping`, or external CLI scanners. On Omarchy/Hyprland, Sweep follows your theme, window rounding, and language live; on GNOME, KDE, XFCE, Cinnamon, or headless systems, it automatically falls back to clean Material dark/light styling with zero runtime errors.

> **Version 1.2.0** — Cross-distro Linux distribution release (standalone portable `Sweep-x86_64.AppImage`, one-liner POSIX installer with automatic FUSE-less headless extraction, AUR `PKGBUILD`, automated GitHub Actions release pipeline, Material Dark/Light desktop fallbacks, and Release LTO size optimizations) while keeping full live Omarchy/Hyprland integration intact. See [CHANGELOG.md](CHANGELOG.md) for full release notes.

![Sweep scanning a synthetic RFC 5737 subnet with expanded hardware, loopback, and LLDP drawer alongside Duplicate IP, Loopback, Favorite, Offline, and NEW host indicators](docs/screenshot.png)

---

## Highlights at a Glance

| Area | Capabilities |
| --- | --- |
| **Core LAN Discovery** | Multi-threaded native ICMP + non-blocking TCP reachability, `/proc/net/arp` MAC resolution, IEEE OUI vendor lookup, Reverse DNS, NetBIOS (`NBSTAT` UDP 137), and RFC 6762 mDNS / Bonjour (`UDP 5353`) |
| **Service & Port Probing** | Concurrent TCP probes (`HTTP`, `HTTPS`, `SSH`, `RDP`, `SMB`, `VNC`, `FTP`, plus mDNS `IPP`), HTTP `<title>` / `Server` banner grab, custom port lists & saved scan profiles |
| **Duplicate IP Detection** | Passive ARP table inspection, cross-phase MAC flapping detection, native Linux `AF_PACKET` active ARP `who-has` probes, optional subnet ICMP broadcast ping, and optional SNMP switch/router ARP table walks |
| **Loopback Discovery** | Native SNMPv2c/v3 `IF-MIB` (`ifType == 24`) & `IP-ADDR-MIB` walker, local `QNetworkInterface` inspection, and optional key-based SSH fallback (`ip addr` / `ifconfig`) |
| **LAN & Hardware Inventory** | Native SNMPv2-MIB `system` (OS/firmware, uptime, location, contact), `ENTITY-MIB` model & serial number, `IF-MIB` port speeds (10M to 10G+ `ifHighSpeed`), IEEE 802.1AB LLDP neighbor topology, plus scanner-side LAN context |
| **SIP ALG Detector** | Built-in UDP 5060 SIP `OPTIONS` + SDP probe with an included zero-dependency reflector daemon (`server/sip-reflector/`) to verify whether NAT routers rewrite SIP headers |
| **Wave 1 Audit (Security & Drift)** | Native TLS certificate audit (CN/SANs, expiry, self-signed, legacy TLS), SSH/FTP/SMTP banners, SMB2 dialect & signing check, UDP DNS/NTP discovery, Netlink IPv6 neighbors, baseline drift, and prioritized risk `findings[]` |
| **Wave 2 Audit (Infrastructure)** | Gateway & DNS resolver health/latency, RFC 2131 Rogue DHCP server probe, plus SNMP switch CAM port-to-MAC mapping (`BRIDGE-MIB`/`Q-BRIDGE-MIB`), VLAN tables, IPv4 routing tables, and Cisco CDP neighbors |
| **Export, PDF & Direct Print** | Progressive `Export ▾` menu & CLI: Levels 1–4 (`.csv` / Schema v2 `.json` with SHA-256 provenance), **`5. Audit Report (.pdf)`**, and **`Print Audit Report…`** to any CUPS printer with executive document styling and optional local report branding |
| **Desktop & Headless CLI** | Keyboard-driven Omarchy Material UI + full zero-display `QCoreApplication` CLI (`scan`, `subnets`, `wol`) for SSH sessions, cron jobs, scripts, and AI agents |

---

## Full Feature Breakdown

### 1. Fast Native LAN Discovery
- **Automatic subnet detection & flexible targeting:** Auto-detects active physical LAN IPv4 subnets (excluding Tailscale tunnels by default so client scans stay clean) and accepts CIDR notation (`192.168.20.0/24`), wildcard `/24` shorthand (`192.168.20.*`), full or short dash ranges (`192.168.1.1-254`), comma/semicolon/newline-separated lists (`192.168.20.0/24, 10.10.0.10`), and single IPv4 hosts (safety cap: 4,096 targets per scan).
- **Opt-in Tailscale tailnet scanning:** Explicitly selecting **Tailscale** from the subnet picker (or entering `tailscale`, `100.*`, or `100.64.0.0/10`) queries `tailscaled`'s local Unix socket (`/run/tailscale/tailscaled.sock`) natively via `QLocalSocket` to scan your actual tailnet peers with a dedicated isolated baseline—never auto-included in client LAN scans or client audit reports.
- **Unprivileged reachability sweep:** Up to 64 worker threads combine Linux unprivileged `SOCK_DGRAM` ICMP echo sockets with concurrent non-blocking TCP probes (`80`, `443`, `22`, `445`, `3389`, `139`). Even firewalled hosts that drop ICMP are detected via TCP replies/RSTs and kernel ARP resolution.
- **MAC & IEEE OUI vendor resolution:** Reads `/proc/net/arp` natively and resolves manufacturers against standard Linux IEEE OUI paths (`/usr/share/hwdata/oui.txt`, `/usr/share/ieee-data/oui.txt`, `/var/lib/ieee-data/oui.txt`, `/usr/share/misc/oui.txt`) with an embedded fallback table.
- **Multi-protocol name resolution:** Resolves hostnames via Reverse DNS (`getnameinfo`), native RFC 1002 UDP 137 NetBIOS `NBSTAT` (hostname + workgroup), and native RFC 6762 mDNS / DNS-SD (`.local` hostnames and advertised services over UDP 5353 without requiring root).
- **Service probing & banner summary:** Probes default or custom TCP ports concurrently and grabs short HTTP `<title>` or `Server` headers with strict size and timeout bounds.

### 2. Duplicate IP Detection
Flags multiple MAC addresses claiming the same IPv4 address with colliding MACs, resolved OUI vendors, detection method, and UTC timestamp (`DUP IP` pill + clickable status-bar alert):
- **Passive ARP & live MAC flapping:** Snapshots `/proc/net/arp` across scan phases to catch multi-row duplicates and live IP-to-MAC flips.
- **Active ARP `who-has` probes:** Sends raw 42-byte Ethernet II + ARP requests over `AF_PACKET` to solicit multiple `is-at` replies (uses `CAP_NET_RAW` if granted; degrades cleanly to passive/SNMP detection without root).
- **Optional ICMP subnet broadcast ping:** Sends a directed subnet broadcast echo (`SO_BROADCAST`) to stimulate responses from silent hosts.
- **Optional switch/router SNMP ARP walk:** Walks `ipNetToMediaPhysAddress` (`1.3.6.1.2.1.4.22.1.2`) and `ipNetToPhysicalPhysAddress` (`1.3.6.1.2.1.4.35.1.4`) on managed switches and routers when SNMP credentials are configured.

### 3. Loopback Interface Discovery
Standard LAN sweeps cannot see internal host loopbacks (`127.0.0.0/8`, `lo`, `lo0`, `Loopback0`, router `/32` management loopbacks). Sweep queries hosts directly (`LO` badge + full breakdown in the expanded drawer):
- **Native SNMPv2c & SNMPv3 client:** Walks `IF-MIB` (`1.3.6.1.2.1.2.2`, filtering `ifType == 24` `softwareLoopback`) and `IP-ADDR-MIB` (`1.3.6.1.2.1.4.20`) to extract interface name (`ifDescr`), operational status (`ifOperStatus`), and bound IPs/netmasks. Supports SNMPv2c communities and SNMPv3 USM discovery + `noAuthNoPriv` / `authNoPriv` (`MD5`, `SHA`, `SHA256`).
- **Local host inspection:** Automatically inspects the scanning machine's own loopback interfaces via `QNetworkInterface`.
- **Optional non-interactive SSH fallback:** Queries remote Linux/BSD/network hosts via key-based SSH (`BatchMode=yes`, `ip addr show` / `ifconfig`) when SNMP is unavailable. *(Leave off on untrusted/client networks — enable only on hosts you manage where your SSH key is authorized.)*

### 4. Hardware, Interface & LLDP Topology Inventory
When SNMP credentials are configured and Inventory is enabled, Sweep enriches every SNMP-capable switch, router, NAS, hypervisor, or server:
- **System & chassis identity:** `SNMPv2-MIB::system` (`sysDescr`, `sysObjectID`, `sysUpTime`, `sysContact`, `sysName`, `sysLocation`) plus `ENTITY-MIB` (`entPhysicalModelName`, `entPhysicalSerialNum`).
- **Interface inventory:** `IF-MIB` interface counts, operational up/down status, MACs, and link speeds (supporting both `ifSpeed` and 10G+ `ifHighSpeed`).
- **LLDP neighbor topology:** IEEE 802.1AB `LLDP-MIB` (`1.0.8802.1.1.2`) local-to-remote switch port links, neighbor system names, port descriptions, and chassis IDs.
- **Scanner-side LAN context:** Captures the scanning workstation's hostname, OS, default gateway (`/proc/net/route`), DNS servers (`/etc/resolv.conf`), local NICs (IPv4/IPv6/MAC/MTU), and ARP cache count for full audit reports.

### 5. Wave 1 & Wave 2 Full Network Audit (`M` → Modules)
Enable deep security and infrastructure auditing per scan in the **Modules** dialog (`M`) or via CLI (`--audit`, `--audit-wave1`, `--audit-wave2`):
- **Wave 1 Audit — Security Posture & Baseline Drift:**
  - **TLS/SSL Certificate Audit:** Inspects HTTPS/TLS ports (`443`, `8443`, `8006`, `9443`, `636`) for subject CN, SANs, issuer, expiry countdown, expired/expiring-soon alerts, self-signed certs, and deprecated `TLSv1.0`/`TLSv1.1`.
  - **Service Banner & SMB2 Fingerprinting:** Captures SSH/FTP/SMTP banners and sends native SMB2 Negotiate probes (`445`) to inspect dialect (`SMB 2.0.2`–`3.1.1`) and whether SMB signing is required.
  - **UDP Services & IPv6 Neighbors:** Probes UDP DNS (`53`) and NTP (`123`, reporting stratum), and reads Linux IPv6 neighbors natively via Netlink `RTM_GETNEIGH`.
  - **Baseline Drift & Executive Findings:** Compares online hosts against per-network baselines in `known-hosts.json` (scoped automatically by gateway MAC + subnet, with partial-range safety so single-host/subset scans never flag out-of-range devices missing), reporting `addedHosts`, `missingHosts`, `changedHosts`, prioritized `critical`/`warning`/`info` risk `findings[]`, and a report SHA-256 digest. Toggle **Fresh scan** or click **Reset baseline** in Modules (`M`), or use `--fresh` / `--reset-baseline` on CLI.
- **Wave 2 Audit — Infrastructure & Switch Deep Dive:**
  - **Gateway & DNS Health:** Measures default gateway reachability/RTT and probes every resolver in `/etc/resolv.conf`.
  - **Rogue DHCP Server Detection:** Broadcasts an RFC 2131 `DHCPDISCOVER` and flags a `critical` finding if multiple DHCP servers reply.
  - **Switch CAM, VLAN, Routing & CDP Tables (SNMP):** Walks `BRIDGE-MIB` / `Q-BRIDGE-MIB` to correlate endpoint MACs to exact physical switch ports and VLANs, captures router IPv4 routing tables (`RFC1213-MIB`), and discovers Cisco CDP neighbors alongside LLDP.

### 6. SIP ALG Detector & Reflector Daemon
Test whether your gateway/router has a broken **SIP ALG** rewriting VoIP packets:
- Enter your reflector IP or hostname in the **SIP reflector host/IP (UDP 5060)** bar (blank by default out of the box; remembered locally in `~/.local/share/sweep/settings.json` once entered) and click **Check SIP ALG**.
- Sends a synthetic UDP 5060 SIP `OPTIONS` + SDP payload and compares the echoed bytes to report **`SIP ALG: OFF`** (clean passthrough), **`SIP ALG: ON`** (payload rewritten), or **`SIP ALG: TIMEOUT`**.
- Includes a ready-to-deploy zero-dependency Python 3 reflector, systemd unit, and `install.sh` helper in [server/sip-reflector/](server/sip-reflector/README.md).

### 7. Desktop Workflow, Favorites, Profiles & Live Filtering
- **Readable alternating device rows:** Subtle theme-aware alternating row tint adapts automatically to both dark and light Omarchy themes.
- **Interactive Audit Findings dialog:** Clicking **`N audit findings`** in the bottom status bar opens the prioritized **Audit Findings** popup with `CRITICAL` / `WARNING` / `INFO` badges, click-to-jump-to-host expansion, and a direct **Save as PDF…** button.
- **Persistent Favorites (`S` / `F`):** Pin important devices (`~/.local/share/sweep/favorites.json`, IPv4-keyed for multi-IP/VIP hosts). Favorites remain visible as `Offline` when powered down so **Wake-on-LAN** (`W`) works anytime.
- **Per-Network Baseline History (`NEW` badge):** Tracks known hosts (`~/.local/share/sweep/known-hosts.json`) scoped per network (gateway MAC + subnet) so moving between client sites never triggers false drift alerts, while badging newly joined devices automatically.
- **Custom Ports & Scan Profiles (`P`):** Save named target ranges and custom TCP port lists (e.g., `80, 443, 22, Proxmox:8006, Forgejo:3000`) to `~/.local/share/sweep/profiles.json`.
- **Scan Modules & SNMP Dialog (`M`):** Configure Duplicate IP, Loopback, Inventory, SSH fallback, Wave 1/2 Audits, Fresh scan / Reset baseline, and SNMPv2c/v3 settings with inline contextual help captions under every option.
- **One-click host actions:** Open HTTP/HTTPS/IPP (including custom web ports) in your browser, launch SSH in your terminal, open RDP in Remmina, mount SMB shares in your file manager, copy IP/MAC, or send a 102-byte Wake-on-LAN magic packet.
- **Rich live filter (`/`):** Filter instantaneously by IP, hostname, MAC, vendor, workgroup, service, hardware/OS, model/serial, location, LLDP neighbor, TLS/SMB/IPv6/switch port, or special keywords: `new`, `duplicate` / `dup` / `conflict`, `loopback` / `lo`, and `audit` / `risk` / `warning`.

---

## Export, PDF & Direct Printing

Both the desktop **`Export ▾`** dropdown menu and the headless CLI (`--level`, `--pdf`, `--print`) share the same report engine (`src/report.{h,cpp}` + `src/printer.{h,cpp}`):

| Option | GUI Menu Item | CLI Flag | Format | What's Included |
| --- | --- | --- | --- | --- |
| **1** | `1. Quick Summary (.csv)` | `--csv --level summary` | 6-col CSV | `IP`, `Status`, `Hostname`, `MAC`, `Vendor`, `LatencyMs` |
| **2** | `2. Standard Scan (.csv)` | `--csv --level standard` | 11-col CSV | Level 1 + `Workgroup`, `New`, `Favorite`, `Services`, `ServiceDetails` |
| **3** | `3. Network Diagnostics (.csv)` | `--csv --level diagnostics` | 15-col CSV | Level 2 + `DuplicateIP`, `DuplicateMethod`, `DuplicateTimestamp`, `Loopbacks` |
| **4** | `4. Full LAN Audit (.json)` | `--json --level full` | Schema v2 JSON (or 25-col CSV) | Level 3 + Hardware/OS, Interfaces, LLDP, Wave 1/2 Audit (`findings[]`, `drift`, `provenance`, `tlsCertificates`, `smb`, `ipv6Neighbors`, `infrastructureHealth`, `switchCam`, `vlans`, `routes`, `cdpNeighbors`, `reportSha256`), LAN context & SIP ALG |
| **5** | `5. Audit Report (.pdf)` | `--pdf <file.pdf>` | Landscape PDF | Executive document-standard audit report (masthead, metadata bar, Executive Summary callout, KPI strip, LAN health, prioritized findings, zebra-striped host security table, Wave 2 switch/router appendix, SHA-256 footer) |
| **Print** | `Print Audit Report…` | `--print` / `--printer <name>` | Direct CUPS Print | Opens the **Print & Brand Audit Report** dialog to configure optional local Report Branding + per-report Client/Site name and print to any CUPS printer or save as PDF |

**Optional Local Report Branding:** Open **Export ▾ → Print Audit Report…** (`Ctrl+P`) to optionally enter `Company / Organization`, `Prepared by`, `Contact / Website`, and `Footer / Confidentiality note`. These persist locally in `~/.local/share/sweep/settings.json` and are automatically applied to all future GUI and CLI PDF/Print reports (unless overridden or skipped via `--no-branding`). `Client / Site` is intentionally kept session-only so one client's name never leaks onto another client's audit. Leave branding blank for neutral Sweep headers.

Keyboard shortcuts `Ctrl+E` (25-column full CSV), `Ctrl+J` (Level 4 full JSON), `Ctrl+Shift+P` (Audit PDF), and `Ctrl+P` (Print & Brand Audit dialog) write files atomically via `QSaveFile`.

For full column definitions, JSON Schema v2 structure, and SNMP OID tables, see [docs/modules-and-exports.md](docs/modules-and-exports.md).

---

## Headless CLI (No Display Required)

Every CLI subcommand runs with zero X11/Wayland display-server requirement — standard commands run on `QCoreApplication`, while `--pdf` / `--print` / `--printer` automatically use an offscreen `QGuiApplication` (`QT_QPA_PLATFORM=offscreen`) — ideal for SSH sessions, cron jobs, pipelines, and AI agents. Commands exit `0` on success or `1` with diagnostics on `stderr`.

### Commands

| Command | Description |
| --- | --- |
| `sweep` | Launch the desktop UI |
| `sweep open` | Launch the desktop UI explicitly |
| `sweep --demo` | Launch the desktop UI with synthetic RFC 5737 hosts |
| `sweep scan [range] [options]` | Scan a subnet or IP range headlessly (defaults to active local subnet) |
| `sweep subnets [--json]` | List active non-loopback IPv4 subnets |
| `sweep wol <mac> [options]` | Send a 102-byte Wake-on-LAN magic packet |
| `sweep --help` / `-h` / `help` | Show CLI usage and options |
| `sweep --version` / `-v` | Print version (`sweep 1.2.0`) |

### `scan` Options

| Option | Default | Description |
| --- | --- | --- |
| `--json` | off | Output unified Schema v2 JSON report |
| `--csv` | off | Output RFC 4180 CSV report |
| `--pdf <file>` | none | Render executive network audit report directly to PDF (runs offscreen with no display needed) |
| `--print` / `--printer <name>` | off | Print executive network audit report directly to the default or named CUPS printer |
| `--brand-company <name>` | local setting | Override company/organization name in PDF/Print report header |
| `--brand-client <name>` | none | Set client/site name in PDF/Print report header (per report) |
| `--brand-prepared-by <n>` | local setting | Override preparer name in PDF/Print report header |
| `--brand-contact <text>` | local setting | Override contact/website info in PDF/Print report header |
| `--brand-footer <text>` | local setting | Override confidentiality/footer note in PDF/Print report |
| `--no-branding` | off | Omit locally saved branding from PDF/Print report |
| `--level <lvl>` | `full` | Detail level: `summary` (`1`), `standard` (`2`), `diagnostics` (`3`), or `full` (`4`) |
| `--audit` | off | Enable both Wave 1 & Wave 2 full network audit modules |
| `--audit-wave1` / `--no-audit-wave1` | off | Enable/disable Wave 1 Audit (TLS certs, SSH/FTP/SMB2 banners, UDP DNS/NTP, IPv6, drift, findings) |
| `--audit-wave2` / `--no-audit-wave2` | off | Enable/disable Wave 2 Audit (gateway/DNS health, rogue DHCP probe, SNMP CAM/VLAN/routes/CDP) |
| `--fresh` | off | Ignore saved per-network baseline (no drift alerts; does not update `known-hosts.json`) |
| `--reset-baseline` | off | Clear the saved baseline for the current network before scanning |
| `--ports <spec>` | default 7 ports | Custom TCP ports (e.g., `"22, 80, Proxmox:8006, Forgejo:3000"`) |
| `--profile <name>` | none | Load range and custom ports from `~/.local/share/sweep/profiles.json` |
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
sweep subnets --json

# Quick formatted table scan of your active subnet
sweep scan

# Level 1 lightweight CSV inventory
sweep scan 192.168.1.0/24 --csv --level summary > inventory.csv

# Level 3 network diagnostics (Duplicate IPs + Loopbacks via SNMPv2c)
sweep scan 192.168.1.0/24 --loopback --snmp-community public --csv --level diagnostics > diag.csv

# Level 4 full network audit (Wave 1 + Wave 2) exported to both JSON and printable PDF
sweep scan 192.168.1.0/24 \
  --audit --loopback --inventory \
  --snmp-version 3 --snmp-user netaudit --snmp-auth-proto SHA256 --snmp-auth-pass 'readonly-pass' \
  --pdf lan-audit.pdf --json --level full > lan-audit.json

# Print a Wave 1 + Wave 2 audit directly to your default CUPS printer
sweep scan 192.168.1.0/24 --audit --print

# Export an executive PDF tagged for a specific client (uses saved local company branding)
sweep scan 192.168.1.0/24 --audit --brand-client "Acme Corp — HQ" --pdf acme-audit.pdf

# Export a neutral unbranded PDF (ignores local saved branding)
sweep scan 192.168.1.0/24 --audit --no-branding --pdf neutral-audit.pdf

# Loopback discovery via key-based SSH fallback on a homelab subnet
sweep scan --profile Homelab --loopback-ssh --ssh-user admin --json

# Multi-range & wildcard scan with fresh baseline (no drift alerts)
sweep scan "192.168.20.0/24, 10.10.0.10" --fresh

# Opt-in Tailscale tailnet scan (queries local tailscaled.sock natively)
sweep scan tailscale --json

# Custom TCP port scan
sweep scan 192.168.1.0/24 --ports "22, 80, 443, Proxmox:8006, Forgejo:3000"

# Wake a sleeping host over UDP
sweep wol AA:BB:CC:DD:EE:FF --broadcast 192.168.1.255 --port 9 --json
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
| `Ctrl+E` | Export full 25-column CSV report |
| `Ctrl+J` | Export full Schema v2 JSON LAN audit report |
| `Ctrl+Shift+P` | Export formatted executive Network Audit to PDF |
| `Ctrl+P` | Open Print Network Audit Report dialog (CUPS printer or PDF) |
| `Escape` | Unfocus input / collapse drawer / clear filter |
| `?` | Show or hide keyboard shortcuts overlay |
| `Q` | Quit |

*(Single-key shortcuts automatically pause while typing in any input field or modal dialog.)*

---

## Demo Mode (Synthetic Data)

Preview the desktop UI or capture screenshots using synthetic RFC 5737 hosts (`192.0.2.0/24`) without touching your real LAN or user data:

```bash
./build/sweep --demo
```

---

## Build, Test & Installation

### 1. Universal Linux Installer (Ubuntu, Debian, Fedora, Linux Mint, Arch — Desktop & Headless Server)

Install the latest standalone `Sweep-x86_64.AppImage`, desktop launcher entry (`sweep.desktop`), and SVG icon (`sweep.svg`) in one command (installs to `~/.local/bin/sweep` as a normal user, or `/usr/local/bin/sweep` as root, verifies `SHA256SUMS.txt`, and automatically falls back to an extracted runtime in `lib/sweep` on headless servers/containers without unprivileged FUSE):

```bash
curl -fsSL https://github.com/chosenITman/sweep/releases/latest/download/install.sh | sh
```

Useful installer flags:
- `--version v1.2.0` — pin a specific release tag
- `--yes` / `--no-setcap` — non-interactive / quiet capability notice flags
- `--uninstall` — remove the installed binary, extracted runtime (if any), desktop entry, and icon

*(Standard LAN discovery works completely unprivileged. For optional raw `AF_PACKET` active duplicate-IP ARP probing, run `sudo sweep ...` with the standalone bundle, or apply `sudo setcap cap_net_raw+ep /usr/bin/sweep` on a native AUR / CMake build — file capabilities are not applied to bundled AppImages because Linux `AT_SECURE` blocks `$ORIGIN`/`LD_LIBRARY_PATH`.)*

Each tagged GitHub Release (`v*`) is built automatically via [`.github/workflows/release.yml`](.github/workflows/release.yml) on Ubuntu 22.04 + Qt 6.8 LTS and attaches `Sweep-x86_64.AppImage`, `SHA256SUMS.txt`, and `install.sh`.

### 2. Standalone AppImage (Build Locally)

To build a compact, self-contained `dist/Sweep-x86_64.AppImage` locally (bundling Qt 6 Core, Gui, Qml, Quick, Svg, Network, PrintSupport, and DBus via `linuxdeploy` + `linuxdeploy-plugin-qt`):

```bash
./packaging/build-appimage.sh
```

### 3. Arch Linux / Omarchy (AUR `PKGBUILD`)

An Arch User Repository recipe is included in [packaging/PKGBUILD](packaging/PKGBUILD). To build and install an Arch package locally:

```bash
cd packaging
makepkg -si
```

### 4. Build & Install from Source

Omarchy and Arch ship all required build and runtime dependencies (`base-devel`, `cmake`, `qt6-base`, `qt6-declarative`, `qt6-svg`, `qt6-wayland`). On Debian/Ubuntu/Linux Mint install `build-essential cmake qt6-base-dev qt6-declarative-dev libqt6svg6 qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-layouts`; on Fedora install `gcc-c++ cmake qt6-qtbase-devel qt6-qtdeclarative-devel qt6-qtsvg`.

```bash
bin/build
bin/test
cmake --install build --prefix ~/.local
```

This installs the single standalone binary (`~/.local/bin/sweep`), desktop entry (`~/.local/share/applications/sweep.desktop`), radar icon (`~/.local/share/icons/hicolor/scalable/apps/sweep.svg`), and license so **Sweep** appears in your application launcher and on your `PATH`.

Optional capability for raw `AF_PACKET` active ARP probing (passive ARP, MAC flapping, SNMP ARP walks, and all other features work unprivileged without this):

```bash
sudo setcap cap_net_raw+ep ~/.local/bin/sweep
```

To uninstall a local source install later:

```bash
xargs rm -f < build/install_manifest.txt
```

---

## Local User Data

All user state is written atomically via `QSaveFile` under `~/.local/share/sweep/`:

| File | Purpose |
| --- | --- |
| `favorites.json` | Pinned LAN devices (keyed by IPv4 for multi-IP / VIP host support) |
| `known-hosts.json` | Per-network host baselines (keyed by gateway MAC + subnet) for `NEW` badges and drift auditing |
| `profiles.json` | Saved scan profiles and custom TCP port lists |
| `settings.json` | Local preferences (SIP ALG reflector host and optional PDF/Print report branding) |

*(Upgrading from **Omalanscan**? On first run, Sweep automatically copies any existing `favorites.json`, `known-hosts.json`, and `profiles.json` from `~/.local/share/omalanscan/` into `~/.local/share/sweep/` without overwriting existing files.)*

---

## Documentation

- **[CHANGELOG.md](CHANGELOG.md)** — Release history and full v1.1.0 summary.
- **[docs/modules-and-exports.md](docs/modules-and-exports.md)** — Detailed user & technical guide to Duplicate IP Detection, Loopback Detection, Wave 1 & Wave 2 Audit modules, SNMPv2c/v3 configuration & OID reference, Hardware/LLDP Inventory, SIP ALG testing, 4-level CSV / Schema v2 JSON export formats, and PDF/CUPS printing.
- **[docs/architecture.md](docs/architecture.md)** — Complete C++17 / Qt 6 architecture, multi-phase native discovery pipeline, module inventory, invariants, testing strategy, and roadmap.
- **[server/sip-reflector/README.md](server/sip-reflector/README.md)** — Setup guide for the zero-dependency UDP 5060 SIP ALG echo reflector daemon.
- **[AGENTS.md](AGENTS.md)** — Contributor and AI-agent coding conventions and offscreen verification loop.

## License

MIT — see [LICENSE](LICENSE).
