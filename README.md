# Omalanscan

![Omalanscan scanning a synthetic RFC 5737 subnet with an expanded host action drawer](docs/screenshot.png)

A fast, 100% native Linux LAN scanner for [Omarchy](https://omarchy.org), inspired by Famatech's **Advanced IP Scanner**.

Built with C++ and Qt Quick into a single standalone binary — **not** a wrapper around `nmap` or external scanning tools. It follows your Omarchy theme, rounding, and language live.

> **Status:** **v1 & v2 complete (`0.2.0`)** — built, tested offscreen, visually verified, and ready for daily desktop & headless CLI use. See [docs/architecture.md](docs/architecture.md) for the complete module reference and invariants.

## Features

- **Native interface & subnet auto-detection** plus custom CIDR or IP range input (`192.168.1.0/24`, `192.168.1.1-254`)
- **Fast multi-threaded C++ discovery** using unprivileged Linux ICMP sockets and non-blocking TCP probes (detects hosts even when ICMP ping is blocked)
- **MAC address & manufacturer lookup** read natively from Linux's ARP cache (`/proc/net/arp`) with OUI vendor resolution
- **Hostname resolution** via reverse DNS (`getnameinfo`), native UDP NetBIOS (`NBSTAT`, port 137), and native RFC 6762 **mDNS / Bonjour** (UDP 5353 `.local` & DNS-SD)
- **Service detection** (`HTTP`, `HTTPS`, `SSH`, `RDP`, `SMB`, `VNC`, `FTP`, `IPP`) displayed per host
- **Persistent Favorites / saved devices** (`~/.local/share/omalanscan/favorites.json`) with Online/Offline status across scans and Wake-on-LAN even when powered off
- **Scan history & newly joined device badge** (`~/.local/share/omalanscan/known-hosts.json`) — highlights devices not seen in previous scans with a `NEW` pill (also filterable by typing `new`)
- **Custom TCP port lists & saved scan profiles** (`~/.local/share/omalanscan/profiles.json`) — save named target ranges and custom ports (e.g., `80, 443, 22, Proxmox:8006, Forgejo:3000`) via `P` / **Profiles**
- **Headless CLI mode** — run `omalanscan scan <range> --json`, `omalanscan subnets --json`, or `omalanscan wol <mac>` with no display server for scripts and AI agents
- **One-click & keyboard actions:**
  - Open HTTP/HTTPS/IPP in default browser
  - Open SSH in terminal
  - Open RDP in Remmina (or configured RDP client)
  - Open SMB share in file manager
  - Pin/unpin Favorites (`S`) and filter to Favorites (`F`)
  - Copy IP or MAC address
  - Send **Wake-on-LAN** magic packets natively over UDP
- **Live search/filter** and **CSV export**

## Headless CLI (No Display Required)

All CLI commands run on `QCoreApplication` with no display server needed (safe over SSH, cron, scripts, and AI agents). Commands exit `0` on success or `1` with errors on `stderr`.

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

| Option | Description |
| --- | --- |
| `--json` | Output machine-readable JSON (`range`, `totalTargets`, `aliveCount`, `hosts[]`) |
| `--ports <spec>` | Custom TCP port list (e.g. `"22, 80, Proxmox:8006, Forgejo:3000"`) |
| `--profile <name>` | Load target range and TCP ports from a saved profile in `profiles.json` |
| `--no-mdns` | Skip RFC 6762 mDNS / Bonjour discovery |
| `--no-services` | Skip TCP service port probing |
| `--no-names` | Skip reverse DNS and NetBIOS hostname resolution |

### `wol` Options

| Option | Description |
| --- | --- |
| `--broadcast <ip>` | Destination IPv4 broadcast address (default `255.255.255.255`) |
| `--port <port>` | Destination UDP port (default `9`) |
| `--json` | Output machine-readable JSON (`ok`, `mac`, `broadcast`, `port`) |

### Examples

```bash
omalanscan subnets --json
omalanscan scan                                  # formatted table to stdout
omalanscan scan > lan-scan.txt                   # save table to text file
omalanscan scan --json > lan-scan.json           # save JSON to file
omalanscan scan | tee lan-scan.log               # view and save log simultaneously
omalanscan scan >> lan-scan.log                  # append to existing log
omalanscan scan --profile Homelab --json
omalanscan scan 192.168.1.0/24 --ports "22, 80, Proxmox:8006"
omalanscan scan 192.168.1.0/24 --no-mdns --no-services --json
omalanscan wol AA:BB:CC:DD:EE:FF --broadcast 192.168.1.255 --port 9 --json
```

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Space` | Start / stop scan |
| `/` | Focus filter bar |
| `Up` / `Down` | Move selection |
| `Enter` | Expand / collapse selected host drawer |
| `S` | Save / remove selected host in Favorites |
| `F` | Toggle Favorites-only view |
| `P` | Open Scan Profiles & Custom Ports dialog |
| `W` | Send Wake-on-LAN to selected host |
| `C` | Copy selected IP address |
| `Ctrl+E` | Export scan results to CSV |
| `Escape` | Unfocus input / collapse drawer / clear filter |
| `?` | Show or hide shortcuts overlay |
| `Q` | Quit |

*(Single-key shortcuts are disabled while typing in an input field.)*

## Demo Mode (Synthetic Data)

Preview or capture screenshots using RFC 5737 test hosts without touching your LAN:

```bash
./build/omalanscan --demo
```

## Build, Test & Installation Options

### 1. Build & Install from Source (Omarchy / Arch)

Omarchy already ships all required build and runtime dependencies (`base-devel`, `cmake`, `qt6-base`, `qt6-declarative`, `qt6-svg`, `qt6-wayland`).

```bash
bin/build
bin/test
cmake --install build --prefix ~/.local
```

This installs the standalone binary (`~/.local/bin/omalanscan`), desktop entry (`~/.local/share/applications/omalanscan.desktop`), icon (`~/.local/share/icons/hicolor/scalable/apps/omalanscan.svg`), and license so **Omalanscan** appears in the Omarchy app launcher (`Super + Space`) and on your `PATH`.

To uninstall a local build later:

```bash
xargs rm -f < build/install_manifest.txt
```

### 2. Offline USB Transfer (Other Omarchy Machines)

To install on another Omarchy PC without Git/network access, use the generated USB bundle (`omalanscan-0.2.0-omarchy-usb/` or `omalanscan-0.2.0-omarchy-usb.tar.gz`):

```bash
tar -xzf omalanscan-0.2.0-omarchy-usb.tar.gz
./omalanscan-0.2.0-omarchy-usb/install-on-omarchy.sh
```

- **Fast path (~1s):** Verifies and installs the prebuilt Release binary directly into `~/.local`.
- **Automatic offline fallback (~15s):** If the target machine runs a different Qt 6 ABI, `install-on-omarchy.sh` automatically extracts the bundled `source/omalanscan-0.2.0.tar.gz`, compiles locally, and installs into `~/.local`.
- **Uninstall:** Run `./omalanscan-0.2.0-omarchy-usb/uninstall-on-omarchy.sh` (preserves saved user data).

### 3. System Package (Future)

When packaged upstream for Omarchy, the `PKGBUILD` lives in `omacom/omarchy-pkgs` rather than inside this repository. Remove any `~/.local` install first (`xargs rm -f < build/install_manifest.txt`) so the local `.desktop` file does not shadow `/usr/share/applications/omalanscan.desktop`.

## Local User Data

User state is stored atomically via `QSaveFile` under `~/.local/share/omalanscan/`:

- `favorites.json` — Pinned LAN devices (keyed by IPv4 for multi-IP/shared-MAC support)
- `known-hosts.json` — Previously seen online hosts used for the `NEW` device badge
- `profiles.json` — Saved scan profiles and custom TCP port lists

## License

MIT — see [LICENSE](LICENSE).
