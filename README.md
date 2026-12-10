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

```bash
omalanscan subnets --json
omalanscan scan 192.168.1.0/24 --json
omalanscan scan --profile Homelab --json
omalanscan scan 192.168.1.0/24 --ports "22, 80, Proxmox:8006"
omalanscan wol AA:BB:CC:DD:EE:FF --json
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

## Build & Test

```bash
bin/build
bin/test
```

Install locally so it appears in the Omarchy app launcher (`Super + Space`):

```bash
cmake --install build --prefix ~/.local
```

## License

MIT — see [LICENSE](LICENSE).
