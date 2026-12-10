# Omalanscan

A fast, 100% native Linux LAN scanner for [Omarchy](https://omarchy.org), inspired by Famatech's **Advanced IP Scanner**.

Built with C++ and Qt Quick into a single standalone binary — **not** a wrapper around `nmap` or external scanning tools. It follows your Omarchy theme, rounding, and language live.

> **Status:** v1 in progress — Steps 1–3 complete (native C++ scanner engine, `HostModel`, `Backend`, portal CSV picker, and Omarchy Qt Quick UI + `en`/`da` i18n + offscreen tests). Next up: Step 4 (local launcher install & real-LAN smoke test). See [docs/architecture.md](docs/architecture.md) for module reference and milestone plan.

## Planned Features (v1)

- **Native interface & subnet auto-detection** plus custom CIDR or IP range input (`192.168.1.0/24`, `192.168.1.1-254`)
- **Fast multi-threaded C++ discovery** using unprivileged Linux ICMP sockets and non-blocking TCP probes (detects hosts even when ICMP ping is blocked)
- **MAC address & manufacturer lookup** read natively from Linux's ARP cache (`/proc/net/arp`) with OUI vendor resolution
- **Hostname resolution** via reverse DNS (`getnameinfo`) and native UDP NetBIOS Name Service queries (port 137)
- **Service detection** (`HTTP`, `HTTPS`, `SSH`, `RDP`, `SMB`, `VNC`, `FTP`) displayed per host
- **One-click & keyboard actions:**
  - Open HTTP/HTTPS in default browser
  - Open SSH in terminal
  - Open RDP in Remmina (or configured RDP client)
  - Open SMB share in file manager
  - Copy IP or MAC address
  - Send **Wake-on-LAN** magic packets natively over UDP
- **Live search/filter** and **CSV export**

## Planned Features (v2)

- Favorites / saved devices (persistent list with offline status & Wake-on-LAN)
- Custom port lists and scan profiles
- Scan history and newly discovered host highlighting
- mDNS / Bonjour service discovery
- Headless CLI mode (`omalanscan scan --json`)

## Planned Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Space` | Start / stop scan |
| `/` | Focus filter bar |
| `Enter` | Expand selected host / open primary action |
| `W` | Send Wake-on-LAN to selected host |
| `C` | Copy selected IP address |
| `Ctrl+E` | Export scan results to CSV |
| `?` | Show shortcuts overlay |
| `Q` | Quit |

*(Single-key shortcuts are disabled while typing in an input field.)*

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
