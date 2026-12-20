# Changelog

All notable changes to **Sweep** are documented in this file.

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
