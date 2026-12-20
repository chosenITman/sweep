# Scan Modules, Network Audit, SNMP Inventory & Export Reference

This guide documents Sweep's diagnostic modules, native SNMPv2c/v3 engine, Wave 1 & Wave 2 network audit modules, SIP ALG detector, 4-level CSV/JSON export formats, and printable PDF/CUPS output in detail.

---

## 1. Duplicate IP Detection (`src/dupdetect.{h,cpp}`)

Duplicate IPv4 addresses cause intermittent packet drops, flaky routing, and subtle ARP cache poisoning. Sweep combines up to four complementary detection sources in `DuplicateIpDetector`:

| Method | Source Tag | Privileges Required | How It Works |
| --- | --- | --- | --- |
| **Passive ARP inspection** | `passive-arp` | None | Parses every completed (`ATF_COM`, `0x2`) row in `/proc/net/arp` without deduplicating IPs, preserving multi-row entries claiming the same IPv4. |
| **Live MAC flapping** | `mac-flap` | None | Snapshots `/proc/net/arp` at multiple scan stages (pre-sweep, post-reachability, post-enrichment). Any IPv4 whose observed MAC changes mid-scan is flagged automatically. |
| **Active ARP `who-has` probes** | `active-arp` | `CAP_NET_RAW` (optional) | Builds raw 42-byte Ethernet II + ARP `who-has` (opcode `1`) frames on `AF_PACKET` sockets for targets on local subnets and collects all `is-at` (opcode `2`) replies. If `CAP_NET_RAW` is unavailable, degrades cleanly with no error. |
| **Subnet ICMP broadcast ping** | `icmp-broadcast` | Optional (`--icmp-broadcast` / UI toggle) | Sends a directed subnet broadcast ICMP echo (`SO_BROADCAST`) to stimulate responses and refresh ARP entries before the final passive check. |
| **Switch / router SNMP ARP walk** | `snmp-arp` | Read-only SNMP credentials | Walks `ipNetToMediaPhysAddress` (`1.3.6.1.2.1.4.22.1.2`) and falls back to `ipNetToPhysicalPhysAddress` (`1.3.6.1.2.1.4.35.1.4`) on SNMP-responsive gateways/switches to surface conflicts across remote VLANs or switch ports. |

### Enabling Raw Active ARP Without Running as Root

Passive ARP, MAC flapping, and SNMP ARP walks work completely unprivileged. To also enable raw `AF_PACKET` active ARP probing on an installed binary:

```bash
sudo setcap cap_net_raw+ep ~/.local/bin/sweep
```

### How Conflicts Appear
- **Desktop UI:** Affected host rows display a highlighted **`DUP IP`** badge; the bottom status bar displays a clickable **`N duplicate IP(s)`** counter (clicking filters directly to conflicting hosts); expanding the row displays the detection method, UTC ISO-8601 timestamp, and every colliding MAC address with its resolved IEEE OUI vendor.
- **Live Filter:** Type `duplicate`, `dup`, or `conflict` in the filter bar (`/`).
- **Exports:** Included in **Level 3 (Network Diagnostics)** and **Level 4 (Full LAN Audit)** CSV/JSON exports.

---

## 2. Loopback Interface Discovery (`src/loopback.{h,cpp}`)

Standard subnet sweeps only see routed LAN addresses and miss internal loopbacks (`127.0.0.0/8`, `lo`, `lo0`, `Loopback0`, BGP/OSPF `/32` management loopbacks). Sweep queries hosts directly using a priority chain:

1. **Native SNMP (`source: "snmp"`):** When SNMP credentials are configured, walks `IF-MIB` and `IP-ADDR-MIB`, filtering interfaces where `ifType == 24` (`softwareLoopback`), and joins bound IPv4 addresses and netmasks by `ifIndex`.
2. **Local host inspection (`source: "local"`):** When a scanned target IP matches one of the scanning workstation's own addresses, inspects local loopback interfaces natively via `QNetworkInterface` (capturing both IPv4 and IPv6 addresses).
3. **Optional non-interactive SSH fallback (`source: "ssh"`):** When enabled (`--loopback-ssh` or the **SSH fallback** toggle in **Modules**), runs key-based non-interactive SSH (`ssh -o BatchMode=yes`, 2.5 s timeout) to query `ip addr show` / `ifconfig` on hosts with TCP port 22 open. Supports Linux `lo`, BSD/macOS `lo0`, and router `Loopback0` output formats. *(Recommended only on networks you own/manage where your SSH key is authorized; leave off on client LANs to avoid failed SSH login log noise.)*
4. **WMI parser helper (`source: "wmi"`):** Pure parser (`parseWmiLoopbackOutput`) for Windows `Win32_NetworkAdapterConfiguration` output.

### SNMP OIDs Used for Loopback Detection

| MIB / Object | OID | Purpose |
| --- | --- | --- |
| `IF-MIB::ifDescr` | `1.3.6.1.2.1.2.2.1.2` | Interface name (`lo`, `lo0`, `Loopback0`) |
| `IF-MIB::ifType` | `1.3.6.1.2.1.2.2.1.3` | Filter for `24` (`softwareLoopback`) |
| `IF-MIB::ifOperStatus` | `1.3.6.1.2.1.2.2.1.8` | Operational state (`1=up`, `2=down`, `3=testing`, `4=unknown`, `5=dormant`, `6=notPresent`, `7=lowerLayerDown`) |
| `IP-ADDR-MIB::ipAdEntAddr` | `1.3.6.1.2.1.4.20.1.1` | Bound IPv4 address |
| `IP-ADDR-MIB::ipAdEntIfIndex` | `1.3.6.1.2.1.4.20.1.2` | Maps IPv4 address to `ifIndex` |
| `IP-ADDR-MIB::ipAdEntNetMask` | `1.3.6.1.2.1.4.20.1.3` | Subnet mask (e.g. `255.0.0.0`, `255.255.255.255`) |

### How Loopbacks Appear
- **Desktop UI:** Hosts with discovered loopbacks display an **`LO`** badge; expanding the row lists every loopback interface, operational state, bound IP/mask list, and discovery source (`[snmp]`, `[local]`, `[ssh]`).
- **Live Filter:** Type `loopback` or `lo` in the filter bar (`/`).

---

## 3. Native SNMPv2c / SNMPv3 Client (`src/snmp.{h,cpp}`)

Sweep implements ASN.1 BER encoding/decoding, `GetRequest` (`0xA0`), `GetNextRequest` (`0xA1`), and bounded table walks natively in C++17 over UDP with zero external SNMP libraries (`libsnmp` / `snmpwalk` are not needed).

### Supported Modes
- **SNMPv2c:** Community string authentication (default UDP port `161`, 800 ms socket timeout, 512-row walk guard, monotonic OID loop guard).
- **SNMPv3 (USM — RFC 3414):**
  - Automatic authoritative `msgAuthoritativeEngineID`, `engineBoots`, and `engineTime` discovery via empty USM discovery probe.
  - **`noAuthNoPriv`:** Username set, auth protocol/passphrase left blank.
  - **`authNoPriv`:** Username + RFC 3414 §2.6 password-to-key localization and HMAC authentication supporting **`MD5`**, **`SHA`**, and **`SHA256`**.

> **Security tip:** Always use a **read-only** SNMP community or read-only USM user. SNMP credentials in the desktop **Modules** dialog are kept in memory for the session and are not written to disk.

---

## 4. Hardware, Interface & LLDP Inventory (`src/inventory.{h,cpp}`)

When SNMP credentials are configured and **Inventory** is enabled (default: on), Sweep collects comprehensive device and topology metadata:

### Remote Host SNMP OIDs

| Category | MIB / Object | OID |
| --- | --- | --- |
| **System / OS** | `SNMPv2-MIB::sysDescr.0` | `1.3.6.1.2.1.1.1.0` |
| **System OID** | `SNMPv2-MIB::sysObjectID.0` | `1.3.6.1.2.1.1.2.0` |
| **Uptime** | `SNMPv2-MIB::sysUpTime.0` | `1.3.6.1.2.1.1.3.0` |
| **Admin Contact** | `SNMPv2-MIB::sysContact.0` | `1.3.6.1.2.1.1.4.0` |
| **System Name** | `SNMPv2-MIB::sysName.0` | `1.3.6.1.2.1.1.5.0` |
| **Physical Location** | `SNMPv2-MIB::sysLocation.0` | `1.3.6.1.2.1.1.6.0` |
| **Chassis Model** | `ENTITY-MIB::entPhysicalModelName` | `1.3.6.1.2.1.47.1.1.1.1.13` |
| **Chassis Serial** | `ENTITY-MIB::entPhysicalSerialNum` | `1.3.6.1.2.1.47.1.1.1.1.11` |
| **Interfaces** | `IF-MIB::ifDescr` / `ifType` / `ifSpeed` / `ifPhysAddress` / `ifOperStatus` | `1.3.6.1.2.1.2.2.1.{2,3,5,6,8}` |
| **High-Speed Links** | `IF-MIB::ifHighSpeed` (Mbps, for 10G/25G/40G/100G ports) | `1.3.6.1.2.1.31.1.1.1.15` |
| **LLDP Local Port** | `LLDP-MIB::lldpLocPortDesc` | `1.0.8802.1.1.2.1.3.7.1.4` |
| **LLDP Remote Chassis** | `LLDP-MIB::lldpRemChassisId` | `1.0.8802.1.1.2.1.4.1.1.5` |
| **LLDP Remote Port** | `LLDP-MIB::lldpRemPortId` / `lldpRemPortDesc` | `1.0.8802.1.1.2.1.4.1.1.{7,8}` |
| **LLDP Remote System** | `LLDP-MIB::lldpRemSysName` / `lldpRemSysDesc` | `1.0.8802.1.1.2.1.4.1.1.{9,10}` |

### Scanner-Side LAN Context (`collectLanContext`)

Included automatically in Level 4 Full LAN Audit JSON reports:
- Scanner hostname and OS version
- Default IPv4 gateway and egress interface (parsed from `/proc/net/route`)
- Configured DNS nameservers (parsed from `/etc/resolv.conf`)
- All local network interfaces (`name`, `mac`, `ipv4`, `netmask`, `cidr`, `ipv6Addresses[]`, `mtu`, `isUp`, `isLoopback`) — Tailscale tunnel interfaces (`tailscale*`) are automatically excluded unless explicitly scanning Tailscale, keeping client LAN audit reports clean
- Local kernel ARP cache entry count

---

## 5. SIP ALG Detector (`src/sipalg.{h,cpp}`)

Router **SIP Application Layer Gateways (SIP ALG)** frequently break VoIP registration and cause one-way audio by silently rewriting SIP signaling headers in transit.

1. Enter your reflector IP or hostname in the **SIP reflector host/IP (UDP 5060)** field (blank by default; saved automatically to local `~/.local/share/sweep/settings.json` once set).
2. Sweep crafts a synthetic UDP 5060 SIP `OPTIONS` request containing a private RFC 1918 IP inside the `Via`, `Contact`, and SDP `c=IN IP4` lines.
3. It sends the packet to the remote UDP echo reflector (see [server/sip-reflector/README.md](../server/sip-reflector/README.md)).
4. The reflector immediately bounces the exact raw UDP datagram back unchanged.
5. Sweep compares the returned payload byte-for-byte against the sent payload:
   - **`SIP ALG: OFF`** — Returned payload matches verbatim (clean UDP 5060 passthrough).
   - **`SIP ALG: ON`** — An inline NAT/firewall modified SIP/SDP headers in transit.
   - **`SIP ALG: TIMEOUT`** — No reply received within the timeout window (UDP 5060 blocked or reflector unreachable).

---

## 6. 4-Level Export Reference (`src/report.{h,cpp}`)

Both the desktop **`Export ▾`** menu and CLI (`--csv` / `--json` + `--level <lvl>`) share one report engine.

### CSV Column Matrix

| Level | CLI `--level` | Cols | Exact Header Columns |
| --- | --- | --- | --- |
| **1. Quick Summary** | `summary` / `1` | 6 | `IP,Status,Hostname,MAC,Vendor,LatencyMs` |
| **2. Standard Scan** | `standard` / `2` | 11 | `IP,Status,Hostname,MAC,Vendor,Workgroup,LatencyMs,New,Favorite,Services,ServiceDetails` |
| **3. Network Diagnostics** | `diagnostics` / `3` | 15 | Level 2 + `DuplicateIP,DuplicateMethod,DuplicateTimestamp,Loopbacks` |
| **4. Full LAN Audit** | `full` / `audit` / `4` | 25 | Level 3 + `HardwareOS,ModelSerial,Uptime,Interfaces,LldpNeighbors,Location,TlsCertificates,SmbAudit,Ipv6Addresses,SwitchPort` |

All CSV fields follow RFC 4180 quoting/escaping and are written atomically via `QSaveFile`.

### Unified JSON Report (Schema Version 2)

At `--level full` (or desktop **`4. Full LAN Audit (.json)`** / `Ctrl+J`), Sweep writes a complete Schema v2 JSON document:

```json
{
  "schemaVersion": 2,
  "exportLevel": "full",
  "appVersion": "1.0.0",
  "generatedAt": "2026-01-15T12:00:00Z",
  "range": "192.0.2.0/24",
  "totalTargets": 254,
  "aliveCount": 5,
  "offlineCount": 1,
  "newCount": 1,
  "favoriteCount": 2,
  "duplicateIpCount": 1,
  "loopbackHostCount": 2,
  "activeArpAvailable": true,
  "snmpInventoryHostCount": 2,
  "findingCount": 1,
  "provenance": {
    "scanStartedAt": "2026-01-15T11:59:55Z",
    "scanCompletedAt": "2026-01-15T12:00:00Z",
    "scanDurationMs": 4820,
    "wave1Audit": true,
    "wave2Audit": true,
    "duplicateIpEnabled": true,
    "loopbackEnabled": true,
    "snmpEnabled": true,
    "snmpVersion": "v2c",
    "portsSpec": "80, 443, 22, 3389, 445, 5900, 21"
  },
  "sipAlg": {
    "reflectorHost": "203.0.113.10",
    "status": "off"
  },
  "lanContext": {
    "scannerHostname": "workstation",
    "scannerOs": "Arch Linux",
    "defaultGateway": "192.0.2.1",
    "defaultInterface": "eth0",
    "arpCacheCount": 14,
    "dnsServers": ["192.0.2.88"],
    "localInterfaces": [
      {
        "name": "eth0",
        "mac": "00:1B:21:00:11:22",
        "ipv4": "192.0.2.100",
        "netmask": "255.255.255.0",
        "cidr": "192.0.2.0/24",
        "mtu": 1500,
        "isUp": true,
        "isLoopback": false,
        "ipv6Addresses": ["fe80::21b:21ff:fe00:1122"]
      }
    ]
  },
  "hosts": [
    {
      "ip": "192.0.2.1",
      "status": "online",
      "online": true,
      "hostname": "gateway.lan",
      "mac": "74:83:C2:01:02:03",
      "vendor": "Ubiquiti Inc",
      "latencyMs": 1,
      "workgroup": "",
      "favorite": false,
      "newlyDiscovered": false,
      "services": [
        { "name": "HTTPS", "port": 443, "detail": "" },
        { "name": "SSH", "port": 22, "detail": "" }
      ],
      "duplicateIp": false,
      "duplicateMacs": [],
      "loopbacks": [
        {
          "ifIndex": 24,
          "name": "Loopback0",
          "status": "up",
          "source": "snmp",
          "addresses": [
            { "address": "10.255.0.1", "netmask": "255.255.255.255" }
          ]
        }
      ],
      "hardware": {
        "sysDescr": "UniFi Dream Machine Pro 4.1.13",
        "sysObjectId": "",
        "sysName": "gateway.lan",
        "sysLocation": "Main Rack U1",
        "sysContact": "",
        "uptimeTicks": 123456700,
        "uptimeFormatted": "14d 6h 56m",
        "model": "UDM-Pro",
        "serialNumber": "DEMO-0001"
      },
      "interfaces": [
        { "ifIndex": 1, "name": "eth0", "ifType": 6, "status": "up", "speedMbps": 1000, "mac": "74:83:C2:01:02:03" },
        { "ifIndex": 2, "name": "sfp+1", "ifType": 6, "status": "up", "speedMbps": 10000, "mac": "74:83:C2:01:02:04" }
      ],
      "lldpNeighbors": [
        {
          "localPort": "sfp+1",
          "remoteSysName": "core-sw01.lan",
          "remotePortId": "Gi0/24",
          "remotePortDesc": "Uplink to Core",
          "remoteChassisId": "74:83:C2:AA:BB:01",
          "remoteSysDesc": "USW-Pro-24"
        }
      ],
      "tlsCertificates": [],
      "smb": { "dialect": "SMB 3.1.1", "signingEnabled": true, "signingRequired": true },
      "ipv6Addresses": ["fe80::7683:c2ff:fe01:203"],
      "switchPort": "core-sw01.lan:Gi0/24 (VLAN 1)"
    }
  ],
  "findings": [
    {
      "severity": "critical",
      "category": "duplicate-ip",
      "hostIp": "192.0.2.42",
      "title": "Duplicate IP conflict on 192.0.2.42",
      "detail": "Multiple MAC addresses claimed 192.0.2.42 (active-arp)"
    }
  ],
  "drift": { "addedHosts": [], "missingHosts": [], "changedHosts": [] },
  "ipv6Neighbors": [
    { "ipv6": "fe80::7683:c2ff:fe01:203", "mac": "74:83:C2:01:02:03", "interface": "eth0" }
  ],
  "infrastructureHealth": {
    "gatewayIp": "192.0.2.1",
    "gatewayReachable": true,
    "gatewayLatencyMs": 1,
    "dhcpProbeAvailable": true,
    "dnsResolvers": [{ "serverIp": "192.0.2.88", "reachable": true, "latencyMs": 2 }],
    "dhcpServers": []
  },
  "switchCam": [],
  "vlans": [],
  "routes": [],
  "cdpNeighbors": [],
  "duplicateIps": [
    {
      "ip": "192.0.2.42",
      "timestamp": "2026-01-15T12:00:00Z",
      "detectionMethod": "active-arp",
      "macs": [
        { "mac": "00:1B:21:44:55:66", "vendor": "Intel Corporate", "source": "active-arp" },
        { "mac": "B8:27:EB:99:AA:BB", "vendor": "Raspberry Pi Foundation", "source": "active-arp" }
      ]
    }
  ],
  "loopbacks": [
    {
      "hostIp": "192.0.2.1",
      "hostname": "gateway.lan",
      "interfaces": [
        {
          "ifIndex": 24,
          "name": "Loopback0",
          "status": "up",
          "source": "snmp",
          "addresses": [{ "address": "10.255.0.1", "netmask": "255.255.255.255" }]
        }
      ]
    }
  ],
  "lldpTopology": [
    {
      "hostIp": "192.0.2.1",
      "hostname": "gateway.lan",
      "localPort": "sfp+1",
      "remoteSysName": "core-sw01.lan",
      "remotePortId": "Gi0/24",
      "remotePortDesc": "Uplink to Core",
      "remoteChassisId": "74:83:C2:AA:BB:01",
      "remoteSysDesc": "USW-Pro-24"
    }
  ],
  "reportSha256": "<64-hex-char SHA-256 over canonical compact JSON>"
}
```

When `--json` is combined with lower `--level` values (`summary`, `standard`, `diagnostics`), each host object and top-level summary section is trimmed proportionally to match the requested level.

---

## 7. Wave 1 & Wave 2 Audit Modules (`src/audit.{h,cpp}`) & PDF/Print (`src/printer.{h,cpp}`)

### Wave 1 — Security Posture, Service Fingerprinting, IPv6, Drift & Findings
- **TLS/SSL Certificate Audit:** Connects via `QSslSocket` (`VerifyNone`) to inspect CN, SANs, issuer, `notBefore`/`notAfter`, `daysUntilExpiry`, `expired`, `expiringSoon` (`<= 30d`), `selfSigned`, and `legacyTls` (`TLSv1.0`/`TLSv1.1`).
- **Banner & SMB2 Probing:** Grabs SSH (`22`), FTP (`21`), SMTP (`25`/`587`) banners; transmits native SMB2 Negotiate requests (`445`) to parse dialect (`2.0.2`–`3.1.1`) and `signingEnabled`/`signingRequired`; probes UDP DNS (`53`) and SNTP/NTP (`123`).
- **IPv6 Neighbor Discovery:** Queries the Linux kernel directly via Netlink `RTM_GETNEIGH` (`AF_INET6`) and attaches IPv6 addresses to discovered hosts by MAC.
- **Baseline Drift & Executive Findings:** Compares current scan results against per-network baselines in `known-hosts.json` (scoped automatically by gateway MAC + subnet, with partial-range safety so subset scans never mark out-of-range hosts missing) and generates `addedHosts`, `missingHosts`, `changedHosts`, severity-sorted `findings[]` (`critical`, `warning`, `info`), and a 64-hex-char `reportSha256` digest over the canonical JSON payload. Use **Fresh scan** / **Reset baseline** in Modules (`M`) or `--fresh` / `--reset-baseline` on CLI to bypass or clear baselines on demand.

### Wave 2 — Layer 2/3 Infrastructure Deep Dive
- **Gateway & DNS Resolver Health:** Measures default gateway reachability/RTT and UDP/53 query latency to each nameserver in `/etc/resolv.conf`.
- **Rogue DHCP Detection:** Sends an RFC 2131 `DHCPDISCOVER` broadcast (`68 -> 67`; degrades gracefully if UDP/68 bind requires `CAP_NET_BIND_SERVICE`) and flags a `critical` finding when more than one DHCP server replies.
- **Switch/Router SNMP Tables (when SNMP is configured):**

| Category | MIB / Object | OID |
| --- | --- | --- |
| **Switch CAM (VLAN-aware)** | `Q-BRIDGE-MIB::dot1qTpFdbPort` | `1.3.6.1.2.1.17.7.1.2.2.1.2` |
| **Switch CAM (fallback)** | `BRIDGE-MIB::dot1dTpFdbAddress` / `dot1dTpFdbPort` | `1.3.6.1.2.1.17.4.3.1.{1,2}` |
| **Bridge Port to ifIndex** | `BRIDGE-MIB::dot1dBasePortIfIndex` | `1.3.6.1.2.1.17.1.4.1.2` |
| **VLAN Table** | `Q-BRIDGE-MIB::dot1qVlanStaticName` | `1.3.6.1.2.1.17.7.1.4.3.1.1` |
| **IPv4 Routing Table** | `RFC1213-MIB::ipRouteDest` / `Metric1` / `NextHop` / `Mask` | `1.3.6.1.2.1.4.21.1.{1,3,7,11}` |
| **Cisco CDP Neighbors** | `CISCO-CDP-MIB::cdpCacheDeviceId` / `DevicePort` / `Platform` | `1.3.6.1.4.1.9.9.23.1.2.1.1.{6,7,8}` |

### Interactive Audit Findings Dialog
- Whenever a scan produces one or more findings, the bottom status bar shows a clickable **`N audit findings`** indicator.
- Clicking it opens the **Audit Findings** popup listing every finding sorted by severity (`CRITICAL`, `WARNING`, `INFO`) with full details and host IP.
- Clicking any host finding closes the dialog, scrolls to that device in the main table, and expands its detail drawer. A **Save as PDF…** button is also available directly from the dialog.

### Printable PDF, Executive Document Styling, Optional Local Branding & CUPS Output
- **HTML Audit Renderer (`buildAuditReportHtml`):** Generates a light, high-contrast landscape executive document featuring a branded or neutral masthead, metadata bar, **1. Executive Summary** status callout and KPI strip, LAN Context & Infrastructure Health, prioritized Audit Findings, zebra-striped Host Inventory & Security Posture table, Wave 2 VLAN/Route/CDP appendix, and the report SHA-256 verification footer.
- **Optional Local Report Branding (`ReportBranding`):**
  - Open **Export ▾ → Print Audit Report…** (`Ctrl+P`) to fill in optional `Company / Organization`, `Prepared by`, `Contact / Website`, and `Footer / Confidentiality note`. These persist locally in `~/.local/share/sweep/settings.json` (never committed to Git) and are automatically applied to subsequent GUI and CLI PDF/Print reports.
  - `Client / Site` is intentionally session-only so one client's name never carries over to another client's audit report.
  - On the CLI, override any field with `--brand-company`, `--brand-client`, `--brand-prepared-by`, `--brand-contact`, `--brand-footer`, or omit saved local branding with `--no-branding`.
- **PDF Export (`exportAuditPdfToFile`):** Uses `QPdfWriter` + `QTextDocument::print()` into an in-memory buffer committed atomically via `QSaveFile`. Works both in the GUI (`Export ▾` → `5. Audit Report (.pdf)` / `Ctrl+Shift+P`, or from **Print & Brand Audit Report** / **Audit Findings**) and headlessly over SSH/cron (`sweep scan --audit --pdf audit.pdf`).
- **Direct Printing (`printAuditToPrinter`):** Discovers local CUPS printers via `QPrinterInfo::availablePrinterNames()` and prints via `QPrinter` (`HighResolution`) from the GUI **Print & Brand Audit Report** dialog (`Ctrl+P`) or CLI (`--print` / `--printer <name>`).

---

## 8. Opt-In Tailscale Tailnet Scanning (`src/tailscale.{h,cpp}`)

Tailscale runs on `100.64.0.0/10` (CGNAT) and is often active on an engineer's workstation even while auditing a client's physical LAN. Sweep enforces strict isolation by default:

- **Never auto-scanned:** `detectLocalSubnets()` excludes `tailscale*` interfaces from default LAN detection, and `collectLanContext()` omits Tailscale NICs from client LAN audit reports unless Tailscale is explicitly scanned.
- **Explicit opt-in only:** Choose **Tailscale** from the subnet dropdown (shown only when `/run/tailscale/tailscaled.sock` exists) or enter `tailscale`, `100.*`, or `100.64.0.0/10` in the target box or CLI (`sweep scan tailscale`).
- **Native LocalAPI discovery:** Queries `/localapi/v0/status` directly over `/run/tailscale/tailscaled.sock` via `QLocalSocket` (no `tailscale` CLI subprocess) to scan only your real tailnet peers rather than sweeping millions of CGNAT addresses.
- **Isolated baseline:** Pure Tailscale scans store their drift baseline under the dedicated `"tailscale"` network key in `known-hosts.json`, separate from all physical LAN sites.

