# Sweep SIP ALG Reflector (Linux / Debian VM)

Minimal zero-dependency Python 3 UDP echo daemon for testing whether a client router or firewall has **SIP ALG** enabled. It immediately bounces back exact raw UDP bytes so Sweep can detect whether SIP `Via`, `Contact`, or SDP `c=IN IP4` headers were rewritten in transit.

## Command-Line Options

```bash
python3 sip-reflector.py [--host 0.0.0.0] [--port 5060]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--host` | `0.0.0.0` | IPv4 bind address |
| `--port` | `5060` | UDP port to listen on (SIP signaling default: `5060`) |

## Quick Install (systemd)

```bash
sudo install -m 0755 sip-reflector.py /usr/local/bin/sip-reflector.py
sudo install -m 0644 sip-reflector.service /etc/systemd/system/sip-reflector.service
sudo systemctl daemon-reload
sudo systemctl enable --now sip-reflector.service
sudo systemctl status sip-reflector.service
```

## Firewall & NAT Notes

- Allow inbound **UDP port 5060** (or your chosen `--port`) on the reflector host firewall (e.g., `sudo ufw allow 5060/udp` or `nftables`).
- If the reflector VM sits behind a router (for example, `192.0.2.10` / `192.168.1.50`), forward **UDP 5060** from your public WAN IP to the VM's LAN IP — and ensure **SIP ALG is disabled** on the server-side router so only the client router under test is evaluated.

## Quick Verification

Confirm the daemon is listening and echoing UDP packets:

```bash
ss -ulnp | grep 5060
```

Then enter your reflector's public IP or hostname in Sweep's **SIP reflector host/IP (UDP 5060)** field (saved locally in `~/.local/share/sweep/settings.json` for future runs) and click **Check SIP ALG**:
- **`SIP ALG: OFF`** — Payload returned byte-for-byte unchanged.
- **`SIP ALG: ON`** — An inline router/firewall rewrote SIP or SDP headers.
- **`SIP ALG: TIMEOUT`** — UDP 5060 was blocked or the reflector is unreachable.
