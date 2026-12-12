# Omalanscan SIP ALG Reflector (Debian / Linux VM)

Minimal zero-dependency UDP 5060 echo daemon for public-facing Linux VMs. Immediately bounces back exact raw UDP bytes so Omalanscan can detect whether a client router/firewall rewrote SIP `Via`, `Contact`, or SDP `c=IN IP4` headers.

## Quick Install (Debian VM)

```bash
sudo install -m 0755 sip-reflector.py /usr/local/bin/sip-reflector.py
sudo install -m 0644 sip-reflector.service /etc/systemd/system/sip-reflector.service
sudo systemctl daemon-reload
sudo systemctl enable --now sip-reflector.service
sudo systemctl status sip-reflector.service
```

## Firewall / NAT Note

- Allow inbound **UDP port 5060** on the Debian VM firewall (e.g., `sudo ufw allow 5060/udp` or `nftables`).
- If the Debian BBS VM sits behind your router (e.g., `172.27.42.7`), forward **UDP 5060** from your public WAN IP to the VM's LAN IP — and make sure **SIP ALG is disabled** on the server-side router too so only the tested client's router is evaluated.
