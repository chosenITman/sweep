#!/usr/bin/env bash
# Install or uninstall the Sweep SIP ALG UDP echo reflector as a hardened systemd service.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DEST="/usr/local/bin/sip-reflector.py"
UNIT_DEST="/etc/systemd/system/sip-reflector.service"

HOST="0.0.0.0"
PORT="5060"
ACTION="install"

usage() {
    cat <<'EOF'
Sweep SIP ALG Reflector Installer

Usage:
  sudo ./install.sh [--host <ipv4>] [--port <1-65535>]
  sudo ./install.sh --uninstall
  ./install.sh --help

Options:
  --host <ipv4>   IPv4 bind address (default: 0.0.0.0)
  --port <port>   UDP port to listen on (default: 5060)
  --uninstall     Stop, disable, and remove the service and binary
  -h, --help      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host)
            [[ $# -ge 2 ]] || { echo "Error: --host requires an IPv4 address" >&2; exit 1; }
            HOST="$2"
            shift 2
            ;;
        --port)
            [[ $# -ge 2 ]] || { echo "Error: --port requires a port number" >&2; exit 1; }
            PORT="$2"
            shift 2
            ;;
        --uninstall)
            ACTION="uninstall"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ ! "$HOST" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    echo "Error: invalid IPv4 bind address: $HOST" >&2
    exit 1
fi
IFS='.' read -r o1 o2 o3 o4 <<< "$HOST"
for octet in "$o1" "$o2" "$o3" "$o4"; do
    if (( 10#$octet > 255 )); then
        echo "Error: invalid IPv4 bind address: $HOST" >&2
        exit 1
    fi
done

if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( 10#$PORT < 1 || 10#$PORT > 65535 )); then
    echo "Error: invalid UDP port: $PORT (expected 1-65535)" >&2
    exit 1
fi

if [[ "$EUID" -ne 0 ]]; then
    echo "Error: please run as root (e.g. sudo $0 $*)" >&2
    exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
    echo "Error: systemctl not found. Run sip-reflector.py manually on non-systemd hosts." >&2
    exit 1
fi

if [[ "$ACTION" == "uninstall" ]]; then
    if systemctl list-unit-files sip-reflector.service >/dev/null 2>&1; then
        systemctl disable --now sip-reflector.service >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT_DEST" "$BIN_DEST"
    systemctl daemon-reload
    echo "Uninstalled Sweep SIP ALG reflector."
    exit 0
fi

PYTHON_BIN="$(command -v python3 || true)"
if [[ -z "$PYTHON_BIN" ]]; then
    echo "Error: python3 is required to run sip-reflector.py." >&2
    exit 1
fi

if [[ ! -f "$SCRIPT_DIR/sip-reflector.py" || ! -f "$SCRIPT_DIR/sip-reflector.service" ]]; then
    echo "Error: sip-reflector.py and sip-reflector.service must be next to install.sh." >&2
    exit 1
fi

install -m 0755 "$SCRIPT_DIR/sip-reflector.py" "$BIN_DEST"
sed -E "s|^ExecStart=.*$|ExecStart=${PYTHON_BIN} ${BIN_DEST} --host ${HOST} --port ${PORT}|" \
    "$SCRIPT_DIR/sip-reflector.service" > "$UNIT_DEST"
chmod 0644 "$UNIT_DEST"

systemctl daemon-reload
systemctl enable --now sip-reflector.service

echo ""
echo "Sweep SIP ALG reflector installed and running on ${HOST}:${PORT}/udp."
echo "Remember to allow UDP port ${PORT} in your firewall / router port-forwarding rules."
echo ""
systemctl --no-pager --lines=5 status sip-reflector.service || true
