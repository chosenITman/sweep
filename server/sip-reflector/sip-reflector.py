#!/usr/bin/env python3
"""Minimal zero-dependency UDP 5060 echo reflector for Omalanscan SIP ALG detection."""

import argparse
import signal
import socket
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="UDP SIP ALG echo reflector")
    parser.add_argument("--host", default="0.0.0.0", help="Bind IPv4 address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=5060, help="Bind UDP port (default: 5060)")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    sock.settimeout(1.0)

    running = True

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    while running:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        if data:
            try:
                sock.sendto(data, addr)
            except OSError:
                pass

    sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
