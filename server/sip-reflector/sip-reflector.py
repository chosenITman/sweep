#!/usr/bin/env python3
"""Minimal zero-dependency UDP 5060 echo reflector for Sweep SIP ALG detection."""

import argparse
import signal
import socket
import sys
import time

MAX_DATAGRAM_BYTES = 768
PER_IP_RATE = 10.0       # requests/sec per source IP
PER_IP_BURST = 15.0      # burst tokens per source IP
GLOBAL_RATE = 100.0      # requests/sec globally
GLOBAL_BURST = 150.0     # global burst tokens
BUCKET_TTL_SECS = 60.0   # evict idle per-IP buckets after 60s
PRUNE_INTERVAL_SECS = 30.0
MAX_TRACKED_IPS = 10000


class TokenBucket:
    __slots__ = ("rate", "capacity", "tokens", "last")

    def __init__(self, rate: float, capacity: float, now: float) -> None:
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last = now

    def allow(self, now: float) -> bool:
        elapsed = now - self.last
        if elapsed > 0.0:
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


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

    now = time.monotonic()
    global_bucket = TokenBucket(GLOBAL_RATE, GLOBAL_BURST, now)
    ip_buckets: dict[str, TokenBucket] = {}
    last_prune = now

    while running:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            now = time.monotonic()
            if ip_buckets and now - last_prune >= PRUNE_INTERVAL_SECS:
                stale = [ip for ip, b in ip_buckets.items() if now - b.last > BUCKET_TTL_SECS]
                for ip in stale:
                    del ip_buckets[ip]
                last_prune = now
            continue
        except OSError:
            break

        if not data or len(data) > MAX_DATAGRAM_BYTES:
            continue

        src_ip, src_port = addr[0], addr[1]
        if src_port < 1024 or src_port == args.port:
            continue

        if not (data.startswith(b"OPTIONS sip:alg-check@") and b"s=SIP ALG Check\r\n" in data):
            continue

        now = time.monotonic()
        if now - last_prune >= PRUNE_INTERVAL_SECS or len(ip_buckets) >= MAX_TRACKED_IPS:
            stale = [ip for ip, b in ip_buckets.items() if now - b.last > BUCKET_TTL_SECS]
            for ip in stale:
                del ip_buckets[ip]
            last_prune = now

        bucket = ip_buckets.get(src_ip)
        if bucket is None:
            if len(ip_buckets) >= MAX_TRACKED_IPS:
                continue
            bucket = TokenBucket(PER_IP_RATE, PER_IP_BURST, now)
            ip_buckets[src_ip] = bucket

        if not bucket.allow(now) or not global_bucket.allow(now):
            continue

        try:
            sock.sendto(data, addr)
        except OSError:
            pass

    sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
