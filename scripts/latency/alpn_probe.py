"""ALPN and TLS offer of each operator: one TLS handshake each, no HTTP request.

Used for docs/LOW_LATENCY_DECISION.md to confirm what the server offers when
the local curl builds cannot negotiate HTTP/2. Handshake timings printed here
are informational only (one sample, no warm-up).

Usage: python -I scripts/latency/alpn_probe.py [host ...]
"""

import socket
import ssl
import sys
import time

hosts = sys.argv[1:] or ["op1.cipherv.online", "op2.cipherv.online", "op3.cipherv.online"]
for host in hosts:
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    t0 = time.perf_counter()
    with socket.create_connection((host, 443), timeout=10) as sock:
        t1 = time.perf_counter()
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            t2 = time.perf_counter()
            issuer = dict(x[0] for x in tls.getpeercert().get("issuer", ()))
            print(
                f"{host}: alpn={tls.selected_alpn_protocol()} tls={tls.version()} "
                f"cipher={tls.cipher()[0]} issuer_org={issuer.get('organizationName')} "
                f"connect_ms={(t1 - t0) * 1000:.1f} handshake_ms={(t2 - t1) * 1000:.1f}"
            )
