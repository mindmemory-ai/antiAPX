"""Aggregate traffic features from a list of :class:`~antiapx.model.Flow` objects.

``summarize_flows`` reduces the raw flows into a compact ``dict`` of traffic
features — byte/duration totals, protocol mix, unique IP/domain/cert/JA3 sets,
and the top destinations by bytes. The result is stored on the report as
``dynamic.traffic_summary`` and rendered by the browser.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict


def summarize_flows(flows: list) -> dict:
    """Return a traffic-feature summary dict for a list of flows.

    Accepts either model ``Flow`` objects or plain dicts (serialized report
    data). Empty input -> ``{}``.
    """
    if not flows:
        return {}
    if not isinstance(flows[0], dict):
        flows = [asdict(f) for f in flows]

    tx = rx = 0
    first = last = None
    proto_counts: Counter = Counter()
    dst_ips: set = set()
    domains: set = set()
    certs: set = set()
    ja3s: set = set()
    ja3ss: set = set()
    ja4s: set = set()
    endpoint_bytes: Counter = Counter()
    endpoint_flows: Counter = Counter()

    for f in flows:
        proto = f.get("proto") or ""
        proto_counts[proto] += 1
        dst_ip = f.get("dst_ip")
        domain = f.get("domain")
        if dst_ip:
            dst_ips.add(dst_ip)
        if domain:
            domains.add(domain)

        tls = f.get("tls") or {}
        cert = tls.get("server_cert") or {}
        if cert.get("sha256_fp"):
            certs.add(cert["sha256_fp"])
        if tls.get("ja3"):
            ja3s.add(tls["ja3"])
        if tls.get("ja3s"):
            ja3ss.add(tls["ja3s"])
        if tls.get("ja4"):
            ja4s.add(tls["ja4"])

        timing = f.get("timing") or {}
        fs = timing.get("first_seen")
        ls = timing.get("last_seen")
        txs = timing.get("tx_bytes", 0) or 0
        rxs = timing.get("rx_bytes", 0) or 0
        if fs is not None and (first is None or fs < first):
            first = fs
        if ls is not None and (last is None or ls > last):
            last = ls
        tx += txs
        rx += rxs

        if dst_ip is not None:
            ep = (dst_ip, f.get("dst_port"))
            endpoint_bytes[ep] += txs + rxs
            endpoint_flows[ep] += 1

    duration = (last - first) if (first is not None and last is not None) else 0
    top_endpoints = [
        {"ip": ip, "port": port, "bytes": b, "flows": endpoint_flows[(ip, port)]}
        for (ip, port), b in endpoint_bytes.most_common(10)
    ]
    return {
        "n_flows": len(flows),
        "tx_bytes": tx,
        "rx_bytes": rx,
        "duration_sec": duration,
        "proto_counts": dict(proto_counts),
        "unique_ips": len(dst_ips),
        "unique_domains": len(domains),
        "unique_certs": len(certs),
        "unique_ja3": len(ja3s),
        "ja3": sorted(ja3s),
        "ja3s": sorted(ja3ss),
        "unique_ja4": len(ja4s),
        "ja4": sorted(ja4s),
        "top_endpoints": top_endpoints,
    }
