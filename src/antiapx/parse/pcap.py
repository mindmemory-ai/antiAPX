"""Parse a pcap into normalized :class:`Flow` objects (Task 6).

The parser shells out to ``tshark -r <pcap> -T json`` and maps the JSON
packet tree onto the shared data model in :mod:`antiapx.model`.  Traffic is
grouped by 5-tuple (transport + endpoints), classified as TLS / HTTP / DNS,
and enriched with SNI, JA3/JA3S, the leaf X.509 certificate (parsed with
``cryptography``), HTTP request fields, and DNS queries/answers, plus per-flow
timing and byte counts.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from ..model import DNSInfo, Flow, FlowTiming, HTTPInfo, TLSCert, TLSInfo

_TLS_VERSIONS = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}


def _json_pairs_hook(pairs):
    """Keep repeated tshark JSON keys (e.g. ``tls.record``) as lists.

    ``tshark -T json`` emits repeated protocol fields as *duplicate keys*
    rather than arrays, so the stdlib parser (which keeps the last value)
    silently drops records.  This hook turns duplicates into lists.
    """
    out: dict = {}
    for key, value in pairs:
        if key in out:
            if isinstance(out[key], list):
                out[key].append(value)
            else:
                out[key] = [out[key], value]
        else:
            out[key] = value
    return out


def _run_tshark(pcap_path: str | Path, tshark: str) -> list[dict]:
    cmd = [tshark, "-r", str(pcap_path), "-T", "json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout, object_pairs_hook=_json_pairs_hook)


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _find_all(obj, key):
    """Yield every value stored under ``key`` anywhere in a nested tree."""
    if isinstance(obj, dict):
        for k, value in obj.items():
            if k == key:
                yield value
            else:
                yield from _find_all(value, key)
    elif isinstance(obj, list):
        for item in obj:
            yield from _find_all(item, key)


def _find_one(obj, key, default=None):
    for value in _find_all(obj, key):
        return value
    return default


def _dicts_with(obj, key):
    """Yield every dict in a nested tree that directly contains ``key``."""
    if isinstance(obj, dict):
        if key in obj:
            yield obj
        for value in obj.values():
            yield from _dicts_with(value, key)
    elif isinstance(obj, list):
        for item in obj:
            yield from _dicts_with(item, key)


def _to_epoch(value) -> int:
    """``frame.time_epoch`` is ISO-8601 in tshark >= 4.6, numeric in older."""
    if value is None:
        return 0
    text = str(value).strip()
    try:
        return int(float(text))
    except ValueError:
        pass
    try:
        return int(datetime.fromisoformat(text).timestamp())
    except ValueError:
        return 0


def _parse_cert(cert_hex: str | None) -> TLSCert | None:
    if not cert_hex:
        return None
    try:
        der = bytes.fromhex(str(cert_hex).replace(":", "").replace(" ", ""))
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return None
    return TLSCert(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        sha256_fp=cert.fingerprint(hashes.SHA256()).hex(),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
    )


def _extract_tls(layers_list: list[dict]) -> tuple[TLSInfo | None, str | None]:
    client_hello: dict | None = None
    server_hello: dict | None = None
    cert_hex: str | None = None

    for layers in layers_list:
        tls = layers.get("tls")
        if not isinstance(tls, dict):
            continue
        for record in _as_list(tls.get("tls.record")):
            if not isinstance(record, dict):
                continue
            handshake = record.get("tls.handshake")
            if not isinstance(handshake, dict):
                continue
            # One TLS record often carries several handshake messages (e.g.
            # ServerHello + Certificate + ...), so `tls.handshake.type` can be a
            # comma-joined string or a list, not just a single "11".
            raw_types = handshake.get("tls.handshake.type")
            if isinstance(raw_types, str):
                htypes = {t.strip() for t in raw_types.split(",")}
            elif isinstance(raw_types, list):
                htypes = {str(t) for t in raw_types}
            else:
                htypes = set()
            if "1" in htypes:
                client_hello = handshake
            if "2" in htypes:
                server_hello = handshake
            if "11" in htypes:
                cert_val = _find_one(handshake, "tls.handshake.certificate")
                # Real captures carry the full chain as a list; take the leaf.
                if isinstance(cert_val, list):
                    cert_val = cert_val[0] if cert_val else None
                cert_hex = cert_val

    if client_hello is None and server_hello is None and cert_hex is None:
        return None, None

    domain = _find_one(client_hello, "tls.handshake.extensions_server_name") \
        if client_hello else None
    ja3 = _find_one(client_hello, "tls.handshake.ja3") if client_hello else None
    ja3s = _find_one(server_hello, "tls.handshake.ja3s") \
        if server_hello else None
    ja4 = _find_one(client_hello, "tls.handshake.ja4") if client_hello else None
    ja4_r = _find_one(client_hello, "tls.handshake.ja4_r") if client_hello else None
    version_raw = _find_one(server_hello, "tls.handshake.version") \
        if server_hello else None
    version = _TLS_VERSIONS.get(str(version_raw), str(version_raw) if version_raw else None)

    return TLSInfo(
        server_cert=_parse_cert(cert_hex),
        ja3=ja3,
        ja3s=ja3s,
        ja4=ja4,
        ja4_r=ja4_r,
        version=version,
    ), domain


def _extract_http(layers_list: list[dict]) -> HTTPInfo | None:
    for layers in layers_list:
        http = layers.get("http")
        if not isinstance(http, dict):
            continue
        if _find_one(http, "http.request.method") is None:
            continue
        return HTTPInfo(
            method=_find_one(http, "http.request.method") or "",
            host=_find_one(http, "http.host") or "",
            uri=_find_one(http, "http.request.uri") or "",
            user_agent=_find_one(http, "http.user_agent") or "",
        )
    return None


def _extract_dns(layers_list: list[dict]) -> DNSInfo | None:
    queries: list[dict] = []
    answers: list[str] = []
    seen_queries: set[tuple] = set()

    for layers in layers_list:
        dns = layers.get("dns")
        if not isinstance(dns, dict):
            continue
        for qdict in _dicts_with(dns, "dns.qry.name"):
            name = qdict.get("dns.qry.name")
            qtype = qdict.get("dns.qry.type")
            if qtype is not None:
                try:
                    qtype = int(qtype)
                except (TypeError, ValueError):
                    pass
            if (name, qtype) in seen_queries:
                continue
            seen_queries.add((name, qtype))
            entry = {"name": name}
            if qtype is not None:
                entry["type"] = qtype
            queries.append(entry)
        for key in ("dns.a", "dns.aaaa", "dns.cname", "dns.ptr"):
            for value in _find_all(dns, key):
                if value:
                    answers.append(str(value))

    if not queries and not answers:
        return None
    return DNSInfo(queries=queries, answers=answers)


def _packet_tuple(layers: dict) -> dict | None:
    frame = layers.get("frame") or {}
    ip = layers.get("ip") or layers.get("ipv6") or {}
    tcp = layers.get("tcp")
    udp = layers.get("udp")

    src = ip.get("ip.src") or ip.get("ipv6.src")
    dst = ip.get("ip.dst") or ip.get("ipv6.dst")
    if not src or not dst:
        return None

    if isinstance(tcp, dict):
        transport, sport, dport = "tcp", tcp.get("tcp.srcport"), tcp.get("tcp.dstport")
    elif isinstance(udp, dict):
        transport, sport, dport = "udp", udp.get("udp.srcport"), udp.get("udp.dstport")
    else:
        return None
    if sport is None or dport is None:
        return None

    length = ip.get("ip.len") or ip.get("ipv6.plen") or frame.get("frame.len") or "0"
    return {
        "frame_number": int(frame.get("frame.number") or "0"),
        "time": _to_epoch(frame.get("frame.time_epoch")),
        "src": str(src),
        "dst": str(dst),
        "sport": int(sport),
        "dport": int(dport),
        "transport": transport,
        "length": int(length),
        "layers": layers,
    }


def _group_flows(packets: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for packet in packets:
        info = _packet_tuple(packet["_source"]["layers"])
        if info is None:
            continue
        key = (info["transport"],
               frozenset(((info["src"], info["sport"]),
                          (info["dst"], info["dport"]))))
        groups.setdefault(key, []).append(info)

    flows = []
    for infos in groups.values():
        infos.sort(key=lambda p: p["frame_number"])
        first = infos[0]
        client = (first["src"], first["sport"])
        server = (first["dst"], first["dport"])

        tx_bytes = sum(p["length"] for p in infos
                       if (p["src"], p["sport"]) == client)
        rx_bytes = sum(p["length"] for p in infos
                       if (p["src"], p["sport"]) == server)

        layers_list = [p["layers"] for p in infos]
        has_tls = any("tls" in layers for layers in layers_list)
        has_http = any("http" in layers for layers in layers_list)
        has_dns = any("dns" in layers for layers in layers_list)

        if has_tls:
            proto = "tls"
        elif has_dns:
            proto = "dns"
        elif has_http:
            proto = "http"
        else:
            continue

        flows.append({
            "proto": proto,
            "src_ip": client[0],
            "dst_ip": server[0],
            "dst_port": server[1],
            "first_seen": min(p["time"] for p in infos),
            "last_seen": max(p["time"] for p in infos),
            "tx_bytes": tx_bytes,
            "rx_bytes": rx_bytes,
            "layers": layers_list,
        })
    return flows


def parse_pcap(pcap_path: str | Path, *, tshark: str = "tshark") -> list[Flow]:
    """Normalize a pcap capture into a list of :class:`Flow` objects.

    Parameters
    ----------
    pcap_path:
        Path to the capture file.
    tshark:
        Path or name of the ``tshark`` binary (injectable for testing/CI).
    """
    packets = _run_tshark(pcap_path, tshark)
    flows = []
    for group in _group_flows(packets):
        timing = FlowTiming(
            first_seen=group["first_seen"],
            last_seen=group["last_seen"],
            tx_bytes=group["tx_bytes"],
            rx_bytes=group["rx_bytes"],
        )
        flow = Flow(
            proto=group["proto"],
            src_ip=group["src_ip"],
            dst_ip=group["dst_ip"],
            dst_port=group["dst_port"],
            timing=timing,
        )

        if group["proto"] == "tls":
            tls, domain = _extract_tls(group["layers"])
            flow.tls = tls
            flow.domain = domain
        elif group["proto"] == "http":
            http = _extract_http(group["layers"])
            flow.http = http
            if http:
                flow.domain = http.host
        elif group["proto"] == "dns":
            flow.dns = _extract_dns(group["layers"])
            if flow.dns and flow.dns.queries:
                flow.domain = flow.dns.queries[0].get("name")

        flows.append(flow)

    flows.sort(key=lambda f: (f.timing.first_seen, f.proto))
    return flows
