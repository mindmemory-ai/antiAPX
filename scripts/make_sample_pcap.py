"""Generate ``tests/fixtures/sample.pcap`` deterministically.

The pcap contains three flows, one of each kind the parser must handle:

* one TLS 1.2 handshake (ClientHello with SNI ``evil.example.com`` + server
  flight carrying a self-signed certificate), built with an in-memory
  ``ssl.MemoryBIO`` handshake so the bytes are a real OpenSSL ClientHello
  (real JA3) and a real DER certificate;
* one plaintext HTTP GET with ``Host: x.example.com``;
* one DNS query for ``example.com`` with an A-record answer.

No live capture is required (live capture needs CAP_NET_RAW, which is not
available in this environment), so every byte is crafted with scapy and
written with ``wrpcap``.  Run ``python scripts/make_sample_pcap.py`` from the
repo root to regenerate the committed fixture.
"""

from __future__ import annotations

import ssl
import subprocess
import tempfile
from pathlib import Path

from scapy.all import (
    DNS,
    DNSQR,
    DNSRR,
    Ether,
    IP,
    Raw,
    TCP,
    UDP,
    wrpcap,
)

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "tests" / "fixtures" / "sample.pcap"

CLIENT_MAC = "02:00:00:00:00:01"
CLIENT_IP = "10.0.0.1"
HTTP_SRV = {"ip": "10.0.0.2", "mac": "02:00:00:00:00:02", "port": 8080}
TLS_SRV = {"ip": "10.0.0.3", "mac": "02:00:00:00:00:03", "port": 443}
DNS_SRV = {"ip": "10.0.0.4", "mac": "02:00:00:00:00:04", "port": 53}


def _make_cert(tmp: Path) -> tuple[Path, Path]:
    cert = tmp / "cert.pem"
    key = tmp / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "365", "-nodes",
            "-subj", "/CN=evil.example.com",
            "-addext", "subjectAltName=DNS:evil.example.com",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def _tls_first_flight(cert: Path, key: Path) -> tuple[bytes, bytes]:
    """Run the first flight of a TLS 1.2 handshake in memory.

    Returns ``(client_bytes, server_bytes)`` where ``client_bytes`` is the
    ClientHello and ``server_bytes`` is ServerHello + Certificate +
    ServerKeyExchange + ServerHelloDone (cleartext, so tshark can extract the
    certificate and compute ja3/ja3s).
    """

    def ctx(server: bool) -> ssl.SSLContext:
        c = ssl.SSLContext(
            ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
        )
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        return c

    sctx = ctx(True)
    sctx.load_cert_chain(str(cert), str(key))
    cctx = ctx(False)
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE

    sin = ssl.MemoryBIO()
    sout = ssl.MemoryBIO()
    cin = ssl.MemoryBIO()
    cout = ssl.MemoryBIO()
    server = sctx.wrap_bio(sin, sout, server_side=True)
    client = cctx.wrap_bio(cin, cout, server_side=False,
                           server_hostname="evil.example.com")

    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    client_bytes = cout.read()

    sin.write(client_bytes)
    try:
        server.do_handshake()
    except ssl.SSLWantReadError:
        pass
    server_bytes = sout.read()
    return client_bytes, server_bytes


def _tcp_flow(packets: list, srv: dict, sport: int, seq_c: int, seq_s: int,
              cdata: bytes, sdata: bytes) -> None:
    dport = srv["port"]
    packets.append(
        Ether(src=CLIENT_MAC, dst=srv["mac"])
        / IP(src=CLIENT_IP, dst=srv["ip"])
        / TCP(sport=sport, dport=dport, flags="S", seq=seq_c, window=64240)
    )
    packets.append(
        Ether(src=srv["mac"], dst=CLIENT_MAC)
        / IP(src=srv["ip"], dst=CLIENT_IP)
        / TCP(sport=dport, dport=sport, flags="SA", seq=seq_s, ack=seq_c + 1,
              window=64240)
    )
    packets.append(
        Ether(src=CLIENT_MAC, dst=srv["mac"])
        / IP(src=CLIENT_IP, dst=srv["ip"])
        / TCP(sport=sport, dport=dport, flags="A", seq=seq_c + 1, ack=seq_s + 1,
              window=64240)
    )
    packets.append(
        Ether(src=CLIENT_MAC, dst=srv["mac"])
        / IP(src=CLIENT_IP, dst=srv["ip"])
        / TCP(sport=sport, dport=dport, flags="PA", seq=seq_c + 1,
              ack=seq_s + 1, window=64240)
        / Raw(cdata)
    )
    packets.append(
        Ether(src=srv["mac"], dst=CLIENT_MAC)
        / IP(src=srv["ip"], dst=CLIENT_IP)
        / TCP(sport=dport, dport=sport, flags="PA", seq=seq_s + 1,
              ack=seq_c + 1 + len(cdata), window=64240)
        / Raw(sdata)
    )


def build() -> list:
    packets: list = []

    # DNS query + response (UDP).
    dns_id = 0x1234
    packets.append(
        Ether(src=CLIENT_MAC, dst=DNS_SRV["mac"])
        / IP(src=CLIENT_IP, dst=DNS_SRV["ip"])
        / UDP(sport=53000, dport=53)
        / DNS(id=dns_id, rd=1, qd=DNSQR(qname="example.com"))
    )
    packets.append(
        Ether(src=DNS_SRV["mac"], dst=CLIENT_MAC)
        / IP(src=DNS_SRV["ip"], dst=CLIENT_IP)
        / UDP(sport=53, dport=53000)
        / DNS(
            id=dns_id, qr=1, aa=0, rd=1, ra=1,
            qd=DNSQR(qname="example.com"),
            an=DNSRR(rrname="example.com", type="A", rdata="93.184.216.34",
                     ttl=64),
        )
    )

    # Plaintext HTTP GET.
    req = (
        "GET / HTTP/1.1\r\n"
        "Host: x.example.com\r\n"
        "User-Agent: antiapx-test/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    )
    resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK"
    _tcp_flow(packets, HTTP_SRV, 52000, 9000, 8000,
              req.encode(), resp.encode())

    # TLS handshake (first flight only).
    with tempfile.TemporaryDirectory() as td:
        cert, key = _make_cert(Path(td))
        cdata, sdata = _tls_first_flight(cert, key)
    _tcp_flow(packets, TLS_SRV, 51000, 4000, 3000, cdata, sdata)

    return packets


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    packets = build()
    wrpcap(str(OUT), packets)
    print(f"wrote {OUT} ({len(packets)} packets)")
