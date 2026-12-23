"""Tests for the GeoIP module and the geoip_mismatch rule."""

from antiapx.analyze.rules import _geoip_mismatch, _issuer_country
from antiapx.geoip import GeoIP, load_geoip
from antiapx.model import Flow, FlowTiming, TLSCert, TLSInfo


class FakeGeoIP:
    def __init__(self, mapping):
        self._mapping = mapping

    def country(self, ip):
        return self._mapping.get(ip)


class FakeReader:
    def __init__(self, data):
        self._data = data

    def get(self, ip):
        return self._data.get(ip)


def _tls_flow(issuer, dst_ip="1.2.3.4"):
    return Flow(
        proto="tls",
        src_ip="10.0.0.1",
        dst_ip=dst_ip,
        dst_port=443,
        domain="example.com",
        tls=TLSInfo(server_cert=TLSCert(
            subject="CN=example.com", issuer=issuer, sha256_fp="a" * 64,
        )),
        timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=0, rx_bytes=0),
    )


def test_issuer_country():
    assert _issuer_country("CN=Example CA,O=Org,C=US") == "US"
    assert _issuer_country("C=CN,O=Org,CN=Example CA") == "CN"
    assert _issuer_country("CN=no-country,O=Org") is None
    assert _issuer_country("") is None


def test_geoip_mismatch_fires():
    geoip = FakeGeoIP({"1.2.3.4": "CN"})
    result = _geoip_mismatch([_tls_flow("C=US,O=Org,CN=CA")], geoip)
    assert result is not None and result.rule == "geoip_mismatch"


def test_geoip_mismatch_no_fire_on_match():
    geoip = FakeGeoIP({"1.2.3.4": "US"})
    assert _geoip_mismatch([_tls_flow("C=US,O=Org,CN=CA")], geoip) is None


def test_geoip_mismatch_disabled_without_geoip():
    assert _geoip_mismatch([_tls_flow("C=US,O=Org,CN=CA")], None) is None


def test_geoip_mismatch_skips_unknown_ip():
    geoip = FakeGeoIP({})  # unknown IP -> None
    assert _geoip_mismatch([_tls_flow("C=US,O=Org,CN=CA")], geoip) is None


def test_geoip_country_parses_record():
    geoip = GeoIP.__new__(GeoIP)  # bypass __init__ (no real .mmdb needed)
    geoip._reader = FakeReader({
        "8.8.8.8": {"country": {"iso_code": "US"}},
        "1.2.3.4": {"registered_country": {"iso_code": "CN"}},
        "9.9.9.9": None,
    })
    assert geoip.country("8.8.8.8") == "US"
    assert geoip.country("1.2.3.4") == "CN"
    assert geoip.country("9.9.9.9") is None
    assert geoip.country("0.0.0.0") is None


def test_load_geoip_missing_file(tmp_path):
    assert load_geoip(tmp_path / "nope.mmdb") is None
