"""Tests for the dex unpacking (deep forensics #3)."""

from antiapx.dynamic import unpack


def test_dump_dex_degrades_when_tool_absent(monkeypatch, tmp_path):
    def fail(*a, **k):
        raise FileNotFoundError("frida-dexdump")

    monkeypatch.setattr(unpack.subprocess, "run", fail)

    assert unpack.dump_dex("com.example", tmp_path / "dex") == []


def test_extract_dex_indicators(tmp_path):
    dex = tmp_path / "fake.dex"
    dex.write_bytes(b"http://evil.example.com/path\x00https://x.com/a")

    urls, domains = unpack.extract_dex_indicators([dex])

    assert "http://evil.example.com/path" in urls
    assert "https://x.com/a" in urls
    assert "evil.example.com" in domains
