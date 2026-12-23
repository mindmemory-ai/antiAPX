"""Tests for the MITM proxy (deep forensics #10)."""

from antiapx.dynamic import mitm


def test_mitm_proxy_start_stop(monkeypatch, tmp_path):
    calls = []

    class FakeProc:
        def __init__(self, cmd, **k):
            calls.append(("popen", cmd[0]))
        def terminate(self):
            calls.append(("terminate",))
        def wait(self, timeout=None):
            calls.append(("wait",))
        def kill(self):
            calls.append(("kill",))

    monkeypatch.setattr(mitm.subprocess, "Popen", FakeProc)

    proxy = mitm.MitmProxy(flow_file=tmp_path / "flows.mitm")
    proxy.start()
    proxy.stop()

    assert any(c[0] == "popen" for c in calls)
    assert any(c[0] == "terminate" for c in calls)


def test_mitm_install_ca_missing_cert(tmp_path):
    proxy = mitm.MitmProxy(cert_pem=tmp_path / "nope.pem")
    assert proxy.install_ca("adb") is False
