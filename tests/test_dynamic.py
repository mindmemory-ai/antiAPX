"""Tests for the dynamic engine (Task 7): AVD install -> launch -> capture."""

import shutil
import subprocess
from pathlib import Path

import pytest

from antiapx.dynamic import engine
from antiapx.dynamic.engine import run_dynamic
from antiapx.model import Flow, FlowTiming

FIXTURE_APK = Path(__file__).parent / "fixtures" / "sample.apk"
PKG = "com.example.antiapx"


def _fixed_flow() -> Flow:
    return Flow(
        proto="tls",
        src_ip="10.0.2.15",
        dst_ip="1.2.3.4",
        dst_port=443,
        timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=10, rx_bytes=20),
    )


FIXED_FLOWS = [_fixed_flow()]


class FakePopen:
    """Minimal stand-in for the emulator ``subprocess.Popen`` handle."""

    def __init__(self, argv):
        self.argv = list(argv)
        self.terminated = False

    def poll(self):
        return None

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0


class DyingPopen(FakePopen):
    """An emulator that exits immediately (bad AVD / no KVM / missing image)."""

    def poll(self):
        return 1


def _patch_subprocess(monkeypatch, events, *, install_fails=False,
                      popen_cls=FakePopen):
    """Replace subprocess/``time.sleep`` with recorders; no real tool runs."""

    def fake_popen(argv, **kwargs):
        events.append(("popen", list(argv)))
        return popen_cls(argv)

    def fake_run(argv, **kwargs):
        events.append(("run", list(argv)))
        if install_fails and "install" in argv:
            raise subprocess.CalledProcessError(1, argv)
        stdout = "1" if "getprop" in argv else ""
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    def fake_sleep(seconds):
        events.append(("sleep", seconds))

    monkeypatch.setattr(engine.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(engine.subprocess, "run", fake_run)
    monkeypatch.setattr(engine.time, "sleep", fake_sleep)


def test_run_dynamic_sequence(monkeypatch, tmp_path):
    apk_path = tmp_path / "sample.apk"
    out_pcap = tmp_path / "capture.pcap"
    events: list[tuple] = []

    _patch_subprocess(monkeypatch, events)
    monkeypatch.setattr(engine, "_get_package", lambda p: PKG)

    def fake_parse(pcap, *, tshark="tshark"):
        events.append(("parse", str(pcap)))
        return list(FIXED_FLOWS)

    monkeypatch.setattr(engine, "parse_pcap", fake_parse)

    result = run_dynamic(apk_path, "test_avd", out_pcap, 10)

    assert result.ran is True
    assert result.duration_sec >= 0.0
    assert result.flows == FIXED_FLOWS
    assert result.traffic_summary["n_flows"] == 1

    # install -> launch -> wait -> liveness check -> teardown -> parse, in order.
    kinds = [kind for kind, _ in events]
    assert kinds == [
        "popen", "run", "run", "run", "run", "sleep", "run", "run", "parse",
    ]

    # 1. Emulator launched headless, capturing to out_pcap.
    emu_argv = events[0][1]
    assert emu_argv[:3] == ["emulator", "-avd", "test_avd"]
    assert "-tcpdump" in emu_argv and str(out_pcap) in emu_argv
    for flag in ("-no-window", "-no-audio", "-no-boot-anim", "-no-snapshot"):
        assert flag in emu_argv

    # 2. Boot wait, install, launch, teardown, in order.
    run_argv = [argv for kind, argv in events if kind == "run"]
    assert run_argv[0] == ["adb", "wait-for-device"]
    assert run_argv[1] == ["adb", "shell", "getprop", "sys.boot_completed"]
    assert run_argv[2] == ["adb", "install", "-r", str(apk_path)]
    assert run_argv[3] == [
        "adb", "shell", "monkey", "-p", PKG,
        "-c", "android.intent.category.LAUNCHER", "1",
    ]
    assert run_argv[4] == ["adb", "shell", "pidof", PKG]
    assert run_argv[5] == ["adb", "emu", "kill"]

    # 3. duration wait happens between launch and teardown.
    assert events[5] == ("sleep", 10)

    # 4. out_pcap is referenced (in the emulator launch argv) before parse_pcap.
    assert ("parse", str(out_pcap)) == events[-1]


def test_run_dynamic_install_failure(monkeypatch, tmp_path):
    apk_path = tmp_path / "sample.apk"
    out_pcap = tmp_path / "capture.pcap"
    events: list[tuple] = []

    _patch_subprocess(monkeypatch, events, install_fails=True)
    monkeypatch.setattr(engine, "_get_package", lambda p: PKG)
    monkeypatch.setattr(engine, "parse_pcap", lambda pcap: list(FIXED_FLOWS))

    result = run_dynamic(apk_path, "test_avd", out_pcap, 10)

    assert result.ran is False
    assert result.duration_sec == 0.0
    assert result.flows == []

    # parse_pcap must not run after the failure...
    assert not any(kind == "parse" for kind, _ in events)
    # ...but the emulator is still torn down.
    assert ["adb", "emu", "kill"] in [
        argv for kind, argv in events if kind == "run"
    ]


def test_run_dynamic_boot_failure(monkeypatch, tmp_path):
    apk_path = tmp_path / "sample.apk"
    out_pcap = tmp_path / "capture.pcap"
    events: list[tuple] = []

    _patch_subprocess(monkeypatch, events, popen_cls=DyingPopen)
    monkeypatch.setattr(engine, "_get_package", lambda p: PKG)
    monkeypatch.setattr(engine, "parse_pcap", lambda pcap: list(FIXED_FLOWS))

    result = run_dynamic(apk_path, "test_avd", out_pcap, 10)

    assert result.ran is False
    assert result.duration_sec == 0.0
    assert result.flows == []

    # Never reached install/launch/parse...
    run_argv = [argv for kind, argv in events if kind == "run"]
    assert not any("install" in argv for argv in run_argv)
    assert not any("monkey" in argv for argv in run_argv)
    assert not any(kind == "parse" for kind, _ in events)
    # ...but the emulator handle was still torn down.
    assert ["adb", "emu", "kill"] in run_argv


def test_manifest_components_fixture():
    comps = engine._manifest_components(FIXTURE_APK, PKG)

    assert comps["launcher"] == f"{PKG}/{PKG}.MainActivity"
    assert isinstance(comps["services"], list)
    assert isinstance(comps["activities"], list)


def test_launch_falls_back_when_no_launcher(monkeypatch, tmp_path):
    events: list[list[str]] = []

    def fake_run(argv, **kwargs):
        events.append(list(argv))
        rc = 1 if "monkey" in argv else 0
        return subprocess.CompletedProcess(argv, rc, "", "")

    monkeypatch.setattr(engine.subprocess, "run", fake_run)
    monkeypatch.setattr(engine, "_manifest_components", lambda apk, pkg: {
        "launcher": None,
        "services": ["p/.Svc"],
        "activities": ["p/.Act"],
    })

    engine._launch("adb", tmp_path / "x.apk", "p")

    assert events[0] == [
        "adb", "shell", "monkey", "-p", "p",
        "-c", "android.intent.category.LAUNCHER", "1",
    ]
    assert ["adb", "shell", "am", "startservice", "-n", "p/.Svc"] in events
    assert [
        "adb", "shell", "am", "broadcast",
        "-a", "android.intent.action.BOOT_COMPLETED", "-p", "p",
    ] in events
    assert ["adb", "shell", "am", "start", "-n", "p/.Act"] in events


@pytest.mark.integration
def test_run_dynamic_integration(tmp_path):
    adb = shutil.which("adb")
    emulator = shutil.which("emulator")
    if adb is None:
        pytest.skip("adb not found on PATH")
    if emulator is None:
        pytest.skip("emulator not found on PATH")

    try:
        listing = subprocess.run(
            [emulator, "-list-avds"], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        pytest.skip("emulator -list-avds failed")

    avds = [line.strip() for line in listing.stdout.splitlines() if line.strip()]
    if not avds:
        pytest.skip("no AVDs available")

    out_pcap = tmp_path / "capture.pcap"
    result = run_dynamic(
        FIXTURE_APK, avds[0], out_pcap, duration_sec=30,
        adb=adb, emulator=emulator,
    )

    assert result.ran is True
    assert isinstance(result.flows, list)
