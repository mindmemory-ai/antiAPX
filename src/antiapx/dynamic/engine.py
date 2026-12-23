"""Dynamic analysis engine (Task 7): AVD install -> launch -> capture.

``run_dynamic`` boots an Android emulator with ``-tcpdump <out_pcap>`` so the
capture starts at boot, waits for ``sys.boot_completed``, installs and launches
the APK's main activity, waits ``duration_sec``, tears the emulator down, and
normalizes the capture with :func:`antiapx.parse.pcap.parse_pcap`.

Every step is defensive: boot timeout, install failure, emulator start failure
or a parse error all degrade to ``DynamicResult(ran=False)`` — this function
never raises.
"""

from __future__ import annotations

import logging
import re
import subprocess
import time
from pathlib import Path

from ..model import DynamicResult
from ..parse.pcap import parse_pcap
from ..parse.summary import summarize_flows

logger = logging.getLogger(__name__)

_BOOT_TIMEOUT_SEC = 600
_BOOT_POLL_INTERVAL_SEC = 1
_WAIT_FOR_DEVICE_TIMEOUT_SEC = 30
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_.]+$")
_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _launch_emulator(emulator: str, avd_name: str, out_pcap: Path):
    """Start the emulator headless with packet capture enabled.

    The ``-tcpdump`` launch flag makes the emulator capture all traffic to
    ``out_pcap`` for the whole run, so the capture starts at boot, before any
    app traffic.
    """
    cmd = [
        emulator, "-avd", avd_name,
        "-no-window", "-no-audio", "-no-boot-anim", "-no-snapshot",
        "-tcpdump", str(out_pcap),
    ]
    return subprocess.Popen(
        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


def _wait_for_boot(adb: str, proc) -> None:
    """Block until the device reports ``sys.boot_completed == 1``.

    Both phases are bounded: ``adb wait-for-device`` gets a ``timeout`` and
    ``proc.poll()`` is re-checked every iteration, so an emulator that never
    starts (bad AVD, missing system image, in-use AVD, no KVM) or that dies
    mid-boot degrades to ``ran=False`` instead of hanging forever.
    """
    deadline = time.monotonic() + _BOOT_TIMEOUT_SEC
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError("emulator exited before boot completed")
        try:
            subprocess.run(
                [adb, "wait-for-device"], check=True,
                timeout=_WAIT_FOR_DEVICE_TIMEOUT_SEC,
            )
        except subprocess.TimeoutExpired:
            continue
        boot = subprocess.run(
            [adb, "shell", "getprop", "sys.boot_completed"],
            capture_output=True, text=True,
        )
        if (boot.stdout or "").strip() == "1":
            return
        time.sleep(_BOOT_POLL_INTERVAL_SEC)
    raise TimeoutError("emulator boot timed out")


def _get_package(apk_path: Path) -> str:
    """Package name from the APK manifest via androguard."""
    from androguard.core.apk import APK

    return APK(str(apk_path)).get_package()


def _app_running(adb: str, package: str) -> bool:
    """True if the app's process is still alive (no anti-emulator exit / crash)."""
    out = subprocess.run(
        [adb, "shell", "pidof", package],
        capture_output=True, text=True, timeout=30, check=False,
    )
    return bool(out.stdout.strip())


def _install(adb: str, apk_path: Path) -> None:
    subprocess.run(
        [adb, "install", "-r", str(apk_path)],
        capture_output=True, check=True,
    )


def _component_name(package: str, name: str) -> str:
    """Resolve a manifest component name to ``package/Class`` for ``am``."""
    if not name:
        return ""
    if name.startswith("."):
        return f"{package}/{package}{name}"
    if "." not in name:
        return f"{package}/{package}.{name}"
    return f"{package}/{name}"


def _manifest_components(apk_path: Path, package: str) -> dict:
    """Launch candidates from the manifest: the launcher activity plus exported
    services/activities (as ``package/Class`` component strings).

    Real malware often has no MAIN/LAUNCHER activity; its payload is triggered
    by exported services or a BOOT_COMPLETED receiver instead.
    """
    from androguard.core.apk import APK

    apk = APK(str(apk_path))
    root = apk.get_android_manifest_xml()
    launcher = apk.get_main_activity()
    services, activities = [], []
    for el in root.iter("service"):
        if el.get(_ANDROID_NS + "exported") == "true":
            c = _component_name(package, el.get(_ANDROID_NS + "name", "") or "")
            if c:
                services.append(c)
    for el in root.iter("activity"):
        if el.get(_ANDROID_NS + "exported") == "true":
            c = _component_name(package, el.get(_ANDROID_NS + "name", "") or "")
            if c:
                activities.append(c)
    return {
        "launcher": _component_name(package, launcher) if launcher else None,
        "services": services,
        "activities": activities,
    }


def _launch(adb: str, apk_path: Path, package: str) -> None:
    """Start the app, falling back to its exported services / a BOOT broadcast /
    exported activities when the sample has no launcher activity."""

    def _ok(cmd) -> bool:
        return subprocess.run(cmd, capture_output=True, timeout=60).returncode == 0

    # Normal apps: launch via the MAIN/LAUNCHER intent.
    if _ok([adb, "shell", "monkey", "-p", package,
            "-c", "android.intent.category.LAUNCHER", "1"]):
        return

    # No launcher activity: trigger the app through its other entry points.
    comps = _manifest_components(apk_path, package)
    for svc in comps["services"]:
        _ok([adb, "shell", "am", "startservice", "-n", svc])
    _ok([adb, "shell", "am", "broadcast", "-a",
         "android.intent.action.BOOT_COMPLETED", "-p", package])
    for act in comps["activities"]:
        _ok([adb, "shell", "am", "start", "-n", act])


def _teardown(adb: str, proc) -> None:
    """Best-effort emulator shutdown; never raises."""
    if proc is None:
        return
    try:
        subprocess.run(
            [adb, "emu", "kill"], capture_output=True, timeout=30
        )
    except Exception:
        pass
    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=30)
    except Exception:
        pass


def run_dynamic(
    apk_path: Path,
    avd_name: str,
    out_pcap: Path,
    duration_sec: int,
    *,
    adb: str = "adb",
    emulator: str = "emulator",
    explore: bool = False,
    decider=None,
    max_steps: int | None = None,
    tshark: str = "tshark",
    unpack: bool = False,
    mitm: bool = False,
    mitm_host: str = "10.0.2.2",
    mitm_port: int = 8080,
) -> DynamicResult:
    """Boot an AVD, install/launch ``apk_path``, capture and parse traffic.

    When ``explore`` is True, the fixed ``duration_sec`` wait is replaced by the
    agent-driven UI exploration loop (:mod:`antiapx.dynamic.explore`) driven by
    ``decider`` (defaults to :class:`~antiapx.dynamic.explore.RuleBasedDecider`),
    which taps through the app to trigger interaction-gated network behavior.

    Returns ``DynamicResult(ran=True, ...)`` with the normalized flows on
    success, or ``DynamicResult(ran=False, duration_sec=0.0, flows=[])`` on any
    failure. Never raises.
    """
    proc = None
    try:
        start = time.monotonic()
        proc = _launch_emulator(emulator, avd_name, out_pcap)
        _wait_for_boot(adb, proc)
        package = _get_package(apk_path)
        if not package or not _PACKAGE_RE.match(package):
            raise ValueError(f"invalid package name: {package!r}")
        _install(adb, apk_path)
        _launch(adb, apk_path, package)

        # Optional B-path setup: dex unpack + MITM proxy (both degrade gracefully).
        unpacked_urls: list[str] = []
        unpacked_domains: list[str] = []
        mitm_proxy = None
        mitm_flows = ""
        if unpack:
            from .unpack import dump_dex, extract_dex_indicators

            dex_dir = out_pcap.parent / f"{package}_dex"
            dex_paths = dump_dex(package, dex_dir)
            unpacked_urls, unpacked_domains = extract_dex_indicators(dex_paths)
        if mitm:
            from .mitm import MitmProxy

            mitm_proxy = MitmProxy(
                host=mitm_host, port=mitm_port,
                flow_file=out_pcap.parent / "mitm_flows.mitm",
            )
            try:
                mitm_proxy.start()
                mitm_proxy.set_proxy(adb)
                mitm_proxy.install_ca(adb)
                mitm_flows = str(mitm_proxy.flows)
            except Exception as exc:
                logger.warning("MITM setup failed: %s", exc)
                mitm_proxy = None

        if explore:
            from .explore import RuleBasedDecider, explore as run_explore

            run_explore(
                adb,
                decider or RuleBasedDecider(),
                max_steps=max_steps or max(1, duration_sec // 5),
                pcap_path=out_pcap,
                is_alive=lambda: _app_running(adb, package),
            )
        else:
            time.sleep(duration_sec)
        # Check liveness BEFORE teardown — the emulator is killed below.
        error = None
        if not _app_running(adb, package):
            error = "app process exited during run (possible anti-emulator detection or crash)"
        if mitm_proxy is not None:
            mitm_proxy.clear_proxy(adb)
            mitm_proxy.stop()
        _teardown(adb, proc)
        proc = None
        try:
            flows = parse_pcap(out_pcap, tshark=tshark)
        except Exception as exc:
            flows = []
            error = f"pcap parse failed: {exc}"
        elapsed = time.monotonic() - start
        return DynamicResult(
            ran=True, duration_sec=elapsed, flows=flows, error=error,
            unpacked_urls=unpacked_urls, unpacked_domains=unpacked_domains,
            mitm_flows=mitm_flows,
            traffic_summary=summarize_flows(flows),
        )
    except Exception as exc:
        return DynamicResult(ran=False, duration_sec=0.0, flows=[], error=str(exc))
    finally:
        if proc is not None:
            _teardown(adb, proc)
