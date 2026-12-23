"""End-to-end scan pipeline (Task 10).

``scan`` batches a single APK or a zip of APKs through the whole analysis
chain: inspect → dedupe → static extraction → pre-filter gate → (optional)
dynamic emulator capture → analyze → report + SQLite index.

``pool`` controls the parallel workers for the static phase; the dynamic
(emulator) phase still runs serially.
"""

from __future__ import annotations

import functools
import logging
import os
import subprocess
import tempfile
import zipfile
from pathlib import Path

from antiapx.analyze.engine import analyze
from antiapx.dynamic.engine import run_dynamic
from antiapx.geoip import load_geoip
from antiapx.intel.repo import ReputationDB
from antiapx.model import DynamicResult, Report, SampleInfo, StaticResult, Verdict
from antiapx.parse.pcap import parse_pcap
from antiapx.parse.summary import summarize_flows
from antiapx.report.writer import index_report, write_report
from antiapx.reverse.agent import run_agent_reverse
from antiapx.reverse.tasks import auto_reverse, load_tasks
from antiapx.static.engine import extract_static
from antiapx.static.gate import should_run_dynamic
from antiapx.static.sample import inspect_sample

logger = logging.getLogger(__name__)


def _collect_apks(input_path: Path, tmpdir: str) -> list[Path]:
    """Return real file paths for every APK in ``input_path``.

    A single ``.apk`` is returned as-is. A ``.zip`` archive is unpacked into
    ``tmpdir`` and each ``.apk`` entry is returned (non-APK and path-traversal
    entries are skipped).
    """
    input_path = Path(input_path)
    if input_path.suffix.lower() == ".zip":
        apks: list[Path] = []
        with zipfile.ZipFile(input_path) as zf:
            for info in zf.infolist():
                name = info.filename
                if info.is_dir() or not name.lower().endswith(".apk"):
                    continue
                parts = name.replace("\\", "/").split("/")
                if any(p in ("", ".", "..") for p in parts) or name.startswith("/"):
                    continue
                # skip symlink members (a crafted zip could point at a host file)
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    continue
                zf.extract(info, tmpdir)
                apks.append(Path(tmpdir) / name)
        return apks
    return [input_path]


def _static_worker(apk: Path, dexpose: str = "dexpose", clamav: str = "clamav"):
    """(sha256, SampleInfo, StaticResult) for one APK — a picklable worker for
    the process pool (static inspection is CPU-bound and shares no state)."""
    sample = inspect_sample(apk)
    static = extract_static(apk, dexpose=dexpose, clamav=clamav)
    return sample.sha256, sample, static


def _pick_avd(emulator: str = "emulator") -> str | None:
    """First AVD name from ``ANTIAPX_AVD`` or ``emulator -list-avds``, else None."""
    env = os.environ.get("ANTIAPX_AVD")
    if env:
        return env
    try:
        out = subprocess.run(
            [emulator, "-list-avds"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None
    for line in out.stdout.splitlines():
        if line.strip():
            return line.strip()
    return None


def _enrich_flows_geoip(flows, geoip) -> None:
    """Set ``flow.country`` from GeoIP for each flow's ``dst_ip`` (in place)."""
    if geoip is None:
        return
    for flow in flows:
        flow.country = geoip.country(flow.dst_ip)


def scan(
    input_path: Path,
    *,
    dynamic: bool,
    dynamic_all: bool = False,
    out_dir: Path,
    db_path: Path,
    duration_sec: int = 180,
    pool: int = 1,
    explore: bool = False,
    decider=None,
    max_steps: int | None = None,
    avd: str | None = None,
    adb: str = "adb",
    emulator: str = "emulator",
    tshark: str = "tshark",
    dexpose: str = "dexpose",
    clamav: str = "clamav",
    index: bool = True,
    reverse_mode: str = "auto",
    reverse_tasks: Path | None = None,
    claude: str = "claude",
    reverse_timeout: int = 300,
    reverse_max_retries: int = 3,
    geoip: Path | None = None,
    unpack: bool = False,
    mitm: bool = False,
    mitm_host: str = "10.0.2.2",
    mitm_port: int = 8080,
    config=None,
) -> list[Path]:
    """Analyze every APK in ``input_path`` and return the written report paths.

    ``dynamic`` enables the emulator capture path for samples that pass the
    static pre-filter gate; otherwise every sample is static-only
    (``dynamic.ran == false``). Results are written as JSON to ``out_dir`` and
    indexed into the SQLite ``reports`` table at ``db_path``. Samples are
    deduplicated by ``sha256`` within a single run.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    db = ReputationDB(str(db_path))
    reports: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="antiapx-") as tmpdir:
        apk_paths = _collect_apks(input_path, tmpdir)

        # Phase 1: static inspection + extraction (parallel when pool > 1),
        # deduplicated by sha256.
        unique: dict[str, tuple[SampleInfo, StaticResult, Path]] = {}
        if pool > 1 and len(apk_paths) > 1:
            from concurrent.futures import ProcessPoolExecutor

            with ProcessPoolExecutor(max_workers=pool) as ex:
                for apk, (sha256, sample, static) in zip(
                    apk_paths, ex.map(functools.partial(_static_worker, dexpose=dexpose, clamav=clamav), apk_paths)
                ):
                    unique.setdefault(sha256, (sample, static, apk))
        else:
            for apk in apk_paths:
                sample = inspect_sample(apk)
                static = extract_static(apk, dexpose=dexpose, clamav=clamav)
                unique.setdefault(sample.sha256, (sample, static, apk))

        # Phase 2 (serial): gate → dynamic → reverse → analyze → report → index.
        tasks = load_tasks(reverse_tasks) if reverse_mode == "agent" else None
        geoip_db = load_geoip(geoip) if geoip else None
        for sample, static, apk in unique.values():
            if dynamic and (dynamic_all or should_run_dynamic(static, db, apkid=sample.apkid)):
                chosen_avd = avd or _pick_avd(emulator)
                if chosen_avd is None:
                    dynamic_result = DynamicResult(ran=False, duration_sec=0.0, flows=[])
                else:
                    pcap = out_dir / f"{sample.sha256}.pcap"
                    dynamic_result = run_dynamic(
                        apk,
                        chosen_avd,
                        pcap,
                        duration_sec,
                        adb=adb,
                        emulator=emulator,
                        explore=explore,
                        decider=decider,
                        max_steps=max_steps,
                        tshark=tshark,
                        unpack=unpack,
                        mitm=mitm,
                        mitm_host=mitm_host,
                        mitm_port=mitm_port,
                    )
            else:
                dynamic_result = DynamicResult(ran=False, duration_sec=0.0, flows=[])

            _enrich_flows_geoip(dynamic_result.flows, geoip_db)
            verdict = analyze(static, dynamic_result, db, geoip=geoip_db, config=config)

            # Self-growth: record newly-observed indicators for first-seen
            # tracking (feeds the `newly_observed_cert` rule). Verdict "observed"
            # is neutral — intel matching and the pre-filter gate ignore it.
            for d in static.domains:
                db.add("domain", d, "self", "observed")
            for cert in static.embedded_certs:
                db.add("cert", cert.sha256_fp, "self", "observed")
            for flow in dynamic_result.flows:
                if flow.domain:
                    db.add("domain", flow.domain, "self", "observed")
                if flow.proto != "dns":
                    db.add("ip", flow.dst_ip, "self", "observed")
                if (
                    flow.tls is not None
                    and flow.tls.server_cert is not None
                    and flow.tls.server_cert.sha256_fp
                ):
                    db.add("cert", flow.tls.server_cert.sha256_fp, "self", "observed")
                if flow.tls is not None and flow.tls.ja3:
                    db.add("ja3", flow.tls.ja3, "self", "observed")
                if flow.tls is not None and flow.tls.ja4:
                    db.add("ja4", flow.tls.ja4, "self", "observed")

            if reverse_mode == "agent":
                reverse = run_agent_reverse(
                    apk,
                    sample,
                    static,
                    tasks or [],
                    claude=claude,
                    timeout=reverse_timeout,
                    max_retries=reverse_max_retries,
                )
            else:
                reverse = auto_reverse(sample, static)

            report = Report(
                sample=sample,
                static=static,
                dynamic=dynamic_result,
                verdict=verdict,
                reverse=reverse,
            )
            reports.append(write_report(report, out_dir))
            if index:
                index_report(report, str(db_path))

    return reports


def analyze_pcap(pcap_path: Path, db: ReputationDB, *, geoip=None, tshark: str = "tshark", config=None) -> Verdict:
    """Score a raw pcap capture (e.g. mirrored/bypass traffic) with no APK.

    Reuses :func:`antiapx.parse.pcap.parse_pcap` and
    :func:`antiapx.analyze.engine.analyze`: the capture is normalized into
    flows and scored by the dynamic rules + intel matching against ``db``.
    Static rules (which need APK context) simply do not fire. Never raises: a
    missing/corrupt capture (or absent tshark) degrades to an empty-flow verdict.
    """
    try:
        flows = parse_pcap(pcap_path, tshark=tshark)
    except Exception as exc:
        logger.warning("pcap parse failed for %s: %s", pcap_path, exc)
        flows = []
    _enrich_flows_geoip(flows, geoip)
    dynamic = DynamicResult(
        ran=True, duration_sec=0.0, flows=flows,
        traffic_summary=summarize_flows(flows),
    )
    return analyze(StaticResult(), dynamic, db, geoip=geoip, config=config)
