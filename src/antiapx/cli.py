"""Command-line entry point for antiAPX.

Console script ``antiapx`` (declared in ``pyproject.toml``) dispatches to
:func:`main`. Three subcommands:

- ``scan`` — analyze an APK / zip through the full pipeline.
- ``ingest`` — pull a threat-intel feed into the reputation DB.
- ``lookup`` — query an indicator in the reputation DB.
"""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path

from antiapx.analyze.config import load_scoring_config
from antiapx.config import DEFAULT_CONFIG_PATH, AppConfig, load_config
from antiapx.pipeline import scan
from antiapx.report.browse import build_browser

VERSION = "0.1.0"


def _build_parser(config: AppConfig) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="antiapx",
        description="Batch APK malware network-traffic analysis.",
    )
    parser.add_argument("--version", action="version", version=f"antiapx {VERSION}")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging.")
    parser.add_argument("--quiet", action="store_true", help="Suppress non-error output.")
    parser.add_argument(
        "--app-config", type=Path, default=DEFAULT_CONFIG_PATH,
        help="App config JSON (tool paths + defaults).",
    )
    sub = parser.add_subparsers(dest="command")

    # --- scan ---------------------------------------------------------------
    scan_p = sub.add_parser("scan", help="Analyze an APK or a zip of APKs.")
    scan_p.add_argument("input", type=Path, help="Path to an .apk or a .zip of .apk files.")
    scan_p.add_argument(
        "--no-dynamic", action="store_true",
        help="Static analysis only; skip the emulator.",
    )
    scan_p.add_argument(
        "--dynamic-all", action="store_true",
        help="Run dynamic analysis on every sample, bypassing the static gate.",
    )
    scan_p.add_argument(
        "--explore", action="store_true",
        help="Drive the app UI with an agent (implies dynamic).",
    )
    scan_p.add_argument(
        "--decider", choices=["rule", "claude"], default="rule",
        help="Exploration decider (default: rule).",
    )
    scan_p.add_argument(
        "--max-steps", type=int, default=None,
        help="Max exploration steps (default: duration // 5).",
    )
    scan_p.add_argument(
        "--avd", default=config.avd,
        help="AVD name (default: $ANTIAPX_AVD or the first available).",
    )
    scan_p.add_argument("--out", type=Path, default=Path(config.out), help="Report output directory.")
    scan_p.add_argument("--db", type=Path, default=Path(config.db), help="SQLite index path.")
    scan_p.add_argument("--duration", type=int, default=config.duration, help="Seconds per sample (dynamic).")
    scan_p.add_argument("--pool", type=int, default=config.pool, help="Parallel workers for static analysis.")
    scan_p.add_argument("--adb", default=config.adb, help="adb binary path.")
    scan_p.add_argument("--emulator", default=config.emulator, help="emulator binary path.")
    scan_p.add_argument("--tshark", default=config.tshark, help="tshark binary path.")
    scan_p.add_argument("--dexpose", default=config.dexpose, help="dexpose binary path.")
    scan_p.add_argument("--clamav", default=config.clamav, help="clamscan binary path.")
    scan_p.add_argument("--no-index", action="store_true", help="Skip the SQLite index.")
    scan_p.add_argument("--json", action="store_true", help="Print report paths as a JSON array.")
    scan_p.add_argument(
        "--reverse-mode", choices=["auto", "agent"], default="auto",
        help="Reverse-engineering mode (default: auto).",
    )
    scan_p.add_argument(
        "--reverse-tasks", type=Path, default=None,
        help="Task-list config JSON for agent reverse mode.",
    )
    scan_p.add_argument(
        "--geoip", type=Path, default=Path(config.geoip) if config.geoip else None,
        help="Path to a MaxMind .mmdb GeoIP database (enables geoip_mismatch).",
    )
    scan_p.add_argument(
        "--scoring", type=Path, default=None,
        help="JSON scoring config (rule weights + tier thresholds).",
    )
    scan_p.add_argument(
        "--unpack", action="store_true",
        help="Dump the app's dex via frida-dexdump (deep forensics).",
    )
    scan_p.add_argument(
        "--mitm", action="store_true",
        help="MITM the app's traffic via mitmproxy (decrypt TLS).",
    )
    scan_p.add_argument(
        "--mitm-host", default="10.0.2.2",
        help="Host alias the emulator uses to reach mitmproxy (default 10.0.2.2).",
    )
    scan_p.add_argument(
        "--mitm-port", type=int, default=8080,
        help="mitmproxy listen port (default 8080).",
    )
    scan_p.add_argument(
        "--claude", default=config.claude,
        help="claude CLI path (agent reverse mode).",
    )
    scan_p.add_argument(
        "--reverse-timeout", type=int, default=300,
        help="Agent reverse timeout in seconds.",
    )
    scan_p.add_argument(
        "--reverse-max-retries", type=int, default=3,
        help="Agent reverse format-correction retries.",
    )

    # --- ingest --------------------------------------------------------------
    ingest_p = sub.add_parser("ingest", help="Ingest a threat-intel feed into the reputation DB.")
    ingest_p.add_argument("source", choices=["urlhaus", "otx", "abuseipdb", "sslbl"])
    ingest_p.add_argument("--db", type=Path, default=Path(config.db), help="SQLite DB path.")

    # --- lookup --------------------------------------------------------------
    lookup_p = sub.add_parser("lookup", help="Look up an indicator in the reputation DB.")
    lookup_p.add_argument("type", choices=["domain", "ip", "cert", "ja3", "ja4"])
    lookup_p.add_argument("value", help="The indicator to look up.")
    lookup_p.add_argument("--db", type=Path, default=Path(config.db), help="SQLite DB path.")
    lookup_p.add_argument("--json", action="store_true", help="Print rows as JSON.")

    # --- report --------------------------------------------------------------
    report_p = sub.add_parser("report", help="Aggregate / query analysis results.")
    report_p.add_argument("--db", type=Path, default=Path(config.db), help="SQLite index path.")
    report_p.add_argument(
        "--tier", choices=["clean", "suspicious", "malicious"],
        help="List samples of this tier (default: summary by tier).",
    )
    report_p.add_argument(
        "--indicator", help="List samples whose domain/ip/cert matches this value.",
    )
    report_p.add_argument("--json", action="store_true", help="Print as JSON.")

    # --- pcap ----------------------------------------------------------------
    pcap_p = sub.add_parser("pcap", help="Analyze a raw pcap capture (bypass traffic, no APK).")
    pcap_p.add_argument("input", type=Path, help="Path to a .pcap file.")
    pcap_p.add_argument("--db", type=Path, default=Path(config.db), help="SQLite DB path.")
    pcap_p.add_argument("--geoip", type=Path, default=Path(config.geoip) if config.geoip else None, help="MaxMind .mmdb GeoIP database.")
    pcap_p.add_argument("--tshark", default=config.tshark, help="tshark binary path.")
    pcap_p.add_argument("--json", action="store_true", help="Print the verdict as JSON.")

    # --- browse --------------------------------------------------------------
    browse_p = sub.add_parser("browse", help="Render the DB (+ report JSONs) into a browsable HTML file.")
    browse_p.add_argument("--db", type=Path, default=Path(config.db), help="SQLite index path.")
    browse_p.add_argument(
        "--reports", action="append", default=[], type=Path,
        help="Directory of <sha256>.json reports (repeatable).",
    )
    browse_p.add_argument("--out", type=Path, default=Path("browse.html"), help="HTML output path.")
    browse_p.add_argument("--lang", default="en", choices=["en", "zh"], help="Report language (default: en).")

    # --- library -------------------------------------------------------------
    lib_p = sub.add_parser("library", help="Build/query the traffic-intel library.")
    lib_sub = lib_p.add_subparsers(dest="library_action", required=True)

    build_p = lib_sub.add_parser("build", help="Aggregate indicators into the library table.")
    build_p.add_argument("--db", type=Path, default=Path(config.db), help="SQLite report DB path.")
    build_p.add_argument("--intel", type=Path, default=None, help="SQLite reputation DB (default: --db).")
    build_p.add_argument("--geoip", type=Path, default=None, help="MaxMind .mmdb GeoIP database.")
    build_p.add_argument("--min-samples", type=int, default=2, help="Candidate threshold (default 2).")

    list_p = lib_sub.add_parser("list", help="List library indicators.")
    list_p.add_argument("--db", type=Path, default=Path(config.db))
    list_p.add_argument("--type", choices=["domain", "ip", "cert", "ja3", "ja4"], default=None)
    list_p.add_argument("--verdict", choices=["malicious", "candidate", "benign", "observed"], default=None)
    list_p.add_argument("--min-samples", type=int, default=0)
    list_p.add_argument("--json", action="store_true")

    export_p = lib_sub.add_parser("export", help="Export the library.")
    export_p.add_argument("--db", type=Path, default=Path(config.db))
    export_p.add_argument("--format", choices=["hosts", "json", "csv"], default="hosts")
    export_p.add_argument("--type", choices=["domain", "ip", "cert", "ja3", "ja4"], default=None)
    export_p.add_argument("--verdict", choices=["malicious", "candidate", "benign", "observed"], default=None)

    judge_p = lib_sub.add_parser("judge", help="Use an agent (claude) to judge which domains are malicious.")
    judge_p.add_argument("--db", type=Path, default=Path(config.db))
    judge_p.add_argument("--claude", default=config.claude, help="claude CLI path.")
    judge_p.add_argument("--timeout", type=int, default=300, help="Agent timeout in seconds.")
    judge_p.add_argument("--max-domains", type=int, default=50, help="Max domains to judge.")
    judge_p.add_argument("--verdict", choices=["malicious", "candidate", "benign", "observed"], default="candidate")

    # --- signature -----------------------------------------------------------
    sig_p = sub.add_parser("signature", help="Generate ClamAV signatures (.hdb/.ndb) from APKs.")
    sig_p.add_argument("input", type=Path, help="An .apk, a directory of APKs, or a .zip.")
    sig_p.add_argument("--name", required=True, help="Malware family name (e.g. Android.Trojan.Foo).")
    sig_p.add_argument("--out-dir", type=Path, default=Path("signatures"), help="Output directory.")
    sig_p.add_argument("--type", default="both", choices=["hdb", "ndb", "both"], help="Signature types to generate.")

    return parser


def _scan(args) -> int:
    decider = None
    if args.explore and args.decider == "claude":
        from antiapx.dynamic.explore import ClaudeDecider

        decider = ClaudeDecider(claude=args.claude)
    elif args.decider == "claude":
        logging.warning("--decider claude has no effect without --explore")
    if args.reverse_tasks and args.reverse_mode != "agent":
        logging.warning("--reverse-tasks is ignored unless --reverse-mode agent")

    reports = scan(
        args.input,
        dynamic=(not args.no_dynamic) or args.explore,
        dynamic_all=args.dynamic_all,
        out_dir=args.out,
        db_path=args.db,
        duration_sec=args.duration,
        pool=args.pool,
        explore=args.explore,
        decider=decider,
        max_steps=args.max_steps,
        avd=args.avd,
        adb=args.adb,
        emulator=args.emulator,
        tshark=args.tshark,
        dexpose=args.dexpose,
        clamav=args.clamav,
        index=not args.no_index,
        reverse_mode=args.reverse_mode,
        reverse_tasks=args.reverse_tasks,
        geoip=args.geoip,
        config=load_scoring_config(args.scoring),
        unpack=args.unpack,
        mitm=args.mitm,
        claude=args.claude,
        reverse_timeout=args.reverse_timeout,
        reverse_max_retries=args.reverse_max_retries,
        mitm_host=args.mitm_host,
        mitm_port=args.mitm_port,
    )

    if args.json:
        print(json.dumps([str(p) for p in reports]))
    elif not args.quiet:
        for p in reports:
            print(p)
    return 0


def _ingest(args) -> int:
    from antiapx.intel.feeds import ingest_feed
    from antiapx.intel.repo import ReputationDB

    db = ReputationDB(str(args.db))
    added = ingest_feed(args.source, db)
    if not args.quiet:
        print(f"ingested {added} indicators from {args.source}")
    return 0


def _lookup(args) -> int:
    from antiapx.intel.repo import ReputationDB

    db = ReputationDB(str(args.db))
    rows = db.lookup(args.type, args.value)
    if args.json:
        print(json.dumps(rows, indent=2))
    elif not args.quiet:
        for row in rows:
            print(f"{row['type']} {row['indicator']} [{row['source']}] -> {row['verdict']}")
    return 0


def _report(args) -> int:
    import sqlite3

    conn = sqlite3.connect(str(args.db))
    try:
        try:
            if args.indicator:
                rows = conn.execute(
                    "SELECT DISTINCT sample_sha256 FROM sample_indicators WHERE value = ?",
                    (args.indicator,),
                ).fetchall()
                out = [r[0] for r in rows]
                if args.json:
                    print(json.dumps(out))
                else:
                    for sha in out:
                        print(sha)
            elif args.tier:
                rows = conn.execute(
                    "SELECT sha256, score FROM reports WHERE tier = ? ORDER BY score DESC",
                    (args.tier,),
                ).fetchall()
                if args.json:
                    print(json.dumps([{"sha256": r[0], "score": r[1]} for r in rows]))
                else:
                    for r in rows:
                        print(f"{r[0]}  score={r[1]}")
            else:
                rows = conn.execute(
                    "SELECT tier, COUNT(*), ROUND(AVG(score), 1) "
                    "FROM reports GROUP BY tier ORDER BY tier",
                ).fetchall()
                if args.json:
                    print(json.dumps(
                        [{"tier": r[0], "count": r[1], "avg_score": r[2]} for r in rows]
                    ))
                else:
                    for r in rows:
                        print(f"{r[0]:<12} count={r[1]}  avg_score={r[2]}")
        except sqlite3.OperationalError:
            if not args.quiet:
                print("no results (database is empty or missing tables)")
    finally:
        conn.close()
    return 0


def _pcap(args) -> int:
    from antiapx.geoip import load_geoip
    from antiapx.intel.repo import ReputationDB
    from antiapx.pipeline import analyze_pcap

    db = ReputationDB(str(args.db))
    geoip = load_geoip(args.geoip) if args.geoip else None
    verdict = analyze_pcap(args.input, db, geoip=geoip, tshark=args.tshark)
    if args.json:
        print(json.dumps({
            "score": verdict.score,
            "tier": verdict.tier,
            "rules_triggered": [r.rule for r in verdict.rules_triggered],
            "intel_matches": [m.indicator for m in verdict.intel_matches],
        }, indent=2))
    elif not args.quiet:
        print(f"tier={verdict.tier} score={verdict.score}")
        for r in verdict.rules_triggered:
            print(f"  rule: {r.rule} — {r.evidence}")
    return 0


def _browse(args) -> int:
    try:
        out = build_browser(args.db, args.reports or [], args.out, lang=args.lang)
    except (sqlite3.OperationalError, OSError) as exc:
        print(f"browse failed: {exc}", file=sys.stderr)
        return 1
    if not args.quiet:
        print(out)
    return 0


def _library(args) -> int:
    from antiapx.geoip import load_geoip
    from antiapx.intel.library import build_library, export_library, list_library

    if args.library_action == "build":
        geoip = load_geoip(args.geoip) if args.geoip else None
        n = build_library(args.db, args.intel, geoip=geoip, min_samples=args.min_samples)
        if not args.quiet:
            print(f"built library: {n} indicators")
        return 0
    if args.library_action == "list":
        rows = list_library(
            args.db, type=args.type, verdict=args.verdict,
            min_samples=args.min_samples,
        )
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                av = r.get("agent_verdict") or ""
                print(
                    f'{r["verdict"]:<10} {r["type"]:<7} {r["value"]:<40} '
                    f'samples={r["sample_count"]} geoip={r["geoip_country"] or "-"} '
                    f'agent={av or "-"}'
                )
        return 0
    if args.library_action == "export":
        text = export_library(
            args.db, format=args.format, type=args.type, verdict=args.verdict,
        )
        if not args.quiet:
            print(text)
        return 0
    if args.library_action == "judge":
        from antiapx.intel.judge import judge_domains
        n = judge_domains(
            args.db, claude=args.claude, timeout=args.timeout,
            max_domains=args.max_domains, verdict=args.verdict,
        )
        if not args.quiet:
            print(f"judged {n} domains")
        return 0
    return 2


def _signature(args) -> int:
    import tempfile

    from antiapx.static.signature import write_signature_db

    if args.input.is_dir():
        apk_paths = sorted(args.input.glob("*.apk"))
    elif args.input.suffix.lower() == ".zip":
        from antiapx.pipeline import _collect_apks
        with tempfile.TemporaryDirectory(prefix="antiapx-") as tmp:
            apk_paths = _collect_apks(args.input, tmp)
    else:
        apk_paths = [args.input]

    if not apk_paths:
        print("no APKs found", file=sys.stderr)
        return 1

    types = ("hdb", "ndb") if args.type == "both" else (args.type,)
    written = write_signature_db(apk_paths, args.name, args.out_dir, types=types)
    if not args.quiet:
        for p in written:
            print(p)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code.

    ``--help``/``--version`` and argparse usage errors surface as ``SystemExit``
    from ``parse_args``; these are converted to their exit code so callers (and
    the tests) observe a plain ``int`` rather than an exception.
    """
    # Pre-parse --app-config so the config file can be loaded before the rest
    # of the parser is built (its values become the CLI defaults).
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--app-config", type=Path, default=DEFAULT_CONFIG_PATH)
    pre_args, _ = pre.parse_known_args(argv)
    config = load_config(pre_args.app_config)

    parser = _build_parser(config)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)

    if args.command == "scan":
        return _scan(args)
    if args.command == "ingest":
        return _ingest(args)
    if args.command == "lookup":
        return _lookup(args)
    if args.command == "report":
        return _report(args)
    if args.command == "pcap":
        return _pcap(args)
    if args.command == "browse":
        return _browse(args)
    if args.command == "library":
        return _library(args)
    if args.command == "signature":
        return _signature(args)

    parser.print_help()
    return 2
