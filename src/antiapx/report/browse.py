"""DB browser: load the SQLite index + report JSONs and merge them into rows.

``_load_db`` reads the ``reports`` and ``sample_indicators`` tables.
``_load_reports`` collects ``<sha256>.json`` reports across one or more
directories. ``_build_rows`` merges the two per-sha256, carrying the full
``static``/``dynamic``/``verdict`` sections so the rendered HTML can show the
complete protocol features (flows, JA3/JA3S, certs, HTTP, DNS, timing) and the
full static report (permissions, components, URLs, IPs, embedded certs, secrets).
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from html import escape
from pathlib import Path

from antiapx.parse.summary import summarize_flows
from antiapx.report.l10n import get_l10n


def _load_db(db_path: str | Path) -> tuple[dict, dict]:
    """Return ``(samples, indicators)``.

    ``samples[sha256] = {"tier", "score"}``;
    ``indicators[sha256] = [(type, value), ...]``.
    """
    samples: dict[str, dict] = {}
    indicators: dict[str, list] = {}
    conn = sqlite3.connect(str(db_path))
    try:
        for sha, tier, score in conn.execute(
            "SELECT sha256, tier, score FROM reports"
        ):
            samples[sha] = {"tier": tier, "score": score}
        for sha, type_, value in conn.execute(
            "SELECT sample_sha256, type, value FROM sample_indicators"
        ):
            indicators.setdefault(sha, []).append((type_, value))
    finally:
        conn.close()
    return samples, indicators


def _load_reports(report_dirs: list[str | Path]) -> dict[str, dict]:
    """Map ``sha256 -> report dict`` from every ``<sha256>.json`` in the dirs.

    The filename stem is the canonical sha256 (it is how reports are written).
    A malformed JSON file is skipped.
    """
    reports: dict[str, dict] = {}
    for d in report_dirs:
        for p in Path(d).glob("*.json"):
            try:
                reports[p.stem] = json.loads(p.read_text())
            except (json.JSONDecodeError, OSError):
                continue
    return reports


def _load_library(db_path: str | Path) -> list[dict]:
    """Read the ``library`` table (empty list when missing/absent)."""
    conn = sqlite3.connect(str(db_path))
    try:
        existing = {r[1] for r in conn.execute("PRAGMA table_info(library)")}
    except sqlite3.OperationalError:
        return []
    cols = ["type", "value", "verdict", "sample_count", "geoip_country"]
    for extra in ("sources", "agent_verdict"):
        if extra in existing:
            cols.append(extra)
    try:
        return [
            dict(zip(cols, row))
            for row in conn.execute(
                f"SELECT {', '.join(cols)} FROM library ORDER BY sample_count DESC, value"
            )
        ]
    except sqlite3.OperationalError:
        return []
    finally:
        conn.close()


def _build_library_rows(library, indicators, reports) -> list[dict]:
    """Attach to each library entry the list of samples that hit its indicator."""
    rev: dict[tuple, set] = {}
    for sha, inds in indicators.items():
        for type_, value in inds:
            rev.setdefault((type_, value), set()).add(sha)

    out: list[dict] = []
    for entry in library:
        sample_list = []
        for sha in sorted(rev.get((entry["type"], entry["value"]), set())):
            pkg = ""
            rep = reports.get(sha, {})
            if rep:
                pkg = rep.get("sample", {}).get("package", "") or ""
            sample_list.append({"sha256": sha, "package": pkg})
        entry["samples"] = sample_list
        out.append(entry)
    return out


def _build_rows(samples: dict, indicators: dict, reports: dict) -> list[dict]:
    """Merge DB index + report JSONs into one dict per sample.

    The row carries the summary columns (for the table) plus the full
    ``sample``/``static``/``dynamic``/``verdict``/``reverse`` sections, the raw
    indicators, a computed ``summary`` and a ``search_text`` for cross-sample
    IOC search, so the detail view can render the complete report.
    """
    rows: list[dict] = []
    for sha in sorted(samples):
        info = samples[sha]
        inds = indicators.get(sha, [])
        rep = reports.get(sha, {})
        static = rep.get("static", {}) or {}
        dynamic = rep.get("dynamic", {}) or {}
        verdict = rep.get("verdict", {}) or {}
        sample = rep.get("sample", {}) or {}
        reverse = rep.get("reverse", {}) or {}
        flows = dynamic.get("flows", []) or []
        secrets = static.get("secrets", []) or []
        # Prefer the stored traffic_summary (new reports); recompute as a
        # fallback for reports written before the field existed.
        summary = dynamic.get("traffic_summary") or summarize_flows(flows)

        search_bits = [
            sample.get("package", "") or "", sha,
            *[v for t, v in inds if t == "domain"],
            *[v for t, v in inds if t == "cert"],
            *summary.get("ja3", []),
            *summary.get("ja3s", []),
            *summary.get("ja4", []),
        ]
        search_text = " ".join(str(b) for b in search_bits)

        rows.append({
            "sha256": sha,
            "package": sample.get("package", "") or "",
            "tier": info["tier"],
            "score": info["score"],
            "n_domains": sum(1 for t, _ in inds if t == "domain"),
            "n_certs": sum(1 for t, _ in inds if t == "cert"),
            "n_secrets": len(secrets),
            "n_flows": len(flows),
            "sample": sample,
            "static": static,
            "dynamic": dynamic,
            "verdict": verdict,
            "reverse": reverse,
            "indicators": inds,
            "summary": summary,
            "search_text": search_text,
        })
    return rows


def _tier_label(tier: str, t: dict) -> str:
    return t.get("tier_" + tier, tier)


def _verdict_label(verdict: str, t: dict) -> str:
    return t.get("verdict_" + verdict, verdict)


def _collapsible_list(title: str, items: list) -> str:
    """A native <details> block listing ``items`` (empty -> empty string)."""
    if not items:
        return ""
    body = "".join(f"<li>{escape(str(i))}</li>" for i in items)
    return (
        f'<details><summary>{title} ({len(items)})</summary>'
        f'<ul>{body}</ul></details>'
    )


def _certs_table(certs: list, t: dict) -> str:
    if not certs:
        return ""
    rows = []
    for c in certs:
        rows.append(
            f'<tr><td>{escape(c.get("subject", "") or "-")}</td>'
            f'<td>{escape(c.get("issuer", "") or "-")}</td>'
            f'<td class="muted">{escape((c.get("sha256_fp") or "")[:16])}…</td></tr>'
        )
    return (
        f'<div class="sec"><b>{t["embedded_certs"]}:</b><table class="mini"><thead>'
        f'<tr><th>{t["subject"]}</th><th>{t["issuer"]}</th><th>{t["sha256_fp"]}</th></tr></thead><tbody>'
        + "".join(rows) + "</tbody></table></div>"
    )


def _secrets_table(secrets: list, t: dict) -> str:
    if not secrets:
        return ""
    rows = []
    for s in secrets:
        rows.append(
            f'<tr><td>{escape(s.get("rule", "") or "-")}</td>'
            f'<td><code>{escape(s.get("secret_masked", "") or "-")}</code></td>'
            f'<td class="muted">{escape(s.get("file", "") or "-")}</td></tr>'
        )
    return (
        f'<div class="sec"><b>{t["secrets"]}:</b><table class="mini"><thead>'
        f'<tr><th>{t["rule"]}</th><th>{t["masked"]}</th><th>{t["file"]}</th></tr></thead><tbody>'
        + "".join(rows) + "</tbody></table></div>"
    )


def _clamav_table(clamav: list, t: dict) -> str:
    if not clamav:
        return ""
    rows = []
    for c in clamav:
        rows.append(
            f'<tr><td>{escape(c.get("family", "") or "-")}</td>'
            f'<td><code>{escape(c.get("signature", "") or "-")}</code></td>'
            f'<td class="muted">{escape(c.get("file", "") or "-")}</td></tr>'
        )
    return (
        f'<div class="sec"><b>{t["clamav_detections"]}:</b><table class="mini"><thead>'
        f'<tr><th>{t["family"]}</th><th>{t["signature"]}</th><th>{t["file"]}</th></tr></thead><tbody>'
        + "".join(rows) + "</tbody></table></div>"
    )


def _flows_table(flows: list, t: dict) -> str:
    """A per-flow table of protocol features (TLS/JA3/cert validity, HTTP+UA,
    DNS queries+answers, bytes, duration)."""
    if not flows:
        return f'<div class="muted">{t["no_flows"]}</div>'
    rows = []
    for f in flows:
        proto = escape(f.get("proto", "") or "-")
        src = escape(f.get("src_ip", "") or "-")
        dst = escape(f.get("dst_ip", "") or "-")
        port = f.get("dst_port", "")
        dom = escape(f.get("domain", "") or "")
        country = f.get("country") or ""
        timing = f.get("timing", {}) or {}
        tx = timing.get("tx_bytes", 0) or 0
        rx = timing.get("rx_bytes", 0) or 0
        dur = ""
        if timing.get("last_seen") is not None and timing.get("first_seen") is not None:
            dur = timing["last_seen"] - timing["first_seen"]

        tls = f.get("tls") or {}
        feat: list[str] = []
        if tls:
            if tls.get("version"):
                feat.append(escape(tls["version"]))
            if tls.get("ja3"):
                feat.append(f'JA3={escape(str(tls["ja3"]))}')
            if tls.get("ja3s"):
                feat.append(f'JA3S={escape(str(tls["ja3s"]))}')
            if tls.get("ja4"):
                feat.append(f'JA4={escape(str(tls["ja4"]))}')
            cert = tls.get("server_cert") or {}
            if cert.get("sha256_fp"):
                feat.append(f'cert={escape(str(cert["sha256_fp"]))}')
            if cert.get("not_before") and cert.get("not_after"):
                feat.append(
                    f'<span class="muted">({escape(str(cert["not_before"])[:10])}→'
                    f'{escape(str(cert["not_after"])[:10])})</span>'
                )

        http = f.get("http") or {}
        http_s = ""
        if http:
            http_s = (
                f'{escape(http.get("method", "") or "")} '
                f'{escape(http.get("host", "") or "")}{escape(http.get("uri", "") or "")}'
            )
            if http.get("user_agent"):
                http_s += f' <span class="muted">UA={escape(http["user_agent"])}</span>'

        dns = f.get("dns") or {}
        dns_s = ""
        if dns:
            names = [
                q.get("name", "")
                for q in (dns.get("queries") or [])
                if q.get("name")
            ]
            dns_s = " ".join(escape(n) for n in names[:3])
            answers = [a for a in (dns.get("answers") or []) if a]
            if answers:
                dns_s += " <span class=\"muted\">→ " + " ".join(escape(a) for a in answers[:3]) + "</span>"

        ep = f"{src}→{dst}:{port}"
        if country:
            ep += f' <span class="muted">[{escape(country)}]</span>'
        rows.append(
            f'<tr><td>{proto}</td><td>{ep}</td><td>{dom}</td>'
            f'<td class="muted">{" ".join(feat)}</td>'
            f'<td class="muted">{http_s}</td><td class="muted">{dns_s}</td>'
            f'<td class="num">{tx}/{rx}</td><td class="num">{dur}</td></tr>'
        )
    return (
        '<div class="flows-wrap"><table class="flows-table"><thead><tr>'
        f'<th>{t["fl_proto"]}</th><th>{t["fl_endpoint"]}</th><th>{t["fl_domain"]}</th>'
        f'<th>{t["fl_tls"]}</th><th>{t["fl_http"]}</th><th>{t["fl_dns"]}</th>'
        f'<th>{t["fl_bytes"]}</th><th>{t["fl_dur"]}</th></tr></thead><tbody>'
        + "\n".join(rows) + "</tbody></table></div>"
    )


def _summary_html(s: dict, t: dict) -> str:
    """Traffic-feature summary card (bytes, proto mix, unique sets, JA3, top endpoints)."""
    if not s:
        return ""
    proto = ", ".join(
        f"{escape(str(p))} {c}" for p, c in sorted(s.get("proto_counts", {}).items())
    )
    rows = []
    for ep in s.get("top_endpoints", []):
        rows.append(
            f'<tr><td>{escape(str(ep.get("ip", "")))}:{ep.get("port", "")}</td>'
            f'<td class="num">{ep.get("flows", "")}</td>'
            f'<td class="num">{ep.get("bytes", "")}</td></tr>'
        )
    ep_table = (
        '<table class="mini"><thead><tr><th>endpoint</th><th>flows</th><th>bytes</th>'
        '</tr></thead><tbody>' + "".join(rows) + "</tbody></table>"
    ) if rows else ""
    ja3 = s.get("ja3", []) or []
    ja4 = s.get("ja4", []) or []
    ja3_items = "".join(f'<li><code>{escape(j)}</code></li>' for j in ja3)
    ja4_items = "".join(f'<li><code>{escape(j)}</code></li>' for j in ja4)
    unique = t["unique_line"].format(
        ips=s.get("unique_ips"), domains=s.get("unique_domains"),
        certs=s.get("unique_certs"), ja3=s.get("unique_ja3"), ja4=s.get("unique_ja4"),
    )
    return (
        '<div class="summary-card">'
        f'<div class="sec"><b>{t["traffic_summary"]}:</b> {s.get("n_flows")} flows · '
        f'{s.get("tx_bytes")}/{s.get("rx_bytes")} tx/rx bytes · {s.get("duration_sec")}s</div>'
        f'<div class="sec">{t["proto"]}: {proto}</div>'
        f'<div class="sec">{unique}</div>'
        + (f'<div class="sec"><b>{t["ja3_fingerprints"]}:</b><ul>{ja3_items}</ul></div>' if ja3 else "")
        + (f'<div class="sec"><b>{t["ja4_fingerprints"]}:</b><ul>{ja4_items}</ul></div>' if ja4 else "")
        + (f'<div class="sec"><b>{t["top_endpoints"]}:</b>{ep_table}</div>' if ep_table else "")
        + "</div>"
    )


def _reverse_html(rev: dict, t: dict) -> str:
    """Render the reverse-engineering section (tasks + findings)."""
    if not rev:
        return ""
    parts = [
        f'<div class="sec"><b>{t["reverse"]} (mode={escape(rev.get("mode", "") or "-")}):</b></div>'
    ]
    tasks = rev.get("tasks", []) or []
    if tasks:
        items = "".join(
            f'<li><b>{escape(task.get("id", ""))}</b> [{escape(task.get("status", ""))}]: '
            f'{escape(task.get("summary", ""))}</li>'
            for task in tasks
        )
        parts.append(f'<div class="sec"><b>{t["reverse_tasks"]}:</b><ul>{items}</ul></div>')
    findings = rev.get("findings", {}) or {}
    fparts = [
        f'{escape(k)}: {escape(json.dumps(v, ensure_ascii=False))}'
        for k, v in findings.items() if v
    ]
    if fparts:
        parts.append(f'<div class="sec"><b>{t["findings"]}:</b> {"<br>".join(fparts)}</div>')
    return "".join(parts)


def _detail_html(row: dict, t: dict) -> str:
    """Render the expandable detail: sample, verdict, traffic summary, static,
    dynamic flows, reverse."""
    s = row.get("static", {}) or {}
    d = row.get("dynamic", {}) or {}
    v = row.get("verdict", {}) or {}
    smp = row.get("sample", {}) or {}

    parts: list[str] = []
    parts.append(
        f'<div class="sec"><b>{t["sample"]}:</b> package=<code>{escape(row["package"] or "-")}</code>'
        f' {t["label"]}={escape(smp.get("app_label", "") or "-")}'
        f' {t["size"]}={smp.get("size", "") or "-"}'
    )
    if smp.get("apkid"):
        parts.append(f' apkid={escape(json.dumps(smp["apkid"]))}')
    parts.append("</div>")

    parts.append(
        f'<div class="sec"><b>{t["hashes"]}:</b> sha256=<code>{escape(row["sha256"])}</code>'
        f' sha1={escape(smp.get("sha1", "") or "-")}'
        f' md5={escape(smp.get("md5", "") or "-")}</div>'
    )

    tier = row["tier"]
    parts.append(
        f'<div class="sec"><b>{t["verdict"]}:</b> tier=<b class="tier-{escape(tier)}">'
        f'{escape(_tier_label(tier, t))}</b> score={row["score"]}</div>'
    )

    rules = v.get("rules_triggered", []) or []
    if rules:
        items = "".join(
            f'<li><b>{escape(r.get("rule", ""))}</b>: {escape(r.get("evidence", ""))}</li>'
            for r in rules
        )
        parts.append(
            f'<div class="sec"><b>{t["rules_triggered"].format(n=len(rules))}:</b><ul>{items}</ul></div>'
        )

    intel = v.get("intel_matches", []) or []
    if intel:
        items = "".join(
            f'<li>{escape(i.get("type", ""))} {escape(i.get("indicator", ""))} '
            f'[{escape(i.get("source", ""))}]</li>'
            for i in intel
        )
        parts.append(
            f'<div class="sec"><b>{t["intel_matches"].format(n=len(intel))}:</b><ul>{items}</ul></div>'
        )

    # Traffic-feature summary.
    parts.append(_summary_html(row.get("summary", {}), t))

    # Static report.
    parts.append(f'<div class="sec"><b>{t["static"]}:</b></div>')
    parts.append(_collapsible_list(t["permissions"], s.get("permissions", []) or []))
    comps = s.get("components", {}) or {}
    for k in ("activities", "services", "receivers"):
        parts.append(_collapsible_list(t[k], comps.get(k, []) or []))
    parts.append(_collapsible_list(t["urls"], s.get("urls", []) or []))
    parts.append(_collapsible_list(t["domains"], s.get("domains", []) or []))
    parts.append(_collapsible_list(t["ips"], s.get("ips", []) or []))
    parts.append(_certs_table(s.get("embedded_certs", []) or [], t))
    parts.append(_collapsible_list(
        t["suspicious_indicators"], s.get("suspicious_indicators", []) or []))
    parts.append(_secrets_table(s.get("secrets", []) or [], t))
    parts.append(_clamav_table(s.get("clamav", []) or [], t))

    # Dynamic report.
    err = d.get("error", "")
    if err:
        parts.append(f'<div class="err"><b>{t["dynamic_error"]}:</b> {escape(err)}</div>')
    parts.append(
        f'<div class="sec"><b>{t["dynamic"]}:</b> ran={d.get("ran", False)} '
        f'duration={d.get("duration_sec", 0)}s</div>'
    )
    parts.append(_collapsible_list(t["unpacked_urls"], d.get("unpacked_urls", []) or []))
    parts.append(_collapsible_list(t["unpacked_domains"], d.get("unpacked_domains", []) or []))
    if d.get("mitm_flows"):
        parts.append(f'<div class="sec"><b>{t["mitm_flows"]}:</b> {escape(str(d["mitm_flows"]))}</div>')
    parts.append(_flows_table(d.get("flows", []) or [], t))

    # Reverse-engineering section.
    parts.append(_reverse_html(row.get("reverse", {}), t))

    return f'<div class="detail-box">{"".join(parts)}</div>'


_CSS = """
body { font-family: -apple-system, Segoe UI, sans-serif; margin: 2rem; color: #222; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #ddd; padding: 6px 10px; text-align: left; }
th { cursor: pointer; background: #f4f4f4; user-select: none; }
td.num { text-align: right; }
tr.row { cursor: pointer; }
tr.row:hover { background: #fafafa; }
.tier-malicious { color: #c0392b; font-weight: bold; }
.tier-suspicious { color: #e67e22; font-weight: bold; }
.tier-clean { color: #27ae60; }
.muted { color: #888; }
.detail-box { padding: 8px; background: #fbfbfb; }
.sec { margin: 6px 0; }
.err { color: #c0392b; }
ul { margin: 4px 0; padding-left: 18px; }
.controls { margin: 10px 0; display: flex; gap: 10px; }
input, select { padding: 4px 8px; }
details { margin: 4px 0; }
summary { cursor: pointer; }
table.mini { width: auto; min-width: 40%; }
table.mini td, table.mini th { font-size: 0.9em; }
.flows-wrap { max-height: 320px; overflow: auto; }
table.flows-table { font-size: 0.85em; }
table.flows-table th, table.flows-table td { padding: 3px 6px; white-space: nowrap; }
"""

_JS = """
let dir = 1, lastCol = null;
function pairs() {
  const out = []; let cur = null;
  for (const el of document.querySelector('#t tbody').children) {
    if (el.classList.contains('row')) { cur = [el, null]; out.push(cur); }
    else if (cur) cur[1] = el;
  }
  return out;
}
function sortBy(col) {
  if (lastCol === col) dir = -dir; else { lastCol = col; dir = 1; }
  const ps = pairs();
  ps.sort((a, b) => {
    const va = a[0].dataset[col], vb = b[0].dataset[col];
    const na = parseFloat(va), nb = parseFloat(vb);
    const cmp = (!isNaN(na) && !isNaN(nb)) ? na - nb : va.localeCompare(vb);
    return dir * cmp;
  });
  const tb = document.querySelector('#t tbody');
  ps.forEach(p => { tb.appendChild(p[0]); if (p[1]) tb.appendChild(p[1]); });
}
function applyFilter() {
  const tier = document.getElementById('tierFilter').value;
  const q = document.getElementById('search').value.toLowerCase();
  for (const p of pairs()) {
    const row = p[0];
    const okTier = !tier || row.dataset.tier === tier;
    const okQ = !q || row.dataset.search.toLowerCase().includes(q);
    const show = okTier && okQ;
    row.style.display = show ? '' : 'none';
    if (p[1]) p[1].style.display = 'none';
  }
}
function toggleDetail(row) {
  const d = row.nextElementSibling;
  if (d && d.classList.contains('detail')) {
    d.style.display = d.style.display === 'none' ? '' : 'none';
  }
}
document.querySelectorAll('th').forEach(th =>
  th.addEventListener('click', () => sortBy(th.dataset.col)));
document.getElementById('tierFilter').addEventListener('change', applyFilter);
document.getElementById('search').addEventListener('input', applyFilter);
function toggleLibDetail(row) {
  const d = row.nextElementSibling;
  if (d && d.classList.contains('libdetail')) {
    d.style.display = d.style.display === 'none' ? '' : 'none';
  }
}
function applyLibFilter() {
  const verdict = document.getElementById('libFilter').value;
  const q = document.getElementById('libSearch').value.toLowerCase();
  document.querySelectorAll('#libt tbody tr.librow').forEach(row => {
    const d = row.nextElementSibling;
    const okV = !verdict || row.dataset.verdict === verdict;
    const okQ = !q || row.dataset.search.toLowerCase().includes(q);
    const show = okV && okQ;
    row.style.display = show ? '' : 'none';
    if (d && d.classList.contains('libdetail')) d.style.display = 'none';
  });
}
document.getElementById('libFilter').addEventListener('change', applyLibFilter);
document.getElementById('libSearch').addEventListener('input', applyLibFilter);
"""


def _render_library_html(library: list[dict], t: dict) -> str:
    """Render the traffic-intel library table with per-indicator sample drill-down."""
    if not library:
        return f'<p class="summary">{t["library_empty"]}</p>'
    rows = []
    for e in library:
        typ = escape(e.get("type", ""))
        v = escape(e.get("value", ""))
        verdict = escape(e.get("verdict", ""))
        n = e.get("sample_count", 0)
        geo = escape(e.get("geoip_country", "") or "-")
        av = escape(e.get("agent_verdict", "") or "-")
        samples = e.get("samples", [])
        sample_html = "".join(
            f'<li>{escape(s.get("package") or "-")} '
            f'<span class="muted">({escape(s.get("sha256", "")[:12])})</span></li>'
            for s in samples
        ) or f'<li class="muted">{t["no_samples"]}</li>'
        rows.append(
            f'<tr class="librow" data-verdict="{verdict}" data-search="{v} {typ}" '
            f'onclick="toggleLibDetail(this)">'
            f'<td>{typ}</td><td>{v}</td>'
            f'<td class="tier-{verdict}">{escape(_verdict_label(verdict, t))}</td>'
            f'<td class="num">{n}</td><td>{geo}</td><td>{av}</td></tr>'
            f'<tr class="libdetail" style="display:none"><td colspan="6">'
            f'<b>{t["samples_hit"]}：</b><ul>{sample_html}</ul></td></tr>'
        )
    return (
        f'<h2>{t["library_heading"]}</h2>'
        '<div class="controls">'
        '<select id="libFilter">'
        f'<option value="">{t["all_verdicts"]}</option>'
        f'<option value="malicious">{t["verdict_malicious"]}</option>'
        f'<option value="candidate">{t["verdict_candidate"]}</option>'
        f'<option value="benign">{t["verdict_benign"]}</option>'
        f'<option value="observed">{t["verdict_observed"]}</option>'
        '</select>'
        f'<input id="libSearch" placeholder="{t["filter_value"]}">'
        '</div>'
        '<div class="flows-wrap"><table class="flows-table" id="libt"><thead><tr>'
        f'<th>{t["col_type"]}</th><th>{t["col_value"]}</th><th>{t["col_verdict"]}</th>'
        f'<th>{t["col_samples"]}</th><th>{t["col_geoip"]}</th><th>{t["col_agent"]}</th>'
        '</tr></thead><tbody>'
        + "\n".join(rows) + '</tbody></table></div>'
    )


def _render_html(rows: list[dict], library_rows: list[dict] | None = None, t: dict | None = None) -> str:
    """Render the rows into a single self-contained, interactive HTML document."""
    t = t or get_l10n("en")
    library_html = _render_library_html(library_rows, t) if library_rows is not None else ""
    tier_counts = Counter(r["tier"] for r in rows)
    summary = ", ".join(
        f"{_tier_label(tier_name, t)} {tier_counts[tier_name]}"
        for tier_name in ("malicious", "suspicious", "clean")
        if tier_counts[tier_name]
    )
    table_rows: list[str] = []
    for r in rows:
        sha = escape(r["sha256"][:12])
        pkg = escape(r["package"] or "-")
        tier = r["tier"]
        row = (
            f'<tr class="row" onclick="toggleDetail(this)" '
            f'data-tier="{escape(tier)}" data-search="{escape(r["search_text"])}" '
            f'data-sha="{sha}" data-package="{pkg}" '
            f'data-score="{r["score"]}" data-secrets="{r["n_secrets"]}" '
            f'data-flows="{r["n_flows"]}" data-domains="{r["n_domains"]}">'
            f'<td>{sha}</td><td>{pkg}</td>'
            f'<td class="tier-{escape(tier)}">{escape(_tier_label(tier, t))}</td>'
            f'<td class="num">{r["score"]}</td>'
            f'<td class="num">{r["n_secrets"]}</td><td class="num">{r["n_flows"]}</td>'
            f'<td class="num">{r["n_domains"]}</td></tr>'
            f'<tr class="detail" style="display:none"><td colspan="7">'
            f'{_detail_html(r, t)}</td></tr>'
        )
        table_rows.append(row)
    body = "\n".join(table_rows)

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{t["title"]}</title>
<style>{_CSS}</style></head>
<body>
<h1>{t["samples_heading"]}</h1>
<p class="summary">{t["samples_summary"].format(n=len(rows), summary=summary)}</p>
<div class="controls">
  <select id="tierFilter">
    <option value="">{t["all_tiers"]}</option>
    <option value="malicious">{t["tier_malicious"]}</option>
    <option value="suspicious">{t["tier_suspicious"]}</option>
    <option value="clean">{t["tier_clean"]}</option>
  </select>
  <input id="search" placeholder="{t["filter_pkg"]}">
</div>
<table id="t">
<thead><tr>
  <th data-col="sha">{t["col_sha256"]}</th><th data-col="package">{t["col_package"]}</th>
  <th data-col="tier">{t["col_tier"]}</th><th data-col="score">{t["col_score"]}</th>
  <th data-col="secrets">{t["col_secrets"]}</th><th data-col="flows">{t["col_flows"]}</th>
  <th data-col="domains">{t["col_domains"]}</th>
</tr></thead>
<tbody>
{body}
</tbody></table>
{library_html}
<script>{_JS}</script>
</body></html>"""


def build_browser(
    db_path: str | Path,
    report_dirs: list[str | Path],
    out_path: str | Path,
    *,
    lang: str = "en",
) -> Path:
    """Load the DB (+ optional report JSONs) and write a self-contained HTML."""
    t = get_l10n(lang)
    samples, indicators = _load_db(db_path)
    reports = _load_reports(report_dirs)
    rows = _build_rows(samples, indicators, reports)
    library = _load_library(db_path)
    library_rows = _build_library_rows(library, indicators, reports)
    html = _render_html(rows, library_rows, t)
    out_path = Path(out_path)
    out_path.write_text(html, encoding="utf-8")
    return out_path
