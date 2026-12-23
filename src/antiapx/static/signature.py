"""Generate ClamAV signatures from APKs.

Extracts two kinds of signature material:

- ``.hdb`` — MD5 hash signatures (``MD5:FileSize:MalwareName``), an exact
  sample match.
- ``.ndb`` — hex-string signatures (``MalwareName:0:*:HexString``) built from
  the APK's distinctive strings (package name, hardcoded URLs and their
  domains), so variants sharing the same C2/endpoints still match.

The output is a standard ClamAV signature file that ``freshclam`` /
``clamscan`` can load via ``DatabaseCustomURL`` / ``DatabaseDir``.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from urllib.parse import urlsplit

from antiapx.static.extract import extract_strings

_TARGET_TYPE = 0  # "any file"


def _apk_blob(apk) -> bytes:
    """Raw bytes of every DEX and asset entry, concatenated."""
    chunks: list[bytes] = []
    for name in apk.get_files():
        if name.endswith(".dex") or name.startswith("assets/"):
            try:
                data = apk.get_file(name)
                if isinstance(data, bytes):
                    chunks.append(data)
            except Exception:
                continue
    return b"".join(chunks)


def _url_domains(urls: list[str]) -> list[str]:
    """Unique lowercased hosts from a list of URLs, in first-seen order."""
    hosts: list[str] = []
    for u in urls:
        try:
            host = urlsplit(u).hostname
        except Exception:
            continue
        if not host:
            continue
        host = host.lower()
        if "%" in host or host in hosts:
            continue
        hosts.append(host)
    return hosts


def extract_signatures(apk_path: str | Path, name: str) -> dict:
    """Return ``{"hdb": [line], "ndb": [lines]}`` for one APK.

    ``name`` is the malware family name (e.g. ``Android.Trojan.Foo``). Never
    raises: a corrupt APK yields an empty signature set.
    """
    apk_path = Path(apk_path)
    try:
        from androguard.core.apk import APK

        data = apk_path.read_bytes()
        apk = APK(str(apk_path))
        package = apk.get_package() or ""
        blob = _apk_blob(apk)
    except Exception:
        return {"hdb": [], "ndb": []}

    urls = extract_strings(blob)
    domains = _url_domains(urls)
    strings = sorted({s for s in [package] + urls + domains if s})

    hdb = [f"{hashlib.md5(data).hexdigest()}:{len(data)}:{name}"]
    ndb = [f"{name}:{_TARGET_TYPE}:*:{s.encode('utf-8').hex()}" for s in strings]
    return {"hdb": hdb, "ndb": ndb}


def write_signature_db(
    apk_paths: list[str | Path],
    name: str,
    out_dir: str | Path,
    *,
    types: tuple[str, ...] = ("hdb", "ndb"),
) -> list[Path]:
    """Write ClamAV signature files for many APKs; return the written paths."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    hdb_lines: list[str] = []
    ndb_lines: list[str] = []
    for apk in apk_paths:
        sig = extract_signatures(apk, name)
        hdb_lines.extend(sig["hdb"])
        ndb_lines.extend(sig["ndb"])

    written: list[Path] = []
    if "hdb" in types and hdb_lines:
        p = out_dir / f"{name}.hdb"
        p.write_text("\n".join(hdb_lines) + "\n")
        written.append(p)
    if "ndb" in types and ndb_lines:
        p = out_dir / f"{name}.ndb"
        p.write_text("\n".join(ndb_lines) + "\n")
        written.append(p)
    return written
