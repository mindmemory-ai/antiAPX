# antiAPX

Batch-analyze Android APKs for malicious network behavior. Given an APK (or a zip of APKs), antiAPX extracts static network indicators, optionally runs each sample in a native Android emulator to capture its traffic, then scores it with threat-intel matching plus weighted behavioral rules into **clean / suspicious / malicious**. Output is a per-sample `report.json` plus a SQLite index.

## Features

- **Static extraction** — manifest permissions/components, URLs/IPs/domains, embedded certs, packer detection (APKiD), hardcoded secrets (dexpose), ClamAV scanning.
- **Dynamic capture** — passive, root-free traffic capture in an Android emulator (`-tcpdump`), with fallback launch for samples that lack a launcher activity.
- **Traffic parsing** — flow normalization with SNI, JA3/JA3S/JA4/JA4_r, TLS certs, HTTP, DNS, and byte/timing stats.
- **Scoring** — threat-intel match + 11 weighted behavioral rules into a tiered verdict.
- **Threat intel** — URLhaus / AlienVault OTX / AbuseIPDB / SSLBL feeds, backed by a self-growing reputation DB.
- **Traffic library** — cross-sample indicator aggregation, classification, and agent-assisted verdicts.
- **Reports** — per-sample JSON plus a self-contained bilingual HTML browser.

## Installation

```bash
pip install -e .
```

Dependencies (`cryptography`, `androguard`, `apkid`) are installed automatically.

Dynamic (emulator) analysis additionally requires:

- `tshark` — when sudo is unavailable, install via conda: `conda install -y -c conda-forge wireshark`
- Android SDK `adb` / `emulator` / `aapt2`, plus KVM (`/dev/kvm`)
- at least one AVD

Static-only analysis needs none of these.

## Usage

```bash
# Single APK, static only
antiapx scan sample.apk --no-dynamic

# A zip of APKs, with dynamic emulator capture
antiapx scan bundle.zip --duration 180

# Custom output / DB
antiapx scan sample.apk --out reports --db reports.db
```

Full `scan` options:

```
antiapx scan <apk|zip> [--no-dynamic] [--dynamic-all] [--explore] [--decider rule|claude]
             [--max-steps N] [--avd NAME] [--out DIR] [--db PATH] [--duration SEC] [--pool N]
             [--adb P] [--emulator P] [--tshark P] [--dexpose P] [--clamav P]
             [--no-index] [--json] [--scoring FILE] [--geoip FILE]
             [--reverse-mode auto|agent] [--reverse-tasks FILE]
             [--unpack] [--mitm] [--claude P] [--reverse-timeout S] [--reverse-max-retries N]
```

Other subcommands:

```bash
antiapx ingest <urlhaus|otx|abuseipdb|sslbl> --db reports.db        # pull a threat-intel feed
antiapx lookup <domain|ip|cert|ja3|ja4> <value> --db reports.db     # query the reputation DB
antiapx report --db reports.db                                       # aggregate results by tier
antiapx report --indicator evil.example.com --db reports.db           # samples hitting an indicator
antiapx pcap capture.pcap --geoip GeoLite2-City.mmdb --json           # analyze bypass/mirrored traffic
antiapx library build|list|export|judge --db reports.db               # traffic-intel library
antiapx browse --db reports.db --lang en                              # self-contained HTML report
antiapx signature <apk|dir|zip> --name Family.Name --out-dir signatures   # ClamAV signatures
```

The deep-forensics path (`--unpack` via frida-dexdump, `--mitm` via mitmproxy) requires frida and a rootable AVD.

Outputs:

- `reports/<sha256>.json` — full per-sample report (static features, dynamic flows, verdict, evidence)
- `reports.db` — SQLite `reports` index for querying without deserializing JSON

## How it works

```
apk / zip
  → static: manifest permissions/components, URLs/IPs/domains, embedded certs, packer detection
  → gate: only suspicious samples reach the emulator
  → dynamic: install → launch → passive capture (SNI / JA3 / JA3S / cert / HTTP / DNS / timing)
  → analyze: threat-intel match + 11 weighted rules → clean / suspicious / malicious
  → report: report.json + SQLite index
```

Scoring rules: self-signed cert, newly-observed cert, beaconing, DoH evasion, unusual port, connect-and-teardown, GeoIP mismatch, hardcoded IP, hardcoded secret, ClamAV detection, many-unique-domains. Intel sources: URLhaus / AlienVault OTX / AbuseIPDB / SSLBL (local cache).

## Testing

```bash
python3 -m pytest -q              # unit tests (integration excluded by default)
python3 -m pytest -m integration  # integration tests (needs a working AVD)
```

## Architecture

One shared dataclass model (`src/antiapx/model.py`) and a linear pipeline:

- `static/` — static extraction (androguard/apkid + regex) and the dynamic gate
- `intel/` — SQLite reputation DB and feed parsers
- `dynamic/` — AVD install/launch/capture
- `parse/` — tshark → normalized flow records
- `analyze/` — intel matching + behavioral rules + scoring
- `report/` — JSON output + SQLite index
- `reverse/` — LLM reverse-engineering of samples
- `pipeline.py` / `cli.py` — orchestration and CLI entry

## License

[Apache License 2.0](LICENSE)

## Disclaimer

For defensive malware analysis and security research only. Sample traffic and plaintext do not leave the machine.
