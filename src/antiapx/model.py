"""Core shared data model for antiAPX.

The dataclass field names in this module are the stable contract consumed by
every other task in the pipeline. They must match the report JSON schema
(spec §5.3) exactly, in snake_case. Serialization is
``json.dumps(dataclasses.asdict(report))``; only stdlib ``dataclasses`` is used
(no pydantic).
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SampleInfo:
    sha256: str
    sha1: str
    md5: str
    size: int
    package: str
    app_label: str
    apkid: dict


@dataclass
class TLSCert:
    subject: str
    issuer: str
    sha256_fp: str
    not_before: str | None = None
    not_after: str | None = None


@dataclass
class SecretFinding:
    rule: str
    secret: str
    secret_masked: str
    file: str = ""


@dataclass
class ClamavFinding:
    signature: str
    family: str
    file: str = ""


@dataclass
class TLSInfo:
    server_cert: TLSCert | None = None
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    ja4_r: str | None = None
    version: str | None = None


@dataclass
class HTTPInfo:
    method: str
    host: str
    uri: str
    user_agent: str


@dataclass
class DNSInfo:
    queries: list[dict]
    answers: list[str]


@dataclass
class FlowTiming:
    first_seen: int
    last_seen: int
    tx_bytes: int
    rx_bytes: int


@dataclass
class Flow:
    proto: str
    src_ip: str
    dst_ip: str
    dst_port: int
    timing: FlowTiming
    domain: str | None = None
    country: str | None = None  # GeoIP country of dst_ip, set when a GeoIP DB is loaded
    tls: TLSInfo | None = None
    http: HTTPInfo | None = None
    dns: DNSInfo | None = None


@dataclass
class StaticResult:
    permissions: list[str] = field(default_factory=list)
    components: dict = field(default_factory=dict)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    embedded_certs: list[TLSCert] = field(default_factory=list)
    suspicious_indicators: list[str] = field(default_factory=list)
    secrets: list[SecretFinding] = field(default_factory=list)
    clamav: list[ClamavFinding] = field(default_factory=list)


@dataclass
class DynamicResult:
    ran: bool
    duration_sec: float
    flows: list[Flow] = field(default_factory=list)
    error: str | None = None  # human-readable degradation reason when ran=False
    unpacked_urls: list[str] = field(default_factory=list)
    unpacked_domains: list[str] = field(default_factory=list)
    mitm_flows: str = ""  # path to the MITM flow capture, "" when not used
    traffic_summary: dict = field(default_factory=dict)  # summarize_flows(flows)


@dataclass
class IntelMatch:
    indicator: str
    source: str
    type: str


@dataclass
class RuleTrigger:
    rule: str
    evidence: str


@dataclass
class Verdict:
    score: float
    tier: str
    intel_matches: list[IntelMatch] = field(default_factory=list)
    rules_triggered: list[RuleTrigger] = field(default_factory=list)


@dataclass
class ReverseTask:
    id: str
    status: str  # "completed" | "not_found" | "skipped" | "failed"
    summary: str = ""
    evidence: list[str] = field(default_factory=list)


@dataclass
class C2Endpoint:
    host: str = ""
    ip: str = ""
    port: int | None = None
    protocol: str = ""


@dataclass
class ProtocolFinding:
    name: str = ""
    description: str = ""


@dataclass
class ReverseFindings:
    c2_endpoints: list[C2Endpoint] = field(default_factory=list)
    anti_analysis: list[str] = field(default_factory=list)
    protocols: list[ProtocolFinding] = field(default_factory=list)


@dataclass
class ReverseResult:
    mode: str  # "auto" | "agent"
    schema_version: str
    tasks: list[ReverseTask] = field(default_factory=list)
    findings: ReverseFindings = field(default_factory=ReverseFindings)
    agent: dict = field(default_factory=dict)


@dataclass
class Report:
    sample: SampleInfo
    static: StaticResult
    dynamic: DynamicResult
    verdict: Verdict
    reverse: ReverseResult | None = None
