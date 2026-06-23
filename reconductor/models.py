"""Core data model for reconductor.

Everything reconductor discovers flows into these dataclasses, and everything it
reports flows out of them. Keeping a single, well-typed model in one place is
what lets the scanners, the recommendation engine, and the reporters stay
decoupled: a scanner only has to populate the model, and a reporter only has to
read it.
"""

from __future__ import annotations

import dataclasses
import datetime
import enum
from dataclasses import dataclass, field
from typing import Any


class Protocol(str, enum.Enum):
    """Transport protocol for a port."""

    TCP = "tcp"
    UDP = "udp"


class PortState(str, enum.Enum):
    """The observed state of a scanned port."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    OPEN_FILTERED = "open|filtered"


class Priority(enum.IntEnum):
    """Priority of a recommendation. Higher sorts first."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.title()


class Phase(str, enum.Enum):
    """Where a recommendation sits in the kill chain.

    These mirror the order a tester normally works through a host, so the
    reporters can group recommendations into a sensible narrative.
    """

    RECON = "Reconnaissance"
    ENUMERATION = "Enumeration"
    INITIAL_ACCESS = "Initial Access"
    CREDENTIAL_ACCESS = "Credential Access"
    PRIVILEGE_ESCALATION = "Privilege Escalation"


@dataclass
class TLSInfo:
    """TLS certificate details for a service speaking TLS."""

    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    subject_alt_names: list[str] = field(default_factory=list)
    version: str = ""


@dataclass
class WebInfo:
    """Enrichment gathered from an HTTP(S) service."""

    url: str = ""
    status_code: int | None = None
    title: str = ""
    server: str = ""
    technologies: list[str] = field(default_factory=list)
    interesting_headers: dict[str, str] = field(default_factory=dict)
    redirect_location: str = ""
    # True/False once an HTTPS endpoint's certificate has been checked;
    # None for plain HTTP (no TLS to verify).
    tls_verified: bool | None = None


@dataclass
class Port:
    """A single port on a host plus whatever we learned about its service."""

    number: int
    protocol: Protocol = Protocol.TCP
    state: PortState = PortState.OPEN
    service_name: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    tunnel: str = ""  # e.g. "ssl" when a service is wrapped in TLS
    web: WebInfo | None = None
    tls: TLSInfo | None = None

    @property
    def is_open(self) -> bool:
        return self.state in (PortState.OPEN, PortState.OPEN_FILTERED)

    @property
    def display_service(self) -> str:
        parts = [self.service_name or "unknown"]
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(self.version)
        return " ".join(parts).strip()


@dataclass
class Recommendation:
    """A concrete, actionable next step for the tester.

    This is the heart of reconductor: not just "port 445 is open", but what a
    methodical tester should *do* about it, why, and which ATT&CK techniques the
    action maps to.
    """

    title: str
    rationale: str
    phase: Phase = Phase.ENUMERATION
    priority: Priority = Priority.MEDIUM
    commands: list[str] = field(default_factory=list)
    attack_techniques: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    port: int | None = None
    tags: list[str] = field(default_factory=list)


@dataclass
class Host:
    """A single target host and everything reconductor knows about it."""

    address: str
    hostname: str = ""
    is_up: bool = True
    os_guess: str = ""
    ports: list[Port] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)

    @property
    def open_ports(self) -> list[Port]:
        return [p for p in self.ports if p.is_open]


@dataclass
class ScanMeta:
    """Bookkeeping about how a scan was run, for reproducibility."""

    tool_version: str = ""
    scanner_backend: str = ""  # "nmap" or "builtin"
    nmap_version: str = ""
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    authorized: bool = False
    command_line: str = ""


@dataclass
class ScanResult:
    """The complete result of a reconductor run."""

    scope: list[str] = field(default_factory=list)
    hosts: list[Host] = field(default_factory=list)
    meta: ScanMeta = field(default_factory=ScanMeta)

    @property
    def hosts_up(self) -> list[Host]:
        return [h for h in self.hosts if h.is_up]

    @property
    def all_recommendations(self) -> list[Recommendation]:
        out: list[Recommendation] = []
        for host in self.hosts:
            out.extend(host.recommendations)
        return out

    def to_dict(self) -> dict[str, Any]:
        """Recursively convert to JSON-serializable primitives."""

        result = _to_jsonable(self)
        assert isinstance(result, dict)
        return result


def _to_jsonable(obj: Any) -> Any:
    """Convert dataclasses, enums and datetimes into JSON-friendly primitives.

    ``dataclasses.asdict`` does not unwrap enums or datetimes, so we walk the
    structure ourselves to produce clean output.
    """

    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _to_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, enum.Enum):
        return obj.value
    if isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(v) for v in obj]
    return obj
