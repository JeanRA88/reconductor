"""Runtime configuration and sensible, conservative defaults.

Defaults are deliberately gentle: a modest port set, capped concurrency and a
short connect timeout. The goal is a tool that behaves predictably on an
engagement, not one that hammers a network the moment it is run.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

# A curated set of the TCP ports worth checking on a first pass. This is the
# union of the services reconductor knows how to enumerate plus the usual
# high-signal suspects. Kept small on purpose; use --ports for a full sweep.
DEFAULT_TOP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    465, 514, 587, 631, 636, 873, 993, 995, 1080, 1433, 1521, 2049, 2375, 3000,
    3128, 3306, 3389, 5060, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 8000,
    8009, 8080, 8443, 8888, 9000, 9090, 9200, 11211, 27017,
)


@dataclass
class Config:
    """All knobs that change how a scan runs."""

    # Discovery
    ports: tuple[int, ...] = DEFAULT_TOP_PORTS
    connect_timeout: float = 2.0
    max_concurrency: int = 200
    banner_bytes: int = 256

    # Service enrichment
    enrich_http: bool = True
    enrich_tls: bool = True
    http_timeout: float = 5.0

    # Backend selection
    prefer_nmap: bool = True
    force_builtin: bool = False

    # Safety
    authorized: bool = False
    dry_run: bool = False

    # Output
    output_dir: str = "."
    formats: tuple[str, ...] = ("markdown",)
    quiet: bool = False

    def parse_port_spec(self, spec: str) -> Config:
        """Return a copy of this config with ports replaced from a spec string.

        Accepts comma-separated ports and ranges, e.g. ``"22,80,8000-8100"``.
        """

        ports: list[int] = []
        for chunk in spec.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "-" in chunk:
                lo_s, hi_s = chunk.split("-", 1)
                lo, hi = int(lo_s), int(hi_s)
                if not (0 < lo <= hi <= 65535):
                    raise ValueError(f"invalid port range: {chunk!r}")
                ports.extend(range(lo, hi + 1))
            else:
                port = int(chunk)
                if not (0 < port <= 65535):
                    raise ValueError(f"invalid port: {chunk!r}")
                ports.append(port)
        # De-duplicate while keeping ascending order for predictable output.
        deduped = tuple(sorted(set(ports)))
        if not deduped:
            raise ValueError("port spec did not contain any valid ports")
        return replace(self, ports=deduped)
