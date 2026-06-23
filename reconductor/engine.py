"""The orchestrator: scope-check, scan, enrich, recommend.

This is the seam the CLI talks to. It enforces the safety contract (must be
authorized, every target must be in scope) before any packet goes out, then
runs the pipeline and hands back a fully-populated :class:`ScanResult`.
"""

from __future__ import annotations

import asyncio
import datetime
import time
from collections.abc import Callable

from . import __version__
from .config import Config
from .models import Host, ScanMeta, ScanResult
from .recommend import annotate
from .scanners import enrich_host, nmap_available, nmap_version
from .scanners.ports import NmapScanner, select_scanner
from .scope import MAX_EXPANDED_HOSTS, Scope, ScopeError, expand_targets, is_ip_literal

EventHook = Callable[[str, dict], None]


class AuthorizationError(PermissionError):
    """Raised when a scan is attempted without asserting authorization."""


def _noop(event: str, data: dict) -> None:  # pragma: no cover - default hook
    return None


async def _resolve(name: str) -> list[str]:
    """Resolve a hostname to its IP addresses without blocking the event loop."""

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(name, None)
    except (OSError, UnicodeError):
        return []
    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


async def _pin_targets(
    expanded: list[str], scope: Scope
) -> tuple[list[str], set[str], dict[str, str]]:
    """Validate and pin every target to a concrete, in-scope IP address.

    Returns the list of IPs to scan, the set of authorized IPs (for the
    post-scan filter), and a map of IP -> original hostname for display. A
    hostname is resolved once, here, and the scan is pinned to the resolved IP —
    closing the gap where an in-scope name could resolve to an out-of-scope
    address (and the TOCTOU window of resolving again at connect time).
    """

    scan_ips: list[str] = []
    allowed: set[str] = set()
    name_for_ip: dict[str, str] = {}

    for target in expanded:
        if is_ip_literal(target):
            scope.assert_contains(target)
            if target not in allowed:
                allowed.add(target)
                scan_ips.append(target)
            continue

        ips = await _resolve(target)
        if not ips:
            raise ScopeError(f"could not resolve hostname {target!r}")
        authorized_by_name = target.lower() in scope.hostnames
        in_scope_ips = [ip for ip in ips if scope.contains(ip)]
        if not authorized_by_name and not in_scope_ips:
            raise ScopeError(
                f"hostname {target!r} resolves to {', '.join(ips)}, "
                "which is outside the declared scope"
            )
        for ip in in_scope_ips or ips:
            if ip not in allowed:
                allowed.add(ip)
                scan_ips.append(ip)
            name_for_ip.setdefault(ip, target)

    return scan_ips, allowed, name_for_ip


async def run_scan(
    specs: list[str],
    config: Config,
    scope: Scope | None = None,
    on_event: EventHook | None = None,
) -> ScanResult:
    """Run the full recon pipeline against ``specs`` and return the result."""

    emit = on_event or _noop
    if scope is None:
        scope = Scope.from_specs(specs)

    if not config.authorized:
        raise AuthorizationError(
            "refusing to scan: authorization not asserted (use --authorize)"
        )

    # Expand every spec to concrete addresses. Refuse to proceed if the set is
    # so large it would be truncated, since anything past the cap would be
    # scanned without ever being scope-checked.
    expanded = expand_targets(specs)
    if not expanded:
        raise ValueError("no targets to scan")
    if len(expanded) >= MAX_EXPANDED_HOSTS:
        raise ValueError(
            f"target set too large (>= {MAX_EXPANDED_HOSTS} hosts); narrow the "
            "scope or split into smaller specs so every address can be validated"
        )

    # Resolve + scope-validate + pin every target before a single packet goes
    # out. Both backends receive the same validated IP list — nmap no longer
    # gets raw, uncapped specs, which also removes any nmap-flag injection via a
    # leading-dash "target".
    scan_ips, allowed_ips, name_for_ip = await _pin_targets(expanded, scope)

    scanner = select_scanner(config)

    emit("scan_start", {"backend": scanner.name, "targets": len(scan_ips), "ports": len(config.ports)})
    started_wall = datetime.datetime.now().astimezone()
    started = time.monotonic()

    hosts = await scanner.scan(scan_ips, config)
    # Defense in depth: only report hosts whose address we explicitly authorized.
    hosts = [h for h in hosts if h.address in allowed_ips]
    # Restore the original hostname for display where we resolved one.
    for host in hosts:
        if not host.hostname and host.address in name_for_ip:
            host.hostname = name_for_ip[host.address]
    emit("scan_done", {"hosts_up": len(hosts)})

    if hosts:
        emit("enrich_start", {"hosts": len(hosts)})
        await asyncio.gather(*(enrich_host(h, config) for h in hosts))
        emit("enrich_done", {})

    finished_wall = datetime.datetime.now().astimezone()
    duration = time.monotonic() - started

    result = ScanResult(
        scope=list(scope.raw) or list(specs),
        hosts=hosts,
        meta=ScanMeta(
            tool_version=__version__,
            scanner_backend=scanner.name,
            nmap_version=nmap_version() if scanner.name == NmapScanner.name else "",
            started_at=started_wall.isoformat(timespec="seconds"),
            finished_at=finished_wall.isoformat(timespec="seconds"),
            duration_seconds=round(duration, 2),
            authorized=config.authorized,
        ),
    )
    annotate(result)
    emit("recommend_done", {"count": len(result.all_recommendations)})
    return result


def build_plan(specs: list[str], config: Config, scope: Scope | None = None) -> dict:
    """Describe what a scan *would* do, without sending any packets (dry run)."""

    if scope is None:
        scope = Scope.from_specs(specs)
    expanded = expand_targets(specs)
    scanner = select_scanner(config)

    if scanner.name == NmapScanner.name:
        command = " ".join(NmapScanner.build_command(specs, config))
    else:
        command = "(builtin asyncio TCP-connect scanner — no external command)"

    return {
        "backend": scanner.name,
        "nmap_available": nmap_available(),
        "authorized": config.authorized,
        "scope": list(scope.raw) or list(specs),
        "target_count": len(expanded),
        "target_sample": expanded[:10],
        "port_count": len(config.ports),
        "ports": list(config.ports),
        "command": command,
        "enrich_http": config.enrich_http,
        "enrich_tls": config.enrich_tls,
        "notes": [
            "No exploitation, brute force, or write operations are performed.",
            "Service enrichment is a single HTTP GET / TLS handshake per service.",
            "Recommendations are printed as guidance; reconductor never runs them.",
        ],
    }


def empty_result_reason(hosts: list[Host]) -> str:
    """Human hint for why a scan produced nothing useful."""

    if not hosts:
        return (
            "No hosts responded on the scanned ports. Consider: a full port sweep "
            "(-p-), confirming the targets are up, or that a firewall is dropping probes."
        )
    return ""
