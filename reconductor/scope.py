"""Scope and authorization handling.

A recon tool that can be pointed anywhere is a liability. reconductor refuses to
touch a target unless (a) the operator has explicitly asserted authorization and
(b) the target falls inside a declared scope. This module is the gatekeeper for
both of those guarantees.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

# Hard cap on how many hosts a single spec may expand to. This stops a fat-finger
# like ``10.0.0.0/8`` from turning into a 16-million-host scan by accident.
MAX_EXPANDED_HOSTS = 8192

AUTHORIZATION_BANNER = """\
========================================================================
  reconductor — authorized use only
------------------------------------------------------------------------
  You are running an active reconnaissance tool. Scanning systems you do
  not own or do not have explicit, written permission to test may be
  illegal in your jurisdiction.

  By continuing you assert that you are authorized to assess every target
  in scope. The authors accept no liability for misuse.
========================================================================"""


class ScopeError(ValueError):
    """Raised when a target is rejected by the scope policy."""


@dataclass
class Scope:
    """An allowlist of networks and hostnames that may be assessed."""

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    hostnames: set[str] = field(default_factory=set)
    raw: list[str] = field(default_factory=list)

    @classmethod
    def from_specs(cls, specs: list[str]) -> Scope:
        scope = cls()
        for spec in specs:
            spec = spec.strip()
            if not spec:
                continue
            scope.raw.append(spec)
            # Dashed last-octet ranges (10.0.0.1-20) are an advertised target
            # form, so the scope must recognize them too — otherwise a range
            # target fails its own auto-derived scope check. Register each
            # address as a /32 so contains() matches the expanded hosts.
            dashed = _expand_dashed_range(spec)
            if dashed is not None:
                for addr in dashed:
                    scope.networks.append(ipaddress.ip_network(addr))
                continue
            network = _try_network(spec)
            if network is not None:
                scope.networks.append(network)
            else:
                scope.hostnames.add(spec.lower())
        return scope

    @property
    def is_empty(self) -> bool:
        return not self.networks and not self.hostnames

    def contains(self, target: str) -> bool:
        """Return True if ``target`` is permitted by this scope."""

        if self.is_empty:
            return False
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            # Not an IP literal — treat as a hostname and match exactly.
            return target.lower() in self.hostnames
        return any(addr in net for net in self.networks)

    def assert_contains(self, target: str) -> None:
        if not self.contains(target):
            raise ScopeError(
                f"target {target!r} is not within the declared scope "
                f"({', '.join(self.raw) or 'empty'})"
            )


def _try_network(spec: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse a CIDR or single IP into a network, or return None for hostnames."""

    try:
        return ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return None


def is_ip_literal(value: str) -> bool:
    """True if ``value`` is a literal IPv4/IPv6 address (not a hostname)."""

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def expand_targets(specs: list[str], cap: int = MAX_EXPANDED_HOSTS) -> list[str]:
    """Expand target specs into concrete addresses for the builtin scanner.

    Supports three forms:

    * CIDR notation (``192.168.1.0/24``) — expanded to host addresses.
    * Dashed last-octet ranges (``192.168.1.10-20``) — common nmap shorthand.
    * Single hosts or hostnames — passed through unchanged.

    The result is de-duplicated while preserving first-seen order and is capped
    at ``cap`` total hosts so a broad spec cannot blow up unbounded.
    """

    out: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            out.append(value)

    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        if len(out) >= cap:
            break

        network = _try_network(spec)
        if network is not None and "/" in spec:
            hosts = network.hosts() if network.num_addresses > 2 else network
            for host in hosts:
                if len(out) >= cap:
                    break
                add(str(host))
            continue

        dashed = _expand_dashed_range(spec)
        if dashed is not None:
            for dashed_host in dashed:
                if len(out) >= cap:
                    break
                add(dashed_host)
            continue

        add(spec)

    return out


def _expand_dashed_range(spec: str) -> list[str] | None:
    """Expand ``a.b.c.d-e`` shorthand into individual addresses."""

    if spec.count(".") != 3 or "-" not in spec.rsplit(".", 1)[-1]:
        return None
    head, last = spec.rsplit(".", 1)
    try:
        start_s, end_s = last.split("-", 1)
        start, end = int(start_s), int(end_s)
    except ValueError:
        return None
    if not (0 <= start <= end <= 255):
        return None
    # Validate the resulting first address really is an IPv4 address.
    try:
        ipaddress.IPv4Address(f"{head}.{start}")
    except ValueError:
        return None
    return [f"{head}.{octet}" for octet in range(start, end + 1)]
