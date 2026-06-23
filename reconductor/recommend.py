"""Turn observations into prioritized, methodology-mapped next steps.

The engine walks each open port, finds the service profiles that apply, renders
their templates against the concrete host/port, de-duplicates, and sorts the
result so the most valuable actions float to the top.

Crucially, recommendations are not chosen on port number alone: a template can
declare evidence predicates (``when_tech``/``when_product``) so the engine
reasons over the HTTP/TLS enrichment it collected. A confirmed WordPress site
gets WordPress-specific advice; a precise ``OpenSSH 8.2p1`` banner triggers a
targeted exploit search. The enrichment feeds the recommendations rather than
ending up as a footnote in the report.
"""

from __future__ import annotations

from .knowledge import GENERAL_RECON, SERVICE_PROFILES, RecTemplate
from .models import Host, Phase, Port, Priority, Recommendation, ScanResult

# Ports/services that should be addressed over TLS.
_TLS_PORTS = {443, 636, 989, 990, 993, 995, 8443, 5986}
_TLS_SERVICE_TOKENS = ("https", "ssl", "ldaps", "imaps", "pop3s", "smtps")

_PHASE_ORDER = {
    Phase.RECON: 0,
    Phase.ENUMERATION: 1,
    Phase.INITIAL_ACCESS: 2,
    Phase.CREDENTIAL_ACCESS: 3,
    Phase.PRIVILEGE_ESCALATION: 4,
}


def port_is_tls(port: Port) -> bool:
    if port.tunnel == "ssl":
        return True
    if port.number in _TLS_PORTS:
        return True
    name = (port.service_name or "").lower()
    return any(token in name for token in _TLS_SERVICE_TOKENS)


def scheme_for(port: Port) -> str:
    return "https" if port_is_tls(port) else "http"


def _template_applies(template: RecTemplate, port: Port) -> bool:
    """Evaluate a template's evidence predicates against a port's enrichment."""

    if template.when_tech:
        tech_blob = " ".join(
            [*(port.web.technologies if port.web else []), port.web.title if port.web else ""]
        ).lower()
        if not any(token.lower() in tech_blob for token in template.when_tech):
            return False
    if template.when_product:
        product_blob = " ".join([port.product, port.version, port.banner]).lower()
        if not any(token.lower() in product_blob for token in template.when_product):
            return False
    return True


def _render(template: RecTemplate, ip: str, port: int | None, scheme: str) -> Recommendation:
    def fill(text: str) -> str:
        return (
            text.replace("{ip}", ip)
            .replace("{port}", str(port) if port is not None else "")
            .replace("{scheme}", scheme)
        )

    return Recommendation(
        title=template.title,
        rationale=template.rationale,
        phase=template.phase,
        priority=template.priority,
        commands=[fill(c) for c in template.commands],
        attack_techniques=list(template.attack_techniques),
        references=list(template.references),
        port=port,
        tags=list(template.tags),
    )


def _version_exploit_rec(port: Port) -> Recommendation | None:
    """Build a targeted exploit-search step from detected product/version.

    This only fires when service detection actually produced a product *and*
    version — i.e. it is driven by collected evidence, not port number.
    """

    if not (port.product and port.version):
        return None
    product = port.product
    version = port.version.split()[0] if port.version else port.version
    return Recommendation(
        title=f"Search for known exploits in {product} {version}",
        rationale="Service detection pinned an exact product and version, which "
        "maps directly to public CVEs and PoCs. Confirm the version, then check "
        "the exploit databases before assuming it is vulnerable.",
        phase=Phase.INITIAL_ACCESS,
        priority=Priority.MEDIUM,
        commands=[
            f"searchsploit {product} {version}",
            f"# also check NVD / Exploit-DB for: {product} {version}",
        ],
        attack_techniques=["T1190"],
        port=port.number,
        tags=["evidence-driven"],
    )


def recommend_for_host(host: Host) -> list[Recommendation]:
    """Produce the sorted recommendation list for a single host."""

    target = host.address or host.hostname
    recommendations: list[Recommendation] = []
    seen: set[tuple[str, int | None]] = set()

    def add(rec: Recommendation) -> None:
        key = (rec.title, rec.port)
        if key not in seen:
            seen.add(key)
            recommendations.append(rec)

    for port in host.open_ports:
        scheme = scheme_for(port)
        for profile in SERVICE_PROFILES:
            if not profile.matches(port.number, port.service_name):
                continue
            for template in profile.templates:
                if _template_applies(template, port):
                    add(_render(template, target, port.number, scheme))
        version_rec = _version_exploit_rec(port)
        if version_rec is not None:
            add(version_rec)

    # Host-level recon reminders apply once, regardless of services.
    for template in GENERAL_RECON:
        add(_render(template, target, None, "http"))

    recommendations.sort(
        key=lambda r: (
            -int(r.priority),
            _PHASE_ORDER.get(r.phase, 99),
            r.port if r.port is not None else 10**6,
        )
    )
    return recommendations


def annotate(result: ScanResult) -> ScanResult:
    """Populate ``host.recommendations`` for every host in a result, in place."""

    for host in result.hosts:
        host.recommendations = recommend_for_host(host)
    return result
