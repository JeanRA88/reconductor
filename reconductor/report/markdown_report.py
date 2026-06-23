"""Markdown report — the human-readable engagement note.

Designed to drop straight into an Obsidian vault, a GitHub issue, or a pentest
notebook: a summary up top, then per-host findings and the prioritized next
steps with their ATT&CK mappings.
"""

from __future__ import annotations

from ..knowledge import ATTACK_TECHNIQUES, attack_url
from ..models import Host, Recommendation, ScanResult

_PRIORITY_LABEL = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "INFO"}


def render(result: ScanResult) -> str:
    lines: list[str] = []
    out = lines.append

    out("# reconductor report")
    out("")
    _render_meta(out, result)
    _render_summary(out, result)

    if not result.hosts:
        out("> No live hosts with open ports were found in scope.")
        out("")
        return "\n".join(lines)

    for host in result.hosts:
        _render_host(out, host)

    _render_attack_appendix(out, result)
    return "\n".join(lines)


def _render_meta(out, result: ScanResult) -> None:
    m = result.meta
    out("| | |")
    out("|---|---|")
    out(f"| Generated | {m.finished_at or '-'} |")
    out(f"| Scanner backend | `{m.scanner_backend}`"
        + (f" ({m.nmap_version})" if m.nmap_version else "") + " |")
    out(f"| Duration | {m.duration_seconds}s |")
    out(f"| Scope | {', '.join(f'`{s}`' for s in result.scope) or '-'} |")
    out(f"| Authorized | {'yes' if m.authorized else 'no'} |")
    out(f"| reconductor | v{m.tool_version} |")
    out("")


def _render_summary(out, result: ScanResult) -> None:
    hosts_up = len(result.hosts)
    open_ports = sum(len(h.open_ports) for h in result.hosts)
    recs = result.all_recommendations
    crit = sum(1 for r in recs if int(r.priority) >= 3)
    out("## Summary")
    out("")
    out(f"- **Hosts up:** {hosts_up}")
    out(f"- **Open ports:** {open_ports}")
    out(f"- **Recommended next steps:** {len(recs)} ({crit} high/critical)")
    out("")


def _render_host(out, host: Host) -> None:
    heading = host.address
    if host.hostname:
        heading += f" ({host.hostname})"
    out(f"## {heading}")
    out("")
    if host.os_guess:
        out(f"*OS guess:* {host.os_guess}")
        out("")

    if host.open_ports:
        out("### Open ports")
        out("")
        out("| Port | Proto | Service | Product / Version | Notes |")
        out("|------|-------|---------|-------------------|-------|")
        for port in host.open_ports:
            product = " ".join(p for p in (port.product, port.version) if p)
            notes = _port_notes(port)
            out(
                f"| {port.number} | {port.protocol.value} | {port.service_name or '?'} "
                f"| {product or '-'} | {notes or '-'} |"
            )
        out("")

    if host.recommendations:
        out("### Recommended next steps")
        out("")
        for index, rec in enumerate(host.recommendations, start=1):
            _render_recommendation(out, index, rec)


def _port_notes(port) -> str:
    bits: list[str] = []
    if port.web:
        if port.web.status_code is not None:
            bits.append(f"HTTP {port.web.status_code}")
        if port.web.title:
            bits.append(f"\"{port.web.title}\"")
        if port.web.technologies:
            bits.append(", ".join(port.web.technologies[:3]))
    if port.tls and port.tls.subject:
        bits.append(f"TLS:{port.tls.subject}")
    if port.banner and not port.web:
        bits.append(port.banner.splitlines()[0][:60])
    return "; ".join(bits)


def _render_recommendation(out, index: int, rec: Recommendation) -> None:
    label = _PRIORITY_LABEL.get(int(rec.priority), "INFO")
    scope = f" — port {rec.port}" if rec.port else ""
    out(f"#### {index}. [{label}] {rec.title}{scope}")
    out("")
    out(f"*Phase: {rec.phase.value}*")
    out("")
    out(rec.rationale)
    out("")
    if rec.commands:
        out("```bash")
        for command in rec.commands:
            out(command)
        out("```")
        out("")
    if rec.attack_techniques:
        techs = ", ".join(
            f"[{t} {ATTACK_TECHNIQUES.get(t, '')}]({attack_url(t)})".replace("  ", " ")
            for t in rec.attack_techniques
        )
        out(f"**ATT&CK:** {techs}")
        out("")
    if rec.references:
        out(f"**References:** {', '.join(rec.references)}")
        out("")


def _render_attack_appendix(out, result: ScanResult) -> None:
    used: dict[str, str] = {}
    for rec in result.all_recommendations:
        for tech in rec.attack_techniques:
            used[tech] = ATTACK_TECHNIQUES.get(tech, "")
    if not used:
        return
    out("## MITRE ATT&CK techniques referenced")
    out("")
    for tech in sorted(used):
        out(f"- [{tech}]({attack_url(tech)}) — {used[tech]}")
    out("")
