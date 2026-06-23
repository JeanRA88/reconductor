"""Command-line interface for reconductor.

Two subcommands:

* ``scan`` — the main event: scope-check, scan, enrich and recommend.
* ``techniques`` — dump the MITRE ATT&CK techniques baked into the knowledge base.

The CLI is intentionally strict about safety: a real scan requires both an
explicit ``--authorize`` flag and an in-scope target. ``--dry-run`` previews the
plan without sending a single packet and needs no authorization.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from . import __version__
from .config import Config
from .engine import AuthorizationError, build_plan, run_scan
from .knowledge import ATTACK_TECHNIQUES, attack_url
from .report import FORMATS, render, write_reports
from .scope import AUTHORIZATION_BANNER, Scope, ScopeError

_PRIORITY_LABEL = {4: "CRIT", 3: "HIGH", 2: "MED ", 1: "LOW ", 0: "INFO"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconductor",
        description="Methodology-aware reconnaissance orchestrator — scans "
        "authorized targets and recommends the next steps, mapped to MITRE ATT&CK.",
        epilog="Authorized use only. You are responsible for staying in scope.",
    )
    parser.add_argument("--version", action="version", version=f"reconductor {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan one or more targets")
    scan.add_argument("targets", nargs="+", help="IPs, CIDRs (10.0.0.0/24), ranges (10.0.0.1-20) or hostnames")
    scan.add_argument("-p", "--ports", help="port spec, e.g. 22,80,8000-8100 (default: curated top ports)")
    scan.add_argument("--scope", action="append", default=None,
                      help="restrict scanning to this CIDR/host (repeatable; defaults to the targets)")
    scan.add_argument("--authorize", action="store_true",
                      help="assert you are authorized to test every target in scope")
    scan.add_argument("--dry-run", action="store_true", help="show the plan without scanning")
    scan.add_argument("--builtin", action="store_true", help="force the builtin scanner even if nmap is installed")
    scan.add_argument("--no-http", action="store_true", help="skip HTTP service enrichment")
    scan.add_argument("--no-tls", action="store_true", help="skip TLS certificate enrichment")
    scan.add_argument("--timeout", type=float, default=2.0, help="per-connection timeout in seconds (default 2.0)")
    scan.add_argument("--concurrency", type=int, default=200, help="max concurrent connections (default 200)")
    scan.add_argument("-f", "--format", action="append", default=None,
                      help=f"report format(s) to write: {', '.join(FORMATS)} (repeatable; default markdown)")
    scan.add_argument("-o", "--output-dir", default=".", help="directory for report files (default .)")
    scan.add_argument("--stem", default="reconductor-report", help="base filename for report files")
    scan.add_argument("--print", dest="print_format", choices=FORMATS,
                      help="also print this format to stdout")
    scan.add_argument("-q", "--quiet", action="store_true", help="suppress progress output")

    sub.add_parser("techniques", help="list the ATT&CK techniques in the knowledge base")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "techniques":
        return _cmd_techniques()
    if args.command == "scan":
        return _cmd_scan(args)
    parser.print_help()
    return 1


def _cmd_techniques() -> int:
    print("MITRE ATT&CK techniques in the reconductor knowledge base:\n")
    for tech in sorted(ATTACK_TECHNIQUES):
        print(f"  {tech:<11} {ATTACK_TECHNIQUES[tech]}")
        print(f"  {'':<11} {attack_url(tech)}")
    return 0


def _config_from_args(args: argparse.Namespace) -> Config:
    formats = _parse_formats(args.format) if args.format else ("markdown",)
    config = Config(
        connect_timeout=args.timeout,
        max_concurrency=args.concurrency,
        enrich_http=not args.no_http,
        enrich_tls=not args.no_tls,
        force_builtin=args.builtin,
        authorized=args.authorize,
        dry_run=args.dry_run,
        output_dir=args.output_dir,
        formats=formats,
        quiet=args.quiet,
    )
    if args.ports:
        config = config.parse_port_spec(args.ports)
    return config


def _parse_formats(values: list[str]) -> tuple[str, ...]:
    formats: list[str] = []
    for value in values:
        for item in value.split(","):
            item = item.strip().lower()
            if not item:
                continue
            if item not in FORMATS:
                raise SystemExit(f"error: unknown format {item!r}; choose from {', '.join(FORMATS)}")
            if item not in formats:
                formats.append(item)
    return tuple(formats) or ("markdown",)


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        config = _config_from_args(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    scope = Scope.from_specs(args.scope) if args.scope else Scope.from_specs(args.targets)

    if args.dry_run:
        _print_plan(build_plan(args.targets, config, scope))
        return 0

    if not config.authorized:
        print(AUTHORIZATION_BANNER, file=sys.stderr)
        print("\nRe-run with --authorize once you have confirmed authorization, "
              "or use --dry-run to preview without scanning.", file=sys.stderr)
        return 2

    def on_event(event: str, data: dict) -> None:
        if config.quiet:
            return
        messages = {
            "scan_start": f"[*] scanning {data.get('targets')} target(s) on "
                          f"{data.get('ports')} ports via {data.get('backend')}",
            "scan_done": f"[*] {data.get('hosts_up')} host(s) responded",
            "enrich_start": "[*] enriching HTTP/TLS services",
            "recommend_done": f"[+] generated {data.get('count')} recommendations",
        }
        if event in messages:
            print(messages[event], file=sys.stderr)

    try:
        result = asyncio.run(run_scan(args.targets, config, scope, on_event))
    except (AuthorizationError, ScopeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return 1

    written = write_reports(result, config.formats, config.output_dir, args.stem)
    if not config.quiet:
        _print_console_summary(result)
        for path in written:
            print(f"[+] wrote {path}", file=sys.stderr)

    if args.print_format:
        print(render(result, args.print_format))
    return 0


def _print_plan(plan: dict) -> None:
    print("reconductor — dry run (no packets sent)\n")
    print(f"  backend         : {plan['backend']} (nmap available: {plan['nmap_available']})")
    print(f"  authorized      : {plan['authorized']}")
    print(f"  scope           : {', '.join(plan['scope'])}")
    print(f"  targets         : {plan['target_count']} (sample: {', '.join(plan['target_sample'])})")
    print(f"  ports           : {plan['port_count']}")
    print(f"  http enrichment : {plan['enrich_http']}")
    print(f"  tls enrichment  : {plan['enrich_tls']}")
    print(f"  command         : {plan['command']}")
    print("\n  safety:")
    for note in plan["notes"]:
        print(f"    - {note}")


def _print_console_summary(result) -> None:
    print(file=sys.stderr)
    for host in result.hosts:
        label = host.address + (f" ({host.hostname})" if host.hostname else "")
        print(f"=== {label} — {len(host.open_ports)} open port(s) ===", file=sys.stderr)
        for port in host.open_ports:
            print(f"    {port.number:>5}/{port.protocol.value}  {port.display_service}", file=sys.stderr)
        top = host.recommendations[:5]
        if top:
            print("    next steps:", file=sys.stderr)
            for rec in top:
                tag = _PRIORITY_LABEL.get(int(rec.priority), "INFO")
                print(f"      [{tag}] {rec.title}", file=sys.stderr)
        print(file=sys.stderr)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
