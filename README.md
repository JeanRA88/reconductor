# reconductor

> Methodology-aware reconnaissance orchestrator — it scans authorized targets,
> then tells you what to do next.

[![CI](https://github.com/JeanRA88/reconductor/actions/workflows/ci.yml/badge.svg)](https://github.com/JeanRA88/reconductor/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)](pyproject.toml)
[![Code style: ruff](https://img.shields.io/badge/lint-ruff-261230)](https://github.com/astral-sh/ruff)

Most recon tools stop at *"here are the open ports."* reconductor goes one step
further — the step that actually matters on an engagement: **given what's open,
what should I do next, why, and which technique am I exercising?** It encodes a
penetration-testing methodology as data and turns a scan into a prioritized,
**MITRE ATT&CK-mapped** action plan.

It runs on the **Python standard library alone — zero runtime dependencies** —
so it works the moment you clone it, with or without nmap installed.

## Demo

![reconductor demo](docs/demo.svg)

*A side-effect-free `--dry-run` preview, then a real scan that fingerprints a web
service and recommends **WordPress-specific** next steps — chosen from what it
actually found, not just the port number.*

---

## Why it exists

I built reconductor while preparing for and after passing the **OSCP**. The
hardest part of recon isn't running the scan — it's the discipline of doing the
*right* enumeration on *every* service, every time, without forgetting the
boring-but-decisive steps. This tool is that discipline, written down and
executable:

- **nmap optional.** Uses nmap's service detection when it's on `PATH`; falls
  back to a built-in `asyncio` TCP-connect scanner when it isn't.
- **A recommendation engine that reasons over evidence.** 20+ services →
  prioritized next steps, each with a rationale and ATT&CK technique IDs (SMB →
  `T1135`, Kerberos → AS-REP / Kerberoasting, exposed Docker API → `T1610`, …).
  It doesn't stop at the port number: a confirmed **WordPress** site gets
  `wpscan` advice, and a precise `OpenSSH 8.2p1` banner triggers a targeted
  exploit search — the HTTP/TLS enrichment feeds the recommendations.
- **A documented ATT&CK mapping philosophy.** Enumeration steps map to
  Reconnaissance/Discovery techniques; steps that exercise an exploitable
  condition map to the technique an attacker would use — a deliberate model, not
  tags for show (see [`knowledge.py`](reconductor/knowledge.py)).
- **Reports you can hand over.** JSON for tooling, Markdown for your notes, and
  a self-contained HTML report you can open or attach anywhere.
- **Safe by default.** Requires an explicit `--authorize` flag and an in-scope
  target; a `--dry-run` mode previews the plan without sending a packet; it
  *recommends* intrusive actions but never performs them.

## Install

```bash
# from source (recommended while it's pre-release)
git clone https://github.com/JeanRA88/reconductor
cd reconductor
pip install .

# or run without installing — stdlib only, so this just works
python -m reconductor --help
```

Requires Python 3.10+. `nmap` is optional but recommended for richer service
detection.

## Usage

```bash
# Preview the plan — sends nothing, needs no authorization
reconductor scan 10.10.10.0/24 --dry-run

# Run a scan you're authorized for, write Markdown + HTML reports
reconductor scan 10.10.10.5 --authorize -f markdown,html

# Scope guardrail: only addresses inside --scope will ever be touched
reconductor scan 10.10.10.5 10.10.10.6 --scope 10.10.10.0/24 --authorize

# No nmap? Force the builtin scanner and pick your own ports
reconductor scan 192.168.45.0/24 --builtin -p 22,80,443,445,3389 --authorize

# List the ATT&CK techniques baked into the knowledge base
reconductor techniques
```

### Key flags

| Flag | Purpose |
|------|---------|
| `--authorize` | Assert you're authorized to test every in-scope target (required for a real scan). |
| `--dry-run` | Print the plan and exit without scanning. |
| `--scope CIDR/host` | Allowlist; repeatable. Defaults to the targets. |
| `-p, --ports` | Port spec, e.g. `22,80,8000-8100`. Defaults to a curated top-port set. |
| `--builtin` | Force the zero-dependency scanner even if nmap is installed. |
| `-f, --format` | `json`, `markdown`, `html` (repeatable). |
| `--no-http` / `--no-tls` | Skip service enrichment. |

## Example output

Console summary:

```
[*] scanning 1 target(s) on 51 ports via nmap
[*] 1 host(s) responded
[+] generated 9 recommendations

=== 10.10.10.5 (dc01.corp.local) — 3 open port(s) ===
       22/tcp  ssh OpenSSH 8.2p1
       80/tcp  http Apache httpd 2.4.41
      445/tcp  microsoft-ds
    next steps:
      [CRIT] Enumerate SMB shares, users and OS over null/guest session
      [HIGH] Fingerprint the web stack and read the obvious files
      [HIGH] Content-discover directories and files
      [MED ] Enumerate SSH auth methods and host key
```

A rendered HTML report is committed at
[`examples/sample-report.html`](examples/sample-report.html) (and
[`examples/sample-report.md`](examples/sample-report.md)) so you can see the
output without running anything.

## How it works

A small, decoupled pipeline — scanners populate a shared data model, reporters
read it, and the recommendation engine sits in between. See
[docs/architecture.md](docs/architecture.md) for the full diagram.

```
targets → [scope + authorize] → [scan] → [enrich http/tls] → [recommend] → [report]
```

The methodology lives in [`reconductor/knowledge.py`](reconductor/knowledge.py)
as declarative `ServiceProfile` / `RecTemplate` records, so adding a technique
is a data edit — and a unit test enforces that every referenced ATT&CK ID has a
name.

## Development

```bash
pip install -e ".[dev]"
ruff check .          # lint
mypy reconductor      # type-check
pytest                # tests
```

CI runs all three across Python 3.10–3.13. Contributions — especially new
service profiles — are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Responsible use

reconductor is for **authorized** testing and education only. Scanning systems
you don't own or have written permission to test may be illegal. Read
[DISCLAIMER.md](DISCLAIMER.md) before using it. You are responsible for staying
in scope.

## License

MIT — see [LICENSE](LICENSE).
