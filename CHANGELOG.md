# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-06-23

### Added
- Initial release.
- Port scanning with an nmap backend (XML parsing) and a zero-dependency
  asyncio TCP-connect fallback.
- HTTP and TLS service enrichment (title, server, technologies, certificate).
- Methodology knowledge base mapping 20+ services to prioritized next steps,
  each tagged with MITRE ATT&CK technique IDs.
- JSON, Markdown, and self-contained HTML reports.
- Safety controls: explicit `--authorize` gate, scope allowlist, and a
  side-effect-free `--dry-run` planner.
- `techniques` subcommand listing the ATT&CK techniques in the knowledge base.
- Test suite, ruff/mypy config, and GitHub Actions CI across Python 3.10–3.13.
