# Architecture

reconductor is a small pipeline. Each stage has one job and talks to the next
only through the shared data model in `reconductor/models.py`. That decoupling
is deliberate: a scanner only populates the model, a reporter only reads it, and
the recommendation engine sits in between — none of them know how the others
work.

```mermaid
flowchart TD
    CLI[cli.py<br/>argparse + safety gate] --> ENGINE[engine.py<br/>orchestrator]
    ENGINE -->|authorize + scope check| SCOPE[scope.py]
    ENGINE --> SCANNER{select_scanner}
    SCANNER -->|nmap on PATH| NMAP[NmapScanner<br/>subprocess + XML parse]
    SCANNER -->|fallback| BUILTIN[BuiltinScanner<br/>asyncio TCP connect]
    NMAP --> MODEL[(models.py<br/>Host / Port / ScanResult)]
    BUILTIN --> MODEL
    MODEL --> ENRICH[services.py<br/>HTTP + TLS enrichment]
    ENRICH --> RECOMMEND[recommend.py<br/>+ knowledge.py rules]
    RECOMMEND --> MODEL
    MODEL --> REPORT[report/<br/>json · markdown · html]
```

## Stages

| Stage | Module | Responsibility |
|-------|--------|----------------|
| Safety gate | `scope.py` | Enforce `--authorize` and an in-scope allowlist before any packet is sent. |
| Backend select | `scanners/ports.py` | Use nmap if present (rich version detection), else the zero-dependency asyncio scanner. |
| Port scan | `NmapScanner` / `BuiltinScanner` | Find open ports; identify services. |
| Enrichment | `scanners/services.py` | One safe HTTP GET / TLS handshake per web service for title, server, tech, cert. |
| Recommendation | `recommend.py` + `knowledge.py` | Map each service to prioritized, ATT&CK-tagged next steps. |
| Report | `report/*` | Render JSON, Markdown, and a self-contained HTML report. |

## Design choices

- **Standard library only.** No runtime dependencies, so it runs anywhere
  Python 3.10+ exists — including a freshly-imaged box or a locked-down jump
  host where you can't `pip install`.
- **nmap optional, not required.** When nmap is installed reconductor uses it;
  when it isn't, the builtin scanner keeps the tool fully functional.
- **The knowledge base is data.** `knowledge.py` is a set of declarative
  `ServiceProfile` / `RecTemplate` records, so extending the methodology is a
  data edit, not a code change — and every ATT&CK ID is unit-tested for a name.
- **Safe by default.** reconductor recommends intrusive actions but never
  performs them; the operator runs anything that touches a target.
