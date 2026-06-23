# Contributing to reconductor

Contributions are welcome — especially new service profiles and recommendation
templates, since the knowledge base is the part that benefits most from many
eyes.

## Development setup

```bash
git clone https://github.com/JeanRA88/reconductor
cd reconductor
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Before you open a PR

```bash
ruff check .          # lint
mypy reconductor      # type-check
pytest                # tests
```

All three must pass; CI runs them on Python 3.10–3.13.

## Adding a service profile

Most contributions are new entries in `reconductor/knowledge.py`:

1. Add a `ServiceProfile` to `SERVICE_PROFILES` (or extend an existing one).
2. Each `RecTemplate` needs a clear `rationale` — *why* this step matters, not
   just what to type. That rationale is the whole point of the tool.
3. Use `{ip}`, `{port}` and `{scheme}` placeholders in commands.
4. Reference **real** MITRE ATT&CK technique IDs and add their names to
   `ATTACK_TECHNIQUES`. A test (`test_recommend.py`) enforces that every
   referenced technique has a name.
5. Keep recommendations **non-intrusive by default** — reconductor suggests
   intrusive actions but never performs them.

## Style

- Standard library only for runtime code (no new runtime dependencies).
- Type hints on public functions.
- Keep modules small and single-purpose; the scanners, the recommendation
  engine, and the reporters should stay decoupled through the data model.
