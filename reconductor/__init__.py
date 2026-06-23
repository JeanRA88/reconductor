"""reconductor — a methodology-aware reconnaissance orchestrator.

reconductor runs reconnaissance against authorized targets, normalizes the
results into a structured model, and then recommends the concrete next steps a
penetration tester should take — mapped to a documented methodology and to
MITRE ATT&CK technique IDs.

The package is intentionally written against the Python standard library only,
so it runs anywhere Python 3.10+ is available with nothing to install.
"""

from __future__ import annotations

__version__ = "0.1.0"
__author__ = "Jean Romero"

__all__ = ["__version__", "__author__"]
