"""JSON report — the machine-readable source of truth.

The JSON output is a direct serialization of the data model, so it round-trips
cleanly and is easy to pipe into jq, a SIEM, or a follow-up script.
"""

from __future__ import annotations

import json

from ..models import ScanResult


def render(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=False)
