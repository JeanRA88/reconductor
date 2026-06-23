"""Report renderers and the dispatcher the CLI uses."""

from __future__ import annotations

import os

from ..models import ScanResult
from . import html_report, json_report, markdown_report

FORMATS = ("json", "markdown", "html")
_EXTENSIONS = {"json": "json", "markdown": "md", "html": "html"}
_RENDERERS = {
    "json": json_report.render,
    "markdown": markdown_report.render,
    "html": html_report.render,
}


def render(result: ScanResult, fmt: str) -> str:
    if fmt not in _RENDERERS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
    return _RENDERERS[fmt](result)


def write_reports(
    result: ScanResult, formats: tuple[str, ...], output_dir: str, stem: str
) -> list[str]:
    """Render each requested format to ``<output_dir>/<stem>.<ext>``."""

    os.makedirs(output_dir, exist_ok=True)
    written: list[str] = []
    for fmt in formats:
        content = render(result, fmt)
        path = os.path.join(output_dir, f"{stem}.{_EXTENSIONS[fmt]}")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        written.append(path)
    return written


__all__ = ["FORMATS", "render", "write_reports"]
