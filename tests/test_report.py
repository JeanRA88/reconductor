from __future__ import annotations

import json

import pytest

from reconductor.models import (
    Host,
    Phase,
    Port,
    Priority,
    Recommendation,
    ScanMeta,
    ScanResult,
    WebInfo,
)
from reconductor.report import FORMATS, render, write_reports


@pytest.fixture
def sample_result() -> ScanResult:
    web = WebInfo(status_code=200, title="Login", server="Apache", technologies=["PHP/7.4"])
    host = Host(
        address="10.10.10.5",
        hostname="dc01.corp.local",
        os_guess="Windows Server 2019",
        ports=[
            Port(number=80, service_name="http", product="Apache", version="2.4.41", web=web),
            Port(number=445, service_name="microsoft-ds"),
        ],
        recommendations=[
            Recommendation(
                title="Enumerate SMB shares",
                rationale="SMB leaks a lot.",
                phase=Phase.ENUMERATION,
                priority=Priority.CRITICAL,
                commands=["enum4linux-ng -A 10.10.10.5"],
                attack_techniques=["T1135"],
                port=445,
            )
        ],
    )
    return ScanResult(
        scope=["10.10.10.0/24"],
        hosts=[host],
        meta=ScanMeta(tool_version="0.1.0", scanner_backend="nmap", finished_at="2026-06-23T10:00:00", authorized=True),
    )


@pytest.mark.parametrize("fmt", FORMATS)
def test_every_format_renders_nonempty(sample_result, fmt):
    output = render(sample_result, fmt)
    assert output.strip()
    assert "10.10.10.5" in output


def test_json_round_trips(sample_result):
    data = json.loads(render(sample_result, "json"))
    assert data["hosts"][0]["address"] == "10.10.10.5"
    assert data["hosts"][0]["recommendations"][0]["priority"] == 4


def test_markdown_has_attack_link_and_command(sample_result):
    md = render(sample_result, "markdown")
    assert "T1135" in md
    assert "enum4linux-ng" in md
    assert "attack.mitre.org/techniques/T1135" in md


def test_html_is_self_contained_and_escaped(sample_result):
    html = render(sample_result, "html")
    assert html.startswith("<!doctype html>")
    assert "<style>" in html  # CSS inlined, no external assets
    assert "http://" not in html.split("<body")[0] or "<link" not in html  # no external stylesheet


def test_html_escapes_dangerous_titles():
    host = Host(
        address="1.2.3.4",
        recommendations=[Recommendation(title="<script>alert(1)</script>", rationale="x")],
    )
    result = ScanResult(hosts=[host], meta=ScanMeta(finished_at="t"))
    html = render(result, "html")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_write_reports_creates_files(sample_result, tmp_path):
    written = write_reports(sample_result, ("json", "markdown", "html"), str(tmp_path), "report")
    assert len(written) == 3
    for path in written:
        assert (tmp_path / path.split("/")[-1]).exists()


def test_unknown_format_raises(sample_result):
    with pytest.raises(ValueError):
        render(sample_result, "pdf")
