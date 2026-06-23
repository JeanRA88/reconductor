from __future__ import annotations

import pathlib

import pytest

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


@pytest.fixture
def nmap_xml() -> str:
    return (FIXTURES / "nmap_sample.xml").read_text(encoding="utf-8")
