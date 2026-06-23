from __future__ import annotations

import pytest

from reconductor.config import DEFAULT_TOP_PORTS, Config


def test_default_ports_present():
    assert 80 in DEFAULT_TOP_PORTS
    assert 445 in DEFAULT_TOP_PORTS


def test_parse_port_spec_list_and_range():
    config = Config().parse_port_spec("22,80,8000-8002")
    assert config.ports == (22, 80, 8000, 8001, 8002)


def test_parse_port_spec_dedupes_and_sorts():
    config = Config().parse_port_spec("80,22,80,21")
    assert config.ports == (21, 22, 80)


def test_parse_port_spec_rejects_garbage():
    with pytest.raises(ValueError):
        Config().parse_port_spec("not-a-port")


def test_parse_port_spec_rejects_out_of_range():
    with pytest.raises(ValueError):
        Config().parse_port_spec("70000")


def test_parse_port_spec_immutable_original():
    base = Config()
    new = base.parse_port_spec("22")
    assert new.ports == (22,)
    assert base.ports == DEFAULT_TOP_PORTS  # original untouched
