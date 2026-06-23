from __future__ import annotations

import pytest

from reconductor.scope import Scope, ScopeError, expand_targets


def test_scope_contains_ip_in_cidr():
    scope = Scope.from_specs(["10.0.0.0/24"])
    assert scope.contains("10.0.0.5")
    assert not scope.contains("10.0.1.5")


def test_scope_contains_single_host_and_hostname():
    scope = Scope.from_specs(["192.168.1.10", "target.htb"])
    assert scope.contains("192.168.1.10")
    assert scope.contains("target.htb")
    assert not scope.contains("192.168.1.11")
    assert not scope.contains("other.htb")


def test_empty_scope_rejects_everything():
    scope = Scope.from_specs([])
    assert scope.is_empty
    assert not scope.contains("10.0.0.1")


def test_assert_contains_raises_out_of_scope():
    scope = Scope.from_specs(["10.0.0.0/30"])
    with pytest.raises(ScopeError):
        scope.assert_contains("8.8.8.8")


def test_expand_cidr_to_hosts():
    hosts = expand_targets(["192.168.1.0/30"])
    # /30 -> .1 and .2 are usable hosts
    assert hosts == ["192.168.1.1", "192.168.1.2"]


def test_expand_dashed_range():
    hosts = expand_targets(["10.0.0.10-12"])
    assert hosts == ["10.0.0.10", "10.0.0.11", "10.0.0.12"]


def test_expand_passthrough_hostname():
    assert expand_targets(["scanme.example.com"]) == ["scanme.example.com"]


def test_expand_respects_cap():
    hosts = expand_targets(["10.0.0.0/16"], cap=5)
    assert len(hosts) == 5


def test_expand_dedupes():
    hosts = expand_targets(["10.0.0.1", "10.0.0.1", "10.0.0.2"])
    assert hosts == ["10.0.0.1", "10.0.0.2"]


def test_scope_built_from_dashed_range_accepts_expanded_hosts():
    # Regression: the CLI defaults --scope to the targets, so a documented range
    # target must still pass its own scope check after expansion.
    scope = Scope.from_specs(["10.0.0.10-12"])
    assert scope.contains("10.0.0.10")
    assert scope.contains("10.0.0.12")
    assert not scope.contains("10.0.0.13")
    for host in expand_targets(["10.0.0.10-12"]):
        assert scope.contains(host)
