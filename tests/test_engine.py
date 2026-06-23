from __future__ import annotations

import asyncio
import contextlib

import pytest

from reconductor.config import Config
from reconductor.engine import AuthorizationError, build_plan, run_scan
from reconductor.scope import ScopeError


def test_run_scan_requires_authorization():
    config = Config(authorized=False)
    with pytest.raises(AuthorizationError):
        asyncio.run(run_scan(["127.0.0.1"], config))


def test_run_scan_rejects_out_of_scope():
    from reconductor.scope import Scope

    config = Config(authorized=True, force_builtin=True)
    scope = Scope.from_specs(["10.0.0.0/24"])
    with pytest.raises(ScopeError):
        asyncio.run(run_scan(["8.8.8.8"], config, scope))


def test_builtin_scanner_finds_local_open_port():
    async def scenario():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        config = Config(
            ports=(port,),
            force_builtin=True,
            authorized=True,
            enrich_http=False,
            enrich_tls=False,
            connect_timeout=1.0,
        )
        try:
            result = await run_scan(["127.0.0.1"], config)
        finally:
            server.close()
            await server.wait_closed()
        return port, result

    port, result = asyncio.run(scenario())
    assert result.hosts, "expected the local host to be reported up"
    found = [p.number for h in result.hosts for p in h.open_ports]
    assert port in found
    assert result.meta.scanner_backend == "builtin"
    # Recommendations should have been generated even with a synthetic port.
    assert isinstance(result.all_recommendations, list)


def test_builtin_detects_http_on_nonstandard_port():
    """A web app on an unusual port must still be detected and recommended."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.read(2048), timeout=1.0)
        body = b"<html><head><title>Recon Test</title></head><body>ok</body></html>"
        response = (
            b"HTTP/1.1 200 OK\r\nServer: ReconTest/1.0\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + body
        )
        with contextlib.suppress(Exception):
            writer.write(response)
            await writer.drain()
        writer.close()

    async def scenario():
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        config = Config(
            ports=(port,),
            force_builtin=True,
            authorized=True,
            connect_timeout=1.0,
            http_timeout=3.0,
            enrich_tls=False,
        )
        try:
            result = await run_scan(["127.0.0.1"], config)
        finally:
            server.close()
            await server.wait_closed()
        return result

    result = asyncio.run(scenario())
    port_obj = result.hosts[0].open_ports[0]
    assert port_obj.service_name == "http"  # promoted from unknown after probe
    assert port_obj.web is not None
    assert port_obj.web.status_code == 200
    assert "ReconTest" in port_obj.web.server
    titles = [r.title for r in result.hosts[0].recommendations]
    assert any("Fingerprint" in t for t in titles)


def test_build_plan_is_side_effect_free():
    config = Config(force_builtin=True, authorized=False)
    plan = build_plan(["10.0.0.0/30"], config)
    assert plan["backend"] == "builtin"
    assert plan["target_count"] == 2
    assert plan["authorized"] is False
    assert "No exploitation" in " ".join(plan["notes"])


def test_run_scan_refuses_oversized_target_set():
    config = Config(authorized=True, force_builtin=True)
    with pytest.raises(ValueError):
        asyncio.run(run_scan(["10.0.0.0/8"], config))


def test_post_scan_filter_drops_unauthorized_host(monkeypatch):
    """Defense in depth: a host the backend returns that we never authorized
    must be filtered out of the report."""

    from reconductor.models import Host, Port, PortState

    class FakeScanner:
        name = "builtin"

        async def scan(self, targets, config):
            return [
                Host(address="127.0.0.1", ports=[Port(number=80, state=PortState.OPEN)]),
                Host(address="10.10.10.99", ports=[Port(number=80, state=PortState.OPEN)]),
            ]

    monkeypatch.setattr("reconductor.engine.select_scanner", lambda config: FakeScanner())
    config = Config(authorized=True, force_builtin=True, enrich_http=False, enrich_tls=False, ports=(80,))
    result = asyncio.run(run_scan(["127.0.0.1"], config))
    addresses = [h.address for h in result.hosts]
    assert "127.0.0.1" in addresses
    assert "10.10.10.99" not in addresses  # out of scope -> dropped


def test_pin_targets_resolves_in_scope_hostname():
    from reconductor.engine import _pin_targets
    from reconductor.scope import Scope

    scope = Scope.from_specs(["localhost"])
    scan_ips, allowed, name_for_ip = asyncio.run(_pin_targets(["localhost"], scope))
    assert scan_ips, "localhost should resolve to at least one address"
    assert allowed
    assert any(name == "localhost" for name in name_for_ip.values())
