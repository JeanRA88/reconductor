from __future__ import annotations

from reconductor.config import Config
from reconductor.models import PortState
from reconductor.scanners.ports import NmapScanner, parse_nmap_xml


def test_parse_basic_host(nmap_xml):
    hosts = parse_nmap_xml(nmap_xml)
    assert len(hosts) == 1  # the 'down' host is dropped
    host = hosts[0]
    assert host.address == "10.10.10.5"
    assert host.hostname == "dc01.corp.local"
    assert host.os_guess == "Microsoft Windows Server 2019"


def test_parse_keeps_only_open_ports(nmap_xml):
    host = parse_nmap_xml(nmap_xml)[0]
    open_numbers = sorted(p.number for p in host.ports)
    assert open_numbers == [22, 80, 445]  # 3389 is closed -> dropped


def test_parse_service_details(nmap_xml):
    host = parse_nmap_xml(nmap_xml)[0]
    ssh = next(p for p in host.ports if p.number == 22)
    assert ssh.service_name == "ssh"
    assert ssh.product == "OpenSSH"
    assert ssh.version.startswith("8.2p1")
    assert ssh.state == PortState.OPEN


def test_parse_empty_and_garbage():
    assert parse_nmap_xml("") == []
    assert parse_nmap_xml("not xml <<<") == []


def test_build_command_includes_ports_and_targets():
    cmd = NmapScanner.build_command(["10.0.0.1"], Config().parse_port_spec("22,80"))
    assert "nmap" in cmd
    assert "-sV" in cmd
    assert "22,80" in cmd
    assert "10.0.0.1" in cmd
