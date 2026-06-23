"""Port-scanning backends: an nmap wrapper and a zero-dependency fallback.

reconductor prefers nmap when it is installed because nmap's service/version
detection is excellent. When nmap is absent — a fresh box, a locked-down jump
host, or a recruiter who just cloned the repo — the builtin asyncio TCP-connect
scanner takes over so the tool still works with nothing but Python.
"""

from __future__ import annotations

import asyncio
import contextlib
import xml.etree.ElementTree as ET
from collections import defaultdict

from ..config import Config
from ..knowledge import COMMON_PORT_SERVICES
from ..models import Host, Port, PortState, Protocol
from .base import nmap_available


def select_scanner(config: Config) -> BuiltinScanner | NmapScanner:
    """Pick the backend implied by the config and the environment."""

    if config.force_builtin or not (config.prefer_nmap and nmap_available()):
        return BuiltinScanner()
    return NmapScanner()


# --------------------------------------------------------------------------- #
# Builtin asyncio scanner
# --------------------------------------------------------------------------- #


class BuiltinScanner:
    """A dependency-free TCP-connect scanner built on asyncio.

    It distinguishes three outcomes per port: a completed handshake (open), a
    refused connection (closed, but the host is alive) and a timeout (filtered
    or down). Hosts are reported as up if any port was open or closed.
    """

    name = "builtin"

    async def scan(self, targets: list[str], config: Config) -> list[Host]:
        sem = asyncio.Semaphore(max(1, config.max_concurrency))
        tasks = [
            self._probe(target, port, config, sem)
            for target in targets
            for port in config.ports
        ]
        results = await asyncio.gather(*tasks)

        open_ports: dict[str, list[Port]] = defaultdict(list)
        reachable: set[str] = set()
        for target, port_obj, reachable_flag in results:
            if reachable_flag:
                reachable.add(target)
            if port_obj is not None:
                open_ports[target].append(port_obj)

        hosts: list[Host] = []
        for target in targets:
            ports = sorted(open_ports.get(target, []), key=lambda p: p.number)
            is_up = target in reachable or bool(ports)
            if not is_up:
                continue
            hosts.append(Host(address=target, ports=ports, is_up=True))
        return hosts

    async def _probe(
        self, target: str, port: int, config: Config, sem: asyncio.Semaphore
    ) -> tuple[str, Port | None, bool]:
        async with sem:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(target, port),
                    timeout=config.connect_timeout,
                )
            except asyncio.TimeoutError:
                return target, None, False
            except ConnectionRefusedError:
                return target, None, True  # reachable but closed
            except OSError:
                return target, None, False

            banner = await _grab_banner(reader, config.banner_bytes)
            writer.close()
            with contextlib.suppress(OSError, asyncio.TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

            port_obj = Port(
                number=port,
                protocol=Protocol.TCP,
                state=PortState.OPEN,
                service_name=COMMON_PORT_SERVICES.get(port, ""),
                banner=banner,
            )
            return target, port_obj, True


async def _grab_banner(reader: asyncio.StreamReader, max_bytes: int) -> str:
    """Read whatever a service volunteers on connect, briefly.

    Many services (SSH, FTP, SMTP, etc.) announce themselves immediately. HTTP
    does not, so it stays blank here and is picked up later by enrichment.
    """

    try:
        data = await asyncio.wait_for(reader.read(max_bytes), timeout=1.0)
    except (asyncio.TimeoutError, OSError):
        return ""
    return data.decode("latin-1", errors="replace").strip()


# --------------------------------------------------------------------------- #
# nmap wrapper
# --------------------------------------------------------------------------- #


class NmapScanner:
    """Runs nmap with service detection and parses its XML output."""

    name = "nmap"

    async def scan(self, targets: list[str], config: Config) -> list[Host]:
        port_arg = ",".join(str(p) for p in config.ports)
        cmd = [
            "nmap",
            "-sV",
            "-Pn",  # assume hosts are up; engagement targets often drop ICMP
            "--open",
            "-T4",
            "-p",
            port_arg,
            "-oX",
            "-",  # XML to stdout
            "--",  # end of options: nothing after this is parsed as a flag
            *targets,
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0 and not stdout:
            detail = stderr.decode("utf-8", "replace").strip()
            raise RuntimeError(f"nmap failed (exit {proc.returncode}): {detail}")
        return parse_nmap_xml(stdout.decode("utf-8", "replace"))

    @staticmethod
    def build_command(targets: list[str], config: Config) -> list[str]:
        """Expose the command line for dry-run display and tests."""

        port_arg = ",".join(str(p) for p in config.ports)
        return ["nmap", "-sV", "-Pn", "--open", "-T4", "-p", port_arg, "-oX", "-", "--", *targets]


def parse_nmap_xml(xml_text: str) -> list[Host]:
    """Convert nmap's XML report into reconductor :class:`Host` objects."""

    if not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    hosts: list[Host] = []
    for host_el in root.findall("host"):
        status = host_el.find("status")
        state = status.get("state") if status is not None else "up"
        if state == "down":
            continue

        address = ""
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                address = addr_el.get("addr", "")
                break
        if not address:
            continue

        hostname = ""
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn = hostnames_el.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        os_guess = ""
        os_el = host_el.find("os")
        if os_el is not None:
            match = os_el.find("osmatch")
            if match is not None:
                os_guess = match.get("name", "")

        ports: list[Port] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port = _parse_nmap_port(port_el)
                if port is not None:
                    ports.append(port)

        hosts.append(
            Host(
                address=address,
                hostname=hostname,
                is_up=True,
                os_guess=os_guess,
                ports=sorted(ports, key=lambda p: p.number),
            )
        )
    return hosts


_NMAP_STATE_MAP = {
    "open": PortState.OPEN,
    "closed": PortState.CLOSED,
    "filtered": PortState.FILTERED,
    "open|filtered": PortState.OPEN_FILTERED,
}


def _parse_nmap_port(port_el: ET.Element) -> Port | None:
    state_el = port_el.find("state")
    if state_el is None:
        return None
    state = _NMAP_STATE_MAP.get(state_el.get("state", ""), PortState.FILTERED)
    if state in (PortState.CLOSED, PortState.FILTERED):
        return None

    try:
        number = int(port_el.get("portid", ""))
    except ValueError:
        return None
    protocol = Protocol.UDP if port_el.get("protocol") == "udp" else Protocol.TCP

    service_name = product = version = tunnel = ""
    svc_el = port_el.find("service")
    if svc_el is not None:
        service_name = svc_el.get("name", "")
        product = svc_el.get("product", "")
        version = svc_el.get("version", "")
        tunnel = svc_el.get("tunnel", "")

    return Port(
        number=number,
        protocol=protocol,
        state=state,
        service_name=service_name,
        product=product,
        version=version,
        tunnel=tunnel,
    )
