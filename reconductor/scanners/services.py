"""Light, safe service enrichment for HTTP(S) and TLS endpoints.

This is deliberately non-intrusive: a single GET to the site root and a TLS
handshake. No fuzzing, no auth attempts, no payloads. The goal is to give the
recommendation engine enough context (server, title, tech, scheme) to make its
advice specific, not to attack anything.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import urllib.error
import urllib.request

from ..config import Config
from ..models import Host, Port, TLSInfo, WebInfo

_HTTP_PORTS = {80, 443, 591, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9090, 9200}
_TLS_PORTS = {443, 636, 989, 990, 993, 995, 8443, 5986}

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# Header/body signatures -> human-readable technology label.
_HEADER_TECH = {
    "x-powered-by": "{value}",
    "x-generator": "{value}",
    "x-aspnet-version": "ASP.NET {value}",
    "x-drupal-cache": "Drupal",
}
_BODY_TECH = (
    (re.compile(rb"wp-content|wp-includes", re.I), "WordPress"),
    (re.compile(rb"Joomla", re.I), "Joomla"),
    (re.compile(rb"Drupal", re.I), "Drupal"),
    (re.compile(rb"name=\"generator\" content=\"([^\"]+)\"", re.I), "{group1}"),
)
_INTERESTING_HEADERS = (
    "server", "x-powered-by", "location", "www-authenticate", "set-cookie",
)


def _port_is_http(port: Port) -> bool:
    if port.number in _HTTP_PORTS:
        return True
    if "http" in (port.service_name or "").lower():
        return True
    # Catch web apps on non-standard ports: when the scanner couldn't identify a
    # service and the port volunteered no banner, it may well be HTTP (which,
    # unlike SSH/FTP/SMTP, stays silent until it receives a request). A single
    # GET confirms it; if it isn't HTTP the probe simply returns nothing.
    return not port.service_name and not port.banner


# Substring tokens shared with recommend.port_is_tls so the two modules agree on
# what counts as a TLS service (e.g. an nmap "ssl/http" name).
_TLS_SERVICE_TOKENS = ("https", "ssl", "ldaps", "imaps", "pop3s", "smtps")


def _port_is_tls(port: Port) -> bool:
    if port.tunnel == "ssl" or port.number in _TLS_PORTS:
        return True
    name = (port.service_name or "").lower()
    return any(token in name for token in _TLS_SERVICE_TOKENS)


async def enrich_host(host: Host, config: Config) -> None:
    """Enrich every eligible open port on a host concurrently, in place."""

    tasks = []
    for port in host.open_ports:
        if config.enrich_http and _port_is_http(port):
            tasks.append(_enrich_http(host.address or host.hostname, port, config))
        if config.enrich_tls and _port_is_tls(port):
            tasks.append(_enrich_tls(host.address or host.hostname, port, config))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


async def _enrich_http(target: str, port: Port, config: Config) -> None:
    info = await asyncio.to_thread(_http_probe, target, port, config)
    if info is not None:
        port.web = info
        # If we confirmed HTTP on a port the scanner couldn't identify, label it
        # so the recommendation engine (which runs next) treats it as web.
        if not port.service_name and info.status_code is not None:
            port.service_name = "https" if _port_is_tls(port) else "http"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse to follow 3xx redirects.

    Auto-following redirects would let a scanned host bounce our probe to an
    arbitrary address (cloud metadata, internal hosts) with no scope re-check —
    an SSRF primitive. Returning None makes urllib raise HTTPError on the 3xx,
    so we still record the status and Location without ever fetching the target.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(ctx: ssl.SSLContext | None) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
    if ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _http_probe(target: str, port: Port, config: Config) -> WebInfo | None:
    scheme = "https" if _port_is_tls(port) else "http"
    url = f"{scheme}://{target}:{port.number}/"
    info = WebInfo(url=url)
    request = urllib.request.Request(url, headers={"User-Agent": "reconductor/0.1"})

    # For HTTPS, try a verifying handshake first (records cert trust), then fall
    # back to unverified — self-signed certs are the norm on engagement targets.
    if scheme == "https":
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        attempts: list[tuple[ssl.SSLContext | None, bool | None]] = [
            (ssl.create_default_context(), True),
            (unverified, False),
        ]
    else:
        attempts = [(None, None)]

    headers: dict[str, str] = {}
    body = b""
    got_response = False
    for ctx, verified in attempts:
        try:
            with _build_opener(ctx).open(request, timeout=config.http_timeout) as resp:
                info.status_code = resp.status
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(65536)
            info.tls_verified = verified
            got_response = True
            break
        except urllib.error.HTTPError as exc:
            # A suppressed 3xx (or any 4xx/5xx) still yields useful metadata.
            info.status_code = exc.code
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            info.tls_verified = verified
            got_response = True
            break
        except (urllib.error.URLError, OSError, ValueError):
            # Cert-verification failures surface here as URLError; fall through
            # to the next (unverified) attempt if there is one.
            continue

    if not got_response:
        return None

    info.server = headers.get("server", "")
    info.redirect_location = headers.get("location", "")
    info.interesting_headers = {
        h: headers[h] for h in _INTERESTING_HEADERS if h in headers
    }
    info.technologies = _detect_tech(headers, body)
    info.title = _extract_title(body)
    return info


def _extract_title(body: bytes) -> str:
    match = _TITLE_RE.search(body)
    if not match:
        return ""
    title = match.group(1).decode("utf-8", "replace")
    return re.sub(r"\s+", " ", title).strip()[:200]


def _detect_tech(headers: dict[str, str], body: bytes) -> list[str]:
    found: list[str] = []

    def push(value: str) -> None:
        value = value.strip()
        if value and value not in found:
            found.append(value)

    for header, fmt in _HEADER_TECH.items():
        if header in headers:
            push(fmt.replace("{value}", headers[header]))
    if "server" in headers:
        push(headers["server"])
    for pattern, label in _BODY_TECH:
        match = pattern.search(body)
        if match:
            if "{group1}" in label and match.groups():
                push(match.group(1).decode("utf-8", "replace"))
            else:
                push(label)
    return found


async def _enrich_tls(target: str, port: Port, config: Config) -> None:
    info = await asyncio.to_thread(_tls_probe, target, port, config)
    if info is not None:
        port.tls = info


def _tls_probe(target: str, port: Port, config: Config) -> TLSInfo | None:
    # First try a verifying handshake so we get a parsed certificate dict.
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            _connect(target, port.number, config.connect_timeout),
            server_hostname=target if not _is_ip(target) else None,
        ) as ssock:
            cert = ssock.getpeercert()
            version = ssock.version() or ""
            return _tls_from_cert(cert, version)
    except ssl.SSLError:
        pass
    except (OSError, ValueError):
        return None

    # Fall back to an unverified handshake (self-signed certs are normal in labs);
    # we can still record the negotiated TLS version.
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(
            _connect(target, port.number, config.connect_timeout),
            server_hostname=target if not _is_ip(target) else None,
        ) as ssock:
            return TLSInfo(version=ssock.version() or "", issuer="(self-signed / untrusted)")
    except (OSError, ValueError, ssl.SSLError):
        return None


def _connect(target: str, port: int, timeout: float):
    import socket

    return socket.create_connection((target, port), timeout=timeout)


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _tls_from_cert(cert: dict | None, version: str) -> TLSInfo:
    info = TLSInfo(version=version)
    if not cert:
        return info
    info.subject = _join_rdn(cert.get("subject", ()))
    info.issuer = _join_rdn(cert.get("issuer", ()))
    info.not_before = cert.get("notBefore", "")
    info.not_after = cert.get("notAfter", "")
    info.subject_alt_names = [v for typ, v in cert.get("subjectAltName", ()) if typ == "DNS"]
    return info


def _join_rdn(rdn_sequence: tuple) -> str:
    parts: list[str] = []
    for rdn in rdn_sequence:
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                parts.append(f"{value}")
    return ", ".join(parts)
