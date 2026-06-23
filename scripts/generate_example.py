#!/usr/bin/env python3
"""Generate the committed example reports in ``examples/``.

The data here is **synthetic** — a lab-style host (10.10.10.5) that mirrors what
a typical OSCP/HTB Active Directory target looks like. It exists purely to
demonstrate reconductor's output without scanning anyone. Regenerate with:

    python scripts/generate_example.py
"""

from __future__ import annotations

import pathlib

from reconductor.models import (
    Host,
    Port,
    ScanMeta,
    ScanResult,
    TLSInfo,
    WebInfo,
)
from reconductor.recommend import annotate
from reconductor.report import write_reports

EXAMPLES_DIR = pathlib.Path(__file__).resolve().parent.parent / "examples"


def build_sample() -> ScanResult:
    host = Host(
        address="10.10.10.5",
        hostname="dc01.corp.local",
        os_guess="Microsoft Windows Server 2019",
        ports=[
            Port(number=22, service_name="ssh", product="OpenSSH", version="8.2p1 Ubuntu"),
            Port(
                number=80,
                service_name="http",
                product="Apache httpd",
                version="2.4.41",
                web=WebInfo(
                    url="http://10.10.10.5:80/",
                    status_code=200,
                    title="Corp Intranet — Sign In",
                    server="Apache/2.4.41 (Ubuntu)",
                    technologies=["Apache/2.4.41 (Ubuntu)", "PHP/7.4.3"],
                    interesting_headers={"server": "Apache/2.4.41 (Ubuntu)", "x-powered-by": "PHP/7.4.3"},
                ),
            ),
            Port(
                number=443,
                service_name="https",
                product="Apache httpd",
                version="2.4.41",
                tunnel="ssl",
                tls=TLSInfo(
                    subject="dc01.corp.local",
                    issuer="corp.local Internal CA",
                    not_after="2027-01-01 00:00:00",
                    subject_alt_names=["dc01.corp.local", "corp.local"],
                    version="TLSv1.3",
                ),
            ),
            Port(number=88, service_name="kerberos"),
            Port(number=389, service_name="ldap"),
            Port(number=445, service_name="microsoft-ds"),
            Port(number=3389, service_name="ms-wbt-server"),
        ],
    )
    result = ScanResult(
        scope=["10.10.10.0/24"],
        hosts=[host],
        meta=ScanMeta(
            tool_version="0.1.0",
            scanner_backend="nmap",
            nmap_version="Nmap version 7.94",
            started_at="2026-06-23T10:00:00-05:00",
            finished_at="2026-06-23T10:01:12-05:00",
            duration_seconds=72.4,
            authorized=True,
        ),
    )
    return annotate(result)


def main() -> None:
    result = build_sample()
    written = write_reports(result, ("markdown", "html", "json"), str(EXAMPLES_DIR), "sample-report")
    for path in written:
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
