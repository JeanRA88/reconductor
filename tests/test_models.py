from __future__ import annotations

import json

from reconductor.models import (
    Host,
    Phase,
    Port,
    PortState,
    Priority,
    Protocol,
    Recommendation,
    ScanResult,
)


def test_port_is_open_and_display():
    port = Port(number=80, service_name="http", product="nginx", version="1.18")
    assert port.is_open
    assert port.display_service == "http nginx 1.18"


def test_host_open_ports_filters_closed():
    host = Host(
        address="10.0.0.1",
        ports=[
            Port(number=22, state=PortState.OPEN),
            Port(number=23, state=PortState.CLOSED),
        ],
    )
    assert [p.number for p in host.open_ports] == [22]


def test_priority_ordering():
    assert Priority.CRITICAL > Priority.HIGH > Priority.MEDIUM > Priority.LOW > Priority.INFO


def test_scanresult_to_dict_is_json_serializable():
    result = ScanResult(
        scope=["10.0.0.0/24"],
        hosts=[
            Host(
                address="10.0.0.5",
                ports=[Port(number=445, protocol=Protocol.TCP, service_name="microsoft-ds")],
                recommendations=[
                    Recommendation(
                        title="Enumerate SMB",
                        rationale="because",
                        phase=Phase.ENUMERATION,
                        priority=Priority.CRITICAL,
                        attack_techniques=["T1135"],
                    )
                ],
            )
        ],
    )
    data = result.to_dict()
    # Enums must be unwrapped to their primitive values.
    rec = data["hosts"][0]["recommendations"][0]
    assert rec["priority"] == 4
    assert rec["phase"] == "Enumeration"
    assert data["hosts"][0]["ports"][0]["protocol"] == "tcp"
    # And the whole thing must serialize cleanly.
    json.dumps(data)


def test_all_recommendations_flattens_hosts():
    result = ScanResult(
        hosts=[
            Host(address="a", recommendations=[Recommendation("x", "y")]),
            Host(address="b", recommendations=[Recommendation("z", "w")]),
        ]
    )
    assert len(result.all_recommendations) == 2
