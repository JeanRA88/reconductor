from __future__ import annotations

from reconductor.knowledge import ATTACK_TECHNIQUES
from reconductor.models import Host, Port, Priority
from reconductor.recommend import port_is_tls, recommend_for_host, scheme_for


def _host_with(*ports: Port) -> Host:
    return Host(address="10.10.10.5", ports=list(ports))


def test_smb_generates_critical_enumeration():
    host = _host_with(Port(number=445, service_name="microsoft-ds"))
    recs = recommend_for_host(host)
    titles = [r.title for r in recs]
    assert any("SMB shares" in t for t in titles)
    smb = next(r for r in recs if "SMB shares" in r.title)
    assert smb.priority == Priority.CRITICAL
    assert "T1135" in smb.attack_techniques


def test_http_recommendations_use_scheme_and_port():
    host = _host_with(Port(number=8080, service_name="http-proxy"))
    recs = recommend_for_host(host)
    fingerprint = next(r for r in recs if "Fingerprint" in r.title)
    joined = " ".join(fingerprint.commands)
    assert "http://10.10.10.5:8080" in joined


def test_https_port_uses_https_scheme():
    port = Port(number=443, service_name="https")
    assert port_is_tls(port)
    assert scheme_for(port) == "https"
    host = _host_with(port)
    recs = recommend_for_host(host)
    fingerprint = next(r for r in recs if "Fingerprint" in r.title)
    assert any("https://10.10.10.5:443" in c for c in fingerprint.commands)


def test_recommendations_sorted_by_priority():
    host = _host_with(
        Port(number=22, service_name="ssh"),
        Port(number=445, service_name="microsoft-ds"),
    )
    recs = recommend_for_host(host)
    priorities = [int(r.priority) for r in recs]
    assert priorities == sorted(priorities, reverse=True)


def test_general_recon_always_present():
    host = _host_with(Port(number=22, service_name="ssh"))
    titles = [r.title for r in recommend_for_host(host)]
    assert any("full TCP port sweep" in t for t in titles)


def test_all_referenced_techniques_have_names():
    host = _host_with(
        Port(number=445, service_name="microsoft-ds"),
        Port(number=80, service_name="http"),
        Port(number=88, service_name="kerberos"),
    )
    for rec in recommend_for_host(host):
        for tech in rec.attack_techniques:
            assert tech in ATTACK_TECHNIQUES, f"missing ATT&CK name for {tech}"


def test_no_duplicate_recommendations():
    host = _host_with(Port(number=445, service_name="microsoft-ds"))
    recs = recommend_for_host(host)
    keys = [(r.title, r.port) for r in recs]
    assert len(keys) == len(set(keys))


def test_wordpress_template_fires_only_with_detected_tech():
    from reconductor.models import WebInfo

    plain = _host_with(Port(number=80, service_name="http"))
    assert not any("WordPress detected" in r.title for r in recommend_for_host(plain))

    wp_port = Port(number=80, service_name="http", web=WebInfo(technologies=["WordPress"]))
    recs = recommend_for_host(_host_with(wp_port))
    wp = [r for r in recs if "WordPress detected" in r.title]
    assert wp
    assert any("wpscan" in c for c in wp[0].commands)


def test_version_exploit_rec_driven_by_product_version():
    port = Port(number=22, service_name="ssh", product="OpenSSH", version="8.2p1")
    recs = recommend_for_host(_host_with(port))
    sploit = [r for r in recs if r.title.startswith("Search for known exploits")]
    assert sploit
    assert "OpenSSH" in sploit[0].title
    assert any("searchsploit OpenSSH 8.2p1" in c for c in sploit[0].commands)


def test_no_version_rec_without_version():
    port = Port(number=445, service_name="microsoft-ds")  # no product/version
    titles = [r.title for r in recommend_for_host(_host_with(port))]
    assert not any(t.startswith("Search for known exploits") for t in titles)


def test_general_recon_commands_have_no_stray_zero_port():
    # GENERAL_RECON renders with port=None; commands must not contain a ':0' or
    # a dangling '0' from a port substitution.
    recs = recommend_for_host(_host_with(Port(number=22, service_name="ssh")))
    for rec in recs:
        if rec.port is None:
            for command in rec.commands:
                assert ":0" not in command
