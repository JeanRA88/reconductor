from __future__ import annotations

from reconductor.cli import main


def test_techniques_command_runs(capsys):
    code = main(["techniques"])
    out = capsys.readouterr().out
    assert code == 0
    assert "T1046" in out
    assert "attack.mitre.org" in out


def test_dry_run_needs_no_authorization(capsys):
    code = main(["scan", "127.0.0.1", "--builtin", "--dry-run", "-p", "22,80"])
    out = capsys.readouterr().out
    assert code == 0
    assert "dry run" in out
    assert "builtin" in out


def test_scan_without_authorize_is_refused(capsys):
    code = main(["scan", "127.0.0.1", "-p", "22"])
    err = capsys.readouterr().err
    assert code == 2
    assert "authorize" in err.lower()


def test_out_of_scope_scan_is_refused(capsys):
    code = main(["scan", "8.8.8.8", "--scope", "10.0.0.0/24", "--authorize", "--builtin", "-p", "22"])
    err = capsys.readouterr().err
    assert code == 2
    assert "scope" in err.lower()


def test_bad_format_is_rejected():
    import pytest

    with pytest.raises(SystemExit):
        main(["scan", "127.0.0.1", "-f", "pdf", "--dry-run", "--builtin"])


def test_no_command_prints_help(capsys):
    code = main([])
    assert code == 1
    assert "usage" in capsys.readouterr().out.lower()
