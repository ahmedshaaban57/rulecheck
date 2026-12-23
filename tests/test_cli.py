import json
from pathlib import Path

from rulecheck.cli import main

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "office"
ARGS = ["compare", "--current", str(FIX / "current.json"), "--proposed", str(FIX / "proposed.json"),
        "--requirements", str(FIX / "requirements.json")]


def test_text_output(capsys):
    assert main(ARGS) == 0
    out = capsys.readouterr().out
    assert "[NOW DENIED] staff-https-accounting" in out
    assert "current : ALLOW   by #1 allow-staff-accounting-https" in out
    assert "proposed: DENY    by #1 deny-any-accounting" in out
    assert "DENY    by default deny (no rule matched)" in out
    assert "[unchanged] staff-dns" in out and "udp/53" in out
    assert "[unchanged] staff-ping-accounting" in out and "icmp/8" in out
    assert "[UNKNOWN] staff-ipsec-vpn" in out


def test_json_output(capsys):
    assert main(ARGS + ["--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    staff = next(r for r in data["results"] if r["id"] == "staff-https-accounting")
    assert staff["current"]["decision"] == "allow" and staff["proposed"]["decision"] == "deny"
    assert staff["proposed"]["rule"] == {"id": "deny-any-accounting", "position": 1}
    ssh = next(r for r in data["results"] if r["id"] == "staff-ssh-accounting")
    assert ssh["current"]["default_applied"] is True and ssh["current"]["rule"] is None


def test_fail_on_change_exit_code(capsys):
    assert main(ARGS + ["--fail-on-change"]) == 1


def test_bad_requirements_file_exits_2(tmp_path, capsys):
    p = tmp_path / "r.json"
    p.write_text("{not json")
    args = ARGS[:-1] + [str(p)]
    assert main(args) == 2
    assert "not valid JSON" in capsys.readouterr().err


# ----------------------------------------------------------------- audit fixes (docs/history/PROJECT_AUDIT.md P0)

def test_unusable_config_exit_code_2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"format": "rulecheck-v1", "rules": "oops"}')
    good = str(FIX / "current.json")
    reqs = str(FIX / "requirements.json")
    assert main(["diff", "--current", good, "--proposed", str(bad)]) == 2
    assert main(["analyze", "--config", str(bad)]) == 2
    assert main(["analyze", "--config", str(bad), "--fail-on-shadow"]) == 2
    assert main(["compare", "--current", str(bad), "--proposed", good, "--requirements", reqs]) == 2
    assert "not usable" in capsys.readouterr().out
    assert main(["analyze", "--config", good]) == 0  # a usable file still exits 0


def test_verify_off_linux_is_a_clear_error_not_a_crash(monkeypatch, capsys):
    import os
    import sys as _sys
    monkeypatch.setattr(_sys, "platform", "win32")
    monkeypatch.setenv("RULECHECK_NO_WSL", "1")  # a Windows CI runner has a real wsl.exe; this tests the no-WSL path
    monkeypatch.delattr(os, "geteuid", raising=False)
    assert main(ARGS + ["--verify"]) == 2
    err = capsys.readouterr().err
    assert "--verify unavailable" in err and "needs Linux network namespaces" in err and "win32" in err
