"""--verify on Windows through WSL2 (rulecheck/wsl.py)."""

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from rulecheck import wsl
from rulecheck.cli import main

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "office"
ARGS = ["compare", "--current", str(FIX / "current.json"), "--proposed", str(FIX / "proposed.json"),
        "--requirements", str(FIX / "requirements.json")]


def test_win_to_wsl_paths():
    assert wsl.win_to_wsl(r"C:\Users\me\Desktop\a b\cur.json") == "/mnt/c/Users/me/Desktop/a b/cur.json"
    assert wsl.win_to_wsl("D:/x/y.rules") == "/mnt/d/x/y.rules"
    assert wsl.win_to_wsl(r"fixtures\office\current.json", exists=lambda p: True) == "fixtures/office/current.json"
    assert wsl.win_to_wsl(r"fixtures\office\current.json", exists=lambda p: False) == r"fixtures\office\current.json"
    assert wsl.win_to_wsl(r"C:\a\b") == "/mnt/c/a/b"
    assert wsl.win_to_wsl("--json") == "--json"
    assert wsl.translate_args(["--current=C:\\a.json", "--engine", "both"]) == ["--current=/mnt/c/a.json", "--engine", "both"]


def test_no_wsl_keeps_the_clear_error(monkeypatch, capsys):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.delattr(os, "geteuid", raising=False)
    monkeypatch.setattr(wsl, "find_wsl", lambda name: None)
    monkeypatch.setattr(wsl.delegate, "__kwdefaults__", {"run": subprocess.run, "which": lambda n: None})
    assert main(ARGS + ["--verify"]) == 2
    err = capsys.readouterr().err
    assert "needs Linux network namespaces" in err and "wsl --install" in err


def test_missing_tools_in_wsl_are_named(monkeypatch, capsys):
    monkeypatch.delenv("RULECHECK_NO_WSL", raising=False)  # the suite may run with it set (CI on Windows)
    monkeypatch.setattr(sys, "platform", "win32")

    def fake_run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, stdout="missing: nftables\n", stderr="")
    monkeypatch.setattr(wsl.subprocess, "run", fake_run)
    monkeypatch.setattr(wsl.delegate, "__kwdefaults__",
                        {"run": fake_run, "which": lambda n: "C:/Windows/System32/wsl.exe" if n == "wsl.exe" else None})
    assert main(ARGS + ["--verify"]) == 2
    err = capsys.readouterr().err
    assert "WSL is missing nftables" in err and "apt install" in err


def test_delegate_builds_the_wsl_command(monkeypatch):
    monkeypatch.delenv("RULECHECK_NO_WSL", raising=False)  # the suite may run with it set (CI on Windows)
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if "sh" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="missing:\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1)
    monkeypatch.setenv("RULECHECK_WSL_DISTRO", "kali-linux")
    rc = wsl.delegate(["compare", "--current", r"C:\cfg\cur.json", "--verify", "--engine", "iptables"],
                      run=fake_run, which=lambda n: "wsl.exe")
    assert rc == 1
    final = calls[-1]
    assert final[:5] == ["wsl.exe", "-d", "kali-linux", "-u", "root"]
    assert "--exec" in final and "--" not in final  # no shell between wsl.exe and the program
    assert final[final.index("--exec") + 1:][-6:] == ["compare", "--current", "/mnt/c/cfg/cur.json", "--verify",
                                                  "--engine", "iptables"]
    assert any(a.startswith("PYTHONPATH=") for a in final)
    assert "command -v iptables" in calls[0][-1]


def test_opt_out(monkeypatch):
    monkeypatch.setenv("RULECHECK_NO_WSL", "1")
    assert wsl.delegate(["compare", "--verify"], which=lambda n: "wsl.exe") is None


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() != 0 or not all(shutil.which(t) for t in ("ip", "nft")),
                    reason="needs root, ip and nft")
def test_end_to_end_through_a_stand_in_wsl(tmp_path, monkeypatch, capfd):
    """A stand-in wsl.exe that runs everything after `--` on this Linux host: the real lab runs from the
    copied package, exactly as it would inside WSL."""
    fake = tmp_path / "wsl.exe"
    fake.write_text('#!/bin/sh\nwhile [ "$1" != "--exec" ]; do shift; done; shift; exec "$@"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.delenv("RULECHECK_NO_WSL", raising=False)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    rc = main(ARGS + ["--verify", "--json"])
    out, err = capfd.readouterr()
    assert "runs inside WSL" in err
    import json
    data = json.loads(out)
    verdicts = [v["verdict"] for r in data["results"] for v in r.get("lab", [])]
    assert verdicts.count("agrees") >= 10 and "disagrees" not in verdicts
    assert rc == 0 and all(v["verdict"] in ("agrees", "not tested") for r in data["results"] if r.get("lab") for v in r["lab"]) and any(r.get("lab") for r in data["results"])


def test_relative_backslash_paths_survive(tmp_path):
    """Found on the real laptop: `fixtures\\office\\current.json` reached WSL as `fixturesofficecurrent.json`."""
    argv = ["compare", "--current", r"fixtures\office\current.json", r"--requirements=fixtures\office\r.json",
            "--acl", r"NOT\A\PATH", "--verify"]
    out = wsl.translate_args(argv, exists=lambda p: p.startswith("fixtures"))
    assert out == ["compare", "--current", "fixtures/office/current.json", "--requirements=fixtures/office/r.json",
                   "--acl", r"NOT\A\PATH", "--verify"]
