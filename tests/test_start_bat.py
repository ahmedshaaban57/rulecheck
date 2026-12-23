"""START_RULECHECK.bat: static checks everywhere, and a real ``--check`` run on Windows."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BAT = ROOT / "START_RULECHECK.bat"


def _raw() -> bytes:
    return BAT.read_bytes()


def test_crlf_and_gitattributes():
    raw = _raw()
    assert raw.count(b"\r\n") == raw.count(b"\n") > 20, "every line must end in CRLF"
    assert b"\r\r" not in raw
    assert any(ln.split()[:3] == ["*.bat", "text", "eol=crlf"] for ln in
               (ROOT / ".gitattributes").read_text().splitlines() if ln.strip())
    raw.decode("ascii")  # cmd.exe code pages: keep it plain ASCII


def test_script_content():
    t = _raw().decode()
    assert t.lower().startswith("@echo off")
    assert 'cd /d "%~dp0"' in t and "setlocal" in t.lower()
    for cand in ("py -3", "python", "python3"):
        assert f"call :try {cand}" in t
    assert "sys.version_info >= (3,10)" in t
    assert "Python 3.10 or newer is needed" in t and "https://www.python.org/downloads/windows/" in t
    assert "Add python.exe to PATH" in t and "pause" in t
    assert "-m rulecheck web" in t
    assert "--check" in t and "first-run.done" in t and "%LOCALAPPDATA%" in t
    assert "Close this window to stop RuleCheck." in t
    for banned in ("reg add", "schtasks", "runas", "pip install", "curl ", "powershell"):
        assert banned not in t.lower()


def test_balanced_parentheses_in_blocks():
    """An unescaped ')' inside a (...) block ends it early in cmd.exe; echo lines inside blocks must not have one."""
    depth = 0
    for n, ln in enumerate(_raw().decode().splitlines(), 1):
        s = ln.strip()
        if s.lower().startswith("rem "):
            continue
        if depth and s.lower().startswith("echo"):
            body = s.replace("^)", "").replace("^(", "")
            assert ")" not in body and "(" not in body, f"line {n}: unescaped parenthesis in echo inside a block"
        if s.endswith("("):
            depth += 1
        elif s == ")":
            depth -= 1
    assert depth == 0


@pytest.mark.skipif(sys.platform != "win32", reason="needs cmd.exe")
def test_check_mode_on_windows():
    r = subprocess.run(["cmd", "/c", str(BAT), "--check"], capture_output=True, text=True, timeout=120,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Python found" in r.stdout
