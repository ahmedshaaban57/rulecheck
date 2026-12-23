"""Run ``--verify`` on Windows by handing the whole command to WSL2.

The reference lab needs Linux network namespaces and root. Windows has neither, but WSL2 runs a real
Linux kernel. When ``--verify`` is asked for on Windows and ``wsl.exe`` exists, RuleCheck copies its own
package to a temporary folder, translates absolute Windows paths in the arguments to ``/mnt/<drive>/...``
and re-runs the same command inside WSL as root (``wsl.exe -u root``, no password needed). Output and
exit code come straight from the Linux run.

Nothing is installed in WSL by rulecheck. The distribution needs python3 (3.10+), iproute2, and nftables
and/or iptables; a missing tool is reported with the apt command that installs it.

Set ``RULECHECK_WSL_DISTRO`` to pick a distribution (default: WSL's default one). Set ``RULECHECK_NO_WSL=1``
to turn this off.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_WIN_ABS = re.compile(r"^([A-Za-z]):[\\/](.*)$")
_APT = "sudo apt update && sudo apt install -y python3 iproute2 nftables iptables"


class WslUnavailable(Exception):
    pass


def win_to_wsl(path: str, exists=os.path.exists) -> str:
    """C:\\Users\\x\\a.json -> /mnt/c/Users/x/a.json. A relative path that exists here and uses backslashes
    (fixtures\\office\\current.json) gets forward slashes; WSL starts in the same folder, so it then resolves.
    Anything else is returned unchanged."""
    m = _WIN_ABS.match(path)
    if m:
        return f"/mnt/{m.group(1).lower()}/{m.group(2).replace(chr(92), '/')}"
    if "\\" in path and exists(path):
        return path.replace("\\", "/")
    return path


def translate_args(argv: list[str], exists=os.path.exists) -> list[str]:
    out = []
    for a in argv:
        if a.startswith("--") and "=" in a:
            k, v = a.split("=", 1)
            out.append(f"{k}={win_to_wsl(v, exists)}")
        else:
            out.append(win_to_wsl(a, exists))
    return out


def _base_cmd(wsl: str) -> list[str]:
    cmd = [wsl]
    distro = os.environ.get("RULECHECK_WSL_DISTRO") or os.environ.get("NETSIM_WSL_DISTRO")  # old name still read
    if distro:
        cmd += ["-d", distro]
    # --exec runs the program directly. Plain `--` hands the line to the distro's shell, which eats backslashes.
    return cmd + ["-u", "root", "--cd", os.getcwd(), "--exec"]


_PRECHECK = (
    "missing=''; "
    "command -v python3 >/dev/null || missing=\"$missing python3\"; "
    "command -v ip >/dev/null || missing=\"$missing iproute2\"; "
    "command -v {tool} >/dev/null || missing=\"$missing {pkg}\"; "
    "python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null || missing=\"$missing python3>=3.10\"; "
    "echo \"missing:$missing\""
)


def _engine_tools(argv: list[str]) -> list[tuple[str, str]]:
    eng = "nft"
    for i, a in enumerate(argv):
        if a == "--engine" and i + 1 < len(argv):
            eng = argv[i + 1]
        elif a.startswith("--engine="):
            eng = a.split("=", 1)[1]
    if "check-compile" in argv:
        return [("nft", "nftables"), ("iptables", "iptables")]  # depends on the compiled file
    return {"nft": [("nft", "nftables")], "iptables": [("iptables", "iptables")]}.get(
        eng, [("nft", "nftables"), ("iptables", "iptables")])


def find_wsl(name: str) -> str | None:
    """Look for wsl.exe on PATH (and in System32). Plain file search: shutil.which behaves differently
    per platform, and this must also work in tests that pretend to be Windows."""
    dirs = os.environ.get("PATH", "").split(os.pathsep)
    root = os.environ.get("SystemRoot")
    if root:
        dirs.append(os.path.join(root, "System32"))
    for d in dirs:
        f = os.path.join(d, name)
        if d and os.path.isfile(f):
            return f
    return None


def delegate(argv: list[str], *, run=subprocess.run, which=find_wsl) -> int | None:
    """Run ``RuleCheck <argv>`` inside WSL as root. Returns its exit code, or None when there is no WSL
    (the caller then prints the usual "needs Linux" error)."""
    if os.environ.get("RULECHECK_NO_WSL") or os.environ.get("NETSIM_NO_WSL"):
        return None
    wsl = which("wsl.exe") or which("wsl")
    if not wsl:
        return None
    base = _base_cmd(wsl)

    for tool, pkg in _engine_tools(argv):
        p = run(base + ["sh", "-c", _PRECHECK.format(tool=tool, pkg=pkg)], capture_output=True, text=True)
        out = (p.stdout or "").replace("\x00", "")  # wsl.exe's own errors come as UTF-16
        if p.returncode != 0 or "missing:" not in out:
            err = ((p.stderr or "") + out).replace("\x00", "").strip()
            raise WslUnavailable(f"WSL did not start ({err or 'exit ' + str(p.returncode)}). "
                                 "Install a distribution with: wsl --install -d Ubuntu")
        missing = out.split("missing:", 1)[1].split()
        if missing:
            raise WslUnavailable(f"WSL is missing {', '.join(missing)}. In WSL run: {_APT}")

    pkg_src = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="rulecheck-wsl-") as tmp:
        shutil.copytree(pkg_src, Path(tmp) / "rulecheck", ignore=shutil.ignore_patterns("__pycache__"))
        print(f"note: --verify runs inside WSL as root (Linux network namespaces)", file=sys.stderr)
        cmd = base + ["env", f"PYTHONPATH={win_to_wsl(tmp)}", "RULECHECK_IN_WSL=1",
                      "python3", "-m", "rulecheck"] + translate_args(argv)
        return run(cmd).returncode
