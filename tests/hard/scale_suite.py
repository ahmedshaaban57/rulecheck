"""Suite 5: scale. 10,000-rule configs (RuleCheck JSON and iptables-save): wall time and peak RSS of `rulecheck diff`,
`compare` and `analyze`, each in its own subprocess with a 15 minute cap (docs/history/plans/phase-3.md).

The generated rules have the shape of study/perf/gen.py (per-tier /24 allows on a few service ports, host-specific
denies, broad egress allows); the proposed config moves one deny to the top and edits two rules. Sizes 500 and 5,000
are measured in the same run, on the same machine, so the 10,000 numbers have a same-day comparison.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CAP_S = 900
SIZES = (500, 5000, 10000)


def make_rules(n: int, seed: int = 7) -> list[dict]:
    rnd = random.Random(seed)
    rules = []
    for i in range(n):
        a, b = rnd.randrange(0, 64), rnd.randrange(0, 64)
        kind = rnd.random()
        if kind < 0.6:
            rules.append({"id": f"r{i}", "action": "allow", "src": f"10.{a}.{rnd.randrange(256)}.0/24",
                          "dst": f"10.{b}.{rnd.randrange(256)}.0/24", "protocol": "tcp",
                          "ports": rnd.sample([22, 80, 443, 5432, 6379, 8080, 9100, "8000-8999"], 2)})
        elif kind < 0.85:
            rules.append({"id": f"r{i}", "action": "deny", "src": "any",
                          "dst": f"10.{b}.{rnd.randrange(256)}.{rnd.randrange(256)}/32", "protocol": "tcp", "ports": "any"})
        else:
            rules.append({"id": f"r{i}", "action": "allow", "src": f"10.{a}.0.0/16", "dst": "any",
                          "protocol": "tcp", "ports": [80, 443]})
    return rules


def proposed_of(rules: list[dict]) -> list[dict]:
    n = len(rules)
    new = [dict(r) for r in rules]
    deny_idx = next(i for i, r in enumerate(new) if r["action"] == "deny" and i > n // 2)
    new.insert(0, new.pop(deny_idx))
    new[5]["ports"] = [443]
    new[9]["src"] = "10.0.0.0/8"
    return new


def to_iptables(rules: list[dict]) -> str:
    out = ["*filter", ":INPUT ACCEPT [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]"]
    for r in rules:
        a = ["-A FORWARD"]
        if r["src"] != "any":
            a.append(f"-s {r['src']}")
        if r["dst"] != "any":
            a.append(f"-d {r['dst']}")
        a.append("-p tcp")
        if r["ports"] != "any":
            ports = ",".join(str(p).replace("-", ":") for p in r["ports"])
            a.append(f"-m multiport --dports {ports}")
        a.append(f"-m comment --comment {r['id']}")
        a.append("-j ACCEPT" if r["action"] == "allow" else "-j DROP")
        out.append(" ".join(a))
    out.append("COMMIT")
    return "\n".join(out) + "\n"


def write_pair(d: Path, n: int, fmt: str) -> tuple[Path, Path]:
    cur = make_rules(n)
    new = proposed_of(cur)
    if fmt == "json":
        paths = []
        for nm, rules in (("current", cur), ("proposed", new)):
            p = d / f"scale{n}_{nm}.json"
            p.write_text(json.dumps({"format": "rulecheck-v1", "name": f"scale-{n}-{nm}", "rules": rules}))
            paths.append(p)
    else:
        paths = []
        for nm, rules in (("current", cur), ("proposed", new)):
            p = d / f"scale{n}_{nm}.rules"
            p.write_text(to_iptables(rules))
            paths.append(p)
    return paths[0], paths[1]


def write_requirements(d: Path) -> Path:
    flows = [("10.1.5.5", "10.3.4.9", 443), ("10.20.1.1", "10.30.2.3", 22), ("10.7.7.7", "10.9.9.9", 8080),
             ("10.0.0.1", "10.1.0.1", 80), ("10.60.1.1", "10.2.2.2", 5432)]
    reqs = [{"id": f"f{i}", "src": s, "dst": t, "protocol": "tcp", "port": p} for i, (s, t, p) in enumerate(flows)]
    p = d / "requirements.json"
    p.write_text(json.dumps({"format": "rulecheck-requirements-v1", "requirements": reqs}))
    return p


def _peak_rss_windows(handle) -> float:
    """Peak working set (bytes) of a Windows process, from GetProcessMemoryInfo; the handle must still be open."""
    import ctypes
    from ctypes import wintypes

    class PMC(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

    c = PMC()
    c.cb = ctypes.sizeof(PMC)
    psapi = ctypes.WinDLL("psapi")
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
    if not psapi.GetProcessMemoryInfo(int(handle), ctypes.byref(c), c.cb):
        raise ctypes.WinError()
    return float(c.PeakWorkingSetSize)


def measure(args: list[str], cap: int = CAP_S) -> dict:
    """Run `python3 -m rulecheck ARGS` in its own process; wall time and peak RSS of that process
    (wait4 rusage on Linux and macOS, peak working set on Windows, which has no os.wait4)."""
    with tempfile.TemporaryFile() as so, tempfile.TemporaryFile() as se:
        t = time.perf_counter()
        p = subprocess.Popen([sys.executable, "-m", "rulecheck"] + args, cwd=ROOT, stdout=so, stderr=se)
        timed_out = False
        if hasattr(os, "wait4"):
            while True:
                pid, status, ru = os.wait4(p.pid, os.WNOHANG)
                if pid:
                    break
                if time.perf_counter() - t > cap:
                    p.kill()
                    timed_out = True
                    _, status, ru = os.wait4(p.pid, 0)
                    break
                time.sleep(0.05)
            p.returncode = 0  # reaped by wait4
            rc = os.waitstatus_to_exitcode(status)
            peak = ru.ru_maxrss * (1 if sys.platform == "darwin" else 1024)  # bytes; Linux reports KiB
        else:
            try:
                rc = p.wait(timeout=cap)
            except subprocess.TimeoutExpired:
                p.kill()
                timed_out = True
                rc = p.wait()
            peak = _peak_rss_windows(p._handle)
        wall = time.perf_counter() - t
        so.seek(0), se.seek(0)
        out = so.read().decode(errors="replace")
        err = se.read().decode(errors="replace")
    first = (out.splitlines() or err.splitlines() or [""])[0][:120]
    return {"wall_s": round(wall, 2), "peak_rss_mb": round(peak / 1024 / 1024, 1), "exit_code": rc,
            "timed_out": timed_out, "cap_s": cap, "first_line": first,
            "traceback": "Traceback" in err}


def run(n: int, seed: int = 1, sizes: tuple[int, ...] | None = None) -> dict:
    d = Path(tempfile.mkdtemp(prefix="rulecheck-scale-"))
    req = write_requirements(d)
    sizes = sizes or ((500, 5000, n) if n > 5000 else (n,))
    rows = []
    t0 = time.time()
    for size in sizes:
        for fmt in ("json", "iptables"):
            cur, new = write_pair(d, size, fmt)
            for cmd, args in (("diff", ["diff", "--current", str(cur), "--proposed", str(new)]),
                              ("compare", ["compare", "--current", str(cur), "--proposed", str(new),
                                           "--requirements", str(req)]),
                              ("analyze", ["analyze", "--config", str(new)])):
                m = measure(args)
                m.update(rules=size, format=fmt, command=cmd)
                rows.append(m)
                print(f"[scale] {size} {fmt} {cmd}: {m['wall_s']}s {m['peak_rss_mb']}MB rc={m['exit_code']}"
                      f"{' TIMEOUT' if m['timed_out'] else ''}", file=sys.stderr, flush=True)
    bad = [r for r in rows if r["timed_out"] or r["exit_code"] not in (0, 1) or r["traceback"]]
    return {"suite": "scale", "n": n, "cases": len(rows), "pass": len(rows) - len(bad), "fail": len(bad),
            "not_run": 0, "cap_s": CAP_S, "wall_s": round(time.time() - t0, 1), "rows": rows,
            "python": sys.version.split()[0], "cpus": os.cpu_count()}


def markdown(r: dict) -> str:
    L = ["## Suite 5: scale", "",
         f"Each command runs in its own process (cap {r['cap_s']} s); peak RSS from wait4 rusage (peak working set on Windows); Python {r['python']}, "
         f"{r['cpus']} CPUs. A case passes when the command finishes inside the cap without a traceback "
         f"(exit 0 = no change/finding, 1 = changes reported, 2 = input rejected).", "",
         "| rules | format | command | wall s | peak RSS MB | exit | note |", "|---|---|---|---|---|---|---|"]
    for x in r["rows"]:
        note = "TIMEOUT (killed at cap)" if x["timed_out"] else ("traceback" if x["traceback"] else "")
        L.append(f"| {x['rules']} | {x['format']} | {x['command']} | {x['wall_s']} | {x['peak_rss_mb']} | {x['exit_code']} | {note} |")
    L.append("")
    L.append(f"{r['pass']} of {r['cases']} runs finished inside the cap without a traceback.")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    res = run(n, sizes=(n,))
    print(markdown(res))
