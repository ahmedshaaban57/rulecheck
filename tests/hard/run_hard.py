#!/usr/bin/env python3
"""Run the phase 3 hard-test suites at full size and write tests/hard/results/<suite>.json and <suite>.md.

usage: python3 tests/hard/run_hard.py [suite ...] [--n N] [--seed S]
suites: batfish (suite 1), kernel (2), mutation (3), fuzz (4), scale (5). With no names, every suite that exists.
Suites 2 and 4 live in kernel_suite.py / fuzz_suite.py (written separately); they are imported when present.
Each suite module exposes run(n: int, seed: int) -> dict (counts: cases, pass, fail, not_run, ...). A suite may also
expose markdown(result) -> str for its results/<suite>.md section.
"""

from __future__ import annotations

import importlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))
RESULTS = HERE / "results"

SUITES = {"batfish": "batfish_suite", "kernel": "kernel_suite", "mutation": "mutation_suite", "fuzz": "fuzz_suite",
          "scale": "scale_suite"}
DEFAULT_N = {"batfish": 1000, "kernel": 1000, "mutation": 100, "fuzz": 2000, "scale": 10000}


def generic_md(name: str, r: dict) -> str:
    keys = [k for k in ("cases", "pass", "fail", "not_run") if k in r]
    lines = [f"## Suite: {name}", "", "| " + " | ".join(keys) + " |", "|" + "---|" * len(keys),
             "| " + " | ".join(str(r[k]) for k in keys) + " |"]
    return "\n".join(lines) + "\n"


def _totals(r: dict) -> dict:
    """The kernel and fuzz suites keep their counts under "totals" (kernel counts rulesets, not cases)."""
    t = dict(r.get("totals") or r)
    if "cases" not in t and "rulesets" in t:
        t["cases"] = t["rulesets"]
    return t


def summary_line(name: str, r: dict) -> str:
    t = _totals(r)
    line = (f"suite {name}: cases={t.get('cases')} pass={t.get('pass')} fail={t.get('fail')} "
            f"not_run={t.get('not_run')} ({r.get('run_wall_s')}s)")
    if "ipv6_in_kernel" in r:
        line += f" ipv6_in_kernel={r['ipv6_in_kernel']}"
    return line


def main(argv: list[str]) -> int:
    names, n, seed = [], None, 1
    it = iter(argv)
    for a in it:
        if a == "--n":
            n = int(next(it))
        elif a == "--seed":
            seed = int(next(it))
        else:
            names.append(a)
    names = names or [s for s, m in SUITES.items() if (HERE / f"{m}.py").exists()]
    RESULTS.mkdir(exist_ok=True)
    rc = 0
    for name in names:
        if name not in SUITES:
            print(f"unknown suite {name}; known: {', '.join(SUITES)}", file=sys.stderr)
            return 2
        if not (HERE / f"{SUITES[name]}.py").exists():
            print(f"suite {name}: {SUITES[name]}.py not present, skipped", file=sys.stderr)
            continue
        mod = importlib.import_module(SUITES[name])
        size = n if n is not None else DEFAULT_N[name]
        print(f"== suite {name} (n={size}, seed={seed})", file=sys.stderr, flush=True)
        t = time.time()
        res = mod.run(size, seed)
        res.setdefault("suite", name)
        res["n_requested"], res["seed"], res["run_wall_s"] = size, seed, round(time.time() - t, 1)
        (RESULTS / f"{name}.json").write_text(json.dumps(res, indent=1, default=str) + "\n")
        mdp = RESULTS / f"{name}.md"
        if hasattr(mod, "markdown"):
            mdp.write_text(mod.markdown(res))
        elif not (mdp.exists() and mdp.stat().st_mtime >= t):  # keep the section a suite wrote itself
            mdp.write_text(generic_md(name, res))
        print(summary_line(name, res), flush=True)
        if _totals(res).get("fail"):
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
