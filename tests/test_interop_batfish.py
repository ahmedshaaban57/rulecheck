"""Interop: Batfish's own differential and reachability answers must match RuleCheck's.

Exports the office configs to Cisco IOS (rulecheck.export), runs study/batfish/run_batfish.py with
the project-local pybatfish venv against a local Batfish service, then checks:
  * compareFilters blames the same (current rule, proposed rule) pairs as `rulecheck diff`;
  * filterLineReachability's unreachable lines are exactly the rules `rulecheck analyze` calls SHADOWED,
    including the union-of-two-rules case.
Skipped when tools/batfish-venv or the Batfish service on localhost:9996 is unavailable.
"""

import json
import os
import socket
import subprocess
from pathlib import Path

import pytest

from rulecheck.analyze import diff, lint
from rulecheck.config import load_config
from rulecheck.export import to_cisco_ios

ROOT = Path(__file__).resolve().parent.parent
PY = ROOT / "tools" / "batfish-venv" / "bin" / "python"
FIX = ROOT / "fixtures" / "office"


def _up() -> bool:
    if not PY.exists():
        return False
    try:
        socket.create_connection(("localhost", 9996), timeout=1).close()
        return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not _up(), reason="Batfish service or tools/batfish-venv unavailable")


@pytest.fixture(scope="module")
def answers(tmp_path_factory):
    out = tmp_path_factory.mktemp("bf")
    p = subprocess.run([str(PY), str(ROOT / "study" / "batfish" / "run_batfish.py")], capture_output=True,
                       text=True, timeout=600, env={**os.environ, "RULECHECK_BATFISH_OUT": str(out)})
    assert p.returncode == 0, p.stderr[-3000:]
    return json.loads((out / "answers.json").read_text())


def _line_to_rule(cfg):
    """Map each exported IOS ACL line to the RuleCheck rule id in the remark above it."""
    m, rid = {}, None
    for line in to_cisco_ios(cfg).splitlines():
        line = line.strip()
        if line.startswith("remark "):
            rid = line.split(" ", 1)[1]
        elif line.startswith(("permit ", "deny ")):
            m[line] = rid
    return m


def test_compare_filters_matches_netsim_diff(answers):
    cur, new = load_config(FIX / "current.json"), load_config(FIX / "proposed.json")
    lc, ln = _line_to_rule(cur), _line_to_rule(new)
    batfish_pairs = {(lc[r["Reference_Line_Content"]], ln[r["Line_Content"]]) for r in answers["compareFilters"]}
    rulecheck_pairs = {(g.current, g.proposed) for g in diff(cur, new)[0]}
    assert batfish_pairs == rulecheck_pairs == {("allow-staff-accounting-https", "deny-any-accounting"),
                                             ("allow-staff-web", "deny-any-accounting")}


def test_test_filters_first_match_and_no_match(answers):
    assert answers["testFilters_current_443"][0]["Action"] == "PERMIT"
    assert answers["testFilters_proposed_443"][0]["Line_Content"] == "deny tcp any 10.30.0.0 0.0.0.15"
    assert answers["testFilters_current_22"][0]["Line_Content"] == "no-match"  # = RuleCheck "default deny"


def test_filter_line_reachability_matches_netsim_shadow(answers):
    from test_analyze import cfg as mkcfg, rule
    union = mkcfg([rule("deny-staff-low", "deny", "10.10.0.0/25", "10.30.0.0/28"),
                   rule("deny-staff-high", "deny", "10.10.0.128/25", "10.30.0.0/28"),
                   rule("allow-staff-https", "allow", "10.10.0.0/24", "10.30.0.0/28", [443])])
    for name, c in (("proposed", load_config(FIX / "proposed.json")), ("union", union)):
        m = _line_to_rule(c)
        bf = {(m[r["Unreachable_Line"]], tuple(sorted(m[b] for b in r["Blocking_Lines"])))
              for r in answers[f"filterLineReachability_{name}"]}
        ns = {(f.rule.id, tuple(sorted(f.taken_by))) for f in lint(c)[1] if f.status == "SHADOWED"}
        assert bf == ns and bf
