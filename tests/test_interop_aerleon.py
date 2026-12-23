"""Interop: rules compiled by upstream Aerleon 1.18.0 must give the decisions RuleCheck predicts.

The Aerleon policies in study/aerleon/policies express the same intent as the
office fixture. Aerleon compiles them to iptables and nftables; the lab loads
that output into an isolated namespace and replays each requirement.
Skipped when the Aerleon venv (tools/aerleon-venv) or namespaces are unavailable.
"""

import subprocess
from pathlib import Path

import pytest

from rulecheck.config import load_config, load_requirements
from rulecheck.engine import evaluate
from rulecheck.lab import Lab

from test_lab import needs_lab

ROOT = Path(__file__).resolve().parent.parent
ACLGEN = ROOT / "tools" / "aerleon-venv" / "bin" / "aclgen"
STUDY = ROOT / "study" / "aerleon"
FIX = ROOT / "fixtures" / "office"

needs_aerleon = pytest.mark.skipif(not ACLGEN.exists(), reason="Aerleon venv not installed (tools/aerleon-venv)")


def _aclgen(base: str, out: Path) -> Path:
    p = subprocess.run([str(ACLGEN), "--base_directory", str(STUDY / base),
                        "--definitions_directory", str(STUDY / "def"), "--output_directory", str(out)],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr[-2000:]
    return out


@pytest.fixture(scope="module")
def aerleon_out(tmp_path_factory):
    return _aclgen("policies", tmp_path_factory.mktemp("aerleon"))


@pytest.fixture(scope="module")
def aerleon_return_out(tmp_path_factory):
    """Policy variant with an explicit return-traffic term (docs/evidence/FINDINGS.md F7)."""
    return _aclgen("policies_return", tmp_path_factory.mktemp("aerleon_ret"))


@needs_aerleon
@needs_lab
@pytest.mark.parametrize("side", ["current", "proposed"])
@pytest.mark.parametrize("engine,suffix,variant", [("iptables", "", "return"), ("nft", ".nft", "plain")])
def test_aerleon_output_matches_netsim_prediction(aerleon_out, aerleon_return_out, side, engine, suffix, variant):
    cfg = load_config(FIX / f"{side}.json")
    # The Aerleon office policies have no ping term: with a single icmp-type, Aerleon 1.18.0's
    # nftables generator crashes (docs/evidence/FINDINGS.md F14), so ICMP is checked in test_regression_upstream.
    reqs = [r for r in load_requirements(FIX / "requirements.json")
            if not r.unsupported and r.protocol != "icmp"]
    out = aerleon_return_out if variant == "return" else aerleon_out
    text = (out / f"office_{side}{suffix}").read_text()
    with Lab(engine, connect_timeout=0.7) as lab:
        lab.load_raw(text)
        observed = {r.id: lab.probe(r).outcome for r in reqs}
    predicted = {r.id: evaluate(cfg, r).outcome for r in reqs}
    assert observed == predicted
    if side == "proposed":
        assert observed["staff-https-accounting"] == "deny"


@needs_aerleon
@needs_lab
def test_aerleon_iptables_without_return_term_blocks_replies(aerleon_out):
    """Upstream behaviour (F7): Aerleon's iptables FORWARD output has no return-traffic rule, so an
    allowed connection never completes. The lab must say the request got through but the reply did not."""
    from rulecheck.config import parse_requirement
    req = parse_requirement({"id": "staff-https", "src": "10.10.0.25", "dst": "10.30.0.10", "port": 443}, 1)
    with Lab("iptables", connect_timeout=0.7) as lab:
        lab.load_raw((aerleon_out / "office_current").read_text())
        r = lab.probe(req)
    assert r.outcome == "deny" and "reply was blocked" in r.detail
