"""firewalld's nftables ruleset (F19): import and predictions against the REA capture of the real kernel."""

import json
from pathlib import Path

from rulecheck.analyze import lint
from rulecheck.config import load_requirements
from rulecheck.engine import compare
from rulecheck.importers import load_any, load_interfaces

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "firewalld"
EVIDENCE = ROOT / "docs" / "evidence" / "rea" / "33-firewalld-forward-capture.json"


def _load(name):
    return load_any(str(FIX / name), "auto", load_interfaces(str(FIX / "interfaces.json")))


def _observed() -> str:
    d = json.loads(EVIDENCE.read_text())
    return d["structuredContent"]["normalized_result"]["rendered_frames"][-1]["serialized_state"].replace("\r", "")


def test_firewalld_dump_imports_without_unknowns():
    for name in ("current.nft", "proposed.nft"):
        cfg = _load(name)
        assert not cfg.error and all(r.unsupported is None for r in cfg.rules), name
        assert any("never reached" in n for n in cfg.notes)  # policy accept + final reject
        assert cfg.rules[0].dnat_only and cfg.rules[0].action == "allow"  # ct status dnat accept
    assert not _load("current.nft").dnat and not _load("current.nft").snat


def test_predictions_match_the_kernel_in_the_rea_capture():
    text = _observed()
    b = text.split("== scenario: policy allowing public -> internal tcp/443 only\n", 1)[1].split("\n== ", 1)[0]
    c = text.split("== scenario: add a rich-rule drop", 1)[1].split("\n", 1)[1].split("\n== ", 1)[0]
    a = text.split("== scenario: no policy between zones (default)\n", 1)[1].split("\n== ", 1)[0]
    assert "= CONNECTED" in b and "= TIMEOUT" in c and "No route to host" in a
    reqs = load_requirements(str(FIX / "requirements.json"))
    res = {r.req.id: r for r in compare(_load("current.nft"), _load("proposed.nft"), reqs)}
    https = res["staff-https-accounting"]
    assert https.current.outcome == "allow" and https.proposed.outcome == "deny"  # b, then c
    # a rich-rule drop added AFTER the accept still wins: firewalld runs _deny before _allow
    assert https.proposed.rule.id.endswith("_deny") and https.current.rule.id.endswith("_allow")
    assert res["staff-http-accounting"].proposed.outcome == "deny"  # unmatched inter-zone flow is rejected
    assert res["accounting-to-staff"].proposed.outcome == "deny"


def test_analyze_reports_the_shadowed_allow():
    st = {f.rule.id: f.status for f in lint(_load("proposed.nft"))[1]}
    assert st["filter_FWD_policy_pub2int_allow"] == "SHADOWED"


def test_without_interfaces_the_zones_stay_unknown_not_guessed():
    cfg = load_any(str(FIX / "proposed.nft"))
    assert cfg.error is None and any(r.unsupported and "interfaces" in r.unsupported for r in cfg.rules)
