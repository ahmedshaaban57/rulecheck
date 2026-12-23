"""ufw-generated iptables-save (F18): RuleCheck's predictions against what the kernel did in the REA capture."""

import json
import os
import shutil
from pathlib import Path

import pytest

from rulecheck.config import load_requirements
from rulecheck.engine import compare
from rulecheck.importers import load_any

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "ufw"
EVIDENCE = ROOT / "docs" / "evidence" / "rea" / "32-ufw-route-capture.json"


def _observed() -> str:
    d = json.loads(EVIDENCE.read_text())
    frames = d["structuredContent"]["normalized_result"]["rendered_frames"]
    return frames[-1]["serialized_state"].replace("\r", "")


def _section(text: str, title: str) -> str:
    return text.split(f"== scenario: {title}\n", 1)[1].split("\n== ", 1)[0]


def test_ufw_rulesets_import_completely():
    for name in ("current.rules", "proposed.rules"):
        cfg = load_any(str(FIX / name))
        assert not cfg.error and all(r.unsupported is None for r in cfg.rules)
        assert any("LOG rule skipped" in n for n in cfg.notes)
        assert cfg.rules[3].id == "ufw-before-forward: -p icmp --icmp-type 8 -j ACCEPT"


def test_predictions_match_the_kernel_in_the_rea_capture():
    text = _observed()
    reqs = load_requirements(str(FIX / "requirements.json"))
    res = {r.req.id: r for r in compare(load_any(str(FIX / "current.rules")), load_any(str(FIX / "proposed.rules")), reqs)}
    append, insert = _section(text, "route allow staff->accounting 443, then route deny to accounting (appended)"), \
        _section(text, "same, but the deny inserted at position 1")
    assert "10.30.0.10:443 = CONNECTED" in append and res["staff-https-accounting"].current.outcome == "allow"
    assert "10.30.0.10:443 = TIMEOUT" in insert and res["staff-https-accounting"].proposed.outcome == "deny"
    assert "icmp echo = REPLY" in insert and res["guest-ping-accounting"].proposed.outcome == "allow"
    assert res["guest-ping-accounting"].expectation == "VIOLATED"
    # identical rules keep their identity when another rule is inserted before them
    assert res["guest-https-accounting"].change == "unchanged"


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() != 0 or not all(shutil.which(t) for t in ("ip", "nft", "iptables")),
                    reason="lab needs root, ip, nft and iptables")
def test_lab_agrees_on_the_ufw_change():
    from rulecheck.engine import verify
    reqs = load_requirements(str(FIX / "requirements.json"))
    cur, new = load_any(str(FIX / "current.rules")), load_any(str(FIX / "proposed.rules"))
    results = compare(cur, new, reqs)
    verify(cur, new, results, ("nft", "iptables"))
    assert all(k.verdict == "agrees" for r in results for k in r.lab)
