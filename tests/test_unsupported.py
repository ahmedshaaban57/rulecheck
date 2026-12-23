import json
from pathlib import Path

import pytest

from rulecheck.cli import main
from rulecheck.importers import load_any
from rulecheck.unsupported import render_unsupported, unsupported_lines
from rulecheck.verdict import verdict_for_diff
from rulecheck.analyze import diff

FIX = Path(__file__).resolve().parent.parent / "fixtures"

IPT = """*filter
:FORWARD DROP [0:0]
-A FORWARD -s 10.0.0.0/24 -p tcp -m tcp --dport 443 -j ACCEPT
-A FORWARD -i eth9 -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -s 10.9.0.0/24 -p tcp -m tcp --dport 80 -j ACCEPT
COMMIT
"""


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def test_iptables_line_numbers_and_text(tmp_path):
    path = write(tmp_path, "a.rules", IPT)
    cfg = load_any(path)
    assert [r.line for r in cfg.rules] == [3, 4, 5]
    items = unsupported_lines(cfg, "proposed")
    assert len(items) == 1
    u = items[0]
    assert (u.line, u.kind, u.reachable, u.side) == (4, "unknown", True, "proposed")
    assert u.text == "-A FORWARD -i eth9 -p tcp -m tcp --dport 22 -j ACCEPT"
    assert "interfaces" in u.reason and u.where().endswith("a.rules:4")


def test_reachable_unknown_forces_review_never_safe(tmp_path):
    path = write(tmp_path, "a.rules", IPT)
    cur, new = load_any(path), load_any(path)
    v = verdict_for_diff(cur, new, *diff(cur, new))
    assert v.level == "review" and v.counts["unsupported_lines"] == 2
    assert any(e.kind == "unsupported" and "a.rules:4" in e.text for e in v.explanations)


def test_unreachable_unsupported_line_is_listed_but_not_reachable(tmp_path):
    text = IPT.replace("-A FORWARD -s 10.0.0.0/24", "-A FORWARD").replace("-p tcp -m tcp --dport 443 -j ACCEPT",
                                                                          "-j ACCEPT", 1)
    path = write(tmp_path, "b.rules", text)
    cfg = load_any(path)
    items = unsupported_lines(cfg)
    assert len(items) == 1 and not items[0].reachable
    assert "not reached" in render_unsupported(items)
    assert verdict_for_diff(cfg, cfg, *diff(cfg, cfg)).level == "safe"


def test_cisco_asa_nft_junos_record_lines():
    for rel, fmt in (("cisco/proposed.cfg", "cisco-ios"), ("asa/proposed.cfg", "cisco-asa"),
                     ("juniper/current.conf", "junos"), ("datacenter/current.rules", "iptables-save"),
                     ("firewalld/proposed.nft", "nft")):
        cfg = load_any(str(FIX / rel))
        assert cfg.source_format == fmt
        lines = cfg.path and Path(cfg.path).read_text().splitlines()
        withline = [r for r in cfg.rules if r.line]
        assert withline, rel
        for r in withline[:5]:
            assert 1 <= r.line <= len(lines)


def test_asa_partly_modelled_rule_is_reported_with_text():
    cfg = load_any(str(FIX / "asa/proposed.cfg"))
    u = next(i for i in unsupported_lines(cfg, "proposed") if i.kind == "partly")
    assert u.rule == "backup-window" and "time-range NIGHTLY" in u.reason
    assert u.line == 52 and "eq 873 time-range NIGHTLY" in u.text and u.reachable


def test_json_and_text_output(tmp_path, capsys):
    path = write(tmp_path, "a.rules", IPT)
    reqs = write(tmp_path, "r.json", json.dumps({"format": "rulecheck-requirements-v1", "requirements": [
        {"id": "web", "src": "10.0.0.5", "dst": "10.1.0.5", "protocol": "tcp", "port": 443, "expect": "allow"}]}))
    args = ["compare", "--current", path, "--proposed", path, "--requirements", reqs]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERDICT: REVIEW") and "Unsupported lines: 2 (2 reachable" in out
    assert "a.rules:4" in out
    assert main(args + ["--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"]["level"] == "review"
    first = data["unsupported_lines"][0]
    assert first["line"] == 4 and first["kind"] == "unknown" and first["reachable"] is True
    assert main(["diff", "--current", path, "--proposed", path, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["unsupported_lines"][0]["line"] == 4


def test_clean_config_has_no_unsupported_section(capsys):
    off = FIX / "office"
    assert main(["diff", "--current", str(off / "current.json"), "--proposed", str(off / "current.json")]) == 0
    assert "Unsupported lines" not in capsys.readouterr().out
