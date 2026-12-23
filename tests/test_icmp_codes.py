"""ICMP codes: type * 256 + code on the port axis. Parsing, display, importers, exporters, and the kernel's
behaviour in REA capture 35 (study/scenarios/icmp_codes.sh, docs/evidence/FINDINGS.md F21)."""

import json
from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.config import config_from_data, flow_requirement, parse_requirement
from rulecheck.engine import evaluate
from rulecheck.export import export
from rulecheck.importers import import_aerleon, import_iptables, import_nft, load_any

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "docs" / "evidence" / "rea" / "35-icmp-codes-capture.json"


def cfg(*rules):
    return config_from_data({"format": "rulecheck-v1", "rules": list(rules)})


def icmp_rule(rid, action, types):
    return {"id": rid, "action": action, "src": "any", "dst": "any", "protocol": "icmp", "icmp_types": types}


def flow(t, c=0):
    return flow_requirement("f", "10.10.0.25", "10.30.0.10", "icmp", f"{t}/{c}")


def test_icmp_types_entries_and_labels():
    c = cfg(icmp_rule("r", "allow", [8, "3/4", "3/9-10", "port-unreachable", "11-12", "unreachable/13"]))
    r = c.rules[0]
    assert r.unsupported is None
    assert [str(p) for p in r.ports] == ["8", "3/4", "3/9-10", "3/3", "11-12", "3/13"]
    assert "icmp/8,3/4" in r.summary()
    for bad, frag in (("3/256", "0-255"), ("3/5-4", "low-high"), ("nope", "known name")):
        assert frag in cfg(icmp_rule("x", "allow", [bad])).rules[0].unsupported


def test_requirements_take_a_code_default_zero():
    r = parse_requirement({"id": "r", "src": "10.0.0.1", "dst": "10.0.0.2", "protocol": "icmp",
                           "icmp_type": "destination-unreachable", "icmp_code": 4}, 1)
    assert r.unsupported is None and r.port == 3 * 256 + 4
    assert parse_requirement({"id": "p", "src": "10.0.0.1", "dst": "10.0.0.2", "protocol": "icmp",
                              "icmp_type": 8}, 1).port == 8 * 256
    bad = parse_requirement({"id": "b", "src": "10.0.0.1", "dst": "10.0.0.2", "port": 80, "icmp_code": 1}, 1)
    assert "icmp_code" in bad.unsupported


def test_type_rule_covers_every_code_and_code_rule_only_its_own():
    c = cfg(icmp_rule("frag", "allow", ["3/4"]), icmp_rule("unreach", "deny", [3]), icmp_rule("rest", "allow", "any"))
    assert evaluate(c, flow(3, 4)).rule.id == "frag"
    assert evaluate(c, flow(3, 3)).rule.id == "unreach"
    assert evaluate(c, flow(8)).rule.id == "rest"
    assert "icmp type/code 3/3 not in 3/4" in evaluate(c, flow(3, 3)).skipped[0]


def test_diff_reports_code_level_changes():
    a = cfg(icmp_rule("unreach", "allow", [3]))
    b = cfg(icmp_rule("unreach", "allow", ["3/0-3", "3/5-255"]))
    groups, err = diff(a, b)
    assert err is None and [(g.kind, g.describe()[0], g.example()[2:]) for g in groups] == [
        ("NOW DENIED", "any4 -> any4 icmp/3/4", ("icmp", "3/4"))]


def _observed():
    d = json.loads(EVIDENCE.read_text())
    assert d["isError"] is False and d["structuredContent"]["normalized_result"]["exit"]["code"] == 0
    text = "".join(f["data"] for f in d["structuredContent"]["normalized_result"]["frames"]).replace("\r", "")
    out, cur = {}, None
    for line in text.splitlines():
        if line.startswith("== ") and line[3:4].isupper() and line[4:5] == ":":
            cur = line[3]
            out[cur] = {}
        elif line.startswith("icmp ") and cur:
            t, c = line.split()[1].split("/")
            out[cur][(int(t), int(c))] = line.rsplit("= ", 1)[1]
    return out


NFT = {"A": """table ip t {
  chain f {
    type filter hook forward priority filter; policy drop;
    icmp type destination-unreachable icmp code { frag-needed, admin-prohibited } accept
  }
}""", "B": """table ip t {
  chain f {
    type filter hook forward priority filter; policy drop;
    icmp code port-unreachable drop
    meta l4proto icmp accept
  }
}""", "D": """table ip t {
  chain f {
    type filter hook forward priority filter; policy drop;
    ct state invalid counter packets 4 bytes 160 drop
    icmp type destination-unreachable accept
    icmp type echo-request accept
  }
}"""}
IPT_C = """*filter
:FORWARD DROP [0:0]
-A FORWARD -p icmp -m icmp --icmp-type 3/4 -j ACCEPT
-A FORWARD -p icmp -m icmp --icmp-type 3/3 -j ACCEPT
COMMIT
"""


def test_model_matches_the_kernel_in_the_rea_capture():
    """A, B (nft, as `nft list` prints the code names) and C (iptables-save) agree probe by probe. D: a stray
    ICMP error is conntrack-INVALID and dropped; RuleCheck says so in a note and still decides by the rules."""
    obs = _observed()
    configs = {"A": import_nft(NFT["A"]), "B": import_nft(NFT["B"]), "C": import_iptables(IPT_C)}
    for scen, c in configs.items():
        for (t, code), seen in obs[scen].items():
            want = "allow" if seen == "ARRIVED" else "deny"
            assert evaluate(c, flow(t, code)).outcome == want, (scen, t, code)
    d = import_nft(NFT["D"])
    assert any("F21" in n for n in d.notes)
    assert obs["D"][(3, 4)] == "BLOCKED" and evaluate(d, flow(3, 4)).outcome == "allow"  # the documented gap
    assert obs["D"][(8, 0)] == "ARRIVED" and evaluate(d, flow(8)).outcome == "allow"


@pytest.mark.parametrize("fmt", ["nft", "iptables"])
def test_export_round_trip_is_exact(fmt, tmp_path):
    c = config_from_data({"format": "rulecheck-v1", "families": ["ipv4"], "rules": [
        icmp_rule("frag", "allow", ["3/4", "3/9-10", 8]), icmp_rule("types", "deny", ["11-12"]),
        icmp_rule("rest", "allow", "any")]})
    p = tmp_path / ("r.nft" if fmt == "nft" else "r.rules")
    text = export(c, fmt)
    if fmt == "iptables":
        text = "*filter\n:FORWARD DROP [0:0]\n" + "\n".join(
            line.split(" ", 1)[1] for line in text.splitlines() if line.startswith("iptables -A")) + "\nCOMMIT\n"
    p.write_text(text)
    assert diff(c, load_any(str(p)))[0] == []


def test_cisco_codes_import_and_export():
    from rulecheck.cisco import import_ios
    acl = import_ios("hostname t\nip access-list extended A\n permit icmp any any 3 4\n permit icmp any any port-unreachable\n"
                           " deny icmp any any unreachable\n permit icmp any any\nend\n")
    assert [str(r.ports[0]) if r.ports else "any" for r in acl.rules] == ["3/4", "3/3", "3", "any"]
    out = export(acl, "cisco-ios")
    assert " permit icmp any any 3 4" in out and " permit icmp any any 3 3" in out and " deny icmp any any 3" in out


def test_aerleon_icmp_code_matches_aclgen_iptables_output():
    """aclgen 1.18.0 renders icmp-code as --icmp-type TYPE/CODE (pinned output); nftables refuses it."""
    intent = import_aerleon(str(ROOT / "study" / "aerleon" / "icmp_code" / "pol" / "icmp_code.yaml"))
    assert [str(p) for p in intent.rules[1].ports] == ["3/3", "3/9"]
    compiled = load_any(str(ROOT / "tests" / "data" / "aerleon-1.18.0" / "icmp_code"))
    groups, err = diff(intent, compiled)
    # aclgen adds "--state NEW,ESTABLISHED,RELATED" to every term. ICMP errors are never NEW: such a message passes
    # only when it belongs to a tracked connection (RELATED), which RuleCheck cannot know, so those parts are unknown
    # (hard tests B10) and nothing is reported as a definite change.
    assert err is None and groups and all(g.kind == "UNKNOWN" for g in groups)
    assert any(r.bounded and "never a NEW connection" in (r.unsupported or "") for r in compiled.rules)


from test_lab import needs_lab  # noqa: E402


@needs_lab
@pytest.mark.parametrize("engine", ["nft", "iptables"])
def test_lab_probes_codes_one_way(engine):
    from rulecheck.lab import run_lab
    c = config_from_data({"format": "rulecheck-v1", "families": ["ipv4"],
                          "rules": [icmp_rule("frag", "allow", ["3/4"]), icmp_rule("ping", "allow", [8])]})
    reqs = [flow(3, 4), flow(3, 3), flow(11, 0), flow(8, 0)]
    _, res = run_lab(c, reqs, engine, 0.7)
    assert [r.outcome for r in res] == ["allow", "deny", "deny", "allow"]
    assert res[0].matched_rule == "frag" and "one way" in res[0].detail
