"""The warning for a Linux file that lets no replies back, and the words for a file RuleCheck cannot read."""

import json

import pytest

from rulecheck.analyze import diff
from rulecheck.check import run_check
from rulecheck.cli import main
from rulecheck.importers import load_any
from rulecheck.scope import no_way_back
from rulecheck.verdict import verdict_for_compare

IPT = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD {policy} [0:0]\n:OUTPUT ACCEPT [0:0]\n{rules}COMMIT\n"
WEB = "-A FORWARD -s 10.10.0.0/24 -d 10.30.0.10/32 -p tcp -m tcp --dport 443 -j ACCEPT\n"
STATE = "-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"


def ipt(rules, policy="DROP"):
    return IPT.format(rules=rules, policy=policy)


def verdict(tmp_path, before, after, ext="rules"):
    cfgs = []
    for n, text in (("a", before), ("b", after)):
        p = tmp_path / f"{n}.{ext}"
        p.write_text(text)
        cfgs.append(load_any(str(p)))
        assert not cfgs[-1].error, cfgs[-1].error
    groups, err = diff(*cfgs)
    return verdict_for_compare(*cfgs, [], groups, err)


def warned(v):
    return [e for e in v.explanations if e.kind == "no-replies"]


def test_no_state_rule_is_never_safe(tmp_path):
    v = verdict(tmp_path, ipt(WEB), ipt(WEB))
    assert v.level == "review" and v.counts["replies_blocked"] == 1
    (e,) = warned(v)
    assert "ESTABLISHED,RELATED" in e.text and "same problem" in e.text and "10.30.0.10 on HTTPS (TCP 443)" in e.text


@pytest.mark.parametrize("rules,policy", [
    (STATE + WEB, "DROP"),
    (WEB + STATE, "DROP"),   # the state rule may come last
    (WEB, "ACCEPT"),         # replies fall through to the policy
    (WEB + "-A FORWARD -s 10.30.0.10/32 -d 10.10.0.0/24 -p tcp -j ACCEPT\n", "DROP"),   # answered without state
    ("-A FORWARD -s 10.10.0.0/24 -j DROP\n", "DROP"),   # nothing is allowed, so nothing needs an answer
])
def test_no_warning_when_replies_pass(tmp_path, rules, policy):
    v = verdict(tmp_path, ipt(rules, policy), ipt(rules, policy))
    assert not warned(v) and v.level == "safe", v.headline


def test_state_rule_for_another_network_does_not_count(tmp_path):
    other = "-A FORWARD -s 192.168.9.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
    assert warned(verdict(tmp_path, ipt(other + WEB), ipt(other + WEB)))


def test_removed_state_rule_is_reported_once(tmp_path):
    v = verdict(tmp_path, ipt(STATE + WEB), ipt(WEB))
    assert [e.kind for e in v.explanations if "eplies" in e.text] == ["return-traffic"]


def test_nft(tmp_path):
    t = "table inet f {{\n chain fwd {{\n  type filter hook forward priority 0; policy drop;\n{}  tcp dport 443 accept\n }}\n}}\n"
    assert warned(verdict(tmp_path, t.format(""), t.format(""), "nft"))
    ok = t.format("  ct state established,related accept\n")
    assert not warned(verdict(tmp_path, ok, ok, "nft"))


def test_other_formats_are_not_warned(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"format": "rulecheck-v1", "rules": [
        {"id": "a", "action": "allow", "src": "any", "dst": "any", "protocol": "tcp", "ports": [443]}]}))
    assert no_way_back(load_any(str(p))) is None


# ----------------------------------------------------------------- files that cannot be read

LISTING = "Chain FORWARD (policy ACCEPT)\ntarget     prot opt source               destination\n"
FORTI = "config firewall policy\n    edit 1\n        set action accept\n    next\nend\n"


@pytest.mark.parametrize("text,says", [
    ("milk\neggs\n", "does not look like a firewall config"),
    (LISTING, "iptables-save"),
    (FORTI, "FortiGate"),
])
def test_unknown_file_says_what_to_do(text, says):
    out = run_check({"current": {"name": "a.rules", "text": ipt(STATE + WEB)}, "proposed": {"name": "b.txt", "text": text},
                     "requirements": {"text": json.dumps({"format": "rulecheck-requirements-v1", "requirements": [
                         {"id": f"q{i}", "src": "10.10.0.5", "dst": "10.30.0.10", "port": 443, "expect": "allow"}
                         for i in range(3)]})}})
    ex = out["verdict"]["explanations"]
    assert out["verdict"]["level"] == "review" and len(ex) == 1
    assert "the proposed config is not usable" in ex[0]["cause"] and says in ex[0]["cause"]
    assert "--input-format" not in json.dumps(out)


def test_command_line_gives_the_reason_once(tmp_path, capsys):
    a, r = tmp_path / "a.txt", tmp_path / "r.json"
    a.write_text("milk\n")
    r.write_text(json.dumps({"format": "rulecheck-requirements-v1", "requirements": [
        {"id": f"q{i}", "src": "10.10.0.5", "dst": "10.30.0.10", "port": 443, "expect": "allow"} for i in range(3)]}))
    assert main(["diff", "--current", str(a), "--proposed", str(a)]) == 2
    assert capsys.readouterr().out.count("does not look like") == 1
    assert main(["compare", "--current", str(a), "--proposed", str(a), "--requirements", str(r)]) == 2
    out = capsys.readouterr().out
    assert "None of the 3 requirements could be checked" in out.split("Network change simulation")[0]
    assert out.split("Network change simulation")[0].count("does not look like") == 1


@pytest.mark.parametrize("head,what", [(b"%PDF-1.7\n\xe2\xe3", "a PDF"), (b"PK\x03\x04\x14\xff", "a Word, Excel or zip file")])
def test_binary_file_is_named(tmp_path, head, what):
    p = tmp_path / "x.docx"
    p.write_bytes(head)
    assert f"it looks like {what}" in load_any(str(p)).error
