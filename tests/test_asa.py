"""Cisco ASA access list import (rulecheck/asa.py): objects and object groups, unified IPv4/IPv6 lists, services in
the protocol position, access-group selection with a global list, inactive and time-range entries, and the
Batfish comparison captured with REA (evidence 38, study/scenarios/batfish_asa.sh, docs/evidence/FINDINGS.md F24)."""

import json
from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.asa import AsaError, _Model, import_asa, looks_like_asa, parse
from rulecheck.config import flow_requirement
from rulecheck.engine import evaluate
from rulecheck.importers import ImportProblem, detect_format, load_any

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "asa"


def _cfg(body: str, **kw):
    return import_asa("ASA Version 9.18(4)\nhostname t\n" + body + "\n", **kw)


def _out(cfg, src, dst, proto, port):
    return evaluate(cfg, flow_requirement("x", src, dst, proto, port))


def test_detects_asa_and_not_ios():
    assert detect_format((FIX / "current.cfg").read_text()) == "cisco-asa"
    assert detect_format("access-list OUT extended permit tcp any any eq www\n") == "cisco-asa"
    assert detect_format((ROOT / "fixtures" / "cisco" / "current.cfg").read_text()) == "cisco-ios"
    assert not looks_like_asa("access-list 10 remark x\naccess-list 10 permit 10.0.0.1\n")


def test_fixture_compare_decisions():
    cur, new = load_any(str(FIX / "current.cfg")), load_any(str(FIX / "proposed.cfg"))
    assert cur.error is None and new.error is None
    assert cur.source_format == "cisco-asa"
    # floor 2 (10.10.1.0/24) is not in STAFF: before the change only web-out (any4 -> any, tcp 80/443) lets it in
    d = _out(cur, "10.10.1.25", "10.30.0.10", "tcp", 443)
    assert d.outcome == "allow" and d.rule_label.endswith("web-out")
    assert _out(new, "10.10.1.25", "10.30.0.10", "tcp", 443).rule_label.endswith("floor2-to-accounting-https")
    # guests: object-group INTERNAL (10/8) denies before web-out
    assert _out(cur, "10.20.0.40", "10.30.0.10", "tcp", 80).outcome == "deny"
    assert _out(cur, "10.20.0.40", "203.0.113.5", "tcp", 80).outcome == "allow"
    # range object 10.30.0.20-27 and port range 9100-9102
    assert _out(cur, "10.10.0.25", "10.30.0.27", "tcp", 9102).outcome == "allow"
    assert _out(cur, "10.10.0.25", "10.30.0.28", "tcp", 9100).outcome == "deny"
    assert _out(cur, "10.10.0.25", "10.30.0.20", "tcp", 9103).outcome == "deny"
    # icmp-type group: echo and echo-reply now, time-exceeded only in the proposed file
    assert _out(cur, "10.10.0.25", "10.30.0.10", "icmp", 8).outcome == "allow"
    assert _out(cur, "10.10.0.25", "10.30.0.10", "icmp", "11").outcome == "deny"
    assert _out(new, "10.10.0.25", "10.30.0.10", "icmp", "11").outcome == "allow"
    # service group in the protocol position: tcp smtp and udp 5000-5010
    assert _out(cur, "10.10.0.25", "10.30.0.5", "tcp", 25).outcome == "allow"
    assert _out(cur, "10.10.0.25", "10.30.0.5", "udp", 5010).outcome == "allow"
    assert _out(cur, "10.10.0.25", "10.30.0.5", "tcp", 5005).outcome == "deny"
    # the inactive telnet entry is skipped
    assert _out(cur, "10.10.0.25", "10.30.0.10", "tcp", 23).outcome == "deny"
    assert any("inactive" in n for n in cur.notes)
    # IPv6 member of STAFF, unified list
    assert _out(cur, "2001:db8:10::5", "2001:db8:99::1", "tcp", 443).outcome == "allow"
    assert _out(cur, "2001:db8:11::5", "2001:db8:99::1", "tcp", 443).outcome == "deny"
    # time-range entry is bounded: unknown inside it, analysed past it outside
    assert _out(new, "10.10.0.25", "10.30.0.10", "tcp", 873).outcome == "unknown"
    assert _out(new, "10.10.0.25", "10.30.0.10", "tcp", 874).outcome == "deny"
    # the global list is evaluated after INSIDE-IN
    assert _out(new, "198.51.100.7", "10.30.0.10", "tcp", 8443).rule_label.endswith("GLOBAL-IN-line-1")
    assert _out(new, "10.20.0.40", "10.30.0.10", "tcp", 8443).rule_label.endswith("guests-no-internal")


def test_fixture_diff_groups():
    groups, err = diff(load_any(str(FIX / "current.cfg")), load_any(str(FIX / "proposed.cfg")))
    assert err is None
    assert sorted(g.kind for g in groups) == ["NOW ALLOWED", "NOW ALLOWED", "NOW DENIED", "UNKNOWN"]


def test_masks_any4_any6_and_hosts():
    c = _cfg("access-list A extended permit tcp 10.1.0.0 255.255.0.0 any4 eq 22\n"
             "access-list A extended permit udp any6 host 2001:db8::53 eq domain\n"
             "access-group A in interface inside")
    assert _out(c, "10.1.200.1", "8.8.8.8", "tcp", 22).outcome == "allow"
    assert _out(c, "10.2.0.1", "8.8.8.8", "tcp", 22).outcome == "deny"
    assert _out(c, "2001:db8:1::1", "2001:db8::53", "udp", 53).outcome == "allow"
    with pytest.raises(AsaError):
        _Model(parse("")).address(["10.0.0.0", "0.0.255.255"], 0)  # a wildcard is not an ASA mask


def test_port_operators_and_names():
    c = _cfg("access-list A extended permit tcp any any gt 1023\n"
             "access-list A extended permit udp any any neq snmp\n"
             "access-list A extended permit tcp any any lt ftp")
    assert _out(c, "1.1.1.1", "2.2.2.2", "tcp", 1024).outcome == "allow"
    assert _out(c, "1.1.1.1", "2.2.2.2", "tcp", 1023).outcome == "deny"
    assert _out(c, "1.1.1.1", "2.2.2.2", "tcp", 20).outcome == "allow"
    assert _out(c, "1.1.1.1", "2.2.2.2", "udp", 161).outcome == "deny"
    assert _out(c, "1.1.1.1", "2.2.2.2", "udp", 162).outcome == "allow"


def test_nested_groups_and_cycles():
    c = _cfg("object network WEB1\n host 10.0.0.1\nobject-group network INNER\n network-object object WEB1\n"
             "object-group network OUTER\n group-object INNER\n network-object host 10.0.0.2\n"
             "access-list A extended permit tcp any object-group OUTER eq 80")
    assert _out(c, "1.1.1.1", "10.0.0.1", "tcp", 80).outcome == "allow"
    assert _out(c, "1.1.1.1", "10.0.0.2", "tcp", 80).outcome == "allow"
    assert _out(c, "1.1.1.1", "10.0.0.3", "tcp", 80).outcome == "deny"
    loop = _cfg("object-group network L\n group-object L\naccess-list A extended permit ip any object-group L")
    assert loop.rules[0].unsupported and "contains itself" in loop.rules[0].unsupported


def test_unsupported_entries_become_unknown_in_place():
    c = _cfg("access-list A extended permit tcp any eq 53 any\n"
             "access-list A extended permit tcp any interface outside eq 22\n"
             "access-list A extended permit gre any any\n"
             "access-list A extended deny ip any any")
    assert [bool(r.unsupported) for r in c.rules] == [True, True, True, False]
    assert "source-port" in c.rules[0].unsupported
    assert _out(c, "1.1.1.1", "2.2.2.2", "tcp", 53).outcome == "unknown"


def test_access_group_selection():
    two = "access-list A extended permit ip any any\naccess-list B extended deny ip any any\n"
    with pytest.raises(ImportProblem):
        _cfg(two + "access-group A in interface inside\naccess-group B in interface outside")
    c = _cfg(two + "access-group A in interface inside\naccess-group B in interface outside", acl="B")
    assert [r.action for r in c.rules] == ["deny"]
    g = _cfg(two + "access-group B global")
    assert [r.action for r in g.rules] == ["deny"]
    with pytest.raises(ImportProblem):
        _cfg(two, acl="A,B")


def test_icmp6_and_names():
    c = _cfg("access-list A extended permit icmp6 any any echo\n"
             "access-list A extended permit icmp any any unreachable 4\n"
             "access-list A extended permit icmp any any port-unreachable")
    assert _out(c, "2001:db8::1", "2001:db8::2", "icmpv6", 128).outcome == "allow"
    assert _out(c, "1.1.1.1", "2.2.2.2", "icmp", "3/4").outcome == "allow"
    assert _out(c, "1.1.1.1", "2.2.2.2", "icmp", "3/3").outcome == "allow"  # port-unreachable
    assert _out(c, "1.1.1.1", "2.2.2.2", "icmp", "3/1").outcome == "deny"


def test_cli_compare_on_fixture(capsys):
    from rulecheck.cli import main
    rc = main(["compare", "--current", str(FIX / "current.cfg"), "--proposed", str(FIX / "proposed.cfg"),
               "--requirements", str(FIX / "requirements.json")])
    out = capsys.readouterr().out
    assert rc == 0 and "Expectations (proposed): 4 met, 1 VIOLATED, 1 unknown" in out


def test_rea_capture_of_batfish_comparison():
    """Batfish agrees wherever it parses the entry; the disagreements are entries it drops with a parse warning
    (destination port groups, icmp-type groups, time-range) and the global list, which testFilters on the
    interface list does not include."""
    d = json.loads((ROOT / "docs" / "evidence" / "rea" / "38-batfish-asa-capture.json").read_text())
    nr = d["structuredContent"]["normalized_result"]
    assert d["isError"] is False and nr["exit"]["code"] == 0
    text = "".join(f["data"] for f in nr["frames"]).replace("\r", "")
    assert "flows 67: agree 65, disagree 2" in text  # the control file, Batfish-parsable syntax
    plain = text.split("proposed_plain.cfg", 1)[1]
    assert all("GLOBAL-IN" in ln for ln in plain.splitlines() if "DISAGREE" in ln)
    assert "This syntax is unrecognized: access-list INSIDE-IN extended permit tcp any4 any object-group WEB" in text
    for ln in text.splitlines():
        if "DISAGREE" in ln:
            assert any(k in ln for k in ("web-out", "ping", "backup-window", "GLOBAL-IN")), ln
