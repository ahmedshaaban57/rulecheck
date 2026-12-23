"""Juniper Junos firewall filters: import, longest-prefix "except", OR terms, set form, and the Batfish
comparison captured with REA (evidence 36, study/scenarios/batfish_junos.sh, docs/evidence/FINDINGS.md F22)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.config import flow_requirement, load_requirements
from rulecheck.engine import compare, evaluate
from rulecheck.importers import detect_format, import_aerleon, load_any
from rulecheck.juniper import import_junos

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "juniper"


def _cfg(body: str, **kw):
    return import_junos("firewall {\n family inet {\n  filter F {\n" + body + "\n  }\n }\n}\n", **kw)


def _out(c, src, dst, proto, port):
    return evaluate(c, flow_requirement("x", src, dst, proto, port))


def test_detects_both_forms():
    assert detect_format((FIX / "current.conf").read_text()) == "junos"
    assert detect_format((FIX / "proposed.set").read_text()) == "junos"


def test_fixture_imports_without_unknowns():
    for name in ("current.conf", "proposed.conf", "proposed.set"):
        c = load_any(str(FIX / name))
        assert c.error is None and c.source_format == "junos", name
        assert all(r.unsupported is None for r in c.rules), [r.unsupported for r in c.rules]
        assert any("tcp-established" in n for n in c.notes)
    assert diff(load_any(str(FIX / "proposed.conf")), load_any(str(FIX / "proposed.set"))) == ([], None)
    assert any("pmtud: inactive" in n for n in load_any(str(FIX / "proposed.conf")).notes)


def test_except_is_longest_prefix_match():
    c = _cfg("""term t { from { source-address { 10.0.0.0/8; 10.1.0.0/16 except; 10.1.2.0/24; } }
                then accept; }""")
    assert _out(c, "10.9.0.1", "1.1.1.1", "tcp", 80).outcome == "allow"
    assert _out(c, "10.1.9.1", "1.1.1.1", "tcp", 80).outcome == "deny"
    assert _out(c, "10.1.2.7", "1.1.1.1", "tcp", 80).outcome == "allow"
    only_except = _cfg("term t { from { source-address { 10.0.0.0/8 except; } } then accept; }")
    assert only_except.rules == [] and any("matches no packet" in n for n in only_except.notes)


def test_address_matches_source_or_destination_and_protocol_lists_split():
    c = _cfg("term t { from { address { 10.40.0.5/32; } protocol [ udp tcp ]; destination-port 161; } then accept; }")
    assert [r.id for r in c.rules] == ["t", "t.2", "t.3", "t.4"]
    assert _out(c, "10.40.0.5", "1.1.1.1", "udp", 161).outcome == "allow"
    assert _out(c, "1.1.1.1", "10.40.0.5", "tcp", 161).outcome == "allow"
    assert _out(c, "1.1.1.1", "2.2.2.2", "udp", 161).outcome == "deny"


def test_actions_and_unmodelled_statements():
    c = _cfg("""term counted { from { protocol tcp; destination-port 22; } then count c; }
                term next { from { protocol tcp; } then { log; next term; } }
                term rej { from { protocol udp; } then reject tcp-reset; }
                term sp { from { protocol tcp; source-port 1000; } then accept; }""")
    st = {r.id: r for r in c.rules}
    assert st["counted"].action == "allow"  # a then without an action accepts
    assert "next" not in st and any("next term" in n for n in c.notes)
    assert st["rej"].action == "deny"
    assert "source-port" in st["sp"].unsupported
    assert _out(c, "1.1.1.1", "2.2.2.2", "tcp", 80).outcome == "unknown"  # reaches the unknown term


def test_icmp_type_and_code_and_inet6():
    text = """firewall {
    family inet6 {
        filter F6 {
            term ptb { from { next-header icmp6; icmp-type packet-too-big; } then accept; }
            term web { from { destination-address { 2001:db8:30::/64; } next-header tcp; destination-port https; }
                       then accept; }
        }
    }
    family inet {
        filter F4 {
            term frag { from { protocol icmp; icmp-type unreachable; icmp-code fragmentation-needed; } then accept; }
        }
    }
}"""
    c = import_junos(text)
    assert tuple(c.families) == ("ipv4", "ipv6")
    assert _out(c, "10.0.0.1", "10.0.0.2", "icmp", "3/4").outcome == "allow"
    assert _out(c, "10.0.0.1", "10.0.0.2", "icmp", "3/3").outcome == "deny"
    assert _out(c, "2001:db8::1", "2001:db8:30::5", "tcp", 443).outcome == "allow"
    assert _out(c, "2001:db8::1", "2001:db8::2", "icmpv6", 2).outcome == "allow"


def test_filter_choice():
    two = "firewall { family inet { filter A { term t { then accept; } } filter B { term t { then discard; } } } }"
    from rulecheck.importers import ImportProblem
    with pytest.raises(ImportProblem, match="pick with --acl"):
        import_junos(two)
    assert import_junos(two, acl="B").rules[0].action == "deny"


def test_compare_on_the_fixture():
    reqs = load_requirements(str(FIX / "requirements.json"))
    res = {r.req.id: r for r in compare(load_any(str(FIX / "current.conf")), load_any(str(FIX / "proposed.conf")), reqs)}
    assert res["staff-upper-https"].change == "NOW ALLOWED"           # the except was dropped
    assert res["staff-https-backup"].change == "NOW DENIED"           # destination except 10.30.0.12/30
    assert res["pmtud"].change == "NOW DENIED"                         # term deactivated
    assert res["snmp-to-monitor"].proposed.rule.id == "monitoring.2"   # address = source or destination
    assert res["guest-dns"].proposed.rule.id == "guests-out"
    assert res["staff-ssh"].proposed.outcome == "deny"                 # destination-port-except 22


def test_aerleon_juniper_output_equals_the_policy():
    """aclgen 1.18.0 renders the office policy for Juniper (pinned output); the import equals the intent."""
    intent = import_aerleon(str(ROOT / "study" / "aerleon" / "policies" / "pol" / "office_current.yaml"))
    rendered = load_any(str(ROOT / "tests" / "data" / "aerleon-1.18.0" / "office_current.jcl"))
    groups, err = diff(intent, rendered)
    assert err is None and [g for g in groups if g.kind != "UNKNOWN"] == []


def test_rea_capture_of_batfish_comparison():
    """Batfish agrees on every flow except where it ignores destination-port-except (it warns that the
    feature is not supported) and so permits ports the term excludes."""
    d = json.loads((ROOT / "docs" / "evidence" / "rea" / "36-batfish-junos-capture.json").read_text())
    nr = d["structuredContent"]["normalized_result"]
    assert d["isError"] is False and nr["exit"]["code"] == 0
    text = "".join(f["data"] for f in nr["frames"]).replace("\r", "")
    assert "current.conf\n   batfish" in text and "flows 60: agree 60, disagree 0" in text
    dis = [line for line in text.splitlines() if "DISAGREE" in line]
    assert dis and all("staff-web" in line and ("tcp/22:" in line or "tcp/23:" in line) for line in dis)
    assert "destination-port-except 22" in text


PY_BF = ROOT / "tools" / "batfish-venv" / "bin" / "python"


def _batfish_up() -> bool:
    import socket
    if not PY_BF.exists():
        return False
    try:
        socket.create_connection(("localhost", 9996), timeout=1).close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _batfish_up(), reason="Batfish service or tools/batfish-venv unavailable")
def test_batfish_agrees_on_current(tmp_path):
    flows = [{"src": s, "dst": "10.30.0.10", "protocol": "tcp", "port": p}
             for s in ("10.10.0.9", "10.10.0.25", "10.10.0.200") for p in (22, 80, 443)]
    (tmp_path / "f.json").write_text(json.dumps(flows))
    subprocess.run([str(PY_BF), "study/batfish/filter_oracle.py", str(FIX / "current.conf"), str(tmp_path / "f.json"),
                    "EDGE-IN", str(tmp_path / "o.json")], check=True, capture_output=True, cwd=ROOT, timeout=900)
    c = load_any(str(FIX / "current.conf"))
    for f, b in zip(flows, json.loads((tmp_path / "o.json").read_text())):
        assert _out(c, f["src"], f["dst"], "tcp", f["port"]).outcome == {"PERMIT": "allow", "DENY": "deny"}[b["action"]]
