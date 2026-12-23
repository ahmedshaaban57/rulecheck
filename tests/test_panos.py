"""Palo Alto PAN-OS security rules: XML and set forms, zones through the routing map, objects and groups,
predefined intrazone/interzone rules, App-ID rules as partly modelled (bounded) rules, and the Batfish
comparison captured with REA (evidence 37, study/scenarios/batfish_panos.sh, docs/evidence/FINDINGS.md F23)."""

import json
import subprocess
from pathlib import Path

import pytest

from rulecheck.analyze import diff, diff_reference, lint, lint_reference, partition, partition_reference
from rulecheck.config import flow_requirement, load_requirements
from rulecheck.engine import compare, evaluate
from rulecheck.importers import detect_format, load_any
from rulecheck.lab import compile_nft
from rulecheck.panos import import_panos

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "panos"
IFS = json.loads((FIX / "interfaces.json").read_text())["interfaces"]

HEAD = """set network interface ethernet ethernet1/1 layer3 ip 10.10.0.1/24
set network interface ethernet ethernet1/3 layer3 ip 10.30.0.1/24
set zone staff network layer3 ethernet1/1
set zone dmz network layer3 ethernet1/3
"""


def _cfg(body: str, interfaces=None):
    return import_panos(HEAD + body, interfaces=interfaces or IFS)


def _out(c, src, dst, proto, port):
    return evaluate(c, flow_requirement("x", src, dst, proto, port))


def _fix(name):
    return load_any(str(FIX / name), interfaces=IFS)


def test_detects_both_forms():
    for name in ("current.set", "proposed.set", "current.xml"):
        assert detect_format((FIX / name).read_text()) == "panos", name
    assert detect_format((ROOT / "tests" / "data" / "aerleon-1.18.0" / "office_current.xml").read_text()) == "panos"


def test_xml_and_set_forms_agree():
    xml, st = _fix("current.xml"), _fix("current.set")
    assert xml.error is None and st.error is None and xml.source_format == "panos"
    assert [r.id for r in xml.rules] == [r.id for r in st.rules]
    assert diff(xml, st) == ([], None)


def test_fixture_rules_and_notes():
    c = _fix("current.set")
    ids = [r.id for r in c.rules]
    assert "old-allow-all" not in ids and any("old-allow-all: disabled" in n for n in c.notes)
    assert ids[:6] == ["allow-staff-web", "block-printer", "deny-guest-dmz", "allow-dns", "allow-dns.2",
                       "ssh-not-guests"]
    assert [r.id for r in c.rules if r.unsupported] == ["guest-browse"]
    assert c.rules[ids.index("guest-browse")].bounded
    assert ids[-4:] == [f"intrazone-default ({z})" for z in ("staff", "guest", "dmz", "untrust")]
    assert any("interzone-default denies" in n for n in c.notes)


def test_objects_groups_ranges_and_services():
    c = _fix("current.set")
    assert _out(c, "10.10.0.5", "10.30.0.10", "tcp", 443).rule.id == "allow-staff-web"   # WEB1
    assert _out(c, "10.10.0.5", "10.30.0.23", "tcp", 8443).rule.id == "allow-staff-web"  # WEB-POOL range end
    assert _out(c, "10.10.0.5", "10.30.0.24", "tcp", 443).outcome == "deny"
    assert _out(c, "10.20.0.5", "10.30.0.2", "tcp", 53).rule.id == "allow-dns"       # service group, tcp
    assert _out(c, "10.20.0.5", "10.30.0.2", "udp", 53).rule.id == "allow-dns.2"     # and udp
    assert _out(c, "10.20.0.5", "10.30.0.10", "tcp", 2048).rule.id == "deny-guest-dmz"  # 1024-2048
    assert _out(c, "10.20.0.5", "10.30.0.10", "tcp", 2049).outcome == "deny"
    assert _out(c, "10.10.0.5", "203.0.113.9", "tcp", 8080).rule.id == "staff-out"   # predefined service-http


def test_zones_come_from_the_routing_map():
    c = _fix("current.set")
    # allow-dns is from staff/guest only: the dmz itself and the internet do not get it
    assert _out(c, "198.51.100.7", "10.30.0.2", "udp", 53).outcome == "deny"
    assert _out(c, "10.30.0.10", "10.30.0.2", "udp", 53).rule.id == "intrazone-default (dmz)"
    # staff -> guest: no rule, interzone-default denies
    assert _out(c, "10.10.0.5", "10.20.0.5", "tcp", 443).via_default


def test_negate_source_and_intrazone_rule_type():
    c = _fix("current.set")
    assert _out(c, "10.20.0.5", "10.30.0.10", "tcp", 22).outcome == "deny"
    assert _out(c, "198.51.100.7", "10.30.0.10", "tcp", 22).rule.id == "ssh-not-guests"
    assert _out(c, "10.10.0.5", "10.10.0.99", "tcp", 9100).rule.id == "block-printer"
    assert _out(c, "10.10.0.5", "10.10.0.98", "tcp", 9100).rule.id == "intrazone-default (staff)"
    c = _cfg("set rulebase security rules r rule-type interzone\nset rulebase security rules r from any\n"
             "set rulebase security rules r to any\nset rulebase security rules r action allow\n")
    assert _out(c, "10.10.0.5", "10.30.0.5", "tcp", 1).rule.id.startswith("r")
    assert _out(c, "10.10.0.5", "10.10.0.6", "tcp", 1).rule.id == "intrazone-default (staff)"


def test_intrazone_default_override():
    c = _fix("proposed.set")
    d = _out(c, "10.10.0.5", "10.10.0.98", "tcp", 9100)
    assert d.outcome == "deny" and d.rule.id == "intrazone-default (staff)"
    assert any("overridden to deny" in n for n in c.notes)
    c = _cfg("set rulebase default-security-rules rules interzone-default action allow\n")
    assert _out(c, "10.10.0.5", "10.30.0.5", "udp", 9).rule.id == "interzone-default"


def test_application_rule_is_bounded():
    """App-ID decides inside guest -> untrust; everything outside that rule is still decided."""
    c = _fix("current.set")
    d = _out(c, "10.20.0.5", "203.0.113.9", "tcp", 443)
    assert d.outcome == "unknown" and "App-ID" in d.reason and "application-default" in d.reason
    assert _out(c, "10.10.0.5", "203.0.113.9", "tcp", 443).rule.id == "staff-out"      # other zone
    assert _out(c, "10.20.0.5", "10.20.0.6", "tcp", 445).rule.id == "intrazone-default (guest)"  # after it
    _, findings = lint(c)
    by = {f.rule.id: f for f in findings}
    assert by["guest-browse"].status == "not analysed" and "partly modelled" in by["guest-browse"].detail
    assert by["intrazone-default (guest)"].status == "ok"
    assert "guest-browse" in c.rules[7].summary() and "?" in c.rules[7].summary()


def test_rule_hidden_by_a_bounded_rule_is_not_called_shadowed():
    c = _cfg("set rulebase security rules app from staff\nset rulebase security rules app to dmz\n"
             "set rulebase security rules app application ssh\nset rulebase security rules app service svc\n"
             "set service svc protocol tcp port 22\nset rulebase security rules app action allow\n"
             "set rulebase security rules ssh from staff\nset rulebase security rules ssh to dmz\n"
             "set rulebase security rules ssh service svc\nset rulebase security rules ssh action deny\n")
    for engine in (lint, lint_reference):
        by = {f.rule.id: f for f in engine(c)[1]}
        assert by["ssh"].status == "not analysed" and "partly modelled" in by["ssh"].detail, engine


def test_fast_and_reference_engines_agree_with_bounded_rules():
    cur, new = _fix("current.set"), _fix("proposed.set")
    for c in (cur, new):
        a = {(r.label, r.action): r.boxes for r in partition(c).regions if r.boxes}
        b = {(r.label, r.action): r.boxes for r in partition_reference(c).regions if r.boxes}
        assert set(a) == set(b)
        fa = [(f.rule.id, f.status) for f in lint(c)[1]]
        fb = [(f.rule.id, f.status) for f in lint_reference(c)[1]]
        assert fa == fb
    ga, gb = diff(cur, new)[0], diff_reference(cur, new)[0]
    assert {(g.kind, g.current, g.proposed) for g in ga} == {(g.kind, g.current, g.proposed) for g in gb}
    assert ("UNKNOWN", "guest-browse", "guest-browse") in {(g.kind, g.current, g.proposed) for g in ga}


def test_unmodelled_objects_stop_the_analysis():
    c = _cfg("set address A fqdn example.com\nset rulebase security rules r source A\n"
             "set rulebase security rules r action allow\n")
    assert c.rules[0].unsupported and "fqdn" in c.rules[0].unsupported and not c.rules[0].bounded
    assert _out(c, "10.10.0.5", "10.30.0.5", "tcp", 1).outcome == "unknown"
    c = _cfg("set address-group G dynamic filter tag1\nset rulebase security rules r destination G\n"
             "set rulebase security rules r action allow\n")
    assert "dynamic" in c.rules[0].unsupported


def test_set_member_lists_grow_line_by_line():
    c = _cfg("set zone staff network layer3 ethernet1/2\n"
             "set rulebase security rules r from staff\nset rulebase security rules r to dmz\n"
             "set rulebase security rules r service service-https\nset rulebase security rules r action allow\n",
             interfaces={**IFS})
    assert _out(c, "10.20.0.5", "10.30.0.5", "tcp", 443).rule.id == "r"  # ethernet1/2 joined staff
    assert _out(c, "10.10.0.5", "10.30.0.5", "tcp", 443).rule.id == "r"


def test_vsys_choice():
    text = (FIX / "current.set").read_text().replace("set rulebase", "set vsys vsys2 rulebase")
    text = text.replace("set zone", "set vsys vsys2 zone").replace("set address", "set vsys vsys2 address")
    text = text.replace("set service", "set vsys vsys2 service")
    c = import_panos(text, acl="vsys2", interfaces=IFS)
    assert diff(c, _fix("current.set")) == ([], None)


def test_compare_on_the_fixture():
    reqs = load_requirements(str(FIX / "requirements.json"))
    res = {r.req.id: r for r in compare(_fix("current.set"), _fix("proposed.set"), reqs)}
    assert res["staff-admin-8443"].change == "NOW DENIED"
    assert res["staff-print"].change == "NOW DENIED" and "action changed from allow to deny" in res["staff-print"].explanation
    assert res["guest-web"].change == "UNKNOWN" and res["guest-web"].proposed.outcome == "allow"
    assert res["staff-https"].change == "unchanged"


def test_lab_compiles_bounded_rules_as_marked_drops():
    text = compile_nft(_fix("current.set"))
    line = next(x for x in text.splitlines() if '"guest-browse"' in x)
    assert line.rstrip().endswith('"guest-browse"') and " drop " in line


def test_aerleon_paloalto_output():
    """aclgen 1.18.0's Palo Alto target for the office policy (zone pair staff -> servers): within that zone
    pair the import decides like the same policy's nftables output."""
    zones = {"staff": ["10.10.0.0/24", "10.20.0.0/24"], "servers": ["10.30.0.0/24"]}
    pa = load_any(str(ROOT / "tests" / "data" / "aerleon-1.18.0" / "office_current.xml"), interfaces=zones)
    nft = load_any(str(ROOT / "tests" / "data" / "aerleon-1.18.0" / "office_current.nft"))
    assert pa.error is None and all(r.unsupported is None for r in pa.rules)
    for src in ("10.10.0.5", "10.20.0.5"):
        for dst in ("10.30.0.2", "10.30.0.5", "10.30.0.20"):
            for proto, port in (("tcp", 443), ("tcp", 80), ("tcp", 22), ("udp", 53)):
                assert _out(pa, src, dst, proto, port).outcome == _out(nft, src, dst, proto, port).outcome, \
                    (src, dst, proto, port)


def test_rea_capture_of_batfish_comparison():
    """Batfish agrees on every decided flow of current.set; on proposed.set it ignores the intrazone-default
    override (warning: syntax unrecognized) and keeps permitting traffic within a zone."""
    d = json.loads((ROOT / "docs" / "evidence" / "rea" / "37-batfish-panos-capture.json").read_text())
    nr = d["structuredContent"]["normalized_result"]
    assert d["isError"] is False and nr["exit"]["code"] == 0
    text = "".join(f["data"] for f in nr["frames"]).replace("\r", "")  # captured before the rename: says "netsim"
    assert "flows 68: agree 66, disagree 0, netsim unknown 2" in text
    dis = [line for line in text.splitlines() if "DISAGREE" in line]
    assert dis and all("batfish PERMIT by intrazone-default" in line and "netsim deny by #" in line for line in dis)
    assert "unrecognized: set rulebase default-security-rules rules intrazone-default action deny" in text
    unk = [line for line in text.splitlines() if "NETSIM UNKNOWN" in line]
    assert unk and all("guest-browse" in line for line in unk)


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
    flows = [{"src": "10.10.0.5", "dst": d, "protocol": "tcp", "port": p, "in": "ethernet1/1", "out": o}
             for d, o in (("10.30.0.10", "ethernet1/3"), ("10.30.0.22", "ethernet1/3"), ("10.10.0.99", "ethernet1/1"))
             for p in (22, 443, 8443, 9100)]
    (tmp_path / "f.json").write_text(json.dumps(flows))
    subprocess.run([str(PY_BF), "study/batfish/panos_oracle.py", str(FIX / "current.set"), str(tmp_path / "f.json"),
                    str(tmp_path / "o.json")], check=True, capture_output=True, cwd=ROOT, timeout=900)
    c = _fix("current.set")
    for f, b in zip(flows, json.loads((tmp_path / "o.json").read_text())):
        want = {"PERMIT": "allow", "DENY": "deny"}[b["action"]]
        assert _out(c, f["src"], f["dst"], "tcp", f["port"]).outcome == want, (f, b)
