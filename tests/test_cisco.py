"""Cisco IOS ACL import (rulecheck/cisco.py): parser units, ACL selection, round trip, fixture compare,
and a Batfish oracle check on the unmodified config (skipped when Batfish is unavailable)."""

import json
import random
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.cisco import AclError, _ports, _wildcard_nets, import_ios, looks_like_ios, parse_ace
from rulecheck.config import flow_requirement, load_config
from rulecheck.engine import evaluate
from rulecheck.export import to_cisco_ios
from rulecheck.importers import ImportProblem, detect_format, load_any

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "cisco"


def _cfg(body: str, **kw):
    return import_ios("hostname t\n" + body + "\nend\n", **kw)


def _out(cfg, src, dst, proto, port):
    return evaluate(cfg, flow_requirement("x", src, dst, proto, port))


def test_contiguous_wildcards_become_one_prefix():
    assert _wildcard_nets("10.10.0.0", "0.0.0.255") == ["10.10.0.0/24"]
    assert _wildcard_nets("10.0.0.0", "0.255.255.255") == ["10.0.0.0/8"]
    assert _wildcard_nets("10.0.0.5", "0.0.0.0") == ["10.0.0.5/32"]


def test_non_contiguous_wildcard_expands_exactly():
    nets = _wildcard_nets("10.10.1.0", "0.0.255.0")
    assert len(nets) == 256 and "10.10.7.0/32" in nets and "10.10.7.1/32" not in nets
    cfg = _cfg("ip access-list extended A\n permit tcp 10.10.1.0 0.0.255.0 any eq 22")
    assert _out(cfg, "10.10.7.0", "1.2.3.4", "tcp", 22).outcome == "allow"
    assert _out(cfg, "10.10.7.1", "1.2.3.4", "tcp", 22).outcome == "deny"
    with pytest.raises(AclError):
        _wildcard_nets("10.0.0.0", "0.255.255.0")


def test_port_operators():
    assert _ports(["eq", "www", "443", "any"], 0)[0] is not None
    cfg = _cfg("ip access-list extended A\n permit tcp any host 10.0.0.1 lt 1024\n"
               " permit tcp any host 10.0.0.2 gt 1023\n permit udp any host 10.0.0.3 neq 53\n"
               " permit tcp any host 10.0.0.4 range 8000 8443\n permit udp any host 10.0.0.5 eq domain ntp")
    cases = {("10.0.0.1", "tcp", 1023): "allow", ("10.0.0.1", "tcp", 1024): "deny",
             ("10.0.0.2", "tcp", 1023): "deny", ("10.0.0.2", "tcp", 1024): "allow",
             ("10.0.0.3", "udp", 53): "deny", ("10.0.0.3", "udp", 54): "allow",
             ("10.0.0.4", "tcp", 8443): "allow", ("10.0.0.4", "tcp", 8444): "deny",
             ("10.0.0.5", "udp", 53): "allow", ("10.0.0.5", "udp", 123): "allow", ("10.0.0.5", "udp", 124): "deny"}
    for (dst, proto, port), want in cases.items():
        assert _out(cfg, "192.0.2.1", dst, proto, port).outcome == want, (dst, proto, port)


def test_log_keywords_do_not_change_the_decision():
    # Batfish 2026.08.27 drops the whole log-input line (F17); IOS only adds logging.
    cfg = _cfg("ip access-list extended A\n permit tcp 192.168.0.0 0.0.255.255 host 10.0.0.4 eq 22 log-input\n"
               " permit tcp any host 10.0.0.5 eq 22 log")
    assert _out(cfg, "192.168.5.5", "10.0.0.4", "tcp", 22).outcome == "allow"
    assert _out(cfg, "192.168.5.5", "10.0.0.5", "tcp", 22).outcome == "allow"


def test_established_is_skipped_with_note():
    cfg = _cfg("ip access-list extended A\n permit tcp any any established")
    assert cfg.rules == [] and any("established" in n for n in cfg.notes)
    assert _out(cfg, "1.1.1.1", "2.2.2.2", "tcp", 80).outcome == "deny"


def test_unmodelled_entries_give_unknown():
    for line in ("permit tcp any eq 80 any", "permit icmp any any 3 4 log-update", "permit gre any any",
                 "permit tcp any any eq 80 dscp ef"):
        cfg = _cfg("ip access-list extended A\n " + line)
        assert _out(cfg, "1.1.1.1", "2.2.2.2", "tcp", 80).outcome == "unknown", line


def test_remarks_name_rules_and_dedupe():
    cfg = _cfg("ip access-list extended A\n remark web\n permit tcp any any eq 80\n permit tcp any any eq 443\n"
               " 30 deny ip any any")
    ids = [r.id for r in cfg.rules]
    assert ids == ["web", "web#2", "web#3"]


def test_numbered_and_standard_acls():
    cfg = _cfg("access-list 10 permit 10.1.0.0 0.0.255.255\naccess-list 10 deny any", acl="10")
    assert _out(cfg, "10.1.2.3", "8.8.8.8", "udp", 53).outcome == "allow"
    assert _out(cfg, "10.2.2.3", "8.8.8.8", "udp", 53).outcome == "deny"
    cfg = _cfg("access-list 110 permit tcp host 10.1.1.1 any eq 22", acl="110")
    assert _out(cfg, "10.1.1.1", "8.8.8.8", "tcp", 22).outcome == "allow"
    cfg = _cfg("ip access-list standard S\n permit host 10.9.9.9", acl="S")
    assert _out(cfg, "10.9.9.9", "1.1.1.1", "icmp", 8).outcome == "allow"


def test_acl_selection():
    two = "ip access-list extended A\n permit ip any any\nip access-list extended B\n deny ip any any"
    with pytest.raises(ImportProblem, match="pick with --acl"):
        _cfg(two)
    assert _out(_cfg(two, acl="B"), "1.1.1.1", "2.2.2.2", "tcp", 1).outcome == "deny"
    with pytest.raises(ImportProblem, match="not found"):
        _cfg(two, acl="C")
    with pytest.raises(ImportProblem, match="two ipv4"):
        _cfg(two, acl="A,B")
    applied_one = "interface Gi0/1\n ip access-group B in\n!\n" + two
    assert _out(_cfg(applied_one), "1.1.1.1", "2.2.2.2", "tcp", 1).outcome == "deny"


def test_ipv6_implicit_neighbor_discovery():
    cfg = _cfg("ipv6 access-list V6\n permit tcp 2001:DB8::/32 any eq 443")
    assert tuple(cfg.families) == ("ipv6",)
    assert _out(cfg, "2001:db8::1", "2001:db8::2", "icmpv6", 135).outcome == "allow"
    assert _out(cfg, "2001:db8::1", "2001:db8::2", "icmpv6", 128).outcome == "deny"
    assert _out(cfg, "10.0.0.1", "10.0.0.2", "tcp", 443).outcome == "unknown"
    cfg = _cfg("ipv6 access-list V6\n permit tcp 2001:DB8::/32 any eq 443\n deny ipv6 any any")
    assert _out(cfg, "2001:db8::1", "2001:db8::2", "icmpv6", 135).outcome == "deny"


def test_detection_and_cli_format():
    text = (FIX / "current.cfg").read_text()
    assert looks_like_ios(text) and detect_format(text) == "cisco-ios"


def test_round_trip_export_then_import_has_no_diff():
    office = load_config(ROOT / "fixtures" / "office" / "current.json")
    text = to_cisco_ios(office)
    back = import_ios(text, acl="RULECHECK,RULECHECK6")
    groups, err = diff(office, back)
    assert err is None and groups == []


def test_fixture_compare_finds_wildcard_typo_and_pmtu():
    p = subprocess.run([sys.executable, "-m", "rulecheck", "compare", "--current", str(FIX / "current.cfg"), "--proposed",
                        str(FIX / "proposed.cfg"), "--requirements", str(FIX / "requirements.json")], capture_output=True, text=True, cwd=ROOT)
    assert "staff6-pmtu" in p.stdout and "NOW DENIED" in p.stdout
    p = subprocess.run([sys.executable, "-m", "rulecheck", "diff", "--current", str(FIX / "current.cfg"), "--proposed", str(FIX / "proposed.cfg")],
                       capture_output=True, text=True, cwd=ROOT)
    assert "8000-8443" in p.stdout


PY_BF = ROOT / "tools" / "batfish-venv" / "bin" / "python"


def _batfish_up() -> bool:
    if not PY_BF.exists():
        return False
    try:
        socket.create_connection(("localhost", 9996), timeout=1).close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _batfish_up(), reason="Batfish service or tools/batfish-venv unavailable")
def test_batfish_agrees_on_unmodified_ios_config(tmp_path):
    rnd = random.Random(7)
    pick = lambda: rnd.choice(["10.10.0.", "10.10.1.", "10.20.0.", "10.30.0.", "10.10.7."]) + str(rnd.choice([0, 2, 10, 255]))
    flows = [{"src": pick(), "dst": pick(), "protocol": rnd.choice(["tcp", "udp"]),
              "port": rnd.choice([22, 53, 80, 443, 8000, 8443, 9000])} for _ in range(30)]
    (tmp_path / "flows.json").write_text(json.dumps(flows))
    cfg_path = FIX / "proposed.cfg"
    subprocess.run([str(PY_BF), "study/batfish/ios_oracle.py", str(cfg_path), str(tmp_path / "flows.json"),
                    "INSIDE-IN,INSIDE6-IN", str(tmp_path / "out.json")], check=True, capture_output=True, cwd=ROOT,
                   timeout=900)
    cfg = load_any(cfg_path, acl="INSIDE-IN,INSIDE6-IN")
    for f, b in zip(flows, json.loads((tmp_path / "out.json").read_text())):
        want = {"PERMIT": "allow", "DENY": "deny"}[b["action"]]
        assert evaluate(cfg, flow_requirement("x", f["src"], f["dst"], f["protocol"], f["port"])).outcome == want, f
