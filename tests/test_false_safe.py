"""SAFE must never be said about a change RuleCheck did not check: return traffic, the firewall's own traffic, other
tables, where an access list is applied, NAT RuleCheck does not read. The iptables and nft cases were confirmed with
real connections on a Linux kernel (docs/evidence/false-safe-2026-12-23.md)."""
import json
import re
from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.check import run_check
from rulecheck.cli import main
from rulecheck.config import parse_requirement
from rulecheck.engine import compare
from rulecheck.importers import load_any
from rulecheck.scope import outside_changes
from rulecheck.verdict import verdict_for_compare, verdict_for_diff

EST = "-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
WEB = "-A FORWARD -s 10.0.0.0/24 -d 10.1.0.5/32 -p tcp -m tcp --dport 443 -j ACCEPT"
SSH = "-A INPUT -s 10.0.0.0/24 -p tcp -m tcp --dport 22 -j ACCEPT"


def ipt(*rules, policies=("DROP", "DROP", "ACCEPT"), extra=""):
    head = "*filter\n" + "".join(f":{c} {p} [0:0]\n" for c, p in zip(("INPUT", "FORWARD", "OUTPUT"), policies))
    return head + "\n".join(rules) + "\nCOMMIT\n" + extra


BASE = ipt(SSH, EST, WEB)

NFT = """table inet f {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 22 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		ip saddr 10.0.0.0/24 ip daddr 10.1.0.5 tcp dport 443 accept
	}
}
"""
NFT_RAW = """table ip g {
	chain f {
		type filter hook prerouting priority raw; policy accept;
		ip saddr 10.0.0.0/24 drop
	}
}
"""
IOS = """hostname R1
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip access-group OUT in
!
ip access-list extended OUT
 permit tcp any 10.0.0.0 0.0.0.255 established
 permit tcp 10.0.0.0 0.0.0.255 host 10.1.0.5 eq 443
"""
ASA = """hostname fw
access-list IN extended permit tcp 10.0.0.0 255.255.255.0 host 10.1.0.5 eq 443
access-list IN extended deny ip any any
object network WEB
 host 10.1.0.5
 nat (inside,outside) static 192.0.2.5
access-group IN in interface inside
"""
JUNOS = """set system host-name r1
set interfaces ge-0/0/0 unit 0 family inet filter input EDGE
set firewall family inet filter EDGE term back from protocol tcp
set firewall family inet filter EDGE term back from tcp-established
set firewall family inet filter EDGE term back then accept
set firewall family inet filter EDGE term web from protocol tcp
set firewall family inet filter EDGE term web from destination-port 443
set firewall family inet filter EDGE term web then accept
"""


@pytest.fixture
def load(tmp_path):
    def go(text, name="a.cfg"):
        (tmp_path / "def").mkdir(exist_ok=True)   # Aerleon looks for its definitions in ../def
        (tmp_path / "pol").mkdir(exist_ok=True)
        p = tmp_path / "pol" / f"{len(list((tmp_path / 'pol').iterdir()))}-{name}"
        p.write_text(text)
        cfg = load_any(str(p))
        assert not cfg.error, cfg.error
        return cfg
    return go


def verdict(load, a, b):
    cur, new = load(a), load(b)
    return verdict_for_diff(cur, new, *diff(cur, new))


UNSAFE_AS_SAFE = {
    "return rule removed": (BASE, ipt(SSH, WEB)),
    "return rule now after a drop": (BASE, ipt(SSH, "-A FORWARD -s 10.1.0.5/32 -j DROP", EST, WEB)),
    "return rule narrowed to one interface": (BASE, ipt(SSH, EST.replace("-m conn", "-o eth0 -m conn"), WEB)),
    "return rule on another interface": (ipt(EST.replace("-m conn", "-o eth0 -m conn"), WEB),
                                         ipt(EST.replace("-m conn", "-o eth1 -m conn"), WEB)),
    "related dropped from the return rule": (BASE, BASE.replace("RELATED,ESTABLISHED", "ESTABLISHED")),
    "invalid drop removed": (ipt("-A FORWARD -m conntrack --ctstate INVALID -j DROP", WEB), ipt(WEB)),
    "allow limited to new packets": (ipt(WEB), ipt(WEB.replace("-j", "-m conntrack --ctstate NEW -j"))),
    "ssh to the firewall opened": (BASE, BASE.replace("-A INPUT -s 10.0.0.0/24", "-A INPUT")),
    "ssh to the firewall removed": (BASE, ipt(EST, WEB)),
    "input policy": (BASE, BASE.replace(":INPUT DROP", ":INPUT ACCEPT")),
    "output policy": (BASE, BASE.replace(":OUTPUT ACCEPT", ":OUTPUT DROP")),
    "input chain order": (ipt(SSH, "-A INPUT -s 10.0.0.9/32 -j DROP", WEB), ipt("-A INPUT -s 10.0.0.9/32 -j DROP", SSH, WEB)),
    "rule in a chain only INPUT uses": (ipt("-A INPUT -j MINE", "-A MINE -s 10.0.0.1/32 -j ACCEPT", WEB).replace(":OUTPUT", ":MINE - [0:0]\n:OUTPUT"),
                                        ipt("-A INPUT -j MINE", "-A MINE -j ACCEPT", WEB).replace(":OUTPUT", ":MINE - [0:0]\n:OUTPUT")),
    "raw table": (BASE, BASE + "*raw\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -s 10.0.0.0/24 -j DROP\nCOMMIT\n"),
    "mangle table": (BASE, BASE + "*mangle\n:FORWARD ACCEPT [0:0]\n-A FORWARD -s 10.0.0.0/24 -j DROP\nCOMMIT\n"),
    "nft return rule removed": (NFT, NFT.replace("\t\tct state established,related accept\n", "")),
    "nft input": (NFT, NFT.replace("\t\ttcp dport 22 accept\n", "")),
    "nft input policy": (NFT, NFT.replace("hook input priority filter; policy drop", "hook input priority filter; policy accept")),
    "nft raw chain": (NFT, NFT + NFT_RAW),
    "nft set used by input": (NFT.replace("chain input {", "set admins {\n\t\ttype ipv4_addr\n\t\telements = { 10.0.0.2 }\n\t}\n\tchain input {", 1),
                              NFT.replace("chain input {", "set admins {\n\t\ttype ipv4_addr\n\t\telements = { 10.0.0.3 }\n\t}\n\tchain input {", 1)),
    "ios access-group removed": (IOS, IOS.replace(" ip access-group OUT in\n", "")),
    "ios access-group direction": (IOS, IOS.replace("OUT in", "OUT out")),
    "ios established removed": (IOS, IOS.replace(" permit tcp any 10.0.0.0 0.0.0.255 established\n", "")),
    "ios route added": (IOS, IOS + "ip route 0.0.0.0 0.0.0.0 10.0.0.254\n"),
    "asa access-group removed": (ASA, ASA.replace("access-group IN in interface inside\n", "")),
    "asa nat changed": (ASA, ASA.replace("192.0.2.5", "192.0.2.6")),
    "junos filter not applied": (JUNOS, "\n".join(x for x in JUNOS.splitlines() if "interfaces" not in x)),
    "junos filter deactivated": (JUNOS, JUNOS + "deactivate interfaces ge-0/0/0 unit 0 family inet filter\n"),
    "junos return term removed": (JUNOS, "\n".join(x for x in JUNOS.splitlines() if "term back" not in x)),
}


@pytest.mark.parametrize("name", UNSAFE_AS_SAFE)
def test_never_safe(load, name):
    a, b = UNSAFE_AS_SAFE[name]
    v = verdict(load, a, b)
    assert v.level != "safe", v.headline
    assert v.counts["outside_changes"] + v.counts["state_changes"] >= 1
    assert any(e.kind in ("outside", "return-traffic") for e in v.explanations)
    if name != "return rule now after a drop":
        assert verdict(load, b, a).level != "safe"   # and the same the other way round


STILL_SAFE = {
    "same file": (BASE, BASE), "same nft": (NFT, NFT), "same ios": (IOS, IOS), "same asa": (ASA, ASA), "same junos": (JUNOS, JUNOS),
    "counters": (BASE, BASE.replace("[0:0]", "[12:3456]")),
    "iptables comments": (BASE, "# Generated by iptables-save\n" + BASE.replace("--dport 22", '--dport 22 -m comment --comment "admins"')),
    "log rule in INPUT": (BASE, BASE.replace(SSH, SSH + '\n-A INPUT -j LOG --log-prefix "in "')),
    "states in another order": (BASE, BASE.replace("RELATED,ESTABLISHED", "ESTABLISHED,RELATED")),
    "state module": (BASE, BASE.replace("-m conntrack --ctstate", "-m state --state")),
    "empty table added": (BASE, BASE + "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"),
    "nft counters and comments": (NFT, "# saved today\n" + NFT.replace("tcp dport 22 accept", 'tcp dport 22 counter packets 5 bytes 9 accept comment "x"')
                                  .replace("tcp dport 22", "tcp dport 22")),
    "redundant forward rule": (BASE, ipt(SSH, EST, WEB, WEB.replace("10.0.0.0/24", "10.0.0.7/32"))),
    "ios hostname and description": (IOS, IOS.replace("R1", "R2").replace("interface GigabitEthernet0/0\n", "interface GigabitEthernet0/0\n description uplink\n")),
    "ios timestamps": (IOS, "! Last configuration change at 10:00\n" + IOS + "ntp server 10.0.0.9\n"),
    "asa checksum": (ASA, ASA + ": end\nCryptochecksum:abc\n"),
    "junos host-name": (JUNOS, JUNOS.replace("r1", "r2")),
}


@pytest.mark.parametrize("name", STILL_SAFE)
def test_harmless_changes_stay_safe(load, name):
    a, b = STILL_SAFE[name]
    if name == "nft counters and comments":
        a = a.replace("tcp dport 22 accept", "tcp dport 22 counter packets 1 bytes 1 accept")
    v = verdict(load, a, b)
    assert v.level == "safe", [e.text for e in v.explanations]


def web_req():
    return [parse_requirement({"id": "web", "src": "10.0.0.2", "dst": "10.1.0.5", "protocol": "tcp", "port": 443,
                               "expect": "allow"}, 1)]


@pytest.mark.parametrize("a,b", [UNSAFE_AS_SAFE["return rule removed"], UNSAFE_AS_SAFE["nft return rule removed"],
                                 UNSAFE_AS_SAFE["return rule now after a drop"]])
def test_requirement_breaks_when_its_replies_are_blocked(load, a, b):
    cur, new = load(a), load(b)
    res = compare(cur, new, web_req())
    assert res[0].expectation == "VIOLATED" and "replies" in res[0].explanation
    v = verdict_for_compare(cur, new, res, *diff(cur, new), web_req())
    assert v.level == "unsafe" and "replies" in v.explanations[0].text
    assert compare(cur, cur, web_req())[0].expectation == "met"


def test_expected_change_is_still_safe_with_a_return_rule(load):
    new = ipt(SSH, EST, WEB, "-A FORWARD -s 10.0.0.2/32 -d 10.1.0.6/32 -p tcp -m tcp --dport 8080 -j ACCEPT")
    reqs = [parse_requirement({"id": "app", "src": "10.0.0.2", "dst": "10.1.0.6", "protocol": "tcp", "port": 8080,
                               "expect": "allow"}, 1)]
    cur, new = load(BASE), load(new)
    v = verdict_for_compare(cur, new, compare(cur, new, reqs), *diff(cur, new), reqs)
    assert v.level == "safe", [e.text for e in v.explanations]


def test_page_names_the_line_and_is_not_green():
    out = run_check({"current": {"name": "a", "text": BASE},
                     "proposed": {"name": "b", "text": BASE.replace("-A INPUT -s 10.0.0.0/24", "-A INPUT")}})
    card = out["verdict"]["card"]
    assert card["level"] == "review" and "does not check" in card["title"]
    text = " ".join(e["text"] for e in out["verdict"]["explanations"])
    assert "line 5" in text and "--dport 22" in text and "firewall itself" in text


def test_cli_diff_says_review(tmp_path, capsys):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text(BASE)
    b.write_text(ipt(SSH, WEB))
    main(["diff", "--current", str(a), "--proposed", str(b), "--json"])
    d = json.loads(capsys.readouterr().out)
    assert d["verdict"]["level"] == "review" and d["verdict"]["counts"]["state_changes"] >= 1


def test_ipv6_network_is_not_called_a_host():
    from rulecheck.verdict import _where
    assert _where("2001:db8::/32", ()) == "network 2001:db8::/32"
    assert _where("2001:db8::1/128", ()) == "host 2001:db8::1" and _where("10.0.0.1/32", ()) == "host 10.0.0.1"


FIX = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.mark.parametrize("line,safe", [
    ("set rulebase nat rules out source-translation dynamic-ip-and-port interface-address interface ethernet1/4", False),
    ("set network virtual-router default routing-table ip static-route r destination 10.99.0.0/16", False),
    ("set zone dmz network zone-protection-profile strict", False),
    ("set rulebase security rules {rule} profile-setting group strict", False),
    ("set rulebase security rules {rule} description note", True),
    ("set rulebase security rules {rule} log-end yes", True),
    ("set address UNUSED ip-netmask 10.77.0.0/24", True),
])
def test_panos_parts_that_are_not_read(load, line, safe):
    text = (FIX / "panos" / "current.set").read_text()
    rule = re.search(r"rulebase security rules (\S+)", text)[1]
    cur, new = load(text), load(text.rstrip() + "\n" + line.format(rule=rule) + "\n")
    assert (outside_changes(cur, new) == []) is safe
    if not safe:
        assert verdict_for_diff(cur, new, *diff(cur, new)).level != "safe"


def test_aerleon_other_filter_and_return_term(load):
    pytest.importorskip("yaml")
    head = "filters:\n- header:\n    targets:\n      nftables: inet forward\n  terms:\n"
    back = "  - name: back\n    protocol: tcp\n    option: tcp-established\n    action: accept\n"
    web = "  - name: web\n    protocol: tcp\n    action: accept\n"
    deny = "  - name: no\n    protocol: udp\n    action: deny\n"
    second = head.replace("filters:\n", "") + web
    a = load(head + back + deny + second, "p.yaml")
    assert not outside_changes(a, load(head + back + deny + second, "p.yaml"))
    b = load(head + deny + second, "p.yaml")
    assert verdict_for_diff(a, b, *diff(a, b)).counts["state_changes"] == 1
    c = load(head + back + deny + second.replace("tcp", "udp"), "p.yaml")
    assert verdict_for_diff(a, c, *diff(a, c)).counts["outside_changes"] == 1


def test_two_formats_with_unread_parts_are_not_safe(load):
    v = verdict(load, BASE, NFT.replace("table inet", "table ip"))
    assert v.level != "safe" and any("different formats" in e.text for e in v.explanations)


def test_panos_scope_handles_a_very_deep_set_line(tmp_path):
    # The fuzz suite found a RecursionError: a "set" line thousands of words long nested the tree too deep.
    deep = "set rulebase security rules " + " ".join(["1"] * 100000) + "\n"   # deep and fast: no hang either
    f = tmp_path / "deep.txt"
    f.write_text(deep, encoding="utf-8")
    import subprocess
    import sys
    proc = subprocess.run([sys.executable, "-m", "rulecheck", "analyze", "--config", str(f), "--json"],
                          capture_output=True, text=True, cwd=Path(__file__).resolve().parents[1], timeout=20)
    assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
