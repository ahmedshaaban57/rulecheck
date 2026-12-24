from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.config import load_config, parse_requirement
from rulecheck.engine import compare, evaluate
from rulecheck.export import export
from rulecheck.importers import detect_format, import_aerleon, import_iptables, import_nft, load_any

ROOT = Path(__file__).resolve().parent.parent
OFFICE = ROOT / "fixtures" / "office"
DC = ROOT / "fixtures" / "datacenter"


def req(src, dst, port):
    return parse_requirement({"id": "r", "src": src, "dst": dst, "port": port}, 1)


def test_detect_format():
    assert detect_format("*filter\n:FORWARD DROP [0:0]\n") == "iptables-save"
    assert detect_format("table inet t {\n chain f {\n") == "nft"
    assert detect_format('{"format": "rulecheck-v1"}') == "rulecheck"
    assert detect_format("hello") == "unknown"


@pytest.mark.parametrize("fmt", ["nft", "iptables"])
@pytest.mark.parametrize("side", ["current", "proposed"])
def test_round_trip_export_import_is_exact(fmt, side, tmp_path):
    """RuleCheck -> nft/iptables text -> RuleCheck must decide every flow identically (exhaustive diff)."""
    import dataclasses
    cfg = load_config(OFFICE / f"{side}.json")
    if fmt == "nft":
        p = tmp_path / "x.nft"
        p.write_text(export(cfg, fmt))
        back = load_any(str(p))
        assert back.error is None and back.source_format == "nft"
        assert diff(cfg, back) == ([], None)
        return
    # iptables carries IPv4, ip6tables IPv6: each half must be exact for its family
    for f, fam in (("iptables", "ipv4"), ("ip6tables", "ipv6")):
        p = tmp_path / f"x.{f}"
        p.write_text(export(cfg, f))
        back = load_any(str(p))
        assert back.error is None and back.source_format == f + "-save" and back.families == (fam,)
        assert diff(dataclasses.replace(cfg, families=(fam,)), back) == ([], None)


def test_iptables_import_features():
    cfg = load_any(str(DC / "current.rules"))
    ids = [r.id for r in cfg.rules]
    assert ids == ["app-to-db", "web-to-app", "monitoring-scrape", "legacy-batch-db", "protect-db",
                   "oob-ssh", "egress-web"]
    by = {r.id: r for r in cfg.rules}
    assert str(by["web-to-app"].ports[0]) == "8000-8080"          # multiport range a:b
    assert by["protect-db"].action == "deny"                        # REJECT counts as deny
    assert "interface match eth9 needs" in by["oob-ssh"].unsupported  # no routing map given: unknown
    assert by["oob-ssh"].source.startswith("-A ")
    assert any("return-traffic" in n for n in cfg.notes)            # ESTABLISHED line recognised


def test_unsupported_line_keeps_its_position():
    """A rule we cannot parse must not be dropped: traffic reaching it is unknown, not passed on."""
    cfg = load_any(str(DC / "current.rules"))
    d = evaluate(cfg, req("10.50.8.4", "10.50.1.20", 22))
    assert d.outcome == "unknown" and "oob-ssh" in d.reason
    d = evaluate(cfg, req("10.50.1.20", "10.50.2.10", 5432))       # decided before the bad rule
    assert (d.outcome, d.rule.id) == ("allow", "app-to-db")


@pytest.mark.parametrize("text,fragment", [
    ("*filter\n-A FORWARD -s 10.0.0.0/8 -j DROP\nCOMMIT\n", "no forward chain policy"),
])
def test_iptables_policy_problems_make_config_unknown(text, fragment, tmp_path):
    p = tmp_path / "x.rules"
    p.write_text(text)
    cfg = load_any(str(p))
    assert cfg.error and fragment in cfg.error


@pytest.mark.parametrize("line,fragment", [
    ("-A FORWARD -p gre -j ACCEPT", "protocol gre"),
    ("-A FORWARD -p tcp -j TEE --gateway 10.0.0.1", "target TEE"),
    ("-A FORWARD -p tcp -m addrtype --dst-type LOCAL -j ACCEPT", "addresses belong to the firewall itself"),
])
def test_iptables_unsupported_lines(line, fragment):
    cfg = import_iptables(f"*filter\n:FORWARD DROP [0:0]\n{line}\nCOMMIT\n")
    assert fragment in cfg.rules[0].unsupported


def test_log_rules_never_decide_and_are_skipped():
    """LOG/NFLOG are non-terminating, so even an unmodelled match (-m limit, as ufw writes) is exact to skip."""
    cfg = import_iptables("*filter\n:FORWARD DROP [0:0]\n"
                          '-A FORWARD -m limit --limit 3/min -j LOG --log-prefix "[UFW BLOCK] "\n'
                          "-A FORWARD -p tcp --dport 22 -j NFLOG\n"
                          "-A FORWARD -s 10.0.0.0/8 -j ACCEPT\nCOMMIT\n")
    assert [r.action for r in cfg.rules] == ["allow"] and not cfg.error
    assert any("never decides" in n for n in cfg.notes)


def test_nft_import_and_unsupported():
    text = """table inet t {
  chain fwd_base {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ip saddr { 10.1.0.0/16, 10.2.0.0/16 } tcp dport { 22, 8000-8080 } counter packets 3 bytes 180 accept comment "ops"
    iifname "eth0" tcp dport 443 accept comment "edge-in"
    ip daddr 10.9.9.9 drop
  }
}"""
    cfg = import_nft(text)
    assert [r.id for r in cfg.rules] == ["ops", "edge-in", "line-7"]
    assert cfg.rules[0].unsupported is None and len(cfg.rules[0].src) == 2
    assert "interface match eth0 needs" in cfg.rules[1].unsupported  # no routing map given: unknown
    assert evaluate(cfg, req("10.2.3.4", "1.1.1.1", 8080)).outcome == "allow"
    assert evaluate(cfg, req("10.3.0.1", "1.1.1.1", 443)).outcome == "unknown"


def test_policy_accept_is_a_last_rule_that_allows_the_rest():
    a = import_nft("table inet t {\n chain f {\n type filter hook forward priority 0; policy accept;\n ip saddr 10.0.0.0/8 drop\n }\n}")
    b = import_iptables("*filter\n:FORWARD ACCEPT [0:0]\n-A FORWARD -s 10.0.0.0/8 -j DROP\nCOMMIT\n")
    for cfg, name, line in ((a, "f policy accept", 3), (b, "FORWARD policy ACCEPT", 2)):
        assert evaluate(cfg, req("10.3.0.1", "1.1.1.1", 443)).outcome == "deny"
        d = evaluate(cfg, req("11.3.0.1", "1.1.1.1", 443))
        assert (d.outcome, d.rule.id, d.rule.line) == ("allow", name, line)


def test_datacenter_scenario():
    cur, new = load_any(str(DC / "current.rules")), load_any(str(DC / "proposed.rules"))
    from rulecheck.config import load_requirements
    res = {r.req.id: r for r in compare(cur, new, load_requirements(DC / "requirements.json"))}
    assert res["monitoring-node-exporter"].change == "NOW DENIED"
    assert "monitoring-scrape was modified" in res["monitoring-node-exporter"].explanation
    assert res["batch-db-retired"].change == "NOW DENIED" and "was removed" in res["batch-db-retired"].explanation
    assert res["jump-ssh"].change == "UNKNOWN"
    groups, _ = diff(cur, new)
    assert ("protect-db", "monitoring-scrape", "NOW ALLOWED") in {(g.current, g.proposed, g.kind) for g in groups}


def test_negated_addresses_become_exclusions():
    cfg = import_iptables("*filter\n:FORWARD DROP [0:0]\n"
                          "-A FORWARD -s 10.1.0.0/16 ! -d 10.1.5.0/24 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n")
    r = cfg.rules[0]
    assert r.unsupported is None and r.dst_except[0].label == "10.1.5.0/24"
    assert evaluate(cfg, req("10.1.0.9", "10.1.5.5", 443)).outcome == "deny"
    assert evaluate(cfg, req("10.1.0.9", "10.1.6.5", 443)).outcome == "allow"
    n = import_nft("table inet t {\n chain f {\n type filter hook forward priority 0; policy drop;\n"
                   "  ip saddr 10.1.0.0/16 ip saddr != { 10.1.9.0/24 } tcp dport 22 accept\n }\n}")
    assert n.rules[0].src_except and evaluate(n, req("10.1.9.1", "1.1.1.1", 22)).outcome == "deny"


# ----------------------------------------------------------------- UDP

def test_iptables_udp_and_protocol_any():
    from rulecheck.importers import import_iptables
    text = """*filter
:FORWARD DROP [0:0]
-A FORWARD -p udp -m udp --dport 53 -d 10.0.0.2/32 -m comment --comment dns -j ACCEPT
-A FORWARD -p udp -m multiport --dports 123,161:162 -m comment --comment ntp-snmp -j ACCEPT
-A FORWARD -s 10.9.0.0/16 -m comment --comment trusted -j ACCEPT
-A FORWARD -p gre -m comment --comment gre-tunnel -j ACCEPT
COMMIT
"""
    c = import_iptables(text)
    r = {x.id: x for x in c.rules}
    assert r["dns"].protocol == "udp" and [str(p) for p in r["dns"].ports] == ["53"]
    assert r["ntp-snmp"].protocol == "udp" and [str(p) for p in r["ntp-snmp"].ports] == ["123", "161-162"]
    assert r["trusted"].protocol == "any" and r["trusted"].ports is None
    assert "gre" in r["gre-tunnel"].unsupported


def test_nft_udp_and_mixed_protocols():
    from rulecheck.importers import import_nft
    text = """table inet f {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ip daddr 10.0.0.2 udp dport 53 accept comment "dns"
    meta l4proto udp accept comment "all-udp"
    ip saddr 10.9.0.0/16 accept comment "trusted"
    meta l4proto tcp udp dport 53 accept comment "bad"
  }
}
"""
    c = import_nft(text)
    r = {x.id: x for x in c.rules}
    assert (r["dns"].protocol, r["all-udp"].protocol, r["trusted"].protocol) == ("udp", "udp", "any")
    assert r["all-udp"].ports is None
    assert "protocol tcp and udp" in r["bad"].unsupported


def test_aerleon_tcp_udp_term_becomes_one_rule_per_protocol(tmp_path):
    (tmp_path / "def").mkdir()
    (tmp_path / "pol").mkdir()
    (tmp_path / "def" / "n.yaml").write_text("networks:\n  DNS:\n    values:\n      - address: 10.0.0.2/32\n"
                                             "services:\n  DOMAIN:\n    - port: 53\n      protocol: udp\n"
                                             "    - port: 53\n      protocol: tcp\n")
    (tmp_path / "pol" / "p.yaml").write_text("filters:\n  - header:\n      targets:\n        nftables: inet forward\n"
                                             "    terms:\n      - name: dns\n        destination-address: DNS\n"
                                             "        destination-port: DOMAIN\n        protocol: tcp udp\n"
                                             "        action: accept\n")
    c = import_aerleon(str(tmp_path / "pol" / "p.yaml"))
    assert [(r.id, r.protocol, [str(p) for p in r.ports]) for r in c.rules] == [
        ("dns", "tcp", ["53"]), ("dns.udp", "udp", ["53"])]


# ----------------------------------------------------------------- interfaces

DC = Path(__file__).resolve().parent.parent / "fixtures" / "datacenter"


def _dc(name):
    from rulecheck.importers import load_interfaces
    return load_any(str(DC / name), interfaces=load_interfaces(str(DC / "interfaces.json")))


def test_interfaces_map_resolves_iptables_in_interface():
    cur = _dc("current.rules")
    oob = cur.rule_by_id("oob-ssh")
    assert oob.unsupported is None and oob.interfaces == ("in_interface=eth9",)
    def d(src, port=22, dst="10.50.1.20"):
        return evaluate(cur, parse_requirement({"id": "x", "src": src, "dst": dst, "port": port}, 1))
    assert d("10.50.8.4").rule.id == "oob-ssh"                       # jump host lives behind eth9
    miss = d("10.50.0.10")                                           # web tier arrives on eth0
    assert miss.via_default and any("does not arrive on eth9" in s for s in miss.skipped)
    assert d("10.50.0.200", 8443).via_default                        # was unknown without the map


def test_interfaces_longest_prefix_and_negation():
    from rulecheck.config import config_from_data
    ifaces = {"eth0": ["10.0.0.0/8"], "eth9": ["10.9.0.0/16"], "wan": ["0.0.0.0/0"]}
    c = config_from_data({"format": "rulecheck-v1", "interfaces": ifaces, "rules": [
        {"id": "not-from-eth9", "action": "allow", "src": "any", "dst": "any", "protocol": "tcp", "ports": [22],
         "in_interface_except": "eth9"},
        {"id": "to-wan", "action": "allow", "src": "any", "dst": "any", "protocol": "tcp", "ports": [443],
         "out_interface": "wan"},
        {"id": "eth-any", "action": "allow", "src": "any", "dst": "any", "protocol": "udp", "ports": [53],
         "in_interface": "eth+"}]})
    def out(src, dst, port, proto="tcp"):
        return evaluate(c, parse_requirement({"id": "x", "src": src, "dst": dst, "protocol": proto, "port": port}, 1)).outcome
    assert out("10.1.1.1", "10.2.2.2", 22) == "allow"
    assert out("10.9.1.1", "10.2.2.2", 22) == "deny"      # 10.9/16 is more specific: arrives on eth9
    assert out("10.1.1.1", "8.8.8.8", 443) == "allow" and out("10.1.1.1", "10.9.0.1", 443) == "deny"
    assert out("10.9.1.1", "10.1.1.1", 53, "udp") == "allow" and out("8.8.4.4", "10.1.1.1", 53, "udp") == "deny"


def test_interfaces_unknown_name_and_bad_map():
    from rulecheck.config import config_from_data
    c = config_from_data({"format": "rulecheck-v1", "interfaces": {"eth0": ["10.0.0.0/8"]}, "rules": [
        {"id": "x", "action": "allow", "src": "any", "dst": "any", "protocol": "tcp", "ports": "any",
         "in_interface": "eth7"}]})
    assert "eth7 is not in the interfaces map" in c.rules[0].unsupported
    bad = config_from_data({"format": "rulecheck-v1", "interfaces": {"a": ["10.0.0.0/8"], "b": ["10.0.0.0/8"]},
                            "rules": []})
    assert "ambiguous" in bad.error


def test_nft_iifname_with_map():
    from rulecheck.config import config_from_data
    text = """table inet f {
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "eth9" tcp dport 22 accept comment "oob"
    oifname != { "eth0", "eth1" } accept comment "elsewhere"
    iifname "vlan*" accept comment "vlans"
  }
}
"""
    c = import_nft(text, "<t>", {"eth0": ["10.0.0.0/8"], "eth1": ["0.0.0.0/0"], "eth9": ["10.9.0.0/16"],
                                 "vlan10": ["192.168.10.0/24"]})
    r = {x.id: x for x in c.rules}
    assert r["oob"].interfaces == ("in_interface=eth9",)
    assert r["elsewhere"].interfaces == ("out_interface_except=eth0,eth1",) and r["elsewhere"].unsupported is None
    assert r["vlans"].interfaces == ("in_interface=vlan+",)


def test_cli_interfaces_flag_datacenter(capsys):
    from rulecheck.cli import main
    args = ["compare", "--current", str(DC / "current.rules"), "--proposed", str(DC / "proposed.rules"),
            "--requirements", str(DC / "requirements.json"), "--interfaces", str(DC / "interfaces.json")]
    main(args)
    out = capsys.readouterr().out
    assert "[unchanged] jump-ssh" in out and "by #6 oob-ssh" in out
    assert "[UNKNOWN]" not in out and " 0 UNKNOWN" in out
    assert main(args[:-1] + [str(DC / "missing.json")]) == 2


def test_icmp_import_iptables_nft():
    ipt = import_iptables("""*filter
:FORWARD DROP [0:0]
-A FORWARD -p icmp -m icmp --icmp-type echo-request -m comment --comment ping -j ACCEPT
-A FORWARD -p icmp --icmp-type 3/4 -m comment --comment frag-needed -j ACCEPT
-A FORWARD -p icmp -m comment --comment any-icmp -j DROP
COMMIT
""")
    r = {x.id: x for x in ipt.rules}
    assert r["ping"].protocol == "icmp" and [str(p) for p in r["ping"].ports] == ["8"]
    assert r["frag-needed"].unsupported is None and [str(p) for p in r["frag-needed"].ports] == ["3/4"]
    assert r["any-icmp"].protocol == "icmp" and r["any-icmp"].ports is None
    nft = import_nft("""table inet f {
  chain forward {
    type filter hook forward priority filter; policy drop;
    icmp type { echo-request, 13 } accept comment "ping"
    meta l4proto icmp drop comment "rest"
    icmp code 4 accept comment "code"
    icmp type destination-unreachable icmp code { port-unreachable, 9-10 } accept comment "unreach"
    icmp code != 4 accept comment "neg"
  }
}
""")
    r = {x.id: x for x in nft.rules}
    assert [str(p) for p in r["ping"].ports] == ["8", "13"] and r["rest"].ports is None
    assert r["code"].unsupported is None and len(r["code"].ports) == 256  # code 4 of every type
    assert [str(p) for p in r["unreach"].ports] == ["3/3", "3/9-10"]
    assert "negated icmp code" in r["neg"].unsupported
