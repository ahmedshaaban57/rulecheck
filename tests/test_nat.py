"""Destination and source NAT (netfilter order: DNAT, filter on the rewritten packet, SNAT)."""

import random

import pytest

from rulecheck.analyze import diff, diff_reference
from rulecheck.config import config_from_data, flow_requirement
from rulecheck.engine import compare, evaluate
from rulecheck.nat import effective_config, nat_findings


def cfg(rules, dnat=(), snat=(), zones=None):
    return config_from_data({"format": "rulecheck-v1", "zones": zones or {}, "rules": list(rules),
                             "nat": {"dnat": list(dnat), "snat": list(snat)}})


def rule(rid, action, src="any", dst="any", ports="any", protocol="tcp"):
    return {"id": rid, "action": action, "src": src, "dst": dst, "protocol": protocol, "ports": ports}


VIP = {"id": "web-vip", "dst": "203.0.113.10/32", "protocol": "tcp", "ports": [443], "to": "10.30.0.10", "to_port": 8443}


def test_filter_sees_translated_destination():
    c = cfg([rule("allow-web-backend", "allow", dst="10.30.0.10/32", ports=[8443])], [VIP])
    d = evaluate(c, flow_requirement("r", "198.51.100.7", "203.0.113.10", "tcp", 443))
    assert d.outcome == "allow" and d.rule.id == "allow-web-backend"
    assert (str(d.translated.dst), d.translated.port) == ("10.30.0.10", 8443) and d.dnat.id == "web-vip"
    # untranslated traffic to the backend directly is also allowed by the same rule
    assert evaluate(c, flow_requirement("r", "198.51.100.7", "10.30.0.10", "tcp", 8443)).outcome == "allow"
    # a different public port is not translated and nothing allows it
    assert evaluate(c, flow_requirement("r", "198.51.100.7", "203.0.113.10", "tcp", 80)).via_default


def test_rule_on_public_address_never_matches_translated_traffic():
    """The classic mistake: the forward rule names the public address. netfilter's FORWARD chain sees the
    translated destination, so the rule does not match (docs/evidence/FINDINGS.md F16)."""
    c = cfg([rule("allow-vip", "allow", dst="203.0.113.10/32", ports=[443])], [VIP])
    d = evaluate(c, flow_requirement("r", "198.51.100.7", "203.0.113.10", "tcp", 443))
    assert d.outcome == "deny" and d.via_default
    (r, ids, why), = nat_findings(c)
    assert (r.id, ids) == ("allow-vip", ["web-vip"]) and why.startswith("never matches") and "DNAT web-vip" in why


def test_no_nat_exemption_and_first_match_order():
    ex = {"id": "keep-internal", "src": "10.0.0.0/8", "dst": "203.0.113.10/32", "no_nat": True}
    c = cfg([rule("a", "allow", dst="203.0.113.10/32", ports=[443])], [ex, VIP])
    d = evaluate(c, flow_requirement("r", "10.1.1.1", "203.0.113.10", "tcp", 443))
    assert d.outcome == "allow" and d.translated is None and d.dnat.no_nat
    assert evaluate(c, flow_requirement("r", "198.51.100.7", "203.0.113.10", "tcp", 443)).outcome == "deny"


def test_snat_reported_for_allowed_traffic_only_and_never_changes_decision():
    sn = [{"id": "hide", "src": "10.0.0.0/8", "to": "198.51.100.1"}]
    c = cfg([rule("out", "allow", src="10.10.0.0/24", ports=[443])], snat=sn)
    d = evaluate(c, flow_requirement("r", "10.10.0.5", "93.184.216.34", "tcp", 443))
    assert d.outcome == "allow" and d.snat.id == "hide" and d.snat.target() == "198.51.100.1"
    d = evaluate(c, flow_requirement("r", "10.20.0.5", "93.184.216.34", "tcp", 443))
    assert d.outcome == "deny" and d.snat is None
    assert diff(c, cfg([rule("out", "allow", src="10.10.0.0/24", ports=[443])])) == ([], None)


def test_compare_reports_nat_change():
    a = cfg([rule("b", "allow", dst="10.30.0.0/24", ports=[8443])], [VIP])
    b = cfg([rule("b", "allow", dst="10.30.0.0/24", ports=[8443])], [dict(VIP, to="10.30.0.11")])
    (res,) = compare(a, b, [flow_requirement("r", "198.51.100.7", "203.0.113.10", "tcp", 443)])
    assert res.change == "unchanged (NAT changed)" and "10.30.0.11" in res.explanation


def test_diff_with_dnat_change():
    a = cfg([rule("b", "allow", dst="10.30.0.10/32", ports=[8443])], [VIP])
    b = cfg([rule("b", "allow", dst="10.30.0.10/32", ports=[8443])], [dict(VIP, to_port=9443)])
    groups, err = diff(a, b)
    assert err is None
    assert [(g.kind, g.current, g.proposed, g.describe()[0]) for g in groups] == [
        ("NOW DENIED", "b (after DNAT web-vip)", "default deny (after DNAT web-vip)", "any4 -> 203.0.113.10/32 tcp/443")]


@pytest.mark.parametrize("bad,frag", [
    ({"id": "x", "dst": "1.2.3.4/32", "to_port": 80}, 'needs "to"'),
    ({"id": "x", "dst": "1.2.3.4/32", "to": "10.0.0.1", "to_port": 80}, "to_port needs protocol tcp or udp"),
    ({"id": "x", "dst": "1.2.3.4/32", "to": "2001:db8::1"}, None),
    ({"id": "x", "dst": "1.2.3.4/32", "to": "10.0.0.1", "persistent": True}, "unsupported keys persistent"),
])
def test_dnat_validation(bad, frag):
    c = cfg([rule("a", "allow")], [bad])
    d = evaluate(c, flow_requirement("r", "198.51.100.7", "1.2.3.4", "tcp", 80))
    if frag is None:  # to an IPv6 address: limited to IPv6 packets, so an IPv4 flow is not caught
        assert d.outcome == "allow" and d.dnat is None
    else:
        assert d.outcome == "unknown" and frag in d.reason


# ----------------------------------------------------------------- exactness


def _rand_cfg(rnd):
    def net():
        if rnd.random() < 0.25:
            return "any"
        plen = rnd.choice([8, 16, 24, 30, 32])
        import ipaddress
        return str(ipaddress.ip_network(f"10.{rnd.randrange(3)}.{rnd.randrange(3)}.{rnd.randrange(8)}/{plen}", strict=False))
    rules = []
    for i in range(rnd.randrange(1, 7)):
        proto = rnd.choice(["tcp", "udp", "any"])
        rules.append({"id": f"r{i}", "action": rnd.choice(["allow", "deny"]), "src": net(), "dst": net(),
                      "protocol": proto, "ports": "any" if proto == "any" or rnd.random() < 0.3
                      else [rnd.choice([80, 443, 8443, "8000-9000"])]})
    if rnd.random() < 0.4:  # firewalld style: a rule for DNATed connections only, anywhere in the list
        ct = {"id": "ct", "action": rnd.choice(["allow", "deny"]), "src": net(), "dst": net(), "protocol": "any",
              "ports": "any", "ct_status": "dnat"}
        rules.insert(rnd.randrange(len(rules) + 1), ct)
    dnat = []
    for i in range(rnd.randrange(0, 4)):
        proto = rnd.choice(["tcp", "udp", "any"])
        d = {"id": f"d{i}", "src": net(), "dst": net(), "protocol": proto}
        if proto != "any":
            d["ports"] = rnd.choice(["any", [80], [443], ["400-500"]])
        if rnd.random() < 0.2:
            d["no_nat"] = True
        else:
            d["to"] = f"10.{rnd.randrange(3)}.{rnd.randrange(3)}.{rnd.randrange(8)}"
            if proto != "any" and rnd.random() < 0.5:
                d["to_port"] = rnd.choice([80, 443, 8443])
        dnat.append(d)
    return cfg(rules, dnat)


def test_effective_config_matches_evaluator_on_random_flows():
    """diff over the NAT-free effective configs must agree, flow by flow, with the per-flow evaluator
    that applies DNAT and then the filter."""
    from rulecheck.nat import label_after
    from rulecheck.space import addr_int
    import ipaddress
    rnd = random.Random(7)
    for _ in range(60):
        a, b = _rand_cfg(rnd), _rand_cfg(rnd)
        groups, err = diff(a, b)
        g2, e2 = diff_reference(a, b)
        assert err is None and e2 is None
        assert {(g.kind, g.current, g.proposed) for g in groups} == {(g.kind, g.current, g.proposed) for g in g2}
        for _ in range(80):
            s = f"10.{rnd.randrange(3)}.{rnd.randrange(3)}.{rnd.randrange(8)}"
            d = f"10.{rnd.randrange(3)}.{rnd.randrange(3)}.{rnd.randrange(8)}"
            proto, port = rnd.choice(["tcp", "udp"]), rnd.choice([80, 443, 450, 8443, 22])
            req = flow_requirement("x", s, d, proto, port)
            da, db = evaluate(a, req), evaluate(b, req)

            def label(dec):
                base = "default deny" if dec.via_default else dec.rule.id
                return label_after(base, dec.dnat.id) if dec.dnat else base
            si, di = addr_int(ipaddress.ip_address(s)), addr_int(ipaddress.ip_address(d))
            pv = port + (65535 if proto == "udp" else 0)
            hit = [g for g in groups if any(bx[0][0] <= si <= bx[0][1] and bx[1][0] <= di <= bx[1][1]
                                            and bx[2][0] <= pv <= bx[2][1] for bx in g.boxes)]
            if da.outcome == db.outcome:
                assert hit == []
            else:
                assert len(hit) == 1 and (hit[0].current, hit[0].proposed) == (label(da), label(db))


# ----------------------------------------------------------------- importers / exporters

from pathlib import Path  # noqa: E402

from rulecheck.config import load_config, load_requirements  # noqa: E402
from rulecheck.export import ExportError, export  # noqa: E402
from rulecheck.importers import import_iptables, import_nft, load_any  # noqa: E402

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "nat"

IPT = """*nat
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -d 203.0.113.10/32 -p tcp -m tcp --dport 443 -m comment --comment web-vip -j DNAT --to-destination 10.30.0.10:8443
-A PREROUTING -d 203.0.113.11/32 -j DNAT --to-destination 10.30.0.20-10.30.0.22
-A POSTROUTING -s 10.0.0.0/8 -m comment --comment out -j MASQUERADE
COMMIT
*filter
:FORWARD DROP [0:0]
-A FORWARD -d 10.30.0.10/32 -p tcp -m tcp --dport 8443 -j ACCEPT
COMMIT
"""


def test_iptables_nat_table_import():
    c = import_iptables(IPT)
    assert [(n.id, n.target(), n.unsupported is None) for n in c.dnat + c.snat] == [
        ("web-vip", "10.30.0.10:8443", True), ("nat-line-5", "0.0.0.0", False),
        ("out", "masquerade (address of the outgoing interface)", True)]
    assert "range" in c.dnat[1].unsupported
    d = evaluate(c, flow_requirement("r", "198.51.100.7", "203.0.113.10", "tcp", 443))
    assert d.outcome == "allow" and d.dnat.id == "web-vip"
    # the second DNAT rule is outside the model: traffic reaching it is unknown
    assert evaluate(c, flow_requirement("r", "198.51.100.7", "203.0.113.11", "tcp", 443)).outcome == "unknown"


NFT = """table ip nat {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    ip saddr 10.0.0.0/8 ip daddr 203.0.113.10 accept comment "internal-direct"
    ip daddr 203.0.113.10 tcp dport 443 counter dnat to 10.30.0.10:8443 comment "web-vip"
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.0.0.0/8 snat to 198.51.100.1 comment "hide"
  }
}
table ip filter {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ip daddr 10.30.0.10 tcp dport 8443 accept comment "web"
    ip saddr 10.0.0.0/8 accept comment "out"
  }
}
"""


def test_nft_nat_chains_import():
    c = import_nft(NFT)
    assert [(n.id, n.target()) for n in c.dnat + c.snat] == [
        ("internal-direct", "no translation (exempt)"), ("web-vip", "10.30.0.10:8443"), ("hide", "198.51.100.1")]
    d = evaluate(c, flow_requirement("r", "10.1.1.1", "203.0.113.10", "tcp", 443))
    assert d.translated is None and d.rule.id == "out" and d.snat.id == "hide"


@pytest.mark.parametrize("fmt", ["nft", "iptables"])
@pytest.mark.parametrize("side", ["current", "proposed"])
def test_nat_round_trip(fmt, side, tmp_path):
    c = load_config(FIX / f"{side}.json")
    p = tmp_path / f"x.{fmt}"
    p.write_text(export(c, fmt))
    back = load_any(str(p))
    assert back.error is None and diff(c, back) == ([], None)
    # one NAT rule may compile to several lines (exclusions become CIDR lists), each read back as a rule
    assert {(n.kind, n.target()) for n in back.dnat + back.snat} == {(n.kind, n.target()) for n in c.dnat + c.snat}
    import re
    for r in load_requirements(FIX / "requirements.json"):  # ids of expanded lines carry "#n"
        assert evaluate(c, r).nat_summary() == re.sub(r"#\d+", "", evaluate(back, r).nat_summary())


def test_cisco_export_refuses_nat():
    with pytest.raises(ExportError, match="NAT"):
        export(load_config(FIX / "current.json"), "cisco-ios")


# ----------------------------------------------------------------- lab

from test_lab import needs_lab  # noqa: E402


@needs_lab
@pytest.mark.parametrize("engine", ["nft", "iptables"])
def test_lab_dnat_and_snat_observed(engine):
    """In isolated namespaces: the client sends to the public address, the destination listens on the
    DNAT target, and reports the source it sees (SNAT)."""
    from rulecheck.engine import verify
    cur, new = load_config(FIX / "current.json"), load_config(FIX / "proposed.json")
    results = compare(cur, new, load_requirements(FIX / "requirements.json"))
    verify(cur, new, results, engines=(engine,), connect_timeout=0.7)
    assert all(k.verdict == "agrees" for c in results for k in c.lab)
    staff = next(c for c in results if c.req.id == "staff-browse")
    assert [k.detail.split("destination saw source ")[1].split(" ")[0] for k in staff.lab] == ["203.0.113.2", "203.0.113.3"]


@needs_lab
def test_lab_masquerade_and_wrong_prediction_disagrees():
    from rulecheck.engine import lab_verdict
    from rulecheck.lab import MASQ_V4, run_lab
    c = cfg([rule("out", "allow", src="10.10.0.0/24", ports=[443])],
            snat=[{"id": "masq", "src": "10.10.0.0/24", "to": "masquerade"}])
    req = flow_requirement("r", "10.10.0.5", "93.184.216.34", "tcp", 443)
    _, (res,) = run_lab(c, [req], "nft", 0.7)
    assert res.outcome == "allow" and res.seen_src == MASQ_V4 == res.expected_src
    verdict, detail = lab_verdict(evaluate(c, req), res.outcome, res.matched_rule, res.detail, res.seen_src, "10.10.0.5")
    assert verdict == "DISAGREES" and "destination saw source 169.254.2.1" in detail


# ----------------------------------------------------------------- ct status dnat


CT = {"id": "dnat-ok", "action": "allow", "src": "any", "dst": "any", "protocol": "any", "ports": "any", "ct_status": "dnat"}


def test_ct_status_dnat_rule_matches_translated_connections_only():
    c = cfg([CT, rule("deny-all", "deny")], dnat=[VIP, {"id": "exempt", "dst": "203.0.113.11/32", "protocol": "any", "no_nat": True}])
    via = evaluate(c, flow_requirement("a", "198.51.100.7", "203.0.113.10", "tcp", 443))
    assert via.outcome == "allow" and via.rule.id == "dnat-ok"
    direct = evaluate(c, flow_requirement("b", "198.51.100.7", "10.30.0.10", "tcp", 8443))
    assert direct.outcome == "deny" and direct.rule.id == "deny-all"
    assert any("only DNATed" in s for s in direct.skipped)
    exempt = evaluate(c, flow_requirement("c", "198.51.100.7", "203.0.113.11", "tcp", 443))
    assert exempt.rule.id == "deny-all"  # an exemption (accept in the nat chain) is not a translation


def test_ct_status_dnat_in_diff_and_without_any_dnat():
    plain = cfg([rule("deny-all", "deny")])
    with_ct = cfg([CT, rule("deny-all", "deny")])
    assert diff(plain, with_ct) == ([], None)  # no DNAT rule: the ct rule never matches
    groups, err = diff(with_ct, cfg([CT, rule("deny-all", "deny")], dnat=[VIP]))
    assert err is None and [(g.kind, g.proposed) for g in groups] == [("NOW ALLOWED", "dnat-ok (after DNAT web-vip)")]


def test_ct_status_validation_and_lint():
    from rulecheck.analyze import lint
    bad = cfg([{**CT, "ct_status": "snat"}])
    assert "only \"dnat\"" in bad.rules[0].unsupported
    part, findings = lint(cfg([CT, rule("deny-all", "deny")], dnat=[VIP]))
    st = {f.rule.id: (f.status, f.detail) for f in findings}
    assert st["dnat-ok"][0] == "ok" and "DNAT" in st["dnat-ok"][1]
    assert st["deny-all"][0] == "ok"  # not shadowed by the ct rule, which takes only DNATed traffic


def test_ct_status_compiles_and_round_trips():
    c = cfg([CT, rule("deny-all", "deny")], dnat=[VIP])
    nft = export(c, "nft")
    assert 'ct status dnat counter accept comment "dnat-ok"' in nft
    assert "--ctstate DNAT" in export(c, "iptables")
    back = import_nft(nft)
    assert back.rules[0].dnat_only and diff(c, back) == ([], None)
    back = import_iptables(export(c, "iptables"))  # IPv4 part only
    req = flow_requirement("v", "198.51.100.7", "203.0.113.10", "tcp", 443)
    assert back.rules[0].dnat_only and evaluate(back, req).rule.id == "dnat-ok"
    fwd = import_iptables("*filter\n:FORWARD DROP [0:0]\n-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED,DNAT -j ACCEPT\nCOMMIT\n")
    assert fwd.rules[0].dnat_only and fwd.rules[0].id == "FORWARD: ctstate DNAT ACCEPT"
    with pytest.raises(ExportError):
        export(c, "cisco-ios")
