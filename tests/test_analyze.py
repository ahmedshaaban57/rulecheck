from pathlib import Path

import pytest

from rulecheck.analyze import diff, lint, partition
from rulecheck.config import config_from_data, load_config
from rulecheck.engine import evaluate
from rulecheck.config import parse_requirement
from rulecheck.space import UNIVERSE, family_boxes, intersect, size, subtract
from rulecheck.cli import main

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "office"


def cfg(rules, zones=None, **extra):
    return config_from_data({"format": "rulecheck-v1", "zones": zones or {}, "rules": rules, **extra})


def rule(rid, action, src="any", dst="any", ports="any", **extra):
    return {"id": rid, "action": action, "src": src, "dst": dst, "protocol": "tcp", "ports": ports, **extra}


# ----------------------------------------------------------------- box arithmetic


def test_subtract_is_exact_and_disjoint():
    a = ((0, 9), (0, 9), (1, 10))
    cut = ((3, 5), (2, 4), (4, 4))
    pieces = subtract(a, cut)
    assert sum(size(p) for p in pieces) == size(a) - size(cut)
    for i, p in enumerate(pieces):
        assert intersect(p, cut) is None
        for q in pieces[i + 1:]:
            assert intersect(p, q) is None


def test_partition_covers_universe_exactly_once():
    c = load_config(FIX / "proposed.json")
    total = sum(size(b) for reg in partition(c).regions for b in reg.boxes)
    # every real flow (same family both ends, protocol valid for it) exactly once
    assert total == sum(size(b) for b in family_boxes(UNIVERSE))


def test_partition_agrees_with_first_match_evaluator_on_samples():
    c = load_config(FIX / "proposed.json")
    for reg in partition(c).regions:
        for (s, d, p) in [(b[0][0], b[1][1], b[2][0]) for b in reg.boxes[:20]]:
            import ipaddress
            from rulecheck.space import decode_port
            proto, port = decode_port(p)
            from rulecheck.config import flow_requirement
            r = flow_requirement("x", str(ipaddress.IPv4Address(s)), str(ipaddress.IPv4Address(d)), proto, port)
            dec = evaluate(c, r)
            label = "default deny" if dec.via_default else dec.rule.id
            assert label == reg.label


# ----------------------------------------------------------------- lint


def test_lint_flags_single_rule_shadow():
    _, f = lint(load_config(FIX / "proposed.json"))
    st = {x.rule.id: (x.status, x.taken_by) for x in f}
    assert st["allow-staff-accounting-https"] == ("SHADOWED", ["deny-any-accounting"])
    assert st["deny-any-accounting"][0] == "ok"


def test_lint_flags_shadow_by_union_of_rules():
    """Aerleon 1.18.0 misses this case (docs/evidence/FINDINGS.md F5); RuleCheck must catch it."""
    c = cfg([rule("lo", "deny", "10.10.0.0/25", "10.30.0.0/28"),
             rule("hi", "deny", "10.10.0.128/25", "10.30.0.0/28"),
             rule("allow", "allow", "10.10.0.0/24", "10.30.0.0/28", [443])])
    f = {x.rule.id: x for x in lint(c)[1]}
    assert f["allow"].status == "SHADOWED" and f["allow"].taken_by == ["lo", "hi"]


def test_lint_redundant_when_same_action():
    c = cfg([rule("wide", "allow", "10.0.0.0/8"), rule("narrow", "allow", "10.1.0.0/16", ports=[22])])
    assert {x.rule.id: x.status for x in lint(c)[1]}["narrow"] == "redundant"


def test_lint_partial_overlap_is_not_shadow():
    c = cfg([rule("d", "deny", "10.0.0.0/25"), rule("a", "allow", "10.0.0.0/24")])
    f = {x.rule.id: x for x in lint(c)[1]}
    assert f["a"].status == "partially overridden" and f["a"].taken_by == ["d"]


def test_lint_unsupported_rule_stops_analysis():
    c = cfg([rule("a", "allow", ports=[80]), rule("x", "allow", protocol="gre"), rule("b", "deny")])
    f = {x.rule.id: x.status for x in lint(c)[1]}
    assert f == {"a": "ok", "x": "not analysed", "b": "not analysed"}


# ----------------------------------------------------------------- diff


def test_diff_finds_change_outside_requirements():
    groups, err = diff(load_config(FIX / "current.json"), load_config(FIX / "proposed.json"))
    assert err is None
    summary = [(g.kind, g.current, g.proposed, g.describe()) for g in groups]
    assert summary == [
        ("NOW DENIED", "allow-staff-accounting-https", "deny-any-accounting",
         ["10.10.0.0/24 -> 10.30.0.0/28 tcp/443"]),
        ("NOW DENIED", "allow-staff-web", "deny-any-accounting",
         ["10.10.0.0/24 -> 10.30.0.0/28 tcp/80"]),
    ]


def test_diff_identical_configs_is_empty():
    c = load_config(FIX / "current.json")
    assert diff(c, c) == ([], None)


def test_diff_now_allowed_and_cidr_edge():
    cur = cfg([rule("a", "allow", "10.0.0.0/25", ports=[22])])
    new = cfg([rule("a", "allow", "10.0.0.0/24", ports=[22])])
    [g] = diff(cur, new)[0]
    assert g.kind == "NOW ALLOWED" and g.current == "default deny" and g.describe() == ["10.0.0.128/25 -> any4 tcp/22"]


def test_diff_unknown_region():
    cur = cfg([rule("a", "allow", ports=[80])])
    new = cfg([rule("x", "allow", protocol="gre")])
    kinds = {g.kind for g in diff(cur, new)[0]}
    assert kinds == {"UNKNOWN"}


# ----------------------------------------------------------------- CLI


def test_cli_analyze_fail_on_shadow(capsys):
    assert main(["analyze", "--config", str(FIX / "proposed.json"), "--fail-on-shadow"]) == 1
    assert "SHADOWED" in capsys.readouterr().out
    assert main(["analyze", "--config", str(FIX / "current.json"), "--fail-on-shadow"]) == 0


def test_cli_diff_marks_uncovered(capsys):
    main(["diff", "--current", str(FIX / "current.json"), "--proposed", str(FIX / "proposed.json"),
          "--requirements", str(FIX / "requirements.json")])
    out = capsys.readouterr().out
    assert "[covered by requirement: staff-https-accounting]" in out
    assert "[NOT covered by any requirement]" in out and "tcp/80" in out


def test_cli_export_formats(capsys, tmp_path):
    assert main(["export", "--config", str(FIX / "proposed.json"), "--format", "cisco-ios"]) == 0
    out = capsys.readouterr().out
    assert " remark deny-any-accounting\n deny tcp any 10.30.0.0 0.0.0.15\n" in out
    assert out.index("deny-any-accounting") < out.index("allow-staff-accounting-https")
    assert main(["export", "--config", str(FIX / "proposed.json"), "--format", "nft"]) == 0
    assert "policy drop" in capsys.readouterr().out
    bad = tmp_path / "bad.json"
    bad.write_text('{"format":"rulecheck-v1","rules":[{"id":"x","action":"allow","src":"any","dst":"any",'
                   '"protocol":"gre","ports":"any"}]}')
    assert main(["export", "--config", str(bad), "--format", "cisco-ios"]) == 2
    assert "refusing a partial export" in capsys.readouterr().err


def test_export_ios_host_and_range():
    from rulecheck.export import to_cisco_ios
    c = cfg([rule("r", "allow", "10.0.0.5/32", "any", ["1000-2000", 22])])
    text = to_cisco_ios(c)
    assert " permit tcp host 10.0.0.5 any range 1000 2000" in text and " permit tcp host 10.0.0.5 any eq 22" in text


def _random_cfg(rnd, n, v6=True):
    """Random dual-stack rule list. With v6, about a third of the addresses are IPv6
    (2001:db8:<0-3>:<0-3>::/..), some rules carry "family" and some configs filter IPv4 only."""
    import ipaddress
    rules = []
    for i in range(n):
        fam6 = v6 and rnd.random() < 0.35

        def net():
            if rnd.random() < 0.2:
                return "any"
            if fam6:
                plen = rnd.choice([16, 32, 48, 64, 120, 128])
                base = ipaddress.ip_network(f"2001:db8:{rnd.randrange(4)}:{rnd.randrange(4)}::{rnd.randrange(256):x}/{plen}",
                                            strict=False)
                return str(base)
            plen = rnd.choice([8, 16, 24, 25, 28, 32])
            base = ipaddress.ip_network(f"10.{rnd.randrange(4)}.{rnd.randrange(4)}.{rnd.randrange(256)}/{plen}", strict=False)
            return str(base)
        ports = "any" if rnd.random() < 0.3 else [rnd.choice([22, 80, 443, "1000-2000", "440-450"])]
        protos = ["tcp", "tcp", "udp", "any", "icmp"] + (["icmpv6"] if v6 else [])
        proto = rnd.choice(protos)
        src, dst = net(), net()
        if fam6 and proto == "icmp":
            proto = "icmpv6"
        if proto == "icmpv6" and not fam6 and (src != "any" or dst != "any"):
            proto = "tcp"
        r = {"id": f"r{i}", "action": rnd.choice(["allow", "deny"]), "src": src, "dst": dst,
             "protocol": proto, "ports": "any" if proto == "any" else ports}
        if proto in ("icmp", "icmpv6"):
            del r["ports"]
            r["icmp_types"] = rnd.choice(["any", [8], ["0-10"], [3, 11], [128]])
        if rnd.random() < 0.15:
            r["src_except"] = net()
        if v6 and src == dst == "any" and rnd.random() < 0.3 and proto not in ("icmp", "icmpv6"):
            r["family"] = rnd.choice(["ipv4", "ipv6"])
        rules.append(r)
    extra = {"families": ["ipv4"]} if v6 and rnd.random() < 0.15 else {}
    return cfg(rules, **extra)


def _random_addr(rnd, fam6):
    if fam6:
        return f"2001:db8:{rnd.randrange(4)}:{rnd.randrange(4)}::{rnd.randrange(256):x}"
    return f"10.{rnd.randrange(4)}.{rnd.randrange(4)}.{rnd.randrange(256)}"


def test_diff_and_partition_agree_with_evaluator_on_random_flows():
    """Differential check of the box engine against the plain first-match evaluator."""
    import ipaddress
    import random
    rnd = random.Random(1234)
    for _ in range(25):
        a, b = _random_cfg(rnd, rnd.randrange(1, 9)), _random_cfg(rnd, rnd.randrange(1, 9))
        groups, err = diff(a, b)
        assert err is None
        for _ in range(60):
            fam6 = rnd.random() < 0.4
            s, d = _random_addr(rnd, fam6), _random_addr(rnd, fam6)
            p = rnd.choice([22, 80, 443, 1500, 445, 9999])
            proto = rnd.choice(["tcp", "udp"])
            r = parse_requirement({"id": "x", "src": s, "dst": d, "protocol": proto, "port": p}, 1)
            da, db = evaluate(a, r), evaluate(b, r)
            from rulecheck.space import addr_int
            si, di = addr_int(ipaddress.ip_address(s)), addr_int(ipaddress.ip_address(d))
            pv = p + (65535 if proto == "udp" else 0)
            hit = [g for g in groups if any(bx[0][0] <= si <= bx[0][1] and bx[1][0] <= di <= bx[1][1]
                                            and bx[2][0] <= pv <= bx[2][1] for bx in g.boxes)]
            if da.outcome == db.outcome:
                assert hit == []
            else:
                assert len(hit) == 1
                if "unknown" in (da.outcome, db.outcome):
                    assert hit[0].kind == "UNKNOWN"
                    continue
                la = "default deny" if da.via_default else da.rule.id
                lb = "default deny" if db.via_default else db.rule.id
                assert (hit[0].current, hit[0].proposed) == (la, lb)


def _volumes(groups):
    return {(g.kind, g.current, g.proposed): sum(size(b) for b in g.boxes) for g in groups}


def test_sweep_engine_matches_reference_engine_exactly():
    """The fast sweep engine must give the same answers as the original box-subtraction engine:
    same diff groups with identical volume, same partition volume per rule, same lint statuses
    and takers. Half the pairs are realistic edits of one list (move, drop, add a rule), which
    exercises the diff shortcut for unchanged rules; some contain an unsupported rule."""
    import dataclasses
    import random
    from rulecheck.analyze import diff_reference, lint_reference, partition_reference
    rnd = random.Random(99)
    odd = cfg([rule("odd", "allow", "any", "10.0.0.0/8", "any") | {"protocol": "gre"}]).rules[0]
    for _ in range(60):
        a = _random_cfg(rnd, rnd.randrange(1, 14))
        if rnd.random() < 0.2:
            a.rules.insert(rnd.randrange(len(a.rules) + 1), odd)
        if rnd.random() < 0.5:
            rules = list(a.rules)
            moved = rules.pop(rnd.randrange(len(rules)))
            if rnd.random() < 0.7:
                rules.insert(rnd.randrange(len(rules) + 1), moved)
            if rnd.random() < 0.5:
                extra = _random_cfg(rnd, 1).rules[0]
                rules.insert(rnd.randrange(len(rules) + 1), dataclasses.replace(extra, id="added"))
            b = dataclasses.replace(a, rules=[dataclasses.replace(r, position=i) for i, r in enumerate(rules, 1)])
        else:
            b = _random_cfg(rnd, rnd.randrange(1, 14))
        g1, e1 = diff(a, b)
        g2, e2 = diff_reference(a, b)
        assert e1 == e2 and _volumes(g1) == _volumes(g2)
        for c in (a, b):
            p1, p2 = partition(c), partition_reference(c)
            assert {r.label: sum(map(size, r.boxes)) for r in p1.regions} == \
                   {r.label: sum(map(size, r.boxes)) for r in p2.regions}
            l1 = [(f.rule.id, f.status, f.taken_by) for f in lint(c)[1]]
            l2 = [(f.rule.id, f.status, f.taken_by) for f in lint_reference(c)[1]]
            assert l1 == l2


# ----------------------------------------------------------------- UDP


def test_udp_and_tcp_are_separate_and_any_covers_both():
    c = cfg([rule("deny-tcp", "deny", ports="any"), rule("dns", "allow", "any", "10.0.0.2/32", [53], protocol="udp"),
             rule("all", "allow", "10.9.0.0/16", "any", "any", protocol="any")])
    def dec(proto, port, src="10.1.0.1"):
        return evaluate(c, parse_requirement({"id": "x", "src": src, "dst": "10.0.0.2", "protocol": proto, "port": port}, 1))
    assert dec("udp", 53).rule.id == "dns"            # a tcp deny never matches udp
    assert dec("tcp", 53).rule.id == "deny-tcp"
    assert dec("udp", 54).via_default
    assert dec("udp", 9, "10.9.1.1").rule.id == "all"
    assert dec("tcp", 9, "10.9.1.1").rule.id == "deny-tcp"


def test_protocol_any_with_ports_is_unsupported():
    c = cfg([rule("x", "allow", ports=[53], protocol="any")])
    assert "protocol" in c.rules[0].unsupported


def test_diff_reports_udp_regions_and_examples():
    cur = cfg([rule("dns", "allow", "any", "10.0.0.2/32", [53], protocol="udp")])
    new = cfg([rule("dns", "allow", "any", "10.0.0.2/32", [53], protocol="tcp")])
    groups, _ = diff(cur, new)
    kinds = {(g.kind, g.describe()[0]) for g in groups}
    assert ("NOW DENIED", "any4 -> 10.0.0.2/32 udp/53") in kinds
    assert ("NOW ALLOWED", "any4 -> 10.0.0.2/32 tcp/53") in kinds
    denied = next(g for g in groups if g.kind == "NOW DENIED")
    assert denied.example()[2:] == ("udp", 53)


def test_lint_udp_rule_not_shadowed_by_tcp_deny():
    c = cfg([rule("deny-all-tcp", "deny"), rule("dns", "allow", protocol="udp", ports=[53])])
    assert {f.rule.id: f.status for f in lint(c)[1]}["dns"] == "ok"
    c = cfg([rule("deny-everything", "deny", protocol="any"), rule("dns", "allow", protocol="udp", ports=[53])])
    assert {f.rule.id: f.status for f in lint(c)[1]}["dns"] == "SHADOWED"


def test_export_udp_and_any():
    from rulecheck.export import to_cisco_ios
    from rulecheck.lab import compile_iptables, compile_nft
    c = cfg([rule("dns", "allow", "any", "10.0.0.2/32", [53], protocol="udp"), rule("all", "deny", protocol="any")])
    ios = to_cisco_ios(c)
    assert " permit udp any host 10.0.0.2 eq 53" in ios and " deny ip any any" in ios
    nft = compile_nft(c)
    assert "udp dport { 53 }" in nft and '\n    counter drop comment "all"' in nft
    ipt = [" ".join(x) for x in compile_iptables(c)]
    assert any("-p udp -d 10.0.0.2/32 -m multiport --dports 53" in x for x in ipt)
    assert any(x.startswith("-A FORWARD -m comment --comment all") for x in ipt)


# ----------------------------------------------------------------- ICMP


def test_icmp_types_rules_and_requirements():
    from rulecheck.config import flow_requirement
    c = cfg([{"id": "ping", "action": "allow", "src": "any", "dst": "10.0.0.0/8", "protocol": "icmp",
              "icmp_types": ["echo-request", "13-14"]},
             {"id": "no-icmp", "action": "deny", "src": "any", "dst": "any", "protocol": "icmp", "icmp_types": "any"},
             rule("all-tcp", "allow")])
    def d(t, proto="icmp"):
        return evaluate(c, flow_requirement("x", "192.0.2.1", "10.1.1.1", proto, t))
    assert d(8).rule.id == "ping" and d(13).rule.id == "ping" and d(14).rule.id == "ping"
    assert d(0).rule.id == "no-icmp" and d(3).rule.id == "no-icmp"
    assert d(8, "tcp").rule.id == "all-tcp"          # tcp port 8 is not icmp type 8
    assert "icmp type/code 3 not in 8,13-14" in d(3).skipped[0]
    bad = [parse_requirement({"id": "x", "src": "1.1.1.1", "dst": "2.2.2.2", "protocol": "icmp", "port": 8}, 1),
           parse_requirement({"id": "x", "src": "1.1.1.1", "dst": "2.2.2.2", "protocol": "icmp", "icmp_type": 300}, 1),
           parse_requirement({"id": "x", "src": "1.1.1.1", "dst": "2.2.2.2", "protocol": "esp", "port": 1}, 1)]
    assert all(r.unsupported for r in bad)
    assert evaluate(c, bad[0]).outcome == "unknown"
    wrong = cfg([{"id": "x", "action": "allow", "src": "any", "dst": "any", "protocol": "icmp", "ports": "any"}])
    assert "icmp_types" in wrong.rules[0].unsupported


def test_diff_and_lint_with_icmp():
    cur = cfg([{"id": "ping", "action": "allow", "src": "any", "dst": "10.0.0.5/32", "protocol": "icmp", "icmp_types": [8]}])
    new = cfg([{"id": "deny-all", "action": "deny", "src": "any", "dst": "any", "protocol": "any", "ports": "any"},
               {"id": "ping", "action": "allow", "src": "any", "dst": "10.0.0.5/32", "protocol": "icmp", "icmp_types": [8]}])
    [g] = diff(cur, new)[0]
    assert (g.kind, g.describe()[0], g.example()[2:]) == ("NOW DENIED", "any4 -> 10.0.0.5/32 icmp/8", ("icmp", 8))
    assert {f.rule.id: f.status for f in lint(new)[1]}["ping"] == "SHADOWED"


def test_export_icmp():
    from rulecheck.export import to_cisco_ios
    from rulecheck.lab import compile_iptables, compile_nft
    c = cfg([{"id": "ping", "action": "allow", "src": "any", "dst": "10.0.0.5/32", "protocol": "icmp",
              "icmp_types": [8, "13-14"]},
             {"id": "icmp", "action": "deny", "src": "any", "dst": "any", "protocol": "icmp", "icmp_types": "any"}])
    ios = to_cisco_ios(c)
    assert " permit icmp any host 10.0.0.5 8" in ios and " permit icmp any host 10.0.0.5 14" in ios
    assert " deny icmp any any" in ios
    assert "icmp type { 8, 13-14 }" in compile_nft(c) and "meta l4proto icmp" in compile_nft(c)
    ipt = [" ".join(x) for x in compile_iptables(c)]
    assert sum("--icmp-type" in x for x in ipt) == 3


# ----------------------------------------------------------------- IPv6


def test_ipv6_diff_names_ipv6_ranges_and_example():
    a = cfg([rule("web6", "allow", "any", "2001:db8:10::/64", [443])])
    b = cfg([rule("web6", "allow", "any", "2001:db8:10::/64", [443, 8443])])
    (g,), err = diff(a, b)
    assert err is None and g.kind == "NOW ALLOWED"
    assert g.describe() == ["any6 -> 2001:db8:10::/64 tcp/8443"]
    s, d, proto, port = g.example()
    assert ":" in s and d.startswith("2001:db8:10::") and (proto, port) == ("tcp", 8443)


def test_dual_stack_any_rule_is_one_line_and_never_mixes_families():
    a = cfg([])
    b = cfg([rule("web", "allow", "any", "any", [443])])
    (g,), _ = diff(a, b)
    assert g.describe() == ["any -> any tcp/443"]
    # IPv4 source to IPv6 destination is not a flow: no box mixes the families
    from rulecheck.space import V6_BASE
    assert all((bx[0][1] < V6_BASE) == (bx[1][1] < V6_BASE) for bx in g.boxes)


def test_ipv4_only_ruleset_vs_dual_stack_reports_ipv6_unknown():
    a = cfg([rule("web", "allow", "any", "any", [443])], families=["ipv4"])
    b = cfg([rule("web", "allow", "any", "any", [443])])
    groups, err = diff(a, b)
    assert err is None and {g.kind for g in groups} == {"UNKNOWN"}
    assert all(bx[0][0] >= 2 ** 32 for g in groups for bx in g.boxes)


def test_lint_ipv6_rule_in_ipv4_only_ruleset_is_empty():
    c = cfg([rule("v6", "allow", "2001:db8::/32", "any", [22])], families=["ipv4"])
    (f,) = lint(c)[1]
    assert f.status == "EMPTY" and "IP version" in f.detail


def test_icmpv6_rule_and_family_key():
    c = cfg([{"id": "nd", "action": "allow", "src": "any", "dst": "any", "protocol": "icmpv6",
              "icmp_types": [135, 136]},
             rule("v4ssh", "allow", "any", "any", [22], family="ipv4")])
    p = partition(c)
    nd = next(r for r in p.regions if r.label == "nd")
    assert all(bx[0][0] >= 2 ** 32 for bx in nd.boxes)
    from rulecheck.analyze import _ffilter
    ssh = next(r for r in p.regions if r.label == "v4ssh")
    assert ssh.boxes and all(bx[0][1] < 2 ** 32 for bx in ssh.boxes)
