from pathlib import Path

import pytest

from rulecheck.config import config_from_data, parse_requirement, load_config, load_requirements
from rulecheck.engine import compare, evaluate

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "office"


def cfg(rules, zones=None, **extra):
    data = {"format": "rulecheck-v1", "zones": zones or {}, "rules": rules, **extra}
    return config_from_data(data)


def rule(rid, action, src="any", dst="any", ports="any", **extra):
    return {"id": rid, "action": action, "src": src, "dst": dst, "protocol": "tcp", "ports": ports, **extra}


def req(src="10.0.0.1", dst="10.0.0.2", port=443, **extra):
    return parse_requirement({"id": "r", "src": src, "dst": dst, "protocol": "tcp", "port": port, **extra}, 1)


# ---------------------------------------------------------------- rule order


def test_first_match_wins_deny_before_allow():
    c = cfg([rule("d", "deny"), rule("a", "allow")])
    d = evaluate(c, req())
    assert (d.outcome, d.rule.id, d.rule.position) == ("deny", "d", 1)


def test_first_match_wins_allow_before_deny():
    c = cfg([rule("a", "allow"), rule("d", "deny")])
    d = evaluate(c, req())
    assert (d.outcome, d.rule.id) == ("allow", "a")


def test_non_matching_earlier_rule_is_skipped():
    c = cfg([rule("d", "deny", ports=[22]), rule("a", "allow", ports=[443])])
    d = evaluate(c, req(port=443))
    assert (d.outcome, d.rule.id) == ("allow", "a")
    assert d.skipped and "port 443 not in 22" in d.skipped[0]


def test_reordering_is_reported_as_shadowing():
    zones = {"staff": ["10.10.0.0/24"], "srv": ["10.30.0.0/28"]}
    allow = rule("allow-staff", "allow", "staff", "srv", [443])
    deny = rule("deny-srv", "deny", "any", "srv")
    cur, new = cfg([allow, deny], zones), cfg([deny, allow], zones)
    [res] = compare(cur, new, [req("10.10.0.25", "10.30.0.10", 443, expect="allow")])
    assert res.change == "NOW DENIED"
    assert res.expectation == "VIOLATED"
    assert "allow-staff is unchanged but now sits at #2" in res.explanation


# ---------------------------------------------------------------- CIDR boundaries


@pytest.mark.parametrize("ip,inside", [
    ("10.10.0.0", True),     # network address
    ("10.10.0.1", True),
    ("10.10.0.255", True),   # last address of /24
    ("10.10.1.0", False),    # first address after
    ("10.9.255.255", False),  # last address before
])
def test_cidr_24_boundaries(ip, inside):
    c = cfg([rule("a", "allow", src="net")], zones={"net": ["10.10.0.0/24"]})
    assert evaluate(c, req(src=ip)).outcome == ("allow" if inside else "deny")


@pytest.mark.parametrize("ip,inside", [("10.30.0.10", True), ("10.30.0.11", False), ("10.30.0.9", False)])
def test_cidr_32_is_single_host(ip, inside):
    c = cfg([rule("a", "allow", dst="10.30.0.10/32")])
    assert evaluate(c, req(dst=ip)).outcome == ("allow" if inside else "deny")


@pytest.mark.parametrize("ip,inside", [("10.30.0.15", True), ("10.30.0.16", False)])
def test_cidr_28_upper_edge(ip, inside):
    c = cfg([rule("a", "allow", dst="10.30.0.0/28")])
    assert evaluate(c, req(dst=ip)).outcome == ("allow" if inside else "deny")


def test_cidr_0_matches_everything():
    c = cfg([rule("a", "allow", src="0.0.0.0/0")])
    assert evaluate(c, req(src="255.255.255.255")).outcome == "allow"


@pytest.mark.parametrize("port,inside", [(1023, False), (1024, True), (2048, True), (2049, False)])
def test_port_range_boundaries(port, inside):
    c = cfg([rule("a", "allow", ports=["1024-2048"])])
    assert evaluate(c, req(port=port)).outcome == ("allow" if inside else "deny")


# ---------------------------------------------------------------- default deny


def test_default_deny_when_no_rule_matches():
    c = cfg([rule("a", "allow", ports=[80])])
    d = evaluate(c, req(port=443))
    assert d.outcome == "deny" and d.via_default and d.rule is None
    assert d.rule_label == "default deny (no rule matched)"


def test_default_deny_with_empty_rule_list():
    d = evaluate(cfg([]), req())
    assert d.outcome == "deny" and d.via_default


def test_default_allow_is_rejected_as_unknown():
    c = cfg([], default_action="allow")
    d = evaluate(c, req())
    assert d.outcome == "unknown" and "default_action" in d.reason


def test_removing_allow_falls_to_default():
    cur = cfg([rule("a", "allow")])
    new = cfg([])
    [res] = compare(cur, new, [req()])
    assert res.change == "NOW DENIED"
    assert "a was removed" in res.explanation and "default deny" in res.explanation


# ---------------------------------------------------------------- unsupported input -> unknown


@pytest.mark.parametrize("override,fragment", [
    ({"protocol": "gre"}, "protocol 'gre'"),
    ({"src": "2001:db8::1"}, "different IP versions"),
    ({"src": "10.10.0.0/24"}, "one specific IP"),
    ({"dst": "accounting.example.com"}, "not an IP address"),
    ({"port": 70000}, "between 1 and 65535"),
    ({"port": "443"}, "between 1 and 65535"),
    ({"src_port": 1234}, "unsupported keys src_port"),
])
def test_unsupported_requirement_is_unknown(override, fragment):
    r = parse_requirement({"id": "r", "src": "10.0.0.1", "dst": "10.0.0.2", "protocol": "tcp",
                           "port": 443, **override}, 1)
    d = evaluate(cfg([rule("a", "allow")]), r)
    assert d.outcome == "unknown" and fragment in d.reason


@pytest.mark.parametrize("bad_rule,fragment", [
    (rule("x", "allow", protocol="gre"), "protocol 'gre'"),
    (rule("x", "reject"), "action 'reject'"),
    (rule("x", "allow", src="10.10.0.5/24"), "host bits set"),
    (rule("x", "allow", family="ipx"), "family must be"),
    (rule("x", "allow", src="nozone"), "not defined"),
    (rule("x", "allow", state="established"), "unsupported keys state"),
    (rule("x", "allow", ports=[0]), "between 1 and 65535"),
])
def test_unsupported_rule_reached_is_unknown(bad_rule, fragment):
    d = evaluate(cfg([bad_rule, rule("a", "allow")]), req())
    assert d.outcome == "unknown" and fragment in d.reason and d.rule.id == "x"


def test_unsupported_rule_after_decisive_match_does_not_matter():
    c = cfg([rule("a", "allow"), rule("x", "allow", protocol="gre")])
    assert evaluate(c, req()).outcome == "allow"


def test_unsupported_zone_poisons_only_rules_using_it():
    zones = {"good": ["10.0.0.0/24"], "bad": ["10.1.0.0/16", "fe80::1/10"]}
    c = cfg([rule("g", "deny", src="good"), rule("b", "allow", src="bad")], zones)
    assert evaluate(c, req(src="10.0.0.1")).outcome == "deny"
    d = evaluate(c, req(src="10.1.0.1"))
    assert d.outcome == "unknown" and "zone 'bad' is unsupported" in d.reason


# ---------------------------------------------------------------- IPv6 (dual stack)


def test_ipv6_rule_matches_ipv6_requirement_only():
    c = cfg([rule("v6", "allow", src="2001:db8:1::/48", dst="2001:db8:2::/48")])
    assert evaluate(c, req(src="2001:db8:1::5", dst="2001:db8:2::7")).outcome == "allow"
    assert evaluate(c, req(src="2001:db8:9::5", dst="2001:db8:2::7")).outcome == "deny"
    assert evaluate(c, req()).outcome == "deny"


def test_any_covers_both_families_and_family_key_limits_it():
    c = cfg([rule("v4only", "allow", family="ipv4"), rule("all", "deny")])
    assert evaluate(c, req()).outcome == "allow"
    d = evaluate(c, req(src="2001:db8::1", dst="2001:db8::2"))
    assert (d.outcome, d.rule.id) == ("deny", "all")


def test_ipv4_only_ruleset_says_unknown_for_ipv6():
    c = cfg([rule("a", "allow")], families=["ipv4"])
    d = evaluate(c, req(src="2001:db8::1", dst="2001:db8::2"))
    assert d.outcome == "unknown" and "ip6tables" in d.reason
    assert evaluate(c, req()).outcome == "allow"


def test_icmp_on_ipv6_requirement_is_unsupported_with_hint():
    r = parse_requirement({"id": "r", "src": "2001:db8::1", "dst": "2001:db8::2", "protocol": "icmp",
                           "icmp_type": 8}, 1)
    assert evaluate(cfg([rule("a", "allow")]), r).outcome == "unknown"


@pytest.mark.parametrize("data,fragment", [
    ({"format": "iptables", "rules": []}, '"format"'),
    ({"format": "rulecheck-v1"}, '"rules" must be a list'),
    ({"format": "rulecheck-v1", "rules": [rule("a", "allow"), rule("a", "deny")]}, "duplicate rule id"),
    ({"format": "rulecheck-v1", "rules": [], "schedules": []}, "unsupported top-level keys"),
    ({"format": "rulecheck-v1", "rules": [], "nat": []}, "\"nat\" must be an object"),
])
def test_unusable_config_makes_everything_unknown(data, fragment, tmp_path):
    import json
    p = tmp_path / "c.json"
    p.write_text(json.dumps(data))
    c = load_config(p)
    d = evaluate(c, req())
    assert d.outcome == "unknown" and fragment in d.reason


def test_unknown_in_one_config_marks_change_unknown():
    [res] = compare(cfg([rule("a", "allow")]), cfg([rule("x", "allow", protocol="gre")]), [req(expect="allow")])
    assert res.change == "UNKNOWN" and res.expectation == "unknown"
    assert res.current.outcome == "allow"


# ---------------------------------------------------------------- fixture scenario


def test_office_fixture_scenario():
    cur, new = load_config(FIX / "current.json"), load_config(FIX / "proposed.json")
    assert cur.error is None and new.error is None
    res = {r.req.id: r for r in compare(cur, new, load_requirements(FIX / "requirements.json"))}

    staff = res["staff-https-accounting"]
    assert (staff.current.outcome, staff.current.rule.id) == ("allow", "allow-staff-accounting-https")
    assert (staff.proposed.outcome, staff.proposed.rule.id) == ("deny", "deny-any-accounting")
    assert staff.change == "NOW DENIED" and staff.expectation == "VIOLATED"

    guest = res["guest-https-accounting"]
    assert guest.current.outcome == guest.proposed.outcome == "deny"
    assert guest.current.rule.id == "deny-guests-internal"
    assert guest.proposed.rule.id == "deny-any-accounting"
    assert guest.change == "unchanged (different rule)" and guest.expectation == "met"

    ssh = res["staff-ssh-accounting"]
    assert ssh.current.via_default and ssh.proposed.rule.id == "deny-any-accounting"

    assert res["guest-web-internet"].change == "unchanged"
    dns = res["staff-dns"]
    assert dns.change == "unchanged" and dns.proposed.rule.id == "allow-staff-dns"
    assert "udp/53 in 53" in dns.proposed.reason  # the tcp-only deny above it does not match UDP
    ping = res["staff-ping-accounting"]
    assert ping.change == "unchanged" and ping.proposed.rule.id == "allow-staff-ping"  # tcp deny does not match icmp
    assert res["staff-ipsec-vpn"].change == "UNKNOWN"
