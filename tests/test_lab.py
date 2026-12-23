"""Reference-lab tests: real packets through netfilter in isolated network namespaces.

Skipped automatically when the host cannot create namespaces (not root, or
missing ip/nft/iptables). Nothing touches the host namespace.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from rulecheck.config import config_from_data, load_config, load_requirements, parse_requirement
from rulecheck.engine import compare, evaluate, lab_verdict, verify
from rulecheck.lab import DEFAULT_RULE, TRUNCATED, compile_iptables, compile_nft, run_lab

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "office"


def _lab_ok() -> bool:
    if getattr(os, "geteuid", lambda: 1)() != 0 or not all(shutil.which(t) for t in ("ip", "nft", "iptables")):
        return False
    p = subprocess.run(["ip", "netns", "add", "rulecheck-probe-x"], capture_output=True)
    subprocess.run(["ip", "netns", "del", "rulecheck-probe-x"], capture_output=True)
    return p.returncode == 0


needs_lab = pytest.mark.skipif(not _lab_ok(), reason="network namespaces unavailable")
ENGINES = ["nft", "iptables"]


def cfg(rules, zones=None):
    return config_from_data({"format": "rulecheck-v1", "zones": zones or {}, "rules": rules})


def rule(rid, action, src="any", dst="any", ports="any", **extra):
    return {"id": rid, "action": action, "src": src, "dst": dst, "protocol": "tcp", "ports": ports, **extra}


def req(i, src, dst, port, **extra):
    return parse_requirement({"id": f"r{i}", "src": src, "dst": dst, "protocol": "tcp", "port": port, **extra}, i)


def _agree(config, reqs, engine):
    _, res = run_lab(config, reqs, engine, connect_timeout=0.7)
    out = []
    for r, lr in zip(reqs, res):
        verdict, detail = lab_verdict(evaluate(config, r), lr.outcome, lr.matched_rule, lr.detail)
        out.append((r.id, lr.outcome, lr.matched_rule, verdict))
    return out


# --------------------------------------------------------------- compiler (no root needed)


def test_compile_nft_preserves_order_and_default():
    text = compile_nft(load_config(FIX / "proposed.json"))
    body = [l.strip() for l in text.splitlines() if "comment" in l]
    ids = [l.rsplit('comment "', 1)[1].rstrip('"') for l in body]
    assert ids == ["rulecheck-return-traffic", "deny-any-accounting", "allow-staff-accounting-https",
                   "deny-guests-internal", "allow-guests-web", "allow-staff-web", "allow-staff-dns", "allow-staff-ping", DEFAULT_RULE]
    assert 'udp dport { 53 } counter accept comment "allow-staff-dns"' in text
    assert "policy drop" in text


def test_compile_truncates_at_unsupported_rule():
    c = cfg([rule("a", "allow", ports=[80]), rule("x", "allow", protocol="gre"), rule("b", "allow")])
    assert TRUNCATED in compile_nft(c) and '"b"' not in compile_nft(c)
    flat = [" ".join(x) for x in compile_iptables(c)]
    assert any(TRUNCATED in f for f in flat) and not any("--comment b " in f for f in flat)


def test_lab_verdict_flags_disagreement():
    c = cfg([rule("a", "allow")])
    d = evaluate(c, req(1, "10.0.0.1", "10.0.0.2", 80))
    assert lab_verdict(d, "deny", DEFAULT_RULE, "x")[0] == "DISAGREES"
    assert lab_verdict(d, "allow", "other", "x")[0] == "DISAGREES"
    assert lab_verdict(d, "allow", "a", "x")[0] == "agrees"


# --------------------------------------------------------------- live lab


@needs_lab
@pytest.mark.parametrize("engine", ENGINES)
def test_lab_rule_order(engine):
    c = cfg([rule("deny-443", "deny", ports=[443]), rule("allow-all", "allow")])
    out = _agree(c, [req(1, "10.1.0.1", "10.2.0.1", 443), req(2, "10.1.0.1", "10.2.0.1", 8443)], engine)
    assert out == [("r1", "deny", "deny-443", "agrees"), ("r2", "allow", "allow-all", "agrees")]


@needs_lab
@pytest.mark.parametrize("engine", ENGINES)
def test_lab_cidr_boundaries_and_default(engine):
    c = cfg([rule("allow-net", "allow", src="net", ports=[443])], zones={"net": ["10.10.0.0/24"]})
    reqs = [req(1, "10.10.0.255", "10.30.0.10", 443),  # last address in /24
            req(2, "10.10.1.0", "10.30.0.10", 443),    # first address after
            req(3, "10.10.0.1", "10.30.0.10", 444)]    # port miss -> default deny
    out = _agree(c, reqs, engine)
    assert out == [("r1", "allow", "allow-net", "agrees"),
                   ("r2", "deny", DEFAULT_RULE, "agrees"),
                   ("r3", "deny", DEFAULT_RULE, "agrees")]


@needs_lab
def test_lab_unsupported_rule_is_not_tested():
    c = cfg([rule("a", "allow", ports=[80]), rule("x", "allow", protocol="gre")])
    _, res = run_lab(c, [req(1, "10.1.0.1", "10.2.0.1", 80), req(2, "10.1.0.1", "10.2.0.1", 81)], "nft", 0.7)
    assert (res[0].outcome, res[0].matched_rule) == ("allow", "a")
    assert res[1].outcome == "not-tested" and "cannot be compiled" in res[1].detail


@needs_lab
def test_office_fixture_lab_agrees_with_model_both_engines():
    cur, new = load_config(FIX / "current.json"), load_config(FIX / "proposed.json")
    results = compare(cur, new, load_requirements(FIX / "requirements.json"))
    verify(cur, new, results, engines=("nft", "iptables"), connect_timeout=0.7)
    staff = next(r for r in results if r.req.id == "staff-https-accounting")
    obs = {(k.side, k.engine): (k.observed, k.observed_rule, k.verdict) for k in staff.lab}
    assert obs[("current", "nft")] == ("allow", "allow-staff-accounting-https", "agrees")
    assert obs[("proposed", "nft")] == ("deny", "deny-any-accounting", "agrees")
    assert obs[("proposed", "iptables")] == ("deny", "deny-any-accounting", "agrees")
    dns = next(r for r in results if r.req.id == "staff-dns")
    assert {(k.observed, k.observed_rule, k.verdict) for k in dns.lab} == {("allow", "allow-staff-dns", "agrees")}
    verdicts = [k.verdict for r in results for k in r.lab]
    ping = next(r for r in results if r.req.id == "staff-ping-accounting")
    assert {(k.observed, k.observed_rule, k.verdict) for k in ping.lab} == {("allow", "allow-staff-ping", "agrees")}
    assert "DISAGREES" not in verdicts and verdicts.count("agrees") == 24  # 6 requirements x 2 configs x 2 engines


@needs_lab
def test_lab_leaves_no_namespaces_behind():
    run_lab(cfg([]), [req(1, "10.1.0.1", "10.2.0.1", 80)], "nft", 0.5)
    left = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout
    assert "rulecheck-" not in left


@needs_lab
@pytest.mark.parametrize("engine", ENGINES)
def test_lab_exclusions_compiled_exactly(engine):
    c = config_from_data({"format": "rulecheck-v1", "rules": [
        {"id": "a", "action": "allow", "src": "10.0.0.0/16", "src_except": ["10.0.5.0/24"], "dst": "any",
         "protocol": "tcp", "ports": [22]}]})
    out = _agree(c, [req(1, "10.0.5.9", "10.9.0.1", 22), req(2, "10.0.6.9", "10.9.0.1", 22)], engine)
    assert out == [("r1", "deny", DEFAULT_RULE, "agrees"), ("r2", "allow", "a", "agrees")]


@needs_lab
@pytest.mark.parametrize("engine", ENGINES)
def test_lab_udp_rules_match_only_udp(engine):
    from rulecheck.config import parse_requirement
    c = config_from_data({"format": "rulecheck-v1", "rules": [
        {"id": "deny-tcp", "action": "deny", "src": "any", "dst": "10.0.0.2/32", "protocol": "tcp", "ports": "any"},
        {"id": "dns", "action": "allow", "src": "10.1.0.0/24", "dst": "10.0.0.2/32", "protocol": "udp", "ports": [53]},
        {"id": "trusted", "action": "allow", "src": "10.9.0.0/16", "dst": "any", "protocol": "any", "ports": "any"}]})
    reqs = [parse_requirement({"id": i, "src": s, "dst": "10.0.0.2", "protocol": p, "port": port}, n)
            for n, (i, s, p, port) in enumerate([("udp53", "10.1.0.5", "udp", 53), ("udp54", "10.1.0.5", "udp", 54),
                                                 ("tcp53", "10.1.0.5", "tcp", 53), ("trusted-udp", "10.9.3.3", "udp", 5000)], 1)]
    _, res = run_lab(c, reqs, engine, 0.6)
    got = {r.req_id: (r.outcome, r.matched_rule) for r in res}
    assert got == {"udp53": ("allow", "dns"), "udp54": ("deny", DEFAULT_RULE),
                   "tcp53": ("deny", "deny-tcp"), "trusted-udp": ("allow", "trusted")}
    for r in reqs:
        d = evaluate(c, r)
        assert got[r.id][0] == d.outcome


@needs_lab
def test_datacenter_with_interfaces_map_all_agree_in_lab():
    from rulecheck.importers import load_any, load_interfaces
    dc = FIX.parent / "datacenter"
    ifaces = load_interfaces(str(dc / "interfaces.json"))
    cur, new = (load_any(str(dc / f"{s}.rules"), interfaces=ifaces) for s in ("current", "proposed"))
    results = compare(cur, new, load_requirements(dc / "requirements.json"))
    verify(cur, new, results, engines=("nft",), connect_timeout=0.6)
    verdicts = [k.verdict for r in results for k in r.lab]
    assert verdicts.count("agrees") == 14 and "DISAGREES" not in verdicts
    jump = next(r for r in results if r.req.id == "jump-ssh")
    assert {(k.observed, k.observed_rule) for k in jump.lab} == {("allow", "oob-ssh")}
