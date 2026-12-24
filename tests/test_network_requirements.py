"""Requirements that name a whole network: the answer must be the one that asking about every address would give."""

import ipaddress
import json
import random
import re
import sys
from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.check import run_check
from rulecheck.config import config_from_data, parse_requirement
from rulecheck.engine import compare, evaluate
from rulecheck.importers import load_any
from rulecheck.region import examples
from rulecheck.verdict import verdict_for_compare

sys.path.insert(0, str(Path(__file__).parent / "hard"))
import gen_flow  # noqa: E402


def cfg(*rules):
    return config_from_data({"format": "rulecheck-v1", "rules": [
        {"id": f"r{i}", "action": a, "src": s, "dst": d, "protocol": "tcp", "ports": p}
        for i, (a, s, d, p) in enumerate(rules, 1)]})


def req(src="10.10.0.0/24", dst="10.30.0.10", expect="allow", port=443):
    return parse_requirement({"id": "q", "src": src, "dst": dst, "port": port, "expect": expect}, 1)


ALL = ("allow", "10.10.0.0/24", "10.30.0.10/32", [443])


def test_holds_only_when_every_address_does():
    ok = cfg(ALL)
    c = compare(ok, ok, [req()])[0]
    assert c.expectation == "met" and c.flow is not None
    one_out = cfg(("deny", "10.10.0.77/32", "any", "any"), ALL)
    c = compare(ok, one_out, [req()])[0]
    assert (c.expectation, c.change, str(c.flow.src)) == ("VIOLATED", "NOW DENIED", "10.10.0.77")
    assert compare(ok, ok, [req("10.10.0.0/23")])[0].expectation == "VIOLATED"   # the other half is not allowed


def test_deny_is_broken_by_a_single_open_address():
    shut, leak = cfg(), cfg(("allow", "10.10.0.77/32", "10.30.0.0/16", [443]))
    r = req(dst="10.30.0.0/16", expect="deny")
    assert compare(shut, shut, [r])[0].expectation == "met"
    c = compare(shut, leak, [r])[0]
    assert c.expectation == "VIOLATED" and str(c.flow.src) == "10.10.0.77"
    groups, err = diff(shut, leak)
    v = verdict_for_compare(shut, leak, [c], groups, err)
    text = v.explanations[0].text
    assert v.level == "unsafe" and "allows some of it, for example from 10.10.0.77 to" in text


def test_a_network_requirement_can_expect_a_whole_change():
    """With single addresses this change could only be NEEDS A LOOK: 256 flows change."""
    before, after = cfg(), cfg(ALL)
    groups, err = diff(before, after)
    level = lambda *rs: verdict_for_compare(before, after, compare(before, after, list(rs)), groups, err).level  # noqa: E731
    assert level(req()) == "safe"
    assert level(req("10.10.0.5")) == "review"
    half = [req("10.10.0.0/25"), req("10.10.0.128/25")]
    assert level(*half) == "safe" and level(half[0]) == "review"


def test_slash_32_is_one_address_and_bad_networks_are_refused():
    assert compare(cfg(ALL), cfg(ALL), [req("10.10.0.5/32")])[0].flow is None
    for bad, why in (("10.10.0.5/24", "host bits"), ("10.10.0.0/40", "not a valid CIDR")):
        assert why in req(bad).unsupported
    assert "different IP versions" in req("2001:db8::/64").unsupported


def test_evaluate_never_answers_for_a_network():
    d = evaluate(cfg(ALL), req())
    assert d.outcome == "unknown" and "whole network" in d.reason


def test_too_many_parts_is_unknown_not_met(monkeypatch):
    monkeypatch.setattr("rulecheck.region.MAX_PIECES", 5)
    c = cfg(*[("allow", f"10.10.0.{i}/32", "any", "any") for i in range(0, 60, 2)])
    r = compare(c, c, [req()])[0]
    assert r.expectation == "unknown" and "use a smaller one" in r.explanation


def test_ipv6_network():
    c = cfg(("allow", "2001:db8:1::/48", "2001:db8:2::1/128", [443]))
    assert compare(c, c, [req("2001:db8:1::/64", "2001:db8:2::1")])[0].expectation == "met"
    assert compare(c, c, [req("2001:db8::/32", "2001:db8:2::1")])[0].expectation == "VIOLATED"


def test_web_answer_names_the_network():
    data = {"format": "rulecheck-v1", "rules": []}
    out = run_check({"current": {"name": "a.json", "text": json.dumps(data)}, "proposed": {"name": "b.json", "text": json.dumps(data)},
                     "requirements": {"text": json.dumps({"format": "rulecheck-requirements-v1", "requirements": [
                         {"id": "q", "src": "10.10.0.0/24", "dst": "10.30.0.10", "port": 443, "expect": "deny"}]})}})
    assert out["requirements"][0]["flow"].startswith("10.10.0.0/24 to 10.30.0.10") and out["requirements"][0]["status"] == "met"


# ----------------------------------------------------------------- against asking about every address


def _ruleset(seed: int, tmp_path):
    """A random Linux program plus what gen_flow leaves out: state rules, raw and mangle drops."""
    r = random.Random(seed)
    fmt = r.choice(["iptables", "nft"])
    rs = gen_flow.gen_flow(seed, fmt, nat=r.random() < 0.5)
    text, ips = rs.text, sorted(set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", rs.text)) - {"0.0.0.0"})
    some = lambda: str(ipaddress.ip_network(f"{r.choice(ips)}/{r.choice([29, 30, 31, 32])}", strict=False))  # noqa: E731
    if fmt == "iptables" and r.random() < 0.7:
        state = "".join(f"-A FORWARD {x} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
                        for x in r.choice([[""], [f"-s {some()}", f"-d {some()}"], [f"-s {some()}"]]))
        at = text.index("-A ") if "-A " in text else text.index("COMMIT")
        text = text[:at] + state + text[at:]
        text += f"*raw\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -s {some()} -j DROP\nCOMMIT\n"
        text += f"*mangle\n:FORWARD ACCEPT [0:0]\n-A FORWARD -d {some()} -j DROP\nCOMMIT\n"
    p = tmp_path / f"{seed}.{fmt}"
    p.write_text(text)
    return load_any(str(p), "iptables-save" if fmt == "iptables" else "nft", rs.interfaces), ips, text


@pytest.mark.parametrize("seed", range(60))
def test_same_answer_as_every_single_address(seed, tmp_path):
    new, ips, text = _ruleset(seed, tmp_path)
    cur, _, _ = _ruleset(seed + 1000, tmp_path)
    assert not new.error and not cur.error, new.error or cur.error
    r = random.Random(seed)
    ports = [int(p) for p in re.findall(r"dport ([1-9]\d*)", text)] or [443]
    for _ in range(4):
        nets = [ipaddress.ip_network(f"{r.choice(ips)}/{r.choice([28, 29])}", strict=False) for _ in range(2)]
        raw = {"id": "q", "port": r.choice(ports), "protocol": r.choice(["tcp", "udp"]), "expect": r.choice(["allow", "deny"])}
        one = lambda s, d: parse_requirement({**raw, "src": str(s), "dst": str(d)}, 1)  # noqa: E731
        own = [*cur.local, *new.local]   # as a source, the firewall itself is not part of the network
        sources = [s for s in nets[0] if not any(s in n for n in own)] or list(nets[0])
        every = compare(cur, new, [one(s, d) for s in sources for d in nets[1]])
        seen = {c.expectation for c in every}
        want = next(x for x in ("VIOLATED", "unknown", "met") if x in seen)
        got = compare(cur, new, [one(*nets)])[0]
        assert got.expectation == want, (nets, raw)
        # stronger than the worst answer: every kind of treatment has an example
        kinds = lambda cs: {(c.change, c.expectation, c.reply_note is None) for c in cs}  # noqa: E731
        assert kinds(compare(cur, new, examples(cur, new, one(*nets)))) == kinds(every), (nets, raw)
