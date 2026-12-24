"""matches.py: AND and NOT on rule matches, checked flow by flow."""

import random

import pytest

from rulecheck.config import config_from_data, flow_requirement
from rulecheck.engine import evaluate
from rulecheck.matches import complement, intersect, match_of, rule_with

NETS = ["10.0.0.0/30", "10.0.0.2/31", "10.0.0.1/32", "10.0.0.0/29"]


def _match(r):
    m = {}
    for k in ("src", "dst"):
        if r.random() < 0.5:
            m[k] = r.sample(NETS, r.randint(1, 2))
        if r.random() < 0.3:
            m[k + "_except"] = [r.choice(NETS)]
    m["protocol"] = r.choice(["any", "tcp", "udp"])
    if m["protocol"] != "any" and r.random() < 0.7:
        m["ports"] = r.choice([[80], ["80-82"], [81, 443]])
    return match_of(m)


def _hits(m, flow):
    c = config_from_data({"format": "rulecheck-v1", "rules": [{**rule_with({"id": "x", "action": "allow"}, m)}]})
    d = evaluate(c, flow)
    assert d.outcome != "unknown", d.reason
    return d.outcome == "allow"


@pytest.mark.parametrize("seed", range(40))
def test_and_and_not_are_exact(seed):
    r = random.Random(seed)
    a, b = _match(r), _match(r)
    both, rest = intersect(a, b), complement(a, ("ipv4", "ipv6"))
    for i in range(60):
        f = flow_requirement("f", f"10.0.0.{r.randrange(9)}", f"10.0.0.{r.randrange(9)}", r.choice(["tcp", "udp"]),
                             r.choice([79, 80, 81, 82, 443]))
        x, y = _hits(a, f), _hits(b, f)
        assert (both is not None and _hits(both, f)) == (x and y)
        assert sum(_hits(q, f) for q in rest) == (0 if x else 1)   # the pieces cover the rest once
