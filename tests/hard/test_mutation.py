"""Suite 3 wrapper: RULECHECK_HARD_N (default 20) known-bad mutations of the fixtures; `rulecheck diff` must report each
change and name the mutated rule. Full run: `python3 tests/hard/run_hard.py mutation` (100 mutations)."""

import os

import mutation_suite as ms

N = int(os.environ.get("RULECHECK_HARD_N", "20"))


def test_diff_reports_every_mutation_and_names_the_rule():
    r = ms.run(N, 1)
    assert r["cases"] >= N
    assert r["fail"] == 0, [(f["id"], f["desc"], f["why"]) for f in r["failures"][:5]]


def test_independent_evaluator_agrees_with_engine_on_fixtures():
    """The brute-force evaluator used above is only a witness if it reproduces RuleCheck's own verdicts."""
    import ipaddress
    import random
    from rulecheck.config import flow_requirement
    from rulecheck.engine import evaluate
    rng = random.Random(5)
    for name, rel, ifc in ms.BASES:
        cfg = ms.load_base(rel, ifc)
        if cfg.error:
            continue
        for _ in range(60):
            r = rng.choice(cfg.rules)
            net = rng.choice([n for s in r.src for n in s.networks] or [ipaddress.ip_network("10.0.0.0/8")])
            dnet = rng.choice([n for s in r.dst for n in s.networks] or [ipaddress.ip_network("10.0.0.0/8")])
            if net.version != dnet.version or net.version != 4:
                continue
            src = net[rng.randrange(min(net.num_addresses, 256))]
            dst = dnet[rng.randrange(min(dnet.num_addresses, 256))]
            proto, port = rng.choice([("tcp", 80), ("tcp", 443), ("udp", 53), ("tcp", 22)])
            mine = ms.bf_eval(cfg, src, dst, proto, port)
            theirs = evaluate(cfg, flow_requirement("x", str(src), str(dst), proto, port)).outcome
            assert mine is None or theirs == "unknown" or mine == theirs, (name, src, dst, proto, port, mine, theirs)
