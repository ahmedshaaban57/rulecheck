"""Generate a realistic-ish pair of large configs (seeded) for performance comparison.

N rules: per-tier allows between /24s on a few service ports, some host-specific denies, and
broad egress rules. The proposed config moves one broad deny up and edits two rules.
"""
import json
import random
import sys

def make(n, seed=7):
    rnd = random.Random(seed)
    rules = []
    for i in range(n):
        a, b = rnd.randrange(0, 64), rnd.randrange(0, 64)
        kind = rnd.random()
        if kind < 0.6:
            rules.append({"id": f"r{i}", "action": "allow", "src": f"10.{a}.{rnd.randrange(256)}.0/24",
                          "dst": f"10.{b}.{rnd.randrange(256)}.0/24", "protocol": "tcp",
                          "ports": rnd.sample([22, 80, 443, 5432, 6379, 8080, 9100, "8000-8999"], 2)})
        elif kind < 0.85:
            rules.append({"id": f"r{i}", "action": "deny", "src": "any",
                          "dst": f"10.{b}.{rnd.randrange(256)}.{rnd.randrange(256)}/32", "protocol": "tcp", "ports": "any"})
        else:
            rules.append({"id": f"r{i}", "action": "allow", "src": f"10.{a}.0.0/16", "dst": "any",
                          "protocol": "tcp", "ports": [80, 443]})
    return rules

n = int(sys.argv[1])
cur = make(n)
new = [dict(r) for r in cur]
deny_idx = next(i for i, r in enumerate(new) if r["action"] == "deny" and i > n // 2)
new.insert(0, new.pop(deny_idx))
new[5]["ports"] = [443]
new[9]["src"] = "10.0.0.0/8"
for name, rules in (("current", cur), ("proposed", new)):
    json.dump({"format": "netsim-v1", "name": f"perf-{n}-{name}", "rules": rules},
              open(f"{sys.argv[2]}/perf{n}_{name}.json", "w"))
