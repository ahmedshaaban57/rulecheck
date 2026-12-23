#!/bin/sh
# Upstream observation: Batfish's reading of hand-written Junos firewall filters vs RuleCheck's Junos importer.
# fixtures/juniper/{current,proposed}.conf (hierarchical) and proposed.set (display set form): prefix lists,
# address lists with "except" (longest-prefix match), "address" (source or destination), protocol lists,
# destination-port names, ranges and destination-port-except, icmp-type with icmp-code, tcp-established,
# an inactive term, reject with a message, count/syslog. For edge flows and random flows Batfish testFilters
# decides each flow on the unmodified file; RuleCheck decides it from its import. Disagreements are listed.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W=$(mktemp -d)
cd "$ROOT"
python3 - "$W" <<'PY'
import json, random, subprocess, sys
from rulecheck.config import flow_requirement
from rulecheck.engine import evaluate
from rulecheck.importers import load_any
w = sys.argv[1]
edge = [("10.10.0.25", "10.30.0.10", "tcp", 22), ("10.10.0.25", "10.30.0.10", "tcp", 23),
        ("10.10.0.25", "10.30.0.10", "tcp", 24), ("10.10.0.9", "10.30.0.10", "tcp", 22),
        ("10.10.0.25", "10.30.0.13", "tcp", 443), ("10.10.0.25", "10.30.0.11", "tcp", 443),
        ("10.10.0.200", "10.30.0.10", "tcp", 443), ("10.10.0.127", "10.30.0.10", "tcp", 80),
        ("10.10.0.128", "10.30.0.10", "tcp", 80), ("10.20.0.7", "10.30.0.2", "udp", 53),
        ("10.40.0.5", "10.30.0.10", "udp", 161), ("10.30.0.10", "10.40.0.5", "udp", 161),
        ("10.30.0.10", "10.40.0.6", "udp", 161), ("10.10.0.1", "10.30.0.10", "icmp", (3, 4)),
        ("10.10.0.1", "10.30.0.10", "icmp", (3, 3)), ("10.10.0.1", "10.30.0.10", "icmp", (8, 0)),
        ("10.10.0.1", "10.30.0.10", "icmp", (0, 0)), ("10.10.0.1", "10.30.0.2", "tcp", 53),
        ("10.10.0.25", "10.30.0.10", "tcp", 1024), ("10.10.0.25", "10.30.0.10", "tcp", 1025)]
rnd = random.Random(2026)
srcs = ["10.10.0.9", "10.10.0.25", "10.10.0.200", "10.20.0.7", "10.40.0.5", "10.30.0.10", "198.51.100.1"]
dsts = ["10.30.0.10", "10.30.0.13", "10.30.0.2", "10.40.0.5", "10.30.0.15", "203.0.113.5"]
for _ in range(40):
    p = rnd.choice(["tcp", "udp", "icmp"])
    port = (rnd.choice([0, 3, 8, 11]), 0) if p == "icmp" else rnd.choice([22, 23, 53, 80, 161, 443, 1024, 8443])
    edge.append((rnd.choice(srcs), rnd.choice(dsts), p, port))
flows = [{"src": s, "dst": d, "protocol": p, "port": port[0] if p == "icmp" else port}
         | ({"icmp_code": port[1]} if p == "icmp" else {}) for s, d, p, port in edge]
json.dump(flows, open(f"{w}/flows.json", "w"))
total = {}
for cfg in ("fixtures/juniper/current.conf", "fixtures/juniper/proposed.conf", "fixtures/juniper/proposed.set"):
    print(f"== {cfg}")
    p = subprocess.run(["tools/batfish-venv/bin/python", "study/batfish/filter_oracle.py", cfg, f"{w}/flows.json",
                        "EDGE-IN", f"{w}/out.json"], capture_output=True, text=True, timeout=900)
    for line in p.stdout.splitlines():
        print("   batfish", line[:400])
    bf = json.load(open(f"{w}/out.json"))
    c = load_any(cfg)
    agree, dis = 0, []
    for f, b in zip(flows, bf):
        port = f"{f['port']}/{f['icmp_code']}" if f["protocol"] == "icmp" else f["port"]
        d = evaluate(c, flow_requirement("x", f["src"], f["dst"], f["protocol"], port))
        want = {"PERMIT": "allow", "DENY": "deny"}.get(b.get("action"))
        if d.outcome == want:
            agree += 1
        else:
            dis.append(f"   DISAGREE {f['src']} -> {f['dst']} {f['protocol']}/{port}: RuleCheck {d.outcome} by "
                       f"{d.rule_label}; batfish {b.get('action')} ({b.get('line', b.get('error', ''))[:60]})")
    print(f"   flows {len(flows)}: agree {agree}, disagree {len(dis)}")
    print("\n".join(dis))
PY
rm -rf "$W"
echo "== done"
