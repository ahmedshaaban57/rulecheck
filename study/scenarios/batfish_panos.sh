#!/bin/sh
# Upstream observation: Batfish's reading of PAN-OS security rules vs RuleCheck's PAN-OS importer.
# fixtures/panos/{current,proposed}.set: zones on interfaces, address objects (netmask, range), a static
# address group, services, a service group (tcp+udp), the predefined service-http/https, an intrazone rule,
# negate-source, a disabled rule, an App-ID rule with application-default (partly modelled in RuleCheck), and in
# proposed.set the intrazone-default override to deny. Each flow enters and leaves by the interfaces the
# routing map (fixtures/panos/interfaces.json) gives; Batfish testFilters decides it on the unmodified file
# (the outgoing interface's filter, flow entering the ingress interface); RuleCheck decides it from its import.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W=$(mktemp -d)
cd "$ROOT"
python3 - "$W" <<'PY'
import ipaddress, json, random, subprocess, sys
from rulecheck.config import flow_requirement
from rulecheck.engine import evaluate
from rulecheck.importers import load_any
w = sys.argv[1]
ifs = json.load(open("fixtures/panos/interfaces.json"))["interfaces"]
def port_of(a):
    a = ipaddress.ip_address(a)
    best = max(((ipaddress.ip_network(n).prefixlen, i) for i, ns in ifs.items() for n in ns
                if a in ipaddress.ip_network(n)))
    return best[1]
edge = [("10.10.0.5", "10.30.0.10", "tcp", 443), ("10.10.0.5", "10.30.0.21", "tcp", 443),
        ("10.10.0.5", "10.30.0.24", "tcp", 443), ("10.10.0.5", "10.30.0.10", "tcp", 8443),
        ("10.10.0.5", "10.30.0.23", "tcp", 8443), ("10.10.0.5", "10.10.0.99", "tcp", 9100),
        ("10.10.0.5", "10.10.0.98", "tcp", 9100), ("10.20.0.5", "10.30.0.10", "tcp", 1500),
        ("10.20.0.5", "10.30.0.10", "tcp", 2049), ("10.20.0.5", "10.30.0.40", "tcp", 1024),
        ("10.20.0.5", "10.30.0.2", "udp", 53), ("10.20.0.5", "10.30.0.2", "tcp", 53),
        ("10.10.0.5", "10.30.0.2", "udp", 53), ("198.51.100.7", "10.30.0.2", "udp", 53),
        ("10.10.0.5", "10.30.0.10", "tcp", 22), ("10.20.0.5", "10.30.0.10", "tcp", 22),
        ("198.51.100.7", "10.30.0.10", "tcp", 22), ("198.51.100.7", "10.30.0.21", "tcp", 22),
        ("10.10.0.5", "203.0.113.9", "tcp", 80), ("10.10.0.5", "203.0.113.9", "tcp", 8080),
        ("10.10.0.5", "203.0.113.9", "tcp", 443), ("10.10.0.5", "203.0.113.9", "tcp", 22),
        ("10.20.0.5", "203.0.113.9", "tcp", 443), ("10.20.0.5", "203.0.113.9", "tcp", 25),
        ("10.20.0.5", "10.20.0.6", "tcp", 445), ("10.30.0.10", "10.30.0.2", "udp", 53),
        ("10.10.0.5", "10.20.0.5", "tcp", 443), ("198.51.100.7", "10.10.0.5", "tcp", 443)]
rnd = random.Random(2026)
hosts = ["10.10.0.5", "10.10.0.99", "10.20.0.5", "10.30.0.2", "10.30.0.10", "10.30.0.22", "10.30.0.40",
         "198.51.100.7", "203.0.113.9"]
for _ in range(40):
    s, d = rnd.sample(hosts, 2)
    p = rnd.choice(["tcp", "tcp", "udp"])
    edge.append((s, d, p, rnd.choice([22, 53, 80, 443, 1024, 1500, 2048, 2049, 8080, 8443, 9100])))
flows = [{"src": s, "dst": d, "protocol": p, "port": port, "in": port_of(s), "out": port_of(d)} for s, d, p, port in edge]
json.dump(flows, open(f"{w}/flows.json", "w"))
for cfg in ("fixtures/panos/current.set", "fixtures/panos/proposed.set"):
    print(f"== {cfg}")
    p = subprocess.run(["tools/batfish-venv/bin/python", "study/batfish/panos_oracle.py", cfg, f"{w}/flows.json",
                        f"{w}/out.json"], capture_output=True, text=True, timeout=900)
    for line in p.stdout.splitlines():
        print("   batfish", line[:400])
    if p.returncode:
        print("   oracle failed:", p.stderr[-600:])
        continue
    bf = json.load(open(f"{w}/out.json"))
    c = load_any(cfg, interfaces=ifs)
    agree, dis, unk = 0, [], []
    for f, b in zip(flows, bf):
        d = evaluate(c, flow_requirement("x", f["src"], f["dst"], f["protocol"], f["port"]))
        want = {"PERMIT": "allow", "DENY": "deny"}.get(b.get("action"))
        label = (f"{f['src']} -> {f['dst']} {f['protocol']}/{f['port']} ({f['in']} -> {f['out']}): RuleCheck "
                 f"{d.outcome} by {d.rule_label}; batfish {b.get('action')} by {b.get('rule') or b.get('line', b.get('error', ''))[:60]}")
        if d.outcome == "unknown":
            unk.append("   RULECHECK UNKNOWN " + label)
        elif d.outcome == want:
            agree += 1
        else:
            dis.append("   DISAGREE " + label)
    print(f"   flows {len(flows)}: agree {agree}, disagree {len(dis)}, RuleCheck unknown {len(unk)}")
    print("\n".join(dis + unk))
PY
rm -rf "$W"
echo "== done"
