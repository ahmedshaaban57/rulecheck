#!/bin/sh
# Upstream observation: Batfish's reading of hand-written Cisco ASA access lists vs RuleCheck's ASA importer.
# fixtures/asa/{current,proposed}.cfg: network objects (subnet, host, range), network object groups with an
# IPv6 member, a typed tcp port group, a service group in the protocol position, an icmp-type group, any4/any6,
# an inactive entry, a time-range entry, a global access list (proposed). For edge flows and random flows
# Batfish testFilters decides each flow against INSIDE-IN on the unmodified file; RuleCheck decides it from its
# import (which also applies the global list after INSIDE-IN). Disagreements are listed with Batfish's line.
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
edge = [("10.10.0.25","10.30.0.10","tcp",443),("10.10.1.25","10.30.0.10","tcp",443),("10.10.0.25","10.30.0.16","tcp",443),
 ("10.20.0.40","10.30.0.10","tcp",8080),("10.20.0.40","10.30.0.10","tcp",80),("10.20.0.40","203.0.113.5","tcp",80),
 ("10.10.0.25","203.0.113.5","tcp",443),("10.10.0.25","203.0.113.5","tcp",8443),("10.10.0.25","10.30.0.2","udp",53),
 ("10.10.0.25","10.30.0.2","tcp",53),("10.10.0.25","10.30.0.10","icmp",(8,0)),("10.10.0.25","10.30.0.10","icmp",(0,0)),
 ("10.10.0.25","10.30.0.10","icmp",(11,0)),("10.10.0.25","10.30.0.10","icmp",(3,4)),("10.10.0.25","10.30.0.20","tcp",9100),
 ("10.10.0.25","10.30.0.27","tcp",9102),("10.10.0.25","10.30.0.28","tcp",9100),("10.10.0.25","10.30.0.22","tcp",9103),
 ("10.10.0.25","10.30.0.5","tcp",25),("10.10.0.25","10.30.0.5","udp",5005),("10.10.0.25","10.30.0.5","udp",5011),
 ("10.10.0.25","10.30.0.5","tcp",5005),("10.10.0.25","10.30.0.10","tcp",23),("10.10.0.25","10.30.0.10","tcp",873),
 ("198.51.100.7","10.30.0.10","tcp",8443),("10.20.0.40","10.30.0.10","tcp",8443),("10.10.0.25","10.40.0.1","tcp",8443)]
rnd = random.Random(2026)
srcs = ["10.10.0.9","10.10.1.25","10.20.0.7","10.40.0.5","198.51.100.1"]
dsts = ["10.30.0.10","10.30.0.2","10.30.0.5","10.30.0.21","10.40.0.5","203.0.113.5"]
for _ in range(40):
    p = rnd.choice(["tcp","udp","icmp"])
    port = (rnd.choice([0,3,8,11]),0) if p=="icmp" else rnd.choice([23,25,53,80,443,873,5003,8443,9101])
    edge.append((rnd.choice(srcs),rnd.choice(dsts),p,port))
flows = [{"src": s, "dst": d, "protocol": p, "port": port[0] if p == "icmp" else port}
         | ({"icmp_code": port[1]} if p == "icmp" else {}) for s, d, p, port in edge]
json.dump(flows, open(f"{w}/flows.json", "w"))
total = {}
# control: the same proposed file written only with syntax Batfish parses (the destination port group and the
# icmp-type group as one entry per member, no time-range entry): any disagreement left that the global list does
# not explain would be RuleCheck's import
plain = open("fixtures/asa/proposed.cfg").read()
web = "access-list INSIDE-IN extended permit tcp any4 any object-group WEB"
plain = plain.replace(web, "\n".join(web.replace("object-group WEB", p) for p in ("eq www", "eq https")))
ping = "access-list INSIDE-IN extended permit icmp object-group STAFF object ACCOUNTING object-group PING"
plain = plain.replace(ping, "\n".join(ping.replace("object-group PING", t) for t in ("echo", "echo-reply", "time-exceeded")))
plain = "\n".join(l for l in plain.splitlines() if "time-range NIGHTLY" not in l) + "\n"
open(f"{w}/proposed_plain.cfg", "w").write(plain)
for cfg in ("fixtures/asa/current.cfg", "fixtures/asa/proposed.cfg", f"{w}/proposed_plain.cfg"):
    print(f"== {cfg}")
    p = subprocess.run(["tools/batfish-venv/bin/python", "study/batfish/filter_oracle.py", cfg, f"{w}/flows.json",
                        "INSIDE-IN", f"{w}/out.json"], capture_output=True, text=True, timeout=900)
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
    print("   batfish parse warnings above name the lines it dropped")
    print("\n".join(dis))
PY
rm -rf "$W"
echo "== done"
