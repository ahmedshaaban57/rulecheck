#!/bin/sh
# Upstream observation: Batfish's reading of hand-written Cisco IOS ACLs vs RuleCheck's Cisco importer.
# fixtures/cisco/{current,proposed}.cfg (wildcards incl. a non-contiguous one, eq with names and several
# ports, range, established, log, an IPv6 ACL with IOS's implicit neighbor-discovery permits) plus a
# probe ACL for lt/gt/neq. For a fixed set of edge flows and random flows, Batfish testFilters decides
# each flow on the unmodified config; RuleCheck decides it from its import. Disagreements are listed.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W=$(mktemp -d)
cd "$ROOT"
cat > "$W/probe.cfg" <<'CFG'
hostname probe
ip access-list extended PROBE
 10 permit tcp any host 10.0.0.1 lt 1024
 20 permit tcp any host 10.0.0.2 gt 1023
 30 permit udp any host 10.0.0.3 neq 53
 40 permit tcp 192.168.0.0 0.0.255.255 host 10.0.0.4 eq 22 log-input
 50 permit tcp 192.168.0.0 0.0.255.255 host 10.0.0.5 eq 22 log
!
end
CFG
python3 - "$W" <<'PY'
import json, random, subprocess, sys
from rulecheck.config import flow_requirement
from rulecheck.engine import evaluate
from rulecheck.importers import load_any
w = sys.argv[1]
rnd = random.Random(2026)
def r4(): return rnd.choice(["10.10.0.", "10.10.1.", "10.20.0.", "10.30.0.", "10.10.7."]) + str(rnd.choice([0, 1, 2, 10, 25, 255]))
edge = [("10.10.0.25", "10.30.0.10", "tcp", 443), ("10.10.1.25", "10.30.0.10", "tcp", 443),
        ("10.10.7.0", "10.30.0.3", "tcp", 8080), ("10.10.7.1", "10.30.0.3", "tcp", 8080),
        ("10.20.0.40", "10.30.0.10", "tcp", 8080), ("10.10.0.25", "93.184.216.34", "tcp", 80),
        ("10.10.0.25", "10.30.0.2", "udp", 53), ("10.10.0.25", "10.30.0.10", "icmp", 8),
        ("10.10.0.25", "10.30.0.10", "icmp", 0), ("198.51.100.7", "10.10.0.25", "tcp", 51000),
        ("2001:db8:10::25", "3fff::80", "tcp", 443), ("3fff::1", "2001:db8:10::25", "icmpv6", 2),
        ("2001:db8:10::1", "2001:db8:10::25", "icmpv6", 135), ("2001:db8:10::1", "2001:db8:10::25", "icmpv6", 136),
        ("2001:db8:10::1", "2001:db8:10::25", "icmpv6", 128)]
rand = [(r4(), r4(), rnd.choice(["tcp", "udp"]), rnd.choice([22, 53, 80, 443, 8000, 8443, 9000])) for _ in range(40)]
probe = [("198.51.100.7", "10.0.0.1", "tcp", p) for p in (1, 1023, 1024)] + \
        [("198.51.100.7", "10.0.0.2", "tcp", p) for p in (1023, 1024, 65535)] + \
        [("198.51.100.7", "10.0.0.3", "udp", p) for p in (52, 53, 54)] + [("192.168.5.5", "10.0.0.4", "tcp", 22), ("192.168.5.5", "10.0.0.5", "tcp", 22)]
cases = [("fixtures/cisco/current.cfg", "INSIDE-IN,INSIDE6-IN", edge + rand),
         ("fixtures/cisco/proposed.cfg", "INSIDE-IN,INSIDE6-IN", edge + rand), (f"{w}/probe.cfg", "PROBE", probe)]
total = agree = unsupported = 0
for path, acls, flows in cases:
    fl = [{"src": s, "dst": d, "protocol": p, "port": n} for s, d, p, n in flows]
    open(f"{w}/flows.json", "w").write(json.dumps(fl))
    p = subprocess.run(["tools/batfish-venv/bin/python", "study/batfish/ios_oracle.py", path, f"{w}/flows.json", acls,
                        f"{w}/out.json"], capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        print("batfish failed:", p.stderr[-800:]); continue
    lines = p.stdout.splitlines()
    print(f"== {path.split('/')[-1]}: batfish {json.loads(lines[-1]).get('Batfish')}")
    for wtext in json.loads(lines[-2])["warnings"]:
        print(f"   batfish parse warning: {wtext}")
    cfg = load_any(path, acl=acls)
    for f, b in zip(fl, json.loads(open(f"{w}/out.json").read())):
        d = evaluate(cfg, flow_requirement("x", f["src"], f["dst"], f["protocol"], f["port"]))
        if b.get("unsupported"):
            unsupported += 1
            continue
        bf = {"PERMIT": "allow", "DENY": "deny"}.get(b.get("action"), "error")
        total += 1
        same = bf == d.outcome
        agree += same
        if not same or f in fl[:len(edge)] and path.endswith("current.cfg"):
            tag = "agree   " if same else "DISAGREE"
            print(f"   {tag} {f['src']} -> {f['dst']} {f['protocol']}/{f['port']}: RuleCheck {d.outcome} by {d.rule_label}; "
                  f"batfish {b.get('action', b.get('error'))} line {b.get('line')!r}")
print(f"== total {total} IPv4 flows asked, {agree} agree, {total - agree} disagree; "
      f"{unsupported} IPv6 flows not askable (batfish testFilters: IPv4 headers only)")
PY
rm -rf "$W"
