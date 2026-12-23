#!/bin/sh
# Upstream observation: does Aerleon 1.18.0's generated iptables FORWARD filter let an allowed TCP
# connection complete, without an explicit return-traffic term? Compare with its nftables output.
# Loads Aerleon's own output, unmodified, into an isolated namespace lab and connects
# 10.10.0.25 -> 10.30.0.10:443 (allowed by term allow-staff-acct-https in office_current).
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT=$(mktemp -d)
cd "$ROOT/study/aerleon"
"$ROOT/tools/aerleon-venv/bin/aclgen" --base_directory policies --definitions_directory def --output_directory "$OUT/plain" >/dev/null 2>&1
"$ROOT/tools/aerleon-venv/bin/aclgen" --base_directory policies_return --definitions_directory def --output_directory "$OUT/ret" >/dev/null 2>&1
cd "$ROOT"
python3 - "$OUT" <<'PY'
import sys
from rulecheck.config import parse_requirement
from rulecheck.lab import Lab
out = sys.argv[1]
req = parse_requirement({"id": "staff-https", "src": "10.10.0.25", "dst": "10.30.0.10", "port": 443}, 1)
for label, path, engine in [
    ("iptables, as generated", f"{out}/plain/office_current", "iptables"),
    ("iptables, policy with explicit return-traffic term", f"{out}/ret/office_current", "iptables"),
    ("nftables, as generated", f"{out}/plain/office_current.nft", "nft"),
]:
    text = open(path).read()
    stateful = [l.strip() for l in text.splitlines() if "ESTABLISHED" in l or "established" in l]
    with Lab(engine, connect_timeout=1.0) as lab:
        lab.load_raw(text)
        r = lab.probe(req)
    print(f"== {label}")
    print(f"   stateful lines: {stateful}")
    print(f"   10.10.0.25 -> 10.30.0.10:443: {r.outcome.upper()} ({r.detail})")
PY
rm -rf "$OUT"
