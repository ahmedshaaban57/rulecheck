#!/bin/sh
# Upstream observation: Aerleon 1.18.0 and ICMP terms.
# Question: a term "staff may ping the accounting server" (protocol icmp, icmp-type echo-request).
# Does aclgen compile it for nftables and iptables, and does the compiled ruleset let a ping through
# and its reply back? Compiled output is loaded unmodified into an isolated namespace lab.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W=$(mktemp -d)
ACL="$ROOT/tools/aerleon-venv/bin/aclgen"
mkdir -p "$W/def" "$W/one_nft/pol" "$W/one_ipt/pol" "$W/two_nft/pol"
cat > "$W/def/n.yaml" <<'Y'
networks:
  STAFF:
    values:
      - address: 10.10.0.0/24
  ACCOUNTING:
    values:
      - address: 10.30.0.0/28
Y
pol() { # $1 target header, $2 icmp-type value, $3 extra return term (yes/no)
  printf 'filters:\n  - header:\n      targets:\n        %s\n    terms:\n' "$1"
  if [ "$3" = yes ]; then printf '      - name: allow-return\n        protocol: tcp\n        option: tcp-established\n        action: accept\n'; fi
  printf '      - name: allow-staff-ping\n        source-address: STAFF\n        destination-address: ACCOUNTING\n        protocol: icmp\n        icmp-type: %s\n        action: accept\n' "$2"
}
pol "nftables: inet forward" "echo-request" no > "$W/one_nft/pol/p.yaml"
pol "iptables: FORWARD DROP" "echo-request" yes > "$W/one_ipt/pol/p.yaml"
pol "nftables: inet forward" "echo-request timestamp-request" no > "$W/two_nft/pol/p.yaml"
echo "== aerleon $("$ROOT/tools/aerleon-venv/bin/pip" show aerleon 2>/dev/null | grep ^Version)"
for v in one_nft one_ipt two_nft; do
  echo "== aclgen $v (icmp-type: $(grep icmp-type "$W/$v/pol/p.yaml" | cut -d: -f2))"
  "$ACL" --base_directory "$W/$v" --definitions_directory "$W/def" --output_directory "$W/out_$v" --max_renderers 1 > "$W/log_$v" 2>&1
  echo "   exit=$?; last error line: $(grep -E 'Error|error' "$W/log_$v" | tail -1)"
  ls "$W/out_$v" 2>/dev/null | sed 's/^/   output: /'
done
cd "$ROOT"
python3 - "$W" <<'PY'
import os, sys
from rulecheck.config import flow_requirement
from rulecheck.lab import Lab
w = sys.argv[1]
req = flow_requirement("staff-ping", "10.10.0.25", "10.30.0.10", "icmp", 8)
for label, path, engine in [("iptables, one type (+ tcp return term)", f"{w}/out_one_ipt/p", "iptables"),
                            ("nftables, two types", f"{w}/out_two_nft/p.nft", "nft")]:
    if not os.path.exists(path):
        print(f"== {label}: no output"); continue
    text = open(path).read()
    print(f"== {label}")
    print("   icmp lines: " + str([l.strip() for l in text.splitlines() if "icmp" in l]))
    with Lab(engine, connect_timeout=1.0) as lab:
        lab.load_raw(text)
        r = lab.probe(req)
    print(f"   ping 10.10.0.25 -> 10.30.0.10: {r.outcome.upper()}; request forwarded={r.request_forwarded} ({r.detail})")
PY
rm -rf "$W"
