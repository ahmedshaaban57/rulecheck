#!/bin/sh
# Upstream observation: martimy/firewall_policy_analyzer (Apache-2.0, commit a8e5c42) anomaly detection
# on three policies, versus rulecheck analyze on the same rules.
HERE="$(cd "$(dirname "$0")" && pwd)"
FPA=/home/user/upstream/martimy_firewall_policy_analyzer
for f in office_proposed union_shade port_overlap; do
  echo "== firewall_policy_analyzer: $f.csv"
  (cd "$FPA" && python3 analyze.py "$HERE/$f.csv" 2>&1 | sed -n '/Patterns:/,/Matches:/p' | grep -v "^=*$" | grep -v "Matches:")
done
cd "$HERE/../.."
for f in office_proposed union_shade port_overlap; do
  echo "== rulecheck analyze: $f.json (same rules; rule-N = CSV row N)"
  python3 -m rulecheck analyze --config "study/fpa/$f.json"
done
