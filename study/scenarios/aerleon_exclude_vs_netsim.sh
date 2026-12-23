#!/bin/sh
# Head-to-head on one realistic task: "allow VPN clients to HTTPS, except private addresses".
# VPN_CLIENTS = 10.1.0.0/24 lies entirely inside RFC1918, so the term must match nothing
# (aerleon issue #542 shape). Same policy, same lab, same probe for upstream and rulecheck.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT=$(mktemp -d)
POL="$ROOT/study/aerleon/exclude/pol/exclude_all.yaml"
cd "$ROOT/study/aerleon"
echo "== Aerleon $("$ROOT/tools/aerleon-venv/bin/python" -c 'import importlib.metadata as m; print(m.version("aerleon"))') with --shade_check"
"$ROOT/tools/aerleon-venv/bin/aclgen" --base_directory exclude --definitions_directory def --output_directory "$OUT" --shade_check --stderrthreshold=warning 2>&1 | grep -E "shad|rror|arning" | grep -v "pol files found" || echo "(no warnings or errors)"
echo "aclgen exit code: $("$ROOT/tools/aerleon-venv/bin/aclgen" --base_directory exclude --definitions_directory def --output_directory "$OUT/2" --shade_check >/dev/null 2>&1; echo $?)"
echo "-- nftables output, term chain:"; sed -n '/chain allow-vpn-nonprivate/,/}/p' "$OUT/exclude_all.nft"
echo "-- iptables output, term rules:"; grep -- "-A F_allow" "$OUT/exclude_all"
echo "-- cisco output, ACL lines:"; grep -E "^ (permit|deny)" "$OUT/exclude_all.acl" || echo "   (no permit/deny lines: empty ACL, implicit deny)"
cd "$ROOT"
echo "== Upstream output on a real kernel (isolated namespaces), probe 198.51.100.10 -> 203.0.113.10:443 and 10.1.0.5 -> 203.0.113.10:443"
python3 - "$OUT" <<'PY'
import sys
from rulecheck.config import parse_requirement
from rulecheck.lab import Lab
out = sys.argv[1]
for engine, f in (("nft", "exclude_all.nft"), ("iptables", "exclude_all")):
    with Lab(engine, connect_timeout=1.0) as lab:
        lab.load_raw(open(f"{out}/{f}").read())
        for i, src in enumerate(("198.51.100.10", "10.1.0.5")):
            r = lab.probe(parse_requirement({"id": f"p{i}", "src": src, "dst": "203.0.113.10", "port": 443}, 1))
            print(f"   {engine:8} {src:>14} -> 203.0.113.10:443  first packet {'FORWARDED' if r.request_forwarded else 'DROPPED'}")
PY
echo "== rulecheck analyze (intent)"; python3 -m rulecheck analyze --config "$POL"
echo "== rulecheck check-compile vs Aerleon nftables output"; python3 -m rulecheck check-compile --intent "$POL" --compiled "$OUT/exclude_all.nft" --verify; echo "exit code: $?"
echo "== rulecheck check-compile vs Aerleon iptables output"; python3 -m rulecheck check-compile --intent "$POL" --compiled "$OUT/exclude_all" --verify; echo "exit code: $?"
rm -rf "$OUT"
