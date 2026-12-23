#!/bin/sh
# Upstream observation: Aerleon 1.18.0 and terms whose addresses are all of the other address family.
# Question: a dual-stack definitions file; a term "web to the IPv6-only server" (destination V6ONLY,
# tcp/443) in a filter rendered for IPv4 only (nftables "inet", iptables "inet"). The term should
# match nothing in an IPv4 filter. What do the generators emit, and what does the emitted nftables
# ruleset do to an IPv4 flow? Compiled output is loaded unmodified into an isolated namespace lab.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W=$(mktemp -d)
ACL="$ROOT/tools/aerleon-venv/bin/aclgen"
mkdir -p "$W/def" "$W/base/pol"
cat > "$W/def/n.yaml" <<'Y'
networks:
  GUESTS:
    values:
      - address: 10.20.0.0/24
      - address: 2001:db8:20::/64
  INTERNAL:
    values:
      - address: 10.0.0.0/8
      - address: 2001:db8::/32
  V6ONLY:
    values:
      - address: 2001:db8:30::/64
Y
printf 'services:\n  HTTPS:\n    - port: 443\n      protocol: tcp\n  DNS:\n    - port: 53\n      protocol: udp\n' > "$W/def/s.yaml"
for t in "nftables: inet forward:nft_inet" "nftables: mixed forward:nft_mixed" "iptables: FORWARD DROP inet:ipt_inet"; do
  hdr=${t%:*}; name=${t##*:}
  cat > "$W/base/pol/$name.yaml" <<Y
filters:
  - header:
      targets:
        $hdr
    terms:
      - name: deny-guests-internal
        source-address: GUESTS
        destination-address: INTERNAL
        action: deny
      - name: v6only-web
        destination-address: V6ONLY
        destination-port: HTTPS
        protocol: tcp
        action: accept
      - name: allow-dns
        destination-port: DNS
        protocol: udp
        action: accept
Y
done
echo "== aerleon $("$ROOT/tools/aerleon-venv/bin/pip" show aerleon 2>/dev/null | grep ^Version)"
"$ACL" --base_directory "$W/base" --definitions_directory "$W/def" --output_directory "$W/out" --max_renderers 1 > "$W/log" 2>&1
echo "== aclgen exit=$?"
grep -E "will not be rendered" "$W/log" | sed 's/^.*\] /   warning: /'
for f in nft_inet.nft nft_mixed.nft ipt_inet; do
  echo "== $f: rendering of term v6only-web"
  awk '/v6only-web/{p=1} p&&/(accept|ACCEPT)/{print "   " $0} /^ *}/{p=0}' "$W/out/$f" | sed 's/^ *-A/   -A/' | sort -u
  grep -q "v6only-web" "$W/out/$f" || echo "   (term absent)"
done
cd "$ROOT"
python3 - "$W" <<'PY'
import sys
from rulecheck.config import flow_requirement
from rulecheck.lab import Lab
from rulecheck.importers import import_aerleon, load_any
from rulecheck.analyze import diff
w = sys.argv[1]
intent = import_aerleon(f"{w}/base/pol/nft_inet.yaml", f"{w}/def")
comp = load_any(f"{w}/out/nft_inet.nft")
groups, err = diff(intent, comp)
print("== rulecheck diff, intent (Aerleon policy, inet) vs compiled nftables")
for g in groups:
    print(f"   [{g.kind}] intent {g.current} -> compiled {g.proposed}: {'; '.join(g.describe())}")
req = flow_requirement("web-v4", "198.51.100.10", "203.0.113.10", "tcp", 443)
with Lab("nft", connect_timeout=1.0) as lab:
    lab.load_raw(open(f"{w}/out/nft_inet.nft").read())
    r = lab.probe(req)
print(f"== lab, compiled nft_inet.nft loaded unmodified: tcp 198.51.100.10 -> 203.0.113.10:443 is {r.outcome.upper()} ({r.detail})")
PY
rm -rf "$W"
