#!/bin/sh
# Upstream observation: nftables (nft 1.0.9, Ubuntu 1.0.9-1ubuntu0.2) with overlapping rules.
# Question: when a broad drop precedes a specific accept, which wins, and can the operator see why?
. "$(dirname "$0")/lib.sh"
PCAP=${1:-/tmp/nft_overlap.pcap}
lab_up
echo "== nft --version"; nft --version
ip netns exec $F tcpdump -i fs -w "$PCAP" -U -q 'tcp port 443' 2>/dev/null & TD=$!
sleep 0.5
load() {
ip netns exec $F nft -f - <<NFT
flush ruleset
table inet t {
  chain pre { type filter hook prerouting priority -300; tcp dport 443 meta nftrace set 1; }
  chain forward { type filter hook forward priority filter; policy drop;
    ct state established,related accept
    $1
    $2
  }
}
NFT
}
DENY='ip daddr 10.30.0.0/28 counter drop comment "broad-deny"'
ALLOW='ip saddr 10.10.0.0/24 ip daddr 10.30.0.0/28 tcp dport 443 counter accept comment "staff-allow"'
for order in "deny-first" "allow-first" "neither"; do
  case $order in
    deny-first)  load "$DENY" "$ALLOW";;
    allow-first) load "$ALLOW" "$DENY";;
    neither)     load "" "";;
  esac
  echo "== scenario: $order"
  ip netns exec $F nft monitor trace > /tmp/trace.$$ 2>&1 & MT=$!
  sleep 0.3
  probe
  sleep 0.3; kill $MT 2>/dev/null || true; wait $MT 2>/dev/null || true
  echo "-- ruleset with counters"; ip netns exec $F nft -a list chain inet t forward | sed 's/^/   /'
  echo "-- trace (first verdict lines)"; grep -E "verdict|policy" /tmp/trace.$$ | grep "inet t forward" | head -4 | sed 's/^/   /'
done
sleep 0.3; kill $TD 2>/dev/null || true; wait $TD 2>/dev/null || true
rm -f /tmp/trace.$$
echo "== pcap written: $PCAP"
