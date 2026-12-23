#!/bin/sh
# Upstream observation: iptables-nft (iptables 1.8.10, Ubuntu 1.8.10-3ubuntu2) with overlapping rules.
# Questions: which of two overlapping rules wins; can the operator see which rule (or the chain policy)
# decided; does zeroing counters work for rules with a comment match?
. "$(dirname "$0")/lib.sh"
lab_up
echo "== iptables --version"; iptables --version
IPT="ip netns exec $F iptables"
base() { $IPT -F FORWARD; $IPT -P FORWARD DROP; $IPT -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; }
DENY="-d 10.30.0.0/28 -m comment --comment broad-deny -j DROP"
ALLOW="-s 10.10.0.0/24 -d 10.30.0.0/28 -p tcp --dport 443 -m comment --comment staff-allow -j ACCEPT"
for order in deny-first allow-first neither; do
  base
  case $order in
    deny-first)  $IPT -A FORWARD $DENY;  $IPT -A FORWARD $ALLOW;;
    allow-first) $IPT -A FORWARD $ALLOW; $IPT -A FORWARD $DENY;;
  esac
  echo "== scenario: $order"
  probe
  $IPT -L FORWARD -v -n -x --line-numbers | sed 's/^/   /'
done
zero_after_traffic() {  # $1 = label, remaining = the accept rule's match arguments
  label=$1; shift
  base; $IPT -A FORWARD "$@" -j ACCEPT
  probe >/dev/null
  pk=$($IPT -L FORWARD -v -n -x | awk 'NR>2{printf "%s,", $1}')
  if out=$($IPT -Z FORWARD 2>&1); then r="OK"; else r="FAILED: $out"; fi
  echo "zero after traffic [$label] (rule packet counts before: $pk) -> $r"
}
echo "== zeroing counters (iptables -Z) before any traffic"
base; $IPT -A FORWARD $ALLOW
if $IPT -Z FORWARD; then echo "zero before traffic -> OK"; else echo "zero before traffic -> FAILED"; fi
echo "== zeroing counters (iptables -Z) after traffic has hit the rules"
zero_after_traffic "plain tcp dport"        -s 10.10.0.0/24 -p tcp --dport 443
zero_after_traffic "tcp dport + comment"    -s 10.10.0.0/24 -p tcp --dport 443 -m comment --comment staff-allow
zero_after_traffic "multiport"              -s 10.10.0.0/24 -p tcp -m multiport --dports 443
zero_after_traffic "multiport + comment"    -s 10.10.0.0/24 -p tcp -m multiport --dports 443 -m comment --comment staff-allow
