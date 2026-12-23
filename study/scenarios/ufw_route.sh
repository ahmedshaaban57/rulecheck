#!/bin/sh
# Upstream observation: ufw 0.36.2 route (forward) rules, loaded only inside the fw namespace.
# Questions: in which order do ufw route rules match (append vs insert); what does the FORWARD chain that
# ufw generates look like (jumps into ufw-* chains); what passes with "deny routed" and no route rules
# (ufw's before.rules); what does `ufw route deny` compile to (DROP) vs `reject`.
. "$(dirname "$0")/lib.sh"
OUT=${NETSIM_UFW_OUT:-}
lab_up
UFW="ip netns exec $F ufw"
echo "== ufw version"; ufw version | head -1
echo "== /etc/default/ufw: $(grep -E '^(IPV6|DEFAULT_FORWARD_POLICY)=' /etc/default/ufw | tr '\n' ' ')"
ping_probe() { if ip netns exec $S ping -c1 -W1 10.30.0.10 >/dev/null 2>&1; then echo "probe 10.10.0.25 -> 10.30.0.10 icmp echo = REPLY"; else echo "probe 10.10.0.25 -> 10.30.0.10 icmp echo = NO REPLY"; fi; }
show() {  # $1 = label
  echo "-- ufw status numbered"; $UFW status numbered | sed 's/^/   /'
  echo "-- iptables -S FORWARD and ufw-user-forward"; ip netns exec $F iptables -S FORWARD | sed 's/^/   /'
  ip netns exec $F iptables -S ufw-user-forward | sed 's/^/   /'
  echo "-- ufw-before-forward (from /etc/ufw/before.rules)"; ip netns exec $F iptables -S ufw-before-forward | sed 's/^/   /'
  [ -n "$OUT" ] && ip netns exec $F iptables-save > "$OUT/$1.iptables-save" || true
}
fresh() { $UFW --force reset >/dev/null; $UFW default deny incoming >/dev/null; $UFW default deny routed >/dev/null; $UFW --force enable >/dev/null; }

echo "== scenario: deny routed, no route rules"
fresh; probe; ping_probe; show no-route-rules

echo "== scenario: route allow staff->accounting 443, then route deny to accounting (appended)"
fresh
$UFW route allow proto tcp from 10.10.0.0/24 to 10.30.0.0/28 port 443 >/dev/null
$UFW route deny to 10.30.0.0/28 >/dev/null
probe; ping_probe; show allow-then-deny

echo "== scenario: same, but the deny inserted at position 1"
fresh
$UFW route allow proto tcp from 10.10.0.0/24 to 10.30.0.0/28 port 443 >/dev/null
$UFW route insert 1 deny to 10.30.0.0/28 >/dev/null
probe; ping_probe; show deny-inserted-first

echo "== scenario: route reject"
fresh
$UFW route reject proto tcp to 10.30.0.0/28 port 443 >/dev/null
ip netns exec $S python3 -I -c 'import socket;s=socket.socket();s.settimeout(1.0)
try: s.connect(("10.30.0.10",443)); r="CONNECTED"
except socket.timeout: r="TIMEOUT"
except ConnectionRefusedError: r="REFUSED (TCP reset)"
print("probe 10.10.0.25 -> 10.30.0.10:443 =", r)'
show reject

$UFW --force disable >/dev/null; $UFW --force reset >/dev/null
echo "== done (ufw disabled and reset; namespaces removed on exit)"
