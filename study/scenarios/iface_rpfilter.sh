#!/bin/sh
# Upstream observation: Linux netfilter (iptables-nft 1.8.10) interface matches vs netsim's routing assumption.
# netsim models "-i eth9" as "source address is routed via eth9" (fixtures/datacenter/interfaces.json).
# Question: does the kernel's -i match agree for normal traffic, and what happens to a packet whose
# source address belongs behind eth9 but which arrives on eth0 (spoofed), with rp_filter off and strict?
# Everything runs in throwaway namespaces ns-*-$$; nothing touches the host.
set -eu
T=$$; A=nsA-$T; J=nsJ-$T; D=nsD-$T; F=nsF-$T
cleanup() { for n in $A $J $D $F; do ip netns del $n 2>/dev/null || true; done; }
trap cleanup EXIT
for n in $A $J $D $F; do ip netns add $n; ip -n $n link set lo up; done
ip link add a0 netns $A type veth peer name eth0 netns $F
ip link add j0 netns $J type veth peer name eth9 netns $F
ip link add d0 netns $D type veth peer name eth1 netns $F
ip -n $F addr add 10.50.0.1/16 dev eth0;  ip -n $A addr add 10.50.0.10/16 dev a0
ip -n $F addr add 10.50.8.1/24 dev eth9;  ip -n $J addr add 10.50.8.4/24 dev j0
ip -n $F addr add 192.0.2.1/24 dev eth1;  ip -n $D addr add 192.0.2.10/24 dev d0
for x in "$A a0" "$J j0" "$D d0" "$F eth0" "$F eth9" "$F eth1"; do set -- $x; ip -n $1 link set $2 up; done
ip -n $A route add default via 10.50.0.1; ip -n $J route add default via 10.50.8.1; ip -n $D route add default via 192.0.2.1
ip netns exec $F sysctl -qw net.ipv4.ip_forward=1
# a second source address on A that belongs to the eth9 network (spoofing case)
ip -n $A addr add 10.50.8.99/32 dev a0
ip netns exec $F iptables-restore <<'IPT'
*filter
:FORWARD DROP [0:0]
-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment return -j ACCEPT
-A FORWARD -i eth9 -p tcp -m tcp --dport 22 -m comment --comment oob-ssh -j ACCEPT
-A FORWARD -m comment --comment default-deny -j DROP
COMMIT
IPT
ip netns exec $D python3 -I -c '
import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("192.0.2.10", 22)); s.listen(8)
while True:
    c,_=s.accept(); c.close()' & L=$!
sleep 0.4
probe() { # $1 ns, $2 source ip
  ip netns exec $1 python3 -I -c '
import socket,sys; s=socket.socket(); s.settimeout(1.0); s.bind((sys.argv[1],0))
try: s.connect(("192.0.2.10",22)); print("connected")
except socket.timeout: print("timeout")
except OSError as e: print("error:"+str(e))' "$2"; }
counters() { ip netns exec $F iptables -L FORWARD -v -n -x | awk 'NR>2 && /\/\*/ {match($0,/\/\* [^*]* \*\//); print "      " substr($0,RSTART+3,RLENGTH-6) "=" $1}' | tr '\n' ' '; echo; }
reset() { ip netns exec $F iptables -Z FORWARD; ip netns exec $F conntrack -F 2>/dev/null || true; }
echo "== iptables $(ip netns exec $F iptables --version)"
echo "== interfaces map assumed by netsim: eth0=10.50.0.0/16 eth9=10.50.8.0/24 eth1=default"
for rp in 0 1; do
  for x in eth0 eth9 all default; do ip netns exec $F sysctl -qw net.ipv4.conf.$x.rp_filter=$rp; done
  echo "== rp_filter=$rp"
  reset; echo "   10.50.8.4  via eth9 (jump host)        : $(probe $J 10.50.8.4)"; counters
  reset; echo "   10.50.0.10 via eth0 (web host)         : $(probe $A 10.50.0.10)"; counters
  reset; echo "   10.50.8.99 via eth0 (spoofed eth9 addr): $(probe $A 10.50.8.99)"; counters
done
kill $L 2>/dev/null || true
