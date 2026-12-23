#!/bin/sh
# Upstream observation: firewalld (nftables backend) port forwarding (DNAT) to another host, running ONLY inside
# the fw namespace (its own firewalld process; the host namespace is never touched).
# Questions: which nft rules does a forward-port write; does the forwarded flow pass the forward filter when no
# inter-zone policy allows it; does a policy rich-rule drop for the translated destination stop it; what does a
# rich-rule forward-port with a source condition do for a source outside it; is transit traffic to another
# address on the forwarded port also rewritten (the dnat rule has no daddr match).
. "$(dirname "$0")/lib.sh"
lab_up
FW="ip netns exec $F"
$FW firewalld --nofork --nopid >/tmp/netsim-firewalld.$$.log 2>&1 &
FWPID=$!
trap 'kill $FWPID 2>/dev/null; cleanup' EXIT
for i in 1 2 3 4 5 6 7 8 9 10; do $FW firewall-cmd --state >/dev/null 2>&1 && break; sleep 1; done
echo "== firewalld version"; $FW firewall-cmd --version
echo "== state: $($FW firewall-cmd --state)  backend: $(grep ^FirewallBackend /etc/firewalld/firewalld.conf)"
OUT="${NETSIM_DNAT_OUT:-}"
probe() {  # $1 = dst ip, $2 = port: connect() outcome, telling a silent drop from an ICMP reject
  ip netns exec $S python3 -I -c 'import socket,sys;s=socket.socket();s.settimeout(1.0)
d=(sys.argv[1],int(sys.argv[2]))
try: s.connect(d); r="CONNECTED"
except socket.timeout: r="TIMEOUT (silent drop)"
except ConnectionRefusedError: r="REFUSED (TCP reset)"
except OSError as e: r="ERROR %s (%s)" % (e.errno, e.strerror)
print("probe 10.10.0.25 -> %s:%d =" % d, r)' "$1" "$2"
}
CMD="$FW firewall-cmd"
reset() {
  $CMD --permanent --delete-policy=pub2int >/dev/null 2>&1 || true
  for z in public internal; do
    for f in $($CMD --permanent --zone=$z --list-forward-ports 2>/dev/null); do $CMD --permanent --zone=$z --remove-forward-port="$f" >/dev/null; done
    $CMD --permanent --zone=$z --list-rich-rules 2>/dev/null | while read -r rr; do
      if [ -n "$rr" ]; then $CMD --permanent --zone=$z --remove-rich-rule="$rr" >/dev/null; fi; done
  done
}
assign() { $CMD --permanent --zone=public --change-interface=fs >/dev/null; $CMD --permanent --zone=internal --change-interface=fd >/dev/null
  $CMD --reload >/dev/null; sleep 1; }
show() {  # $1 = name of the ruleset dump
  echo "-- forward ports: public=[$($CMD --zone=public --list-forward-ports | tr '\n' ' ')] rich=[$($CMD --zone=public --list-rich-rules | tr '\n' ';')]"
  echo "-- nft ruleset: nat prerouting chains and forward-relevant filter rules"
  $FW nft list ruleset | grep -E "chain (nat_PREROUTING|nat_PRE_|filter_FORWARD|filter_FWD)|dnat|jump nat_|ct status|policy|reject|drop" \
    | grep -v -E "type (route|filter) hook (input|output)|mangle_|raw_" | sed 's/^/   /' | head -60
  if [ -n "$OUT" ]; then $FW nft list ruleset > "$OUT-$1.nft"; fi
}
reset
assign
echo "== scenario A: public forward-port tcp 8443 -> 10.30.0.10:443, no inter-zone policy"
$CMD --permanent --zone=public --add-forward-port=port=8443:proto=tcp:toport=443:toaddr=10.30.0.10 >/dev/null
assign
probe 10.10.0.1 8443; probe 10.30.0.10 443
probe 10.30.0.10 8443   # transit traffic to another host on the forwarded port (nothing listens on 8443)
show a
echo "== scenario B: A plus policy public -> internal with a rich-rule drop of tcp/443 to 10.30.0.0/28"
$CMD --permanent --new-policy=pub2int >/dev/null; $CMD --permanent --policy=pub2int --add-ingress-zone=public >/dev/null
$CMD --permanent --policy=pub2int --add-egress-zone=internal >/dev/null
$CMD --permanent --policy=pub2int --add-rich-rule='rule family="ipv4" destination address="10.30.0.0/28" port port="443" protocol="tcp" drop' >/dev/null
assign
probe 10.10.0.1 8443; probe 10.30.0.10 443; show b
echo "== scenario C: only a rich-rule forward-port for source 10.10.0.128/25 (the client 10.10.0.25 is outside it)"
reset
$CMD --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="10.10.0.128/25" forward-port port="8443" protocol="tcp" to-port="443" to-addr="10.30.0.10"' >/dev/null
assign
probe 10.10.0.1 8443; show c
echo "== scenario D: the same rich-rule forward-port for source 10.10.0.0/25 (the client is inside it)"
reset
$CMD --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="10.10.0.0/25" forward-port port="8443" protocol="tcp" to-port="443" to-addr="10.30.0.10"' >/dev/null
assign
probe 10.10.0.1 8443; show d
reset
$CMD --permanent --zone=public --remove-interface=fs >/dev/null 2>&1 || true
$CMD --permanent --zone=internal --remove-interface=fd >/dev/null 2>&1 || true
echo "== done (the temporary firewalld config for this run was removed)"
