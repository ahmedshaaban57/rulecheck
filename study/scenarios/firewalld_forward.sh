#!/bin/sh
# Upstream observation: firewalld 2.1.1 (nftables backend) forwarding between two zones, running ONLY inside
# the fw namespace (its own firewalld process; the host namespace is never touched).
# Questions: does a rich-rule reject/drop beat a service allow in the same zone; what does policy
# (inter-zone) traffic do by default; which table/chain does the forward decision live in.
. "$(dirname "$0")/lib.sh"
lab_up
FW="ip netns exec $F"
$FW firewalld --nofork --nopid >/tmp/netsim-firewalld.$$.log 2>&1 &
FWPID=$!
trap 'kill $FWPID 2>/dev/null; cleanup' EXIT
for i in 1 2 3 4 5 6 7 8 9 10; do $FW firewall-cmd --state >/dev/null 2>&1 && break; sleep 1; done
echo "== firewalld version"; $FW firewall-cmd --version
echo "== state: $($FW firewall-cmd --state)  backend: $(grep ^FirewallBackend /etc/firewalld/firewalld.conf)"
probe() {  # connect() outcome, distinguishing a silent drop from an ICMP reject
  ip netns exec $S python3 -I -c 'import socket;s=socket.socket();s.settimeout(1.0)
try: s.connect(("10.30.0.10",443)); r="CONNECTED"
except socket.timeout: r="TIMEOUT (silent drop)"
except ConnectionRefusedError: r="REFUSED (TCP reset)"
except OSError as e: r="ERROR %s (%s)" % (e.errno, e.strerror)
print("probe 10.10.0.25 -> 10.30.0.10:443 =", r)'
}
CMD="$FW firewall-cmd"
$CMD --permanent --delete-policy=pub2int >/dev/null 2>&1 || true   # persistent config from an earlier run
assign() { $CMD --permanent --zone=public --change-interface=fs >/dev/null; $CMD --permanent --zone=internal --change-interface=fd >/dev/null
  $CMD --reload >/dev/null; sleep 1; }
assign
show() { echo "-- zones"; $CMD --get-active-zones | sed 's/^/   /'; echo "-- policies"; $CMD --get-policies | sed 's/^/   /'
  echo "-- nft ruleset (forward-relevant chains)"; $FW nft list ruleset | grep -E "chain (filter_FORWARD|filter_FWD)|policy|jump|accept|drop|reject" | sed 's/^/   /' | grep -v -E "mangle_|nat_|raw_|filter_INPUT|filter_OUTPUT|filter_IN_|filter_OUT|type nat|type route" | head -70; }
echo "== scenario: no policy between zones (default)"
probe; show
echo "== scenario: policy allowing public -> internal tcp/443 only"
$CMD --permanent --new-policy=pub2int >/dev/null; $CMD --permanent --policy=pub2int --add-ingress-zone=public >/dev/null
$CMD --permanent --policy=pub2int --add-egress-zone=internal >/dev/null
$CMD --permanent --policy=pub2int --add-rich-rule='rule family="ipv4" destination address="10.30.0.0/28" port port="443" protocol="tcp" accept' >/dev/null
$CMD --permanent --policy=pub2int --set-target=CONTINUE >/dev/null
assign
probe; show
echo "== scenario: add a rich-rule drop for staff on the same policy (rich rules: deny is checked before allow)"
$CMD --permanent --policy=pub2int --add-rich-rule='rule family="ipv4" source address="10.10.0.0/24" destination address="10.30.0.0/28" port port="443" protocol="tcp" drop' >/dev/null
assign
probe; show
$FW nft list ruleset > "${NETSIM_FWD_OUT:-/dev/null}" 2>/dev/null || true
$CMD --permanent --delete-policy=pub2int >/dev/null 2>&1 || true
$CMD --permanent --zone=public --remove-interface=fs >/dev/null 2>&1 || true
$CMD --permanent --zone=public --remove-interface=fd >/dev/null 2>&1 || true
$CMD --permanent --zone=internal --remove-interface=fd >/dev/null 2>&1 || true
echo "== done (the temporary firewalld config for this run was removed)"
