# Shared helpers: three isolated namespaces (src, fw, dst). Never touches the host namespace.
set -eu
T=netsim-study-$$
S=$T-src; F=$T-fw; D=$T-dst
cleanup() { for n in $S $F $D; do ip netns pids $n 2>/dev/null | xargs -r kill -9 2>/dev/null || true; ip netns del $n 2>/dev/null || true; done; }
trap cleanup EXIT
lab_up() {
  for n in $S $F $D; do ip netns add $n; ip -n $n link set lo up; done
  ip link add s0 netns $S type veth peer name fs netns $F
  ip link add d0 netns $D type veth peer name fd netns $F
  for p in "$S s0" "$F fs" "$F fd" "$D d0"; do set -- $p; ip -n $1 link set $2 up; done
  ip -n $F addr add 10.10.0.1/24 dev fs; ip -n $S addr add 10.10.0.25/24 dev s0
  ip -n $F addr add 10.30.0.1/28 dev fd; ip -n $D addr add 10.30.0.10/28 dev d0
  ip -n $S route add default via 10.10.0.1; ip -n $D route add default via 10.30.0.1
  ip netns exec $F sysctl -qw net.ipv4.ip_forward=1
  ip netns exec $D python3 -I -c 'import socket;s=socket.socket();s.setsockopt(1,2,1);s.bind(("10.30.0.10",443));s.listen(8)
while 1: s.accept()[0].close()' &
  sleep 0.3
}
probe() {  # prints CONNECTED or TIMEOUT for 10.10.0.25 -> 10.30.0.10:443
  ip netns exec $S python3 -I -c 'import socket;s=socket.socket();s.settimeout(1.0)
try: s.connect(("10.30.0.10",443)); print("probe 10.10.0.25 -> 10.30.0.10:443 = CONNECTED")
except socket.timeout: print("probe 10.10.0.25 -> 10.30.0.10:443 = TIMEOUT")'
}
