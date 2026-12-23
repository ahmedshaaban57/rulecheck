#!/bin/sh
# Upstream observation: do netfilter's ICMP code matches decide a forwarded ICMP message by type AND code, as
# netsim models them (type * 256 + code)? nft `icmp type X icmp code Y`, nft code names, iptables
# `--icmp-type T/C` and iptables names (port-unreachable). Also: what does `ct state invalid drop` (firewalld,
# many hand-written rulesets) do to an ICMP error that belongs to no connection? Only the lab namespaces are touched.
. "$(dirname "$0")/lib.sh"
lab_up
FW="ip netns exec $F"
ip netns exec $D python3 -I -c 'import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP);s.bind(("10.30.0.10",0))
while 1:
    d,p=s.recvfrom(2048);h=(d[0]&15)*4
    if d[h+8:h+20]==b"netsim-probe": print("dst got %s %d/%d" % (p[0],d[h],d[h+1]),flush=True)' > /tmp/netsim-icmp-rx.$$ 2>&1 &
sleep 0.3
send() {  # $1 type, $2 code: one ICMP message 10.10.0.25 -> 10.30.0.10, then what the destination received
  ip netns exec $S python3 -I -c 'import socket,struct,sys
def cs(b):
    s=sum(struct.unpack("!%dH"%(len(b)//2),b));s=(s>>16)+(s&65535);s+=s>>16;return ~s&65535
t,c=int(sys.argv[1]),int(sys.argv[2]);b=b"netsim-probe";h=struct.pack("!BBHI",t,c,0,0)
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP);s.bind(("10.10.0.25",0))
s.sendto(struct.pack("!BBHI",t,c,cs(h+b),0)+b,("10.30.0.10",0))' "$1" "$2"
  sleep 0.4
  if grep -q "dst got 10.10.0.25 $1/$2\$" /tmp/netsim-icmp-rx.$$; then r=ARRIVED; else r=BLOCKED; fi
  : > /tmp/netsim-icmp-rx.$$
  echo "icmp $1/$2 10.10.0.25 -> 10.30.0.10 = $r"
}
probe_all() { send 3 4; send 3 3; send 3 13; send 8 0; send 11 0; }
nft_load() { $FW nft flush ruleset; printf '%s\n' "$1" | $FW nft -f -; }
echo "== A: nft, accept icmp type 3 code 4 and code admin-prohibited (13) by name, policy drop"
nft_load 'table ip t { chain f {
  type filter hook forward priority 0; policy drop;
  icmp type destination-unreachable icmp code { 4, admin-prohibited } accept
}
}'
$FW nft list chain ip t f | grep icmp | sed 's/^/   ruleset: /'
probe_all
echo "== B: nft, drop icmp code 3 of any type, then accept all icmp"
nft_load 'table ip t { chain f {
  type filter hook forward priority 0; policy drop;
  icmp code 3 drop
  meta l4proto icmp accept
}
}'
probe_all
echo "== C: iptables, --icmp-type 3/4 and --icmp-type port-unreachable (a name for 3/3), policy DROP"
$FW nft flush ruleset
$FW iptables -P FORWARD DROP
$FW iptables -A FORWARD -p icmp --icmp-type 3/4 -j ACCEPT
$FW iptables -A FORWARD -p icmp --icmp-type port-unreachable -j ACCEPT
$FW iptables-save | grep icmp | sed 's/^/   iptables-save: /'
probe_all
echo "== D: nft, ct state invalid drop before accepting icmp type 3 (firewalld's forward chain does this)"
$FW iptables -F FORWARD; $FW iptables -P FORWARD ACCEPT; $FW nft flush ruleset
nft_load 'table ip t { chain f {
  type filter hook forward priority 0; policy drop;
  ct state invalid counter drop
  icmp type destination-unreachable accept
  icmp type echo-request accept
}
}'
probe_all
$FW nft list chain ip t f | grep invalid | sed 's/^/   counter: /'
rm -f /tmp/netsim-icmp-rx.$$
echo "== done"
