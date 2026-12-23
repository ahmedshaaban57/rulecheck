#!/bin/sh
# Upstream observation: Aerleon 1.18.0 and UDP replies.
# Question: an Aerleon term accepts staff -> DNS server udp/53. With the usual iptables
# return-traffic term (protocol tcp, option tcp-established), does the DNS reply get back?
# Does adding a udp term with option "established" fix it, and what does nftables output do?
# Aerleon output is loaded unmodified into an isolated namespace lab (RuleCheck Lab.load_raw);
# a UDP datagram 10.10.0.25 -> 10.30.0.2:53 is sent and the destination echoes it.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W=$(mktemp -d)
mkdir -p "$W/tcp_only/pol" "$W/with_udp/pol"
cp "$ROOT/study/aerleon/policies_return/pol/office_current.yaml" "$W/tcp_only/pol/"
python3 - "$W" <<'PY'
import sys
w = sys.argv[1]
src = open(f"{w}/tcp_only/pol/office_current.yaml").read()
extra = """      - name: allow-return-udp
        protocol: udp
        option: established
        action: accept
"""
anchor = "      - name: allow-staff-acct-https\n"
open(f"{w}/with_udp/pol/office_current.yaml", "w").write(src.replace(anchor, extra + anchor, 1))
PY
for v in tcp_only with_udp; do
  "$ROOT/tools/aerleon-venv/bin/aclgen" --base_directory "$W/$v" --definitions_directory "$ROOT/study/aerleon/def" \
      --output_directory "$W/out_$v" >/dev/null 2>&1
done
echo "== aerleon version: $("$ROOT/tools/aerleon-venv/bin/pip" show aerleon 2>/dev/null | grep ^Version)"
cd "$ROOT"
python3 - "$W" <<'PY'
import sys
from rulecheck.config import parse_requirement
from rulecheck.lab import Lab
w = sys.argv[1]
req = parse_requirement({"id": "staff-dns", "src": "10.10.0.25", "dst": "10.30.0.2", "protocol": "udp", "port": 53}, 1)
for label, path, engine in [
    ("iptables, return term tcp-established only", f"{w}/out_tcp_only/office_current", "iptables"),
    ("iptables, plus udp term with option established", f"{w}/out_with_udp/office_current", "iptables"),
    ("nftables, return term tcp-established only", f"{w}/out_tcp_only/office_current.nft", "nft"),
]:
    text = open(path).read()
    stateful = [l.strip() for l in text.splitlines() if "ESTABLISHED" in l or "established" in l]
    dns = [l.strip() for l in text.splitlines() if "53" in l]
    with Lab(engine, connect_timeout=1.0) as lab:
        lab.load_raw(text)
        r = lab.probe(req)
    print(f"== {label}")
    print(f"   stateful lines: {stateful}")
    print(f"   dns lines: {dns}")
    print(f"   10.10.0.25 -> 10.30.0.2 udp/53: {r.outcome.upper()}; request forwarded={r.request_forwarded} ({r.detail})")
PY
rm -rf "$W"
