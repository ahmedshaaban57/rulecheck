#!/bin/sh
# Ground-truth observation: which destination does netfilter's FORWARD filter see for DNAT'ed traffic?
# A web server 10.30.0.10:8443 is published as 203.0.113.10:443 (nat PREROUTING DNAT). Two candidate
# FORWARD rules: one written for the public address (203.0.113.10 tcp/443), one for the translated
# address (10.30.0.10 tcp/8443). Each ruleset is loaded unmodified (iptables-nft and nft) into an
# isolated namespace lab; a client sends to 203.0.113.10:443, the server listens on 10.30.0.10:8443.
# Also checks SNAT: the source address the server sees. RuleCheck's predictions are printed alongside.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
python3 - <<'PY'
from rulecheck.config import flow_requirement
from rulecheck.engine import evaluate
from rulecheck.importers import import_iptables, import_nft
from rulecheck.lab import Lab
from rulecheck.nat import nat_findings

NAT_IPT = ["-t nat -A PREROUTING -d 203.0.113.10/32 -p tcp --dport 443 -j DNAT --to-destination 10.30.0.10:8443",
           "-t nat -A POSTROUTING -s 198.51.100.0/24 -j SNAT --to-source 10.30.0.1"]
RULES = {"public-address rule": "-A FORWARD -d 203.0.113.10/32 -p tcp --dport 443 -m comment --comment fw-rule -j ACCEPT",
         "translated-address rule": "-A FORWARD -d 10.30.0.10/32 -p tcp --dport 8443 -m comment --comment fw-rule -j ACCEPT"}
NFT = """table ip t {{
  chain pre {{
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr 203.0.113.10 tcp dport 443 dnat to 10.30.0.10:8443
  }}
  chain post {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 198.51.100.0/24 snat to 10.30.0.1
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    {rule} counter accept comment "fw-rule"
  }}
}}
"""
NFT_RULES = {"public-address rule": "ip daddr 203.0.113.10 tcp dport 443",
             "translated-address rule": "ip daddr 10.30.0.10 tcp dport 8443"}
req = flow_requirement("web", "198.51.100.7", "203.0.113.10", "tcp", 443)
for name, rule in RULES.items():
    ipt_text = "\n".join(["-P FORWARD DROP",
                          "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"] + NAT_IPT + [rule])
    save = "*nat\n" + "\n".join(l[len("-t nat "):] for l in NAT_IPT) + "\nCOMMIT\n*filter\n:FORWARD DROP [0:0]\n" + \
           "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n" + rule + "\nCOMMIT\n"
    for engine, text, cfg in (("iptables", ipt_text, import_iptables(save)),
                              ("nft", NFT.format(rule=NFT_RULES[name]), import_nft(NFT.format(rule=NFT_RULES[name])))):
        pred = evaluate(cfg, req)
        with Lab(engine, connect_timeout=1.0) as lab:
            lab.load_raw(text)
            r = lab.probe(req, ("10.30.0.10", 8443))
        print(f"== {name}, {engine}: client 198.51.100.7 -> 203.0.113.10:443")
        print(f"   observed: {r.outcome.upper()} ({r.detail.split(' (sent')[0]}); request forwarded={r.request_forwarded}; "
              f"server saw source {r.seen_src}")
        print(f"   RuleCheck  : {pred.outcome.upper()} by {pred.rule_label}; {pred.nat_summary()}")
        for rr, ids, why in nat_findings(cfg):
            print(f"   rulecheck analyze: {rr.id} {why[:110]}")
PY
