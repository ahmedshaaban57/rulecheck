## Suite 1: differential vs Batfish

Batfish 2026.08.27.3685, seed 1, 1000 random rulesets per format, 100 rulesets per snapshot, wall 3210.2 s. A case is one (ruleset, IPv4 packet) pair: netsim's verdict (importer + `engine.evaluate`) against Batfish `testFilters` on the same ruleset text (Aerleon: netsim reads the YAML, Batfish reads the `aclgen` output).

| format | rulesets | packets/ruleset (min) | cases | PASS | FAIL | netsim unknown | NOT RUN (IPv4 no answer) | NOT RUN (IPv6) | decided by a rule (not default) | Batfish query s |
|---|---|---|---|---|---|---|---|---|---|---|
| cisco-ios | 1000 | 419 | 419800 | 419800 | 0 | 0 | 0 | 3000 | 273696 (65%) | 206 |
| cisco-asa | 1000 | 419 | 419900 | 419900 | 0 | 0 | 0 | 3000 | 268148 (63%) | 191 |
| junos | 1000 | 419 | 419900 | 419900 | 0 | 0 | 0 | 3000 | 276636 (65%) | 207 |
| panos | 1000 | 110 | 110000 | 110000 | 0 | 0 | 0 | 3000 | 90841 (82%) | 864 |
| iptables | 1000 | 110 | 110000 | 110000 | 0 | 0 | 0 | 3000 | 72487 (65%) | 836 |
| aerleon-cisco | 1000 | 418 | 419500 | 419500 | 0 | 0 | 0 | 3000 | 268555 (64%) | 205 |
| aerleon-juniper | 1000 | 419 | 419900 | 419900 | 0 | 0 | 0 | 3000 | 258573 (61%) | 210 |

Total: 2319000 cases, 2319000 PASS, 0 FAIL, 0 netsim unknown, 0 NOT RUN (IPv4), 21000 IPv6 packets NOT RUN (Batfish testFilters answers IPv4 headers only).

Packets: each batch shares one packet pool (one `testFilters` call per packet over all 100 filters): edge-biased packets drawn from each ruleset's own rules (CIDR first/last address +-1, port bounds +-1, ICMP type/code +-1) plus unbiased ones; every ruleset is evaluated on the whole pool. PAN-OS and iptables need one Batfish node per ruleset (about 1 s per packet per 100 nodes), so their pool is smaller (1 edge packet per ruleset + 10 random per batch) than the others (4 + 20).

* iptables: Batfish parse warnings / init issues: Convert warning (unimplemented): Do not support complicated iptables rules yet (nodes: 100)

