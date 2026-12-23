# Wrong SAFE verdicts, found and fixed 2026-12-23

Found on commit 00b43ce. The "kernel" column is a real TCP connection between network namespaces through a router that
loaded the file (Linux 6.18). The Cisco rows were not run on a device: they follow from what the commands mean.

| Change | Before the fix | Kernel | Now |
|---|---|---|---|
| iptables: `RELATED,ESTABLISHED -j ACCEPT` removed | SAFE, requirement "met" | staff to web:443 stops | UNSAFE with the requirement |
| nft: `ct state established,related accept` removed | SAFE | staff to web:443 stops | NEEDS A LOOK (compared without requirements) |
| DROP added in the raw or mangle table | SAFE, requirement "met" | staff to web:443 stops | NEEDS A LOOK |
| nft: DROP in a prerouting filter chain | SAFE | staff to web:443 stops | NEEDS A LOOK |
| INPUT: SSH opened to every address, or policy ACCEPT | SAFE | an outside network reaches SSH on the firewall | NEEDS A LOOK |
| INPUT: the SSH rule removed | SAFE | nobody reaches SSH on the firewall | NEEDS A LOOK |
| OUTPUT policy DROP | SAFE | the firewall's own replies stop | NEEDS A LOOK |
| Cisco IOS: `ip access-group` removed or its direction changed | SAFE | not run | NEEDS A LOOK |
| Cisco ASA: `access-group` removed | SAFE | not run | NEEDS A LOOK |
| Cisco IOS: `established` entry removed | SAFE | not run | NEEDS A LOOK |

Why the hard tests missed it: they compare the decision for a connection's first forwarded packet, which was right.
Nothing asked whether SAFE was right for the whole file.

New tests: `tests/test_false_safe.py` (these cases, their reverse, and harmless edits that must stay SAFE) and
`tests/hard/reply_suite.py` (random rulesets with connection-state rules, whole TCP connections on the kernel):
seeds 2 and 3, 200 rulesets, 400 connections, 0 disagreements; 52 of those connections fail only because of packets
after the first one.
