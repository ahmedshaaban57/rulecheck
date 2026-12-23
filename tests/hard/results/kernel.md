# Suite 2: Linux kernel ground truth (2026-12-21 15:44:07)

seed 1, n=1000 rulesets per format, 24 packets each; kernel 6.18.44-fc-v3140, iptables v1.8.10 (nf_tables), nftables v1.0.9 (Old Doc Yak #3); IPv6 in kernel: False; elapsed 267.4 s

| class | rulesets | PASS | FAIL | NOT RUN | packets | agree | disagree | netsim unknown | kernel fwd/drop | reason |
|---|---|---|---|---|---|---|---|---|---|---|
| iptables-v4 | 1000 | 1000 | 0 | 0 | 24000 | 15869 | 0 | 8131 | 9406/14594 |  |
| iptables-v4-newicmp | 100 | 100 | 0 | 0 | 2400 | 1585 | 0 | 815 | 1348/1052 |  |
| iptables-v4-nat | 200 | 200 | 0 | 0 | 4800 | 3771 | 0 | 1029 | 1920/2880 |  |
| iptables-v6 | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 0 | 0/0 | cloud kernel has no IPv6; run in WSL |
| nft-v4 | 1000 | 1000 | 0 | 0 | 24000 | 11911 | 0 | 12089 | 9656/14344 |  |
| nft-v4-newicmp | 100 | 100 | 0 | 0 | 2400 | 1009 | 0 | 1391 | 1361/1039 |  |
| nft-v4-nat | 200 | 200 | 0 | 0 | 4800 | 2200 | 0 | 2600 | 2238/2562 |  |
| nft-v6 | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 0 | 0/0 | cloud kernel has no IPv6; run in WSL |

Totals: 2800 rulesets, PASS 2600, FAIL 0, NOT RUN 200; 62400 packets compared, 36345 agree, 0 disagree, 26055 netsim-unknown (not a failure), 0 timing flakes re-sent.

