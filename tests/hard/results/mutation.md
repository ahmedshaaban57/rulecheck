## Suite 3: mutation testing of `netsim diff`

100 effective mutations (seed 1, 160 tried): **100 PASS** (91 exact + 9 diff-only confirmed), **0 FAIL**, 37 equivalent (change nothing; counted separately, not as passes). Wall 14.0 s.

| operator | cases | PASS | DIFF-ONLY | FAIL |
|---|---|---|---|---|
| delete | 17 | 16 | 1 | 0 |
| flip | 12 | 10 | 2 | 0 |
| move-deny | 14 | 12 | 2 | 0 |
| narrow | 8 | 8 | 0 | 0 |
| port | 11 | 10 | 1 | 0 |
| proto | 9 | 9 | 0 | 0 |
| swap | 10 | 8 | 2 | 0 |
| widen | 9 | 9 | 0 | 0 |
| wildcard | 10 | 9 | 1 | 0 |

Cases per fixture: asa 7, asa-proposed 8, cisco 6, cisco-proposed 6, datacenter 15, datacenter-proposed 20, dualstack 4, dualstack-proposed 4, juniper 8, juniper-proposed 7, nat 2, nat-proposed 1, office 3, office-proposed 2, panos 2, panos-proposed 5

