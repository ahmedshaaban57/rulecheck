# Suite 4: parser fuzzing (2026-12-21 15:52:40)

seed 1, 2000 mutated inputs per format; in-process via netsim.cli.main (10 s SIGALRM guard) plus a subprocess sample (`python -m netsim`, 10 s timeout); elapsed 545.2 s

| format | cases | PASS | FAIL | NOT RUN | parsed (exit 0) | clean exit 2 | subprocess runs | kernel rejected | of which netsim unusable / caveated / line not read / confident (FAIL) |
|---|---|---|---|---|---|---|---|---|---|
| iptables-save | 2000 | 1991 | 9 | 0 | 965 | 1035 | 50 | 1294 of 2000 | 836 / 448 / 1 / 9 |
| nft | 2000 | 1991 | 9 | 0 | 761 | 1239 | 50 | 1516 of 1972 | 1057 / 450 / 0 / 9 |
| netsim | 2000 | 2000 | 0 | 0 | 765 | 1235 | 50 | n/a | n/a |
| aerleon | 2000 | 2000 | 0 | 0 | 943 | 1057 | 50 | n/a | n/a |
| cisco-ios | 2000 | 2000 | 0 | 0 | 1328 | 672 | 50 | n/a | n/a |
| cisco-asa | 2000 | 2000 | 0 | 0 | 1425 | 575 | 50 | n/a | n/a |
| junos | 2000 | 2000 | 0 | 0 | 1400 | 600 | 50 | n/a | n/a |
| panos | 2000 | 2000 | 0 | 0 | 1054 | 946 | 50 | n/a | n/a |

Totals: 16000 cases, PASS 15982, FAIL 18, NOT RUN 0; error messages longer than 600 characters (warning only): 14.

## Failure signatures (11)

### iptables-save | FAIL-confident-but-kernel-rejects | unknown option N  (x1)
- seed 1/iptables-save/693, op insert, from gen_netfilter:iptables:903, argv `analyze --config <dir>/config.txt --input-format iptables-save`
- repro file: tests/hard/results/fuzz-repros/iptables_save_FAIL_confident_but_kernel_rejects_unknown_opti_1_iptables-save_693.txt
```
iptables-restore v1.8.10 (nf_tables): unknown option "--log-prefaccess-listix"
Error occurred at line: 12
Try `iptables-restore -h' or 'iptables-restore --help' for more information.
```
minimised input:
```
(not reproducible in the minimiser)
```

### iptables-save | FAIL-confident-but-kernel-rejects | bad rate N'  (x1)
- seed 1/iptables-save/704, op huge, from fixtures/ufw/current.rules, argv `export --config <dir>/config.txt --format cisco-ios --input-format iptables-save`
- repro file: tests/hard/results/fuzz-repros/iptables_save_FAIL_confident_but_kernel_rejects_bad_rate_N__1_iptables-save_704.txt
```
iptables-restore v1.8.10 (nf_tables): bad rate "4294967296/min"'
Error occurred at line: 64
Try `iptables-restore -h' or 'iptables-restore --help' for more information.
```
minimised input:
```
(not reproducible in the minimiser)
```

### iptables-save | FAIL-confident-but-kernel-rejects | host/network N not found  (x1)
- seed 1/iptables-save/740, op badcidr, from fixtures/ufw/current.rules, argv `analyze --config <dir>/config.txt --input-format iptables-save`
- repro file: tests/hard/results/fuzz-repros/iptables_save_FAIL_confident_but_kernel_rejects_host_network_1_iptables-save_740.txt
```
iptables-restore v1.8.10 (nf_tables): host/network `10.0.0.1-10.0.0.0' not found
Error occurred at line: 82
Try `iptables-restore -h' or 'iptables-restore --help' for more information.
```
minimised input:
```
(not reproducible in the minimiser)
```

### iptables-save | FAIL-confident-but-kernel-rejects | line N failed  (x3)
- seed 1/iptables-save/777, op longline, from fixtures/ufw/proposed.rules, argv `analyze --config <dir>/config.txt --input-format iptables-save`
- repro file: tests/hard/results/fuzz-repros/iptables_save_FAIL_confident_but_kernel_rejects_line_N_faile_1_iptables-save_777.txt.head (first 2000 of 1004870 bytes)
```
iptables-restore: line 2 failed
```
minimised input:
```
(not reproducible in the minimiser)
```

### iptables-save | FAIL-confident-but-kernel-rejects | Parameter too long!  (x2)
- seed 1/iptables-save/927, op nest, from gen_netfilter:iptables:903, argv `analyze --config <dir>/config.txt --input-format iptables-save`
- repro file: tests/hard/results/fuzz-repros/iptables_save_FAIL_confident_but_kernel_rejects_Parameter_to_1_iptables-save_927.txt
```
iptables-restore v1.8.10 (nf_tables): Parameter too long!
Error occurred at line: 10
Try `iptables-restore -h' or 'iptables-restore --help' for more information.
```
minimised input:
```
(not reproducible in the minimiser)
```

### iptables-save | FAIL-confident-but-kernel-rejects | invalid mask N specified  (x1)
- seed 1/iptables-save/1676, op badcidr, from fixtures/ufw/current.rules, argv `analyze --config <dir>/config.txt --input-format iptables-save`
- repro file: tests/hard/results/fuzz-repros/iptables_save_FAIL_confident_but_kernel_rejects_invalid_mask_1_iptables-save_1676.txt
```
iptables-restore v1.8.10 (nf_tables): invalid mask `129' specified
Error occurred at line: 81
Try `iptables-restore -h' or 'iptables-restore --help' for more information.
```
minimised input:
```
(not reproducible in the minimiser)
```

### nft | FAIL-confident-but-kernel-rejects | Error: syntax error, unexpected accept  (x4)
- seed 1/nft/627, op keyword, from gen_netfilter:nft:909, argv `analyze --config <dir>/config.txt --input-format nft`
- repro file: tests/hard/results/fuzz-repros/nft_FAIL_confident_but_kernel_rejects_Error_syntax_error_une_1_nft_627.txt
```
/tmp/nsfuzz-q35zuokl/case/config.txt:21:53-58: Error: syntax error, unexpected accept
    type nat hook prerouting priority dstnat; polcy accept;
                                                    ^^^^^^
```
minimised input:
```
(not reproducible in the minimiser)
```

### nft | FAIL-confident-but-kernel-rejects | Error: syntax error, unexpected /, expecting comma or '}'  (x1)
- seed 1/nft/730, op badcidr, from gen_netfilter:nft:907, argv `analyze --config <dir>/config.txt --input-format nft`
- repro file: tests/hard/results/fuzz-repros/nft_FAIL_confident_but_kernel_rejects_Error_syntax_error_une_1_nft_730.txt
```
/tmp/nsfuzz-q35zuokl/case/config.txt:7:32-32: Error: syntax error, unexpected /, expecting comma or '}'
    ip saddr { 10.2.66.101/32, /24, 10.2.67.0/24 } counter accept comment "mon93"
                               ^
```
minimised input:
```
(not reproducible in the minimiser)
```

### nft | FAIL-confident-but-kernel-rejects | Error: invalid priority expression value in this context.  (x1)
- seed 1/nft/929, op huge, from tests/data/aerleon-1.18.0/ipv6_family/v6only_inet.nft, argv `analyze --config <dir>/config.txt --input-format nft`
- repro file: tests/hard/results/fuzz-repros/nft_FAIL_confident_but_kernel_rejects_Error_invalid_priority_1_nft_929.txt
```
/tmp/nsfuzz-q35zuokl/case/config.txt:12:34-68: Error: invalid priority expression value in this context.
        type filter hook forward priority 99999999999999999999999999; policy drop;
                                 ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
```
minimised input:
```
(not reproducible in the minimiser)
```

### nft | FAIL-confident-but-kernel-rejects | Error: syntax error, unexpected string, expecting comma or '  (x2)
- seed 1/nft/1276, op badcidr, from gen_netfilter:nft:907, argv `analyze --config <dir>/config.txt --input-format nft`
- repro file: tests/hard/results/fuzz-repros/nft_FAIL_confident_but_kernel_rejects_Error_syntax_error_une_1_nft_1276.txt
```
/tmp/nsfuzz-q35zuokl/case/config.txt:7:23-25: Error: syntax error, unexpected string, expecting comma or '}'
    ip saddr { fe80::1::2/64, 10.1.3.0/24, 10.2.67.0/24 } counter accept comment "mon93"
                      ^^^
```
minimised input:
```
(not reproducible in the minimiser)
```

### nft | FAIL-confident-but-kernel-rejects | Error: syntax error, unexpected string  (x1)
- seed 1/nft/1423, op keyword, from gen_netfilter:nft:907, argv `analyze --config <dir>/config.txt --input-format nft`
- repro file: tests/hard/results/fuzz-repros/nft_FAIL_confident_but_kernel_rejects_Error_syntax_error_une_1_nft_1423.txt
```
/tmp/nsfuzz-q35zuokl/case/config.txt:8:31-35: Error: syntax error, unexpected string
    ip daddr 10.2.0.0/16 icmp dport 21 counter drop comment "ssh98"
                              ^^^^^
```
minimised input:
```
(not reproducible in the minimiser)
```
