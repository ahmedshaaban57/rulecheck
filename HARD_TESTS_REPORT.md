# Hard tests report

Phase 3 of the build plan. Every check compares RuleCheck with something that does not share its code. Every
case ends as PASS, FAIL (with a root cause) or NOT RUN (with the reason). Raw results:
`tests/hard/results/*.json` and the per-suite sections `tests/hard/results/*.md`. Run them again with
`python3 tests/hard/run_hard.py [batfish|kernel|mutation|fuzz|scale]` (Batfish on localhost:9996, root for
the kernel suite).

The first run (before the phase 4 fixes) found the bugs; the second run, after fixes B1-B11, is the
current state. Both are below, newest first.

## Current state: re-run after the phase 4 fixes (2026-12-21, seed 1)

| Suite | Cases | PASS | FAIL | NOT RUN | Change from the first run |
|---|---|---|---|---|---|
| 1. Batfish, 7 formats x 1,000 rulesets | 2,319,000 packet verdicts | 2,319,000 | 0 | 21,000 IPv6 packets (Batfish is IPv4-only) | unchanged: no disagreement |
| 2. Linux kernel, 2,800 rulesets (adds 200 "ICMP with connection state" rulesets) | 2,800 rulesets / 62,400 packets | 2,600 rulesets (36,345 packets agree, 0 disagree) | 0 | 200 IPv6 rulesets (no IPv6 in the cloud kernel) | the new ICMP class found bug B10 (39 rulesets failed before the fix) |
| 3. Mutation | 100 | 100 | 0 | 0 | unchanged |
| 4. Fuzzing, 16,000 hostile inputs | 16,000 | 15,982 | **18** | 0 | 3,402 -> 18 failures |
| 5. Scale | 18 runs | 18 | 0 | 0 | 10,000 rules now finish: diff about 35 s, about 300 MB (2026-12-24) |

Code versions: the Batfish, mutation and scale re-runs ran on the code after B9; the kernel re-run after B10
(its first try after B9 found B10); the fuzz re-run after B11. B10 and B11 change only connection-state ICMP
rules and one Cisco crash, which the Batfish generator does not produce.

Scale after the fixes (same machine): 500 rules diff 0.25 s / 32 MB; 5,000 rules diff 27-28 s / 212-218 MB,
analyze 8-9 s; 10,000 rules diff 105-113 s / 291-305 MB, compare 109-110 s, analyze 27 s / 93-101 MB. Since
2026-12-24, same machine size: 5,000 rules diff 10-11 s; 10,000 rules diff and compare 35-36 s, analyze 20-21 s, same memory.

### Bugs fixed in phase 4 (one PR each)

| Bug | Found by | Fix |
|---|---|---|
| B1 | fuzz | files that are not UTF-8 text exit 2 with a clear message (UTF-8, BOM and UTF-16 accepted) |
| B2 | fuzz | broken Aerleon YAML exits 2 with file:line:column |
| B3 | fuzz | iptables-save structure and option checks: exit 2 or an unsupported line, never a clean answer |
| B4 | fuzz | nft lexer and structure checks, same rule |
| B5 | fuzz | Junos nesting capped at 64 levels instead of exhausting memory |
| B6 | fuzz | PAN-OS (and deeply nested JSON) crashes |
| B7 | fuzz | the iptables line splitter was quadratic in the length of one word |
| B8 | scale | a phase 2b regression made diff 10x slower and 18x bigger in memory |
| B9 | review of B3/B4 | Windows (CRLF) files would have been refused; now read like Unix files |
| B10 | kernel re-run | `ctstate NEW` was treated as matching every ICMP message; conntrack puts only ICMP requests in NEW |
| B11 | fuzz re-run | a Cisco ACL line holding only a sequence number crashed |

### The 18 remaining fuzz failures (not fixed; root causes)

All are "RuleCheck gave an answer for a file the kernel's own tool refuses to load". RuleCheck's answer for the
forward rules it read is not wrong, but the file would not load, and RuleCheck should say so.

* 9 iptables-save: a typo inside a LOG rule's options (LOG never decides a packet, so RuleCheck skips it); a
  `--limit` rate of 4294967296/min (overflow); a reversed address range in `-m iprange`; a mask of /129; an
  over-long argument or line. Root cause: lines RuleCheck does not need for its answer are checked lightly.
* 9 nft: errors in the NAT chain header (`polcy accept`, a priority of 9999999999999), a set element that is
  only `/24` or `fe80::1::2/64`, and `icmp dport`. Root cause: the same light checking outside the forward
  rules, and a set-element check that accepts some malformed elements.

### What RuleCheck answers "unknown" in the kernel suite

36,345 packets agree with the kernel and 26,055 are "unknown" (none disagree). The generator deliberately
uses syntax RuleCheck does not model yet; the largest groups are address ranges and comma lists in one match
(`10.0.0.1-10.0.0.5`, `-s a,b`), CIDRs with host bits set (`10.1.2.3/24`), port 0, nft `log` statements, an
ACCEPT chain policy, marks, packet length and DSCP. These are coverage gaps, listed under limitations, not
wrong answers.

## First run (before the fixes)

### Summary (first run, 2026-12-20/21, cloud Linux, seed 1)

| Suite | Oracle | Cases | PASS | FAIL | NOT RUN |
|---|---|---|---|---|---|
| 1. Differential vs Batfish, 1,000 random rulesets per format x 7 formats | Batfish 2026.08.27 `testFilters` | 2,319,000 packet verdicts | 2,319,000 | 0 | 21,000 IPv6 packets (Batfish filters are IPv4 only) |
| 2. Real Linux kernel, 1,000 iptables + 1,000 nft + 400 NAT rulesets | kernel 6.18 netfilter in namespaces, real packets | 2,600 rulesets / 57,600 packets | 2,400 rulesets (48,467 packets agree, 0 disagree) | 0 | 200 IPv6 rulesets (the cloud kernel has no IPv6: WSL run on the morning list) |
| 3. Mutation: 100 known-bad changes to the realistic fixtures | independent brute-force evaluator | 100 | 100 | 0 (3 at first: a harness bug, fixed) | 0 |
| 4. Fuzzing the parsers, 2,000 hostile inputs per format x 8 formats | `iptables-restore --test`, `nft -c`, "no traceback, no hang" | 16,000 | 12,598 | **3,402** | 0 |
| 5. Scale: 500 / 5,000 / 10,000 rules | time and peak memory | 18 runs | 500 and 5,000 finish | **10,000-rule diff ran out of memory** | 0 |

RuleCheck answered "unknown" for 9,133 of the 57,600 kernel packets. That is by design and not counted as a pass:
the generator deliberately includes features RuleCheck does not model (marks, packet length, TOS/DSCP, RETURN,
conditional jumps, iprange, ACCEPT chain policy) and RuleCheck said so instead of guessing. The top reasons are in
`tests/hard/results/kernel.json` (`rulecheck_unknown_reasons`).

### Suite 1: Batfish

| format | rulesets | cases | PASS | FAIL | IPv6 NOT RUN |
|---|---|---|---|---|---|
| Cisco IOS | 1,000 | 419,800 | 419,800 | 0 | 3,000 |
| Cisco ASA | 1,000 | 419,900 | 419,900 | 0 | 3,000 |
| Junos | 1,000 | 419,900 | 419,900 | 0 | 3,000 |
| PAN-OS | 1,000 | 110,000 | 110,000 | 0 | 3,000 |
| iptables (the subset Batfish models) | 1,000 | 110,000 | 110,000 | 0 | 3,000 |
| Aerleon YAML -> aclgen cisco | 1,000 | 419,500 | 419,500 | 0 | 3,000 |
| Aerleon YAML -> aclgen juniper | 1,000 | 419,900 | 419,900 | 0 | 3,000 |

- nftables is not in this table: Batfish has no nftables grammar (docs/COMPETITOR_STUDY.md section 5). Its
  1,000 rulesets are checked against the kernel instead (suite 2).
- Known Batfish bugs (F17, F22-F24 in docs/evidence/FINDINGS.md, and the iptables gaps: multiport, `!`,
  REJECT) are kept out of the generator, so a disagreement would point at rulecheck.
- **Negative control:** `tests/hard/negative_control.py` flips RuleCheck's answer for TCP packets to odd ports.
  The same comparison then reports 8,800 disagreements out of 42,000 cases (Cisco IOS, 100 rulesets), so a
  zero means agreement, not a blind test.
- Packets are edge-biased (CIDR first/last address and +-1, port bounds and +-1, ICMP type/code +-1). PAN-OS
  and iptables need one Batfish node per ruleset and are slower, so they get 110 packets per ruleset; the
  others 419.

### Suite 2: Linux kernel

| class | rulesets | PASS | FAIL | NOT RUN | packets | agree | disagree | RuleCheck unknown |
|---|---|---|---|---|---|---|---|---|
| iptables IPv4 | 1,000 | 1,000 | 0 | 0 | 24,000 | 19,329 | 0 | 4,671 |
| iptables IPv4 + NAT | 200 | 200 | 0 | 0 | 4,800 | 4,680 | 0 | 120 |
| iptables IPv6 | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 0 |
| nft IPv4 | 1,000 | 1,000 | 0 | 0 | 24,000 | 19,802 | 0 | 4,198 |
| nft IPv4 + NAT | 200 | 200 | 0 | 0 | 4,800 | 4,656 | 0 | 144 |
| nft IPv6 | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 0 |

The kernel loads the original generated text (`iptables-restore`, `nft -f`); RuleCheck reads the same text
through its importers. 2,148 NAT translations were seen on the receiving side and matched RuleCheck's prediction.
IPv6: NOT RUN in the cloud (no IPv6 in this kernel). The harness runs them where IPv6 exists: morning list
item "run `sudo python3 tests/hard/run_hard.py kernel` in WSL".

**Laptop run, 2026-12-21 (WSL2 kernel 6.18.58, IPv6 present):** IPv4 2,600 of 2,600 rulesets PASS, 0 disagree,
the same as the cloud. IPv6: iptables-v6 22 PASS / 78 FAIL, nft-v6 35 PASS / 65 FAIL. Full output is in
[docs/evidence/kernel-wsl-2026-12-21.md](docs/evidence/kernel-wsl-2026-12-21.md). Root cause: the test lab, not rulecheck.
- The FAIL rulesets include a bare `-A FORWARD -p udp -j ACCEPT` that the kernel "dropped": the router namespace
  could not reach its IPv6 next hop. IPv6 finds a neighbour's MAC with ICMPv6 neighbour discovery, and the
  silent destination namespace drops all inbound IP (ARP is not IP, which is why IPv4 worked). Fixed by pinning
  the next hop's MAC (`ip -6 neigh ... nud permanent`).
- The suite now runs an accept-everything control per family each time it builds the lab. If any packet is
  lost, that family's rulesets are NOT RUN with the reason "lab could not forward", never PASS or FAIL.
- One ruleset (seed 13000007) was refused by ip6tables-restore: the generator put an IPv4 `iprange` into an IPv6
  ruleset. The generator now uses an IPv6 range for IPv6.
- IPv6 re-run after the fix: on the morning list, with `python3 tests/hard/kernel_suite.py --only v6` in WSL.

### Suite 3: mutation

100 effective mutations of the office, datacenter, Cisco IOS, ASA, Juniper, PAN-OS, NAT and dual-stack fixtures
(delete, swap, flip, move a deny up, widen/narrow a CIDR, port off-by-one, protocol, wildcard typo). PASS means
RuleCheck `diff` reports a changed region that contains a packet the mutation really changes (found by an
independent evaluator written for the test) and names the mutated rule. Result: 100 PASS (91 with the packet
found by the evaluator, 9 where the evaluator's sample missed it but RuleCheck's own example packet was confirmed
by the evaluator). 37 further mutations changed nothing (both the evaluator and RuleCheck agree) and are not counted.

The first run had 3 failures. Root cause: the test's packet sampler built IPv4 packets for ICMPv6 rules and
turned small integers into IPv4 addresses for IPv6 (`ipaddress.ip_address(1)`). A harness bug, fixed in the
suite; RuleCheck was right.

### Suite 4: fuzzing (the real bugs)

| format | cases | PASS | FAIL |
|---|---|---|---|
| iptables-save | 2,000 | 1,343 | 657 |
| nft | 2,000 | 1,581 | 419 |
| RuleCheck JSON | 2,000 | 1,727 | 273 |
| Aerleon YAML | 2,000 | 1,126 | 874 |
| Cisco IOS | 2,000 | 1,735 | 265 |
| Cisco ASA | 2,000 | 1,696 | 304 |
| Junos | 2,000 | 1,697 | 303 |
| PAN-OS | 2,000 | 1,693 | 307 |

Root causes (each is one phase 4 fix):

| Bug | What happened | Count | Root cause |
|---|---|---|---|
| B1 | Python traceback for any file that is not UTF-8 text, every format | 2,272 | `Path.read_text(encoding="utf-8")` with no error handling |
| B2 | Aerleon: traceback on broken YAML or wrong structure | ~550 | YAML errors and wrong types not caught; no structure check |
| B3 | iptables-save: a clean answer for files `iptables-restore` refuses (no COMMIT, unknown or incomplete options, bad masks/ports); a few ValueError/IndexError tracebacks; 37 "hangs" | 294 + 16 + 37 | the importer read the options it knows and skipped the rest without checking the file's structure; `shlex.split` is quadratic in the length of one word (B7) |
| B4 | nft: a clean answer for files `nft -c` refuses (unbalanced braces, stray tokens, two policies) | 128 | no structure check in the nft reader |
| B5 | Junos: MemoryError on deeply nested braces | 10 | each open block kept its full path, so memory grew with the square of the depth |
| B6 | PAN-OS: AttributeError/TypeError on elements that are not plain text | 3 (+ 2 found while fixing) | missing type checks |

### Suite 5: scale

Same machine, same day. RuleCheck JSON and iptables-save configs with the rule shape of study/perf/gen.py; the
proposed config moves one deny to the top and edits two rules.

| rules | command | RuleCheck JSON | iptables-save |
|---|---|---|---|
| 500 | diff | 4.0 s, 124 MB | 4.2 s, 125 MB |
| 500 | analyze | 0.3 s, 23 MB | 0.3 s, 24 MB |
| 5,000 | diff | 726 s, 7,986 MB | 772 s, 7,993 MB |
| 5,000 | compare | 785 s, 7,989 MB | 604 s, 7,995 MB |
| 5,000 | analyze | 10.0 s, 60 MB | 9.5 s, 64 MB |
| 10,000 | diff | killed: out of memory after 486 s at 13.4 GB | not run (same) |

Root cause (B8): a regression from phase 2b, not the engine. The verdict's "is an unsupported rule reachable?"
check enumerated every region of the whole config and kept them all in memory, even when the config has no
unsupported rule. 2,000 rules: diff 2.9 s / 76 MB before phase 2b, 30.7 s / 1.4 GB after.

## Addendum 2026-12-24: Docker, named sets and network requirements

- `tests/hard/gen_flow.py` writes Linux rulesets as programs: conditional jumps, RETURN, `goto`, policy ACCEPT, named sets,
  ranges, verdict maps, and a NAT chain reached the way Docker does it. `kernel_suite.py` runs them as the `-flow` and
  `-flownat` classes. `--only flow --n 260 --seed 21` and `--only flownat --n 260 --seed 22`: 390 rulesets, 9,360 packets,
  8,608 agree, 0 disagree, 752 unknown.
- The whole kernel suite (`--n 130 --seed 23`): 532 of 532 rulesets that could run pass, 12,768 packets, 0 disagree;
  26 IPv6 rulesets were not run (no IPv6 in this kernel).
- Fuzzing nft again found lines nft refuses that RuleCheck skipped with only a note: an unknown first word, a mistyped verdict
  or policy, an empty `{ }`, `icmp dport`, a backwards range. They now count as rules RuleCheck cannot read.
- Requirements about a network were compared with asking about every address in it: 2,010 random rulesets, four
  requirements each. This found one mistake (packets sent from the firewall's own address), fixed.
- Batfish was not available for this run. The Cisco, Juniper and PAN-OS readers were not changed.
- Fuzzing nft and iptables with seed 88 (300 inputs each) still leaves 6 files the kernel refuses and RuleCheck reads. The
  version before this change reads the same 6. They are typos such as an unknown reject type; the kernel would not load them.
