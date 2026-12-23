# Upstream findings (REA)

REA server: `rea-agents` 7.1.0 (MIT), launched as `tools/rea/node_modules/.bin/rea mcp` and called over
MCP stdio by `tools/rea_mcp.py` (official `mcp` Python SDK). The chat harness has no REA connector, so
this local client is the remedy. Every call's request and full response is in `docs/evidence/rea/NN-*.json`.
Nothing below comes from a simulated REA response.

Connectivity check: `docs/evidence/rea/00-list-tools.json` (285 tools, protocol 2025-11-25) and
`docs/evidence/rea/01-search-guidance.json` (read-only `search_guidance`, status `matches`).

## Upstream artifacts

| Product | Version | Artifact | SHA-256 | License | Used as |
|---|---|---|---|---|---|
| iptables (iptables-nft) | 1.8.10-3ubuntu2 | `iptables_1.8.10-3ubuntu2_amd64.deb` (Ubuntu noble) | d341e8ff…7c57840 | GPL-2.0+ | external tool driven by the lab; no code reused |
| nftables | 1.0.9 (installed 1.0.9-1ubuntu0.1; REA inspected the 1.0.9-1ubuntu0.2 .deb) | `nftables_1.0.9-1ubuntu0.2_amd64.deb` | f96a1152…9c6b7 | GPL-2.0 | external tool driven by the lab; no code reused |
| Linux netfilter (kernel) | 6.18.44 (container kernel) | running kernel | n/a | GPL-2.0 | evaluates the rules |
| Aerleon | 1.18.0 | `aerleon-1.18.0-py3-none-any.whl` (PyPI) | 24d3c931…68c4f8 (full value in 21-aerleon-wheel-inventory.json) | Apache-2.0 | external compiler for interop tests; no code reused |
| REA | rea-agents 7.1.0 (repo HEAD 1672d80e) | npm package | n/a | MIT | analysis tool |

The installed `/usr/sbin/xtables-nft-multi` has the same SHA-256 as the binary inside the inspected iptables
.deb (a1610dd7…762d), so the inspected package is the one that ran.

## F1. nftables: first match wins, and the trace names the deciding rule

* **Question:** When a broad drop precedes a specific accept, which wins, and can the operator see why?
* **Artifact / input:** nft 1.0.9 on kernel 6.18.44; `study/scenarios/nft_overlap.sh` runs three orderings
  (deny-first, allow-first, neither) in isolated namespaces, sending one TCP SYN 10.10.0.25 → 10.30.0.10:443.
* **REA tools:** `capture_process_scenario` (`docs/evidence/rea/10-nft-overlap-capture.json`,
  evidence `ev_82b224d4…`); `inspect_packet_capture` on the pcap written during the run
  (`docs/evidence/rea/12-nft-overlap-pcap.json`, pcap SHA-256 c761d5f1…).
* **Observed (direct):** deny-first → probe TIMEOUT, counter on `broad-deny` = 1, `staff-allow` = 0, trace line
  `rule ip daddr 10.30.0.0/28 … drop comment "broad-deny" (verdict drop)`. Allow-first → CONNECTED, counter on
  `staff-allow` = 1, trace `(verdict accept)`. Neither → TIMEOUT, trace `policy drop`; no rule counter changes
  because the chain policy itself has no counter. The pcap shows frame 1 SYN without reply (deny-first) and frame 2
  SYN answered by SYN-ACK (allow-first).
* **Limits:** one packet per ordering, one kernel version; nothing about vendor firewalls.
* **Decision:** netsim keeps strict first-match semantics and names the first matching rule. The lab compiles each
  netsim rule with a `counter` and a `comment` carrying the rule id, and appends an explicit counted
  `netsim-default-deny` rule, because a policy drop leaves no counter (observed). Tests:
  `tests/test_lab.py::test_lab_rule_order`, `test_lab_cidr_boundaries_and_default`.

## F2. iptables-nft: chain policy has its own counter

* **Question:** Same overlap question for iptables; can the operator see when the default policy decided?
* **Artifact / input:** iptables 1.8.10 (nf_tables); `study/scenarios/iptables_overlap.sh`.
* **REA tool:** `capture_process_scenario` (`docs/evidence/rea/11-iptables-overlap-capture.json`, `ev_62e385c7…`).
* **Observed (direct):** deny-first → TIMEOUT, rule 2 `broad-deny` pkts 1. allow-first → CONNECTED, `staff-allow`
  pkts 1. Neither → TIMEOUT and the header reads `Chain FORWARD (policy DROP 1 packets, 60 bytes)`.
* **Disagreement with F1:** iptables counts policy hits, nftables does not. **Decision:** netsim reports the
  default explicitly as "default deny (no rule matched)" in both the model and the lab, with an explicit counted
  rule in both engines so the two engines report the same way.

## F3. iptables-nft 1.8.10: zeroing counters fails after a multiport rule has matched

* **Observed (direct, same capture as F2):** `iptables -Z FORWARD` succeeds before traffic and after traffic for
  plain `--dport` rules (with or without a comment), but fails with
  `RULE_REPLACE failed (Invalid argument): rule in chain FORWARD` once a rule using `-m multiport` has counted
  packets (with or without a comment match).
* **Inference:** a bug in the iptables-nft counter-reset path for multiport rules on this version. Not checked
  against other versions.
* **Decision:** the lab reloads the iptables chain to zero counters instead of using `-Z`
  (`netsim/lab.py`, `Lab._reset_counters`). Covered by every iptables lab test.

## F4. Aerleon: shade check warns but does not fail, and keeps term order

* **Question:** When a later term can never match, does the policy compiler stop, and does its output keep order?
* **Artifact / input:** Aerleon 1.18.0 wheel; `study/aerleon/policies/pol/office_*.yaml` (same intent as the netsim
  office fixture); `study/scenarios/aerleon_shading.sh`.
* **REA tools:** `capture_process_scenario` (`docs/evidence/rea/20-aerleon-shading-capture.json`, `ev_73093724…`);
  `inspect_artifact` on the wheel (`docs/evidence/rea/21-aerleon-wheel-inventory.json`, 245 entries examined).
* **Observed (direct):** with `--shade_check`, aclgen logs `allow-staff-acct-https is shaded by deny-any-acct`,
  exits 0 and still writes all four outputs. Generated iptables keeps policy order (`-P FORWARD DROP`, then one
  jump per term in order); generated nftables has `policy drop`, `ct state established,related accept`, then the
  jumps in order.
* **Source explanation:** `aerleon/lib/policy.py` `_DetectShading` only calls `logging.warning`, although the
  flag help says "Raise an error when a term is completely shaded".
* **Decision:** netsim reports shadowed rules as a finding in its output and can fail CI on them
  (`netsim analyze`, see F5). Our own design.

## F5. Aerleon: shading by a combination of earlier terms is not reported

* **Observed (direct, same capture):** in `study/aerleon/union/pol/union_shade.yaml`, `allow-staff-https`
  (10.10.0.0/24) follows denies for 10.10.0.0/25 and 10.10.0.128/25. aclgen `--shade_check` prints no shading
  message and exits 0.
* **Source explanation:** `_DetectShading` compares each term with each single prior term (`term in prior`).
* **Decision (our own feature):** netsim computes exact reachability per rule over the modelled space
  (source × destination × port) and reports a rule as shadowed when the union of earlier rules covers it,
  naming the covering rules. Tests in `tests/test_analyze.py`.

## F6. Aerleon: iptables term names longer than 24 characters are rejected

* **Observed (direct, first aclgen run, not REA-captured):** `Term allow-staff-accounting-https ... is too
  long. Limit is 24 characters (vs. 28)`. Non-REA observation; recorded for interoperability only.

## F7. Aerleon: iptables output has no return-traffic rule; nftables output does (products disagree)

* **Question:** If Aerleon compiles an allow term for a FORWARD filter, does the allowed TCP connection actually
  complete on a real kernel?
* **Artifact / input:** Aerleon 1.18.0 output for `study/aerleon/policies/pol/office_current.yaml`, loaded unmodified
  into the namespace lab; probe 10.10.0.25 → 10.30.0.10:443 (allowed by `allow-staff-acct-https`).
  `study/scenarios/aerleon_return_traffic.sh`.
* **REA tool:** `capture_process_scenario` (`docs/evidence/rea/22-aerleon-return-traffic-capture.json`, `ev_8fc92e06…`).
* **Observed (direct):** iptables output as generated → connection does not complete (connect timeout). Its only
  stateful matches are `-m state --state NEW,ESTABLISHED,RELATED` inside each allow term, which match the
  forward direction only, so the destination's SYN-ACK hits `-P FORWARD DROP`. With an explicit
  `allow-return` term (`option: tcp-established`, `study/aerleon/policies_return/`) → connected. nftables output as
  generated → connected, because its base chain starts with `ct state established,related accept`.
* **Source explanation:** `aerleon/lib/iptables.py` adds `NEW,ESTABLISHED,RELATED` per term "since a policy may not
  have an existing blank permit for established/related"; the nftables generator emits the base-chain rule.
* **Limits:** one policy, one connection, FORWARD chain only.
* **Decision:** netsim's model is explicitly about connection initiation and assumes stateful return traffic
  (documented in README). The lab always installs a return-traffic rule, and when a probe times out it now checks
  the destination's kernel TCP counter: if the request arrived, it reports "request forwarded but reply blocked
  (return traffic not permitted)" instead of a bare deny. Our own diagnostic. Tests:
  `tests/test_interop_aerleon.py::test_aerleon_iptables_without_return_term_blocks_replies` and
  `test_aerleon_output_matches_netsim_prediction` (4 cases: both configs × iptables-with-return-term / nftables).

## Batfish (third upstream product)

| Product | Version | Artifact | License |
|---|---|---|---|
| Batfish | 2026.08.27.3685 (from `get_component_versions`) | Docker image `batfish/allinone:latest`, digest `sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c` (created 2026-08-27), `/allinone-bundle.jar` | Apache-2.0 |
| pybatfish | 2026.9.17.3748 (PyPI, project-local venv `tools/batfish-venv`) | | Apache-2.0 |

Input: the office configs exported by `netsim export --format cisco-ios` (one `remark <rule id>` per rule),
plus the union-shading case from F5. Script: `study/batfish/run_batfish.py`.
**REA tool:** `capture_process_scenario` (`docs/evidence/rea/30-batfish-capture.json`, `ev_4661fac8…`, exit 0);
full Batfish answers in `docs/evidence/batfish/answers.json`.

### F8. Batfish testFilters: first matching line, and an explicit "no-match" for the implicit deny
* **Observed (direct):** 10.10.0.25 → 10.30.0.10 tcp/443: current PERMIT by the staff permit line, proposed DENY by
  `deny tcp any 10.30.0.0 0.0.0.15`. tcp/22 in current: DENY with line `no-match`.
* **Agreement:** same decisions and same deciding rules as netsim and as the netfilter lab (F1/F2). netsim's
  "default deny (no rule matched)" corresponds to Batfish's `no-match`.

### F9. Batfish compareFilters: same two changed regions as `netsim diff`, but no example flow
* **Observed (direct):** two rows, both blaming proposed line 0 (`deny tcp any 10.30.0.0 0.0.0.15`) against current
  `permit … eq 443` and current `permit tcp 10.10.0.0 0.0.0.255 any eq 80`. The rows carry line pairs only; no
  example flow and no region.
* **Decision:** netsim diff must find the same pairs (test `test_compare_filters_matches_netsim_diff` checks set
  equality). Because the port-80 change is not covered by any listed requirement, netsim marks it
  `[NOT covered by any requirement]`, prints the region and a concrete example flow, and can lab-verify that flow
  (`netsim diff --verify`). The region, example and lab check are our own additions.

### F10. Batfish filterLineReachability detects union shading (disagrees with Aerleon)
* **Observed (direct):** proposed: staff permit unreachable, blocked by the broad deny, `Different_Action: true`.
  Union case: staff permit unreachable, blocking lines are both /25 denies.
* **Products disagree:** Aerleon 1.18.0 reports nothing for the union case (F5); Batfish reports it.
  **Decision:** netsim follows Batfish's behaviour (exact coverage by any combination of earlier rules), and
  additionally separates SHADOWED (opposite action) from redundant (same action). Test
  `test_filter_line_reachability_matches_netsim_shadow` checks equality with Batfish on both cases.

## F11. Aerleon: one exclude-term, three generators, three different policies (aerleon issue #542 shape)

* **Lead:** aerleon issue #542 "Terms whose excludes remove every address match all traffic (SRX, nftables, Palo
  Alto, Proxmox, NSX-V)", opened 2026-11-24, open, tested by the reporter on `main` c03eca2. No release named.
* **Question:** Does the pinned release 1.18.0 have the problem, which generators, and does anything warn?
* **Artifact / input:** Aerleon 1.18.0; `study/aerleon/exclude/pol/exclude_all.yaml` (accept tcp/443 from
  VPN_CLIENTS 10.1.0.0/24 excluding RFC1918, so the term must match nothing); targets nftables, iptables, cisco.
  `study/scenarios/aerleon_exclude_vs_netsim.sh` runs Aerleon and netsim on the same policy, same lab, same probes.
* **REA tool:** `capture_process_scenario` (`docs/evidence/rea/23-aerleon-exclude-vs-netsim-capture.json`,
  `ev_d222c168…`, exit 0).
* **Observed (direct):** `--shade_check` prints no warning, exit 0. nftables output `tcp dport 443 ct state new
  accept` (no source match at all); on the kernel 198.51.100.10 → 203.0.113.10:443 is FORWARDED. iptables output
  `-s 10.1.0.0/24 … -j ACCEPT` (exclude ignored); 10.1.0.5 FORWARDED, 198.51.100.10 DROPPED. Cisco output: empty ACL
  (correct).
* **Limits:** one policy shape, IPv4. The pinned outputs are kept in `tests/data/aerleon-1.18.0/`.
* **netsim on the same task:** `netsim analyze` marks the intent term EMPTY; `netsim check-compile` returns FAIL
  (exit 1) for both generated rulesets, names the region (`any -> any tcp/443`, `10.1.0.0/24 -> any tcp/443`), and
  with `--verify` loads the generated file unmodified into the lab and confirms the first packet is forwarded.
  Against the correct office outputs it returns PASS. Regression tests: `tests/test_regression_upstream.py` R1, R3.
* **Decision (our own feature):** exclusions (`src_except` / `dst_except`) are part of the netsim model and
  compiled exactly by subtracting CIDR intervals, never by negation, so an empty result compiles to nothing.

## F12. Aerleon: a tcp-established return term does not let UDP replies back (iptables)

* **Artifact:** Aerleon 1.18.0 (`aclgen` from the PyPI wheel, see F4) compiling `study/aerleon/policies_return/pol/office_current.yaml`
  with and without an extra `protocol: udp, option: established` term; the kernel in an isolated netns lab (iptables-nft 1.8.10, nft 1.0.9).
* **REA:** `capture_process_scenario` on `study/scenarios/aerleon_udp_return.sh`, evidence `docs/evidence/rea/25-aerleon-udp-return-capture.json`
  (ev_29bc6e4c…).
* **Input:** one UDP datagram 10.10.0.25 -> 10.30.0.2:53, allowed by term `allow-staff-dns`; the destination echoes it.
* **Observed (direct):**
  * iptables output with only the usual return term (`-p tcp -m state --state ESTABLISHED,RELATED -j ACCEPT`): the datagram
    reached the destination (UDP InDatagrams +1) but the reply never came back: **DENY, request forwarded**.
  * iptables output with an added udp `established` term (`-p udp -m state --state ESTABLISHED,RELATED -j ACCEPT`): **ALLOW**.
  * nftables output from the same tcp-only policy: **ALLOW**, because Aerleon's nftables generator adds its own
    `ct state established,related accept` for every protocol (same product disagreement as F7).
* **Inference:** a policy that is correct for TCP on both targets silently breaks DNS, NTP or syslog replies on the iptables target only.
* **Limits:** one Aerleon version, one policy, Linux netfilter only. The per-term `NEW,ESTABLISHED,RELATED` state match does not
  help, because the reply travels the other way and matches no term.
* **Implemented:** UDP in the netsim model and lab (UDP echo probe, InDatagrams diagnostic). The Aerleon importer warns when
  allowed tcp or udp traffic has no return term for that protocol and the policy targets iptables; `compare` prints the warning.
  Regression: `tests/test_regression_upstream.py::test_r5_*` (pinned output `tests/data/aerleon-1.18.0/office_current_tcp_return`).

## F13. netfilter: `-i` matches the arrival interface, not the source address (routing assumption checked)

* **Artifact:** iptables-nft 1.8.10 (Ubuntu 1.8.10-3ubuntu2), kernel 6.18.44, in four throwaway namespaces with real
  interfaces named eth0, eth9, eth1 (`study/scenarios/iface_rpfilter.sh`).
* **REA:** `capture_process_scenario`, evidence `docs/evidence/rea/26-iptables-iface-rpfilter-capture.json` (ev_ba649c61…).
* **Input:** rule `-A FORWARD -i eth9 -p tcp --dport 22 -j ACCEPT`, policy DROP; TCP connects to 192.0.2.10:22 from
  10.50.8.4 arriving on eth9, from 10.50.0.10 arriving on eth0, and from 10.50.8.99 (an eth9 address) sent in on eth0.
  Repeated with rp_filter 0 and 1.
* **Observed (direct):** jump host via eth9: connected, counted by `oob-ssh`. Web host via eth0: timeout, `default-deny`.
  Spoofed eth9 address arriving on eth0: rp_filter=0 -> timeout counted by `default-deny` (the `-i eth9` rule did not
  match); rp_filter=1 -> timeout and **no** FORWARD counter moved (dropped by reverse-path filtering before the chain).
* **Inference:** netsim's model ("-i eth9" = source routed via eth9, from an interfaces map) agrees with the kernel
  for correctly routed traffic. For spoofed or asymmetrically routed traffic the kernel is stricter: netsim may predict
  allow where the device denies, never the reverse for this rule shape. The README states the assumption.
* **Implemented:** `--interfaces FILE` (netsim-interfaces-v1) or a config's `interfaces` key; `-i/-o`, `! -i/-o`,
  `eth+`, `iifname/oifname` (sets, `!=`, `vlan*`). Without a map, interface rules stay unknown. The lab compiles
  the address form, so it checks the model's rule semantics, not the kernel's interface matching (that is F13's job).

## F14. Aerleon: ICMP terms (nftables generator crash; iptables echo replies blocked)

* **Artifact:** Aerleon 1.18.0 (`aclgen`, PyPI wheel). Source check: the same code is on aerleon main at 6035765
  (2026-12-08), `aerleon/lib/nftables.py` line 261: `f"icmp type{Add(icmp_type)}"` with `icmp_type` a list.
* **REA:** `capture_process_scenario` on `study/scenarios/aerleon_icmp.sh`, evidence
  `docs/evidence/rea/27-aerleon-icmp-capture.json` (ev_5ce8ff8e…).
* **Input:** term STAFF -> ACCOUNTING, `protocol: icmp`, `icmp-type: echo-request`; targets nftables and iptables
  (separate policies), plus an nftables policy with two types. Ping 10.10.0.25 -> 10.30.0.10 in the namespace lab.
* **Observed (direct):** nftables with one icmp-type: aclgen exits 1, `TypeError: can only concatenate str (not "list")
  to str`, no output. Two types: compiles to `icmp type { echo-request, timestamp-request } ct state new accept`, and
  the ping is ALLOWED. iptables with one type and the usual tcp-established return term: compiles to
  `-p icmp --icmp-type 8 ... -j ACCEPT`; the echo request reaches the destination but the reply is dropped (DENY, request forwarded).
* **Inference:** the most common ICMP term (allow ping) cannot be compiled for nftables as written in 1.18.0. On iptables it
  needs a return term for icmp as well (the same gap as F7 and F12). Whether an upstream issue exists was not checked
  (GitHub API not available to this session).
* **Implemented:** ICMP types in the model, importers, exporters and lab (echo probe, Icmp InEchos diagnostic). The Aerleon
  importer warns about single-type ICMP terms on an nftables target and about missing icmp return terms on iptables.

## F15. Aerleon: an IPv6-only term in an IPv4 nftables filter loses its address match and matches everything

* **Artifact:** Aerleon 1.18.0 (`aclgen`, PyPI wheel), `aerleon/lib/nftables.py` `_AddrStatement` (lines 427-490 of
  the installed wheel): when a term names only addresses of the other family, the method returns an empty list and
  `RulesetGenerator` emits the rule with no address match at all. The iptables generator instead skips the term
  (`iptables.py` line 220: "Term ... will not be rendered, as it has destination address match specified but no
  destination addresses of inet address family are present").
* **REA:** `capture_process_scenario` on `study/scenarios/aerleon_ipv6_family.sh`, evidence
  `docs/evidence/rea/28-aerleon-ipv6-family-capture.json` (ev_28c1ea3d…).
* **Input:** dual-stack definitions (GUESTS and INTERNAL with an IPv4 and an IPv6 prefix, V6ONLY = 2001:db8:30::/64);
  terms deny-guests-internal, `v6only-web` (destination V6ONLY, tcp/443, accept), allow-dns. Targets: nftables `inet`
  (Aerleon's word for IPv4 only), nftables `mixed`, iptables `inet`, as three policies.
* **Observed (direct):**
  * nftables `inet`: `v6only-web` renders as `tcp dport 443 ct state new accept` (no `ip daddr`).
  * nftables `mixed`: `ip6 daddr 2001:db8:30::/64 tcp dport 443 ct state new accept` (correct).
  * iptables `inet`: the term is absent and aclgen logs the warning above.
  * netsim `diff` of the intent against the `inet` nftables output: one NOW ALLOWED group, intent default deny,
    compiled `v6only-web`, every IPv4 tcp/443 flow that the guest deny does not take.
  * Lab: the `inet` output loaded unmodified in an isolated namespace; tcp 198.51.100.10 -> 203.0.113.10:443 is ALLOWED.
* **Inference:** a dual-stack definitions file is normal, and an IPv4 nftables filter that contains any IPv6-only term
  (or a term whose source is IPv4-only and destination IPv6-only) silently opens that term's ports to every IPv4
  address. This is the same shape as aerleon issue #542 (F11: an address match that disappears widens the rule), on a
  new path. Whether an upstream issue exists for this path was not checked (GitHub API not available to this session).
* **Implemented:** IPv6 in the model, importers (ip6tables-save, nft ip/ip6/inet and `meta nfproto`, Aerleon target
  families), exporters and lab. The Aerleon importer treats such a term as matching nothing and warns when the target
  is nftables; `check-compile` prints the warning and fails on the widened rule. Regression tests R7 in
  `tests/test_ipv6.py` (generated outputs in `tests/data/aerleon-1.18.0/ipv6_family/`).
* **Not observed:** IPv6 forwarding itself. The cloud kernel used here has no IPv6 (`/proc/sys/net/ipv6` is absent), so
  the lab reports IPv6 probes as not-tested; the IPv6 behaviour of the compiled rulesets was checked by netsim's exact
  diff and by `nft -f` / `ip6tables` accepting the generated rules, not by sending IPv6 packets.

## F16. netfilter: the FORWARD filter sees the destination after DNAT (rules for the public address never match)

* **Artifact:** Linux netfilter in this cloud container's kernel (6.18), iptables-nft 1.8.10 and nft, rules loaded
  unmodified into isolated network namespaces (`netsim/lab.py`).
* **REA:** `capture_process_scenario` on `study/scenarios/netfilter_dnat_forward.sh`, evidence
  `docs/evidence/rea/29-netfilter-dnat-forward-capture.json` (ev_20c0d759…).
* **Input:** nat PREROUTING `DNAT 203.0.113.10 tcp/443 -> 10.30.0.10:8443`, POSTROUTING `SNAT 198.51.100.0/24 ->
  10.30.0.1`, FORWARD policy drop with one accept rule: either for the public address (203.0.113.10 tcp/443) or for the
  translated one (10.30.0.10 tcp/8443). Client 198.51.100.7 connects to 203.0.113.10:443; the server listens on
  10.30.0.10:8443 and reports the source address it sees.
* **Observed (direct), the same on iptables-nft and nft:** public-address rule: DENY, the first packet is not forwarded.
  Translated-address rule: ALLOW, and the server sees source 10.30.0.1 (SNAT after the filter). netsim predicted all four
  results, and `analyze` reports the public-address rule as "never matches ... rewritten by DNAT".
* **Inference:** a forward rule must name the translated destination and port. "Tidying" such a rule to the public
  address silently breaks the published service (fixtures/nat shows exactly that change). Other vendors order NAT and
  policy differently (for example, policies written with pre-NAT addresses), which is why netsim states that it models
  netfilter's order and refuses to export NAT to Cisco IOS.
* **Implemented:** `nat.dnat` / `nat.snat` in netsim-v1 (to, to_port, masquerade, no_nat), iptables nat table and nft nat
  chains import, nft/iptables export, exact whole-space diff with NAT (`netsim/nat.py`), the analyze NAT check, "unchanged
  (NAT changed)" in compare, and lab probes that send to the public address and check the source the server sees.

## F17. Batfish: an IOS ACL entry ending in `log-input` is dropped, so its permit never matches

* **Artifact:** Batfish 2026.08.27.3685 (docker `batfish/allinone`, local, isolated), pybatfish `testFilters` and
  `parseWarning` on unmodified Cisco IOS configs.
* **REA:** `capture_process_scenario` on `study/scenarios/batfish_ios_acl.sh`, evidence
  `docs/evidence/rea/31-batfish-ios-acl-capture.json` (ev_e81b1fb1…).
* **Input:** fixtures/cisco/{current,proposed}.cfg (named extended ACL with remarks, wildcards including the
  non-contiguous `0.0.255.0`, `eq www 443`, `eq domain`, `echo`, `established`, `log`, plus an IPv6 ACL) and a probe ACL
  with `lt`, `gt`, `neq`, a `log` entry and `40 permit tcp 192.168.0.0 0.0.255.255 host 10.0.0.4 eq 22 log-input`.
* **Observed (direct):** 111 IPv4 flows were asked: 110 agree with netsim's import. The one disagreement is
  192.168.5.5 -> 10.0.0.4 tcp/22: Batfish answers DENY "no-match", netsim allows by line 40. Batfish's parse warning
  says "Unsupported clause in extended access list: log-input" for that line; the same entry with `log` is
  PERMIT. On IOS, `log-input` only adds the input interface to the log message
  ([Cisco: Understanding ACL logging](https://www.cisco.com/web/about/security/intelligence/acl-logging.html)).
  The 10 IPv6 flows could not be asked: testFilters takes IPv4 headers only (an IPv6 header ends the work item
  abnormally), so the IPv6 ACL import is checked by netsim's own tests, not by Batfish.
* **Inference:** an ACL that logs with `log-input` (common on edge routers) is under-reported by Batfish: traffic the
  device permits shows as denied, and a change to such a line is invisible in its differential answers. netsim reads
  `log` and `log-input` as logging only.
* **Implemented:** `netsim/cisco.py` (IOS ACL import, `--input-format cisco-ios`, `--acl`), regression test
  `test_log_keywords_do_not_change_the_decision` and the Batfish agreement test in `tests/test_cisco.py`.


## F18. ufw: `route deny` does not stop ping, and `route` rules match in list order

* **Artifact:** ufw 0.36.2 (Ubuntu package 0.36.2-6) driving iptables-nft 1.8.10, loaded only inside the fw namespace
  of the study lab; `/etc/default/ufw` `IPV6=no` (this kernel has no IPv6), `DEFAULT_FORWARD_POLICY="DROP"`.
* **REA:** `capture_process_scenario` on `study/scenarios/ufw_route.sh`, evidence
  `docs/evidence/rea/32-ufw-route-capture.json` (ev_3a1a877f…), exit 0.
* **Input:** `ufw default deny routed`, then (a) no route rules; (b) `route allow proto tcp from 10.10.0.0/24 to
  10.30.0.0/28 port 443` followed by `route deny to 10.30.0.0/28`; (c) the same deny added with `route insert 1`;
  (d) `route reject proto tcp to 10.30.0.0/28 port 443`. Probes: TCP connect 10.10.0.25 -> 10.30.0.10:443 and an ICMP
  echo request.
* **Observed (direct):** (a) 443 TIMEOUT, echo REPLY. (b) 443 CONNECTED, echo REPLY. (c) 443 TIMEOUT, echo REPLY.
  (d) 443 REFUSED (TCP reset). `iptables -S` shows why: FORWARD only jumps to ufw chains; `ufw-before-forward`
  (from `/etc/ufw/before.rules`) accepts ICMP types 3, 11, 12 and 8 before it jumps to `ufw-user-forward`, which holds
  the route rules in `ufw status numbered` order; `ufw-after-logging-forward` holds a `-m limit ... -j LOG` rule.
* **Inference:** an administrator who blocks a subnet with `ufw route deny` (even inserted first) still lets every
  source ping it, and nothing in `ufw status` shows that. Route rules are ordered first-match, so an appended deny
  does not override an earlier allow.
* **netsim before this finding:** the `ufw` `iptables-save` imported, but the LOG rule with `-m limit` made every flow
  that reaches it "unknown", and inlined chain rules were all named after the chain, so moving one rule made the
  others look "modified".
* **Implemented:** LOG and NFLOG rules are skipped with a note (they never decide; `tests/test_importers.py`), rules
  inlined from user chains are named by chain and content, `fixtures/ufw` (the captured rulesets) and
  `tests/test_ufw.py`, which checks netsim's predictions against the outcomes in the REA evidence and, with root, in
  the namespace lab. `netsim analyze` on the proposed ruleset reports the deny as overlapped by the ICMP accepts and
  the allow as SHADOWED.

## F19. firewalld: no inter-zone policy means REJECT (not drop); a rich-rule drop beats an accept added earlier

* **Artifact:** firewalld 2.1.1 (Ubuntu package), `FirewallBackend=nftables`, run as its own process **inside the fw
  namespace only** (`ip netns exec`); zones `public` (fs) and `internal` (fd).
* **REA:** `capture_process_scenario` on `study/scenarios/firewalld_forward.sh`, evidence
  `docs/evidence/rea/33-firewalld-forward-capture.json` (ev_30844ed1…), exit 0. Ruleset dump: `study/firewalld/forward-with-policy.nft`.
* **Input:** (a) two zones, no policy; (b) policy `pub2int` public -> internal with rich rule `accept` tcp/443 to
  10.30.0.0/28; (c) the same plus rich rule `drop` tcp/443 from 10.10.0.0/24, added afterwards.
* **Observed (direct):** (a) `connect()` fails at once with errno 113 "No route to host" (an ICMP admin-prohibited
  reject), not a timeout. (b) CONNECTED. (c) TIMEOUT. The ruleset shows why: the forward chain ends in an unconditional
  `reject with icmpx admin-prohibited` with chain policy `accept`, and each policy chain runs `_pre`, `_log`, `_deny`,
  `_allow`, `_post` in that fixed order, so every deny runs before every allow however recently it was added.
* **Inference:** reading a firewalld change as "the new rule is last, so it loses" is wrong. Order is by rule type,
  and an unmatched inter-zone flow is rejected (the sender sees an error, not a hang).
* **Implemented:** nft import now reads firewalld's ruleset (`fixtures/firewalld`, `tests/test_firewalld.py`):
  jumps conditioned on `iifname`/`oifname` are flattened by adding the interface match to the jumped-to rules
  (needs `--interfaces`, mapping each zone interface to its addresses; without it the rules stay unknown); a chain
  with policy accept that ends in an unconditional reject or drop is treated as default deny; `ct status dnat accept`
  was skipped with a note (since F20 it is a rule that matches DNATed connections only); jumps to empty nat chains are ignored. The model's decisions match the capture: the
  accept is allowed before the rich-rule drop is added, denied after it (deny chain first), and an unmatched
  inter-zone flow is denied. Not covered: firewalld ports forwarded with DNAT (the nat chains then are not empty),
  rich rules with `limit` or `log` actions beyond what LOG skipping handles, other zone targets than the ones captured.

## F20. firewalld forward-port: the forwarded flow skips every zone and policy rule, and transit traffic is redirected too

* **Artifact:** firewalld 2.1.1 (Ubuntu package), `FirewallBackend=nftables`, its own process **inside the fw
  namespace only**; zones `public` (fs, clients 10.10.0.0/24, firewall 10.10.0.1) and `internal` (fd, server 10.30.0.10).
* **REA:** `capture_process_scenario` on `study/scenarios/firewalld_dnat.sh`, evidence
  `docs/evidence/rea/34-firewalld-dnat-capture.json` (ev_3dee841e…), exit 0. Ruleset dumps of a direct run of the same
  script: `study/firewalld/dnat-{a,b,c,d}.nft`.
* **Input:** (A) `--add-forward-port=port=8443:proto=tcp:toport=443:toaddr=10.30.0.10` on zone public, no inter-zone
  policy; (B) A plus policy public -> internal with a rich-rule `drop` of tcp/443 to 10.30.0.0/28; (C) only a rich-rule
  `forward-port` for source 10.10.0.128/25; (D) the same for source 10.10.0.0/25. Client 10.10.0.25.
* **Observed (direct):** (A) 10.10.0.1:8443 CONNECTED (reaches the server); 10.30.0.10:443 rejected (errno 113, no
  policy between the zones); **10.30.0.10:8443 CONNECTED** although nothing listens on 8443: the transit flow to
  another host was rewritten too. (B) 10.10.0.1:8443 still CONNECTED; 10.30.0.10:443 TIMEOUT (the drop). (C) rejected
  (errno 113: not translated, so it went to the firewall's own INPUT chain). (D) CONNECTED.
* **Why (ruleset):** firewalld writes `meta nfproto ipv4 tcp dport 8443 dnat ip to 10.30.0.10:443` in
  `nat_PRE_public_allow`, with **no destination address match**, reached through `iifname "fs" jump nat_PRE_public`
  and again, for interfaces in no zone, through the default zone's unconditional jump (after `iifname "fs" return`).
  The forward chain's first rules are `ct state established,related accept` and `ct status dnat accept`, so a
  translated connection is accepted before any zone, policy or rich rule is consulted.
* **Inference:** a forward-port is not "open port 8443 on the firewall": it redirects every tcp/8443 connection that
  enters the zone, whatever its destination, and nothing in the forward rules can then stop it (a drop for the
  translated destination does not apply). Narrow it with a rich rule (`destination address=`) instead.
* **Implemented:** filter rules may carry `"ct_status": "dnat"` (match only connections a DNAT rule translated; an
  exemption is not a translation). nft `ct status dnat` and iptables `--ctstate DNAT` (also firewalld's iptables-backend
  `RELATED,ESTABLISHED,DNAT`) import to it; the lab compiles it back. Nat chains are flattened like the forward chain:
  interface-conditioned jumps add the interface match, `iifname "x" return` excludes that interface from the rest of
  the chain, and a two-direction return is harmless when nothing after it has an effect. `diff` applies the ct rule
  only inside each DNAT block; `analyze` reports it apart (it depends on the nat table, not its own fields). Model
  decisions match all seven probes of the capture except C, which the model leaves to the INPUT chain it does not cover
  (`tests/test_firewalld_dnat.py`); `--verify --engine both` on `fixtures/firewalld-dnat` agrees 16/16.
* **Not covered:** connections to the firewall's own addresses that are not translated (INPUT chain); forward-ports
  without `toaddr` (local port redirect); masquerade in a zone (`nat_POST_*` rules) was not captured.

## F21. ICMP codes: matches decide by type and code as modelled; a stray ICMP error is conntrack-INVALID

* **Artifact:** Linux netfilter (nft 1.0.9, iptables-nft 1.8.10) in the three isolated namespaces of `study/scenarios/lib.sh`.
* **REA:** `capture_process_scenario` on `study/scenarios/icmp_codes.sh`, evidence
  `docs/evidence/rea/35-icmp-codes-capture.json` (ev_c2c00252…), exit 0.
* **Input:** one raw ICMP message per probe, 10.10.0.25 -> 10.30.0.10: 3/4, 3/3, 3/13, 8/0, 11/0; arrival is read
  from a raw socket in the destination namespace. (A) nft `icmp type destination-unreachable icmp code { 4,
  admin-prohibited } accept`, policy drop; (B) nft `icmp code 3 drop` (any type), then `meta l4proto icmp accept`;
  (C) iptables `--icmp-type 3/4` and `--icmp-type port-unreachable`, policy DROP; (D) nft `ct state invalid drop`, then
  accept `icmp type destination-unreachable` and `echo-request`.
* **Observed (direct):** (A) 3/4 and 3/13 arrive, the rest is blocked; `nft list` prints the codes by name
  (`frag-needed, admin-prohibited`). (B) only 3/3 is blocked. (C) 3/4 and 3/3 arrive (iptables-save prints the name
  as `3/3`). (D) every error message is blocked by the invalid rule (its counter: 4 packets); the echo request arrives.
* **Inference:** a code match is exact, and a code without a type applies to every type. An ICMP error that belongs
  to no tracked connection is INVALID, so a ruleset that drops INVALID drops it whatever its icmp rules say; an error
  about a real connection is RELATED instead.
* **Implemented:** the port axis holds ICMP as type * 256 + code (rules: `"3/4"`, `"3/0-5"`, names; requirements:
  `icmp_code`, default 0). nft `icmp code`, iptables `--icmp-type T/C` and names, Cisco `icmp any any 3 4` and message
  names, Aerleon `icmp-code` are imported; nft, iptables and Cisco export write codes; the lab probes non-echo ICMPv4
  one way. `ct state invalid drop` / `--ctstate INVALID -j DROP` add a note about stray ICMP errors. The model matches
  every probe of A, B and C (`tests/test_icmp_codes.py`); D is the documented gap.
* **Upstream:** Aerleon 1.18.0 `aclgen` refuses `icmp-code` for the nftables target ("unsupported keywords
  (icmp_code)") and renders it for iptables as `--icmp-type 3/4`; the pinned output equals the policy's intent.

## F22. Junos firewall filters: Batfish ignores destination-port-except and so permits the excluded ports

* **Artifact:** Batfish 2026.08.27.3685 (docker `batfish/allinone`, same digest as F17), pybatfish `testFilters` via
  `study/batfish/filter_oracle.py`; netsim's new Junos importer (`netsim/juniper.py`).
* **REA:** `capture_process_scenario` on `study/scenarios/batfish_junos.sh`, evidence
  `docs/evidence/rea/36-batfish-junos-capture.json` (ev_610306bd…), exit 0.
* **Input:** `fixtures/juniper/current.conf`, `proposed.conf` (hierarchical) and `proposed.set` (the same in display
  set form): prefix lists, address lists with `except`, `address` (source or destination), protocol lists, port
  names, ranges and `destination-port-except`, `icmp-type` with `icmp-code`, `tcp-established`, an inactive term,
  `reject administratively-prohibited`, count and syslog. 60 flows each (20 edge, 40 random).
* **Observed (direct):** current: 60 of 60 agree. proposed (both forms): 57 agree; the 3 disagreements are tcp/22 and
  tcp/23 to the servers, which term `staff-web` excludes with `destination-port-except [ 22 23 ]`: Batfish warns "This
  feature is not currently supported: destination-port-except 22" and permits them; netsim leaves them to the final
  discard. Batfish also reports "This syntax is unrecognized: ... then reject administratively-prohibited".
* **Inference:** per Junos documentation `destination-port-except` excludes those ports from the term, so a Batfish
  review of this change would report staff SSH and Telnet as allowed when the device denies them. netsim's reading
  agrees with Batfish wherever Batfish models the statement.
* **Also:** Aerleon 1.18.0 renders the office policy for Juniper (`tests/data/aerleon-1.18.0/office_current.jcl`);
  the import equals the policy's intent (`tests/test_juniper.py`).


## F23. PAN-OS security rules: Batfish does not read the intrazone-default override and keeps permitting traffic within a zone

* **Artifact:** Batfish 2026.08.27.3685 (docker `batfish/allinone`, same digest as F17), pybatfish `testFilters` on the
  outgoing interface's security filter with the flow entering the ingress interface, via
  `study/batfish/panos_oracle.py`; netsim's new PAN-OS importer (`netsim/panos.py`).
* **REA:** `capture_process_scenario` on `study/scenarios/batfish_panos.sh`, evidence
  `docs/evidence/rea/37-batfish-panos-capture.json` (ev_6a1fbf0b…), exit 0.
* **Input:** `fixtures/panos/current.set` and `proposed.set` (set form; `current.xml` is the same configuration as
  XML and imports identically): four zones on ethernet1/1-4, address objects (netmask, range), a static address
  group, service objects and a tcp+udp service group, the predefined service-http/https, an intrazone rule,
  `negate-source`, a disabled allow-all, and an App-ID rule (`application [ web-browsing ssl ]`, `service
  application-default`). `proposed.set` also sets `rulebase default-security-rules rules intrazone-default action
  deny`. 68 flows (28 edge, 40 random); each enters and leaves by the interfaces `fixtures/panos/interfaces.json`
  routes it to.
* **Observed (direct):** current: 66 of 66 decided flows agree; the 2 others hit the App-ID rule, which netsim
  reports as unknown (Batfish permits tcp/443 by that rule and denies tcp/25). proposed: 56 agree; all 12
  disagreements are traffic within one zone, which netsim denies by the overridden `intrazone-default` and Batfish
  permits ("Accepted intrazone traffic"), after warning "This syntax is unrecognized: set rulebase
  default-security-rules rules intrazone-default action deny".
* **Inference:** PAN-OS lets an administrator override the predefined rules' action (PAN-OS administrator's guide,
  "Security Policy Rules": default rules can be overridden for action and logging), so a Batfish review of that
  change would miss that intra-zone traffic is now blocked. netsim agrees with Batfish wherever Batfish models
  the configuration.
* **Model change:** App-ID rules made every later flow unknown under the old "stop at the first unsupported rule"
  rule, which on a real PAN-OS rulebase (mostly application rules) leaves almost nothing decided. Such rules are now
  *bounded*: they can only match inside their zones, addresses and services, so evaluation, the analysis engines
  (fast and reference, which agree on the fixtures), diff and the lab treat them as "unknown inside, pass outside".
  `--verify` on the fixture: nft and iptables 30 agree, 2 not tested (the App-ID flow, both engines).
* **Also:** Aerleon 1.18.0 renders the office policy for Palo Alto (`tests/data/aerleon-1.18.0/office_current.xml`,
  zone pair staff -> servers, no interfaces assigned); with a routing map keyed by zone name, the import decides
  like the same policy's nftables output within that zone pair (`tests/test_panos.py`).

## F24. Cisco ASA access lists: Batfish drops entries that use a destination port group, an icmp-type group or a time-range

* **Artifact:** Batfish 2026.08.27.3685 (docker `batfish/allinone`, same digest as F17), pybatfish `testFilters` on
  `INSIDE-IN` via `study/batfish/filter_oracle.py`; netsim's new ASA importer (`netsim/asa.py`).
* **REA:** `capture_process_scenario` on `study/scenarios/batfish_asa.sh`, evidence
  `docs/evidence/rea/38-batfish-asa-capture.json` (ev_eb9fcbc6…), exit 0.
* **Input:** `fixtures/asa/current.cfg` and `proposed.cfg`: network objects (subnet, host, range), network groups
  with an IPv6 member, a typed tcp port group (`WEB`), a service group in the protocol position, an icmp-type group,
  `any4` / `any6`, an `inactive` entry; `proposed.cfg` adds a `time-range` entry and a global access list. 67 flows
  (27 edge, 40 random). A third, control file is `proposed.cfg` rewritten in syntax Batfish parses (the port group
  and icmp-type group as one entry per member, no time-range entry).
* **Observed (direct):** current: 60 agree, 7 disagree; proposed: 57 agree, 10 disagree; control: 65 agree,
  2 disagree. Every disagreement on the first two files is an entry Batfish reports as "This syntax is
  unrecognized" and leaves out (so its flows fall to `no-match`): `permit tcp any4 any object-group WEB`,
  `permit icmp ... object-group PING`, the `time-range` entry; it also warns "Unimplemented object-group network
  line" for the IPv6 member. The 2 left on the control file are tcp/8443 flows that netsim allows by the global
  list, which a `testFilters` query on the interface list does not include. A minimal file confirmed `any4` itself
  parses; the port group after the destination is what Batfish does not read.
* **Inference:** on an ASA, port and icmp-type object groups are the common way to write access lists, so a Batfish
  review of such a file under-reports what it permits. netsim agrees with Batfish wherever Batfish reads the entry.
* **Lab:** `--verify --engine both` on the fixture: 18 agree, 0 disagree, 6 not tested (the IPv6 PMTU flow, which
  the lab cannot probe, and the time-range flow, which is partly modelled).
