# Competitor study (phase 2, Part A)

Date 2026-12-20. Evidence references: `docs/evidence/FINDINGS.md` (F1..F24, our own captures), upstream issue
links, and checks run locally for this study (marked **[local]**). Anything not checked is marked *unverified*.
Ideas only; no code was copied from any tool. Closed products were **not** downloaded or run.

Versions used: Batfish service 2026.08.27.3685 with pybatfish 2026.9.17.3748 [local]; Aerleon 1.18.0 [local];
hier-config 4.0.0 (PyPI, throwaway venv in /tmp) [local]. Source read from shallow clones of batfish, aerleon,
capirca, fwunit (last commit 2019-03), Iptables_Semantics (last commit 2018-05), firewall_policy_analyzer (last commit 2025-01),
fwbuilder (last commit 2023-07). Fwbuilder was not installed or run (it is a Qt GUI; Ubuntu 24.04 has a 7.6 MB package, 5.3.7).

## 1. Summary table

| Tool | What it does | Strengths | Weaknesses | Bugs / gaps found (evidence) | RuleCheck better | RuleCheck worse |
|---|---|---|---|---|---|---|
| **Batfish** (Apache-2.0) | Multi-vendor config analysis, BDD engine, JVM service | ~dozens of vendors, routing + ACLs + topology, fast, mature | Heavy (Docker/JVM); `testFilters` is IPv4 only; answers are line pairs with no requirement link; unparsed input is often silent | F9 (no example flow), F17 (`log-input` entry dropped), F22 (Junos `destination-port-except` ignored), F23 (PAN-OS intrazone override ignored), F24 (ASA groups / time-range dropped); [#10219](https://github.com/batfish/batfish/issues/10219) PAN-OS 9+ rules silently unparsed (open); iptables host model, see section 2 [local]: `! -s` aborts conversion of the host, `-m multiport` / `-m state` rules vanish with one generic warning, REJECT skipped. nftables unsupported ([#8965](https://github.com/batfish/batfish/issues/8965), open) | Example flow per region, requirement coverage, `unknown` instead of dropping, kernel proof, tiny install, compile-vs-intent | Vendor breadth, routing/multi-hop, scale proven, maturity |
| **Aerleon** (Apache-2.0) / **Capirca** (parent) | Compiles one YAML policy to ~30 vendor syntaxes | Real generator, active, `aclcheck` flow lookup | Output not verified against intent; shade check is pairwise only | F4, F5 (union shading missed), F6, F7, F11 + [#542](https://github.com/aerleon/aerleon/issues/542) (exclude removing everything matches all), F12, F14, F15 | `check-compile` proves output == intent; union shading; kernel proof | Generates configs; RuleCheck only reads/checks |
| **hier-config** 4.0.0 (MIT) | Text-tree diff and remediation of device configs | Good for "what lines to push", many platforms | No packet semantics at all | [local] added one ACL entry: it prints the textual remediation (`15 permit ...`) and nothing about traffic effect | Semantic diff of traffic | Not comparable; useful only for text-level change plan |
| **Firewall Builder** (GPL-2.0) | GUI to design rules, compile to iptables/PF/ASA/IOS | Real generator with GUI, central object database | Last commit 2023-07; GUI, not a verifier; *not run* | none checked (unverified) | Verifies existing configs of any origin | Generator and GUI |
| **fwunit** (MPL-2.0, Mozilla) | "Unit tests for your network": source/dest/app queries against rule sets pulled from firewalls | Idea of requirements as tests | Unmaintained (last commit 2019-03); vendor set small | not run (unverified) | Active, more formats, kernel proof | Its model of apps/aggregated rules; nothing else |
| **Iptables_Semantics / fffuu** (BSD, Isabelle + Haskell) | Formally verified iptables semantics, service matrices | Strongest correctness story; IPv4/IPv6; handles all matches by abstraction | Unmaintained (2018); binaries were on Bintray (gone, *unverified*); iptables only | not run (unverified) | Many formats, requirement/diff UX | Formal proof; "service matrix" report |
| **firewall_policy_analyzer** (Apache-2.0) | Streamlit app: anomaly classes (shadowing, redundancy, correlation, generalisation) on CSV rules | Named anomaly taxonomy, simple UI | README admits overlapping port sets mishandled; no unions | F5-shape union shade and port-range overlap missed (`study/fpa/*`, earlier REA 24) | Union shading, ports, IPv6 | Anomaly taxonomy and wording (see improvements) |
| **AlgoSec**, **Tufin**, **FireMon**, **Forward Networks**, **Titania Nipper** (closed) | Enterprise policy lifecycle / network verification / audit | Workflow, risk scoring, large-scale | Closed, costly | not studied beyond public docs; no claims made | n/a | Enterprise scale, workflow, multi-device paths |

## 2. Per-tool sections

### Batfish
* **Parsing / formats.** ANTLR grammars per vendor (`projects/batfish/src/main/java/org/batfish/grammar/`: cisco, cisco_asa, flatjuniper, palo_alto, iptables, ...). **No nftables grammar** (grep of the source tree finds none; request [#8965](https://github.com/batfish/batfish/issues/8965) is open). Docs list "iptables (on hosts)" ([supported devices](https://batfish.readthedocs.io/en/latest/supported_devices.html)); nftables and Aerleon are not mentioned.
* **iptables is a host model, not a plain config.** It is read only through a host JSON file (`hosts/*.json` with `iptablesFile`) [source: `Batfish.readIptablesFiles`, `HostConfiguration`]. Chains become ACLs named `filter::FORWARD`. The grammar's match options are only `-s -d -p --sport --dport -i -o`; the only module is `tcp`; only ACCEPT/DROP are converted (others skipped with a warning). Open issues: [#234](https://github.com/batfish/batfish/issues/234) state module, [#9352](https://github.com/batfish/batfish/issues/9352) ipset, [#232](https://github.com/batfish/batfish/issues/232) IPv4/IPv6 files, closed [#6913](https://github.com/batfish/batfish/issues/6913) host lost.
* **Local behaviour check [local]** (snapshot `/tmp/bft`, not in the repo): a plain rule `-s 10.0.0.0/8 -p tcp --dport 80 -j ACCEPT` is evaluated correctly by `testFilters` (PERMIT, line named). But (a) a rule with `-m multiport --dports 80,443 -j ACCEPT` is silently ignored: the flow it should permit gets DENY "default", and the only message is `Convert warning (unimplemented): Do not support complicated iptables rules yet`; (b) a rule with `! -s 10.1.0.0/16` made the whole host fail conversion (`Convert error ... Unknown matchdata type` in `initIssues`), so no filter exists; (c) a REJECT rule is skipped ("IpTables action type 'CHAIN' is not supported"), so a REJECT in front of an ACCEPT policy would fall through. These are candidate **new findings (call them F25 and F26 when the main session adds them)**; the exact flows are reproducible from the three small files above and should be re-captured with the REA tooling before they enter FINDINGS.md.
* **First match / shadowing.** `filterLineReachability` finds union shading (F10) and `testFilters` reports first matching line (F8).
* **Change impact.** `compareFilters` returns changed line pairs, no example flow (F9). No notion of requirements; reachability queries are per-flow `traceroute`/`reachability`.
* **NAT, IPv6, ICMP.** Device NAT is modelled in the multi-hop engine; for filter tests IPv6 is not available (`study/batfish/filter_oracle.py` header: "IPv4 headers only"). ICMP type/code supported for IOS/Junos.
* **Explaining.** Trace of matched line, structure names. No plain-English sentence.
* **Silent loss.** [#10219](https://github.com/batfish/batfish/issues/10219) (PAN-OS 9+ UUIDs, open), F17, F22, F23, F24, plus the iptables cases above.

### Aerleon / Capirca
* Compiler, not a verifier. Capirca/Aerleon `aclcheck` (`aerleon/lib/aclcheck.py`, `aclcheck_cmdline.py`, docs `docs/aclcheck.md`) answers: "for this one flow, which terms match, and which are exact vs possible matches" (it lists possible-match reasons such as fragments or TCP flags). One flow per call; no diff, no exhaustive region listing.
* Shade check (`policy.py`, `shade_check`) is pairwise, warns by default (F4) and misses union shading (F5). Open: [#149](https://github.com/aerleon/aerleon/issues/149), [#338](https://github.com/aerleon/aerleon/issues/338).
* Generator bugs we reproduced: F6, F7, F11 (= [#542](https://github.com/aerleon/aerleon/issues/542), open), F12, F14, F15. Idea for RuleCheck: every Aerleon output we can read is a test of the generator; `check-compile` already does this for nftables/iptables.

### hier-config
Text-hierarchy diff; the remediation of one added ACL line was a one-line text patch [local]. It cannot say whether the change is safe. Idea taken: a "change plan" listing exactly which config lines differ is cheap and helps readers; RuleCheck's web view already shows changed lines (README, "Web page").

### Firewall Builder
Rule objects compile to iptables/PF/ASA/IOS. Direction of travel is opposite to RuleCheck (generate, not verify). Its output could be one more compiler to check; *unverified* that it still builds (last commit 2023-07-23).

### fwunit
Mozilla tool (last commit 2019-03-29): tests expressed as source, destination, application flows, evaluated against rules downloaded from firewalls. It validates the "requirements as tests" idea, which RuleCheck's requirement file already implements. *Not run.*

### Iptables_Semantics / fffuu
Isabelle-verified semantics; README lists accept/drop/reject, user chains, RETURN/GOTO, IPv4 and IPv6, "service matrices" (for one port: which source ranges reach which destination ranges, as a partition of the address space), and "spoofing protection" certification. Idea: the service-matrix view is a readable summary of the whole space; RuleCheck's `diff` regions are the change-oriented analogue. *Not run*; last commit 2018-05-26.

### firewall_policy_analyzer
Streamlit app; anomaly classes. README "Limitations" states overlapping port sets are not handled. Our captures `study/fpa/union_shade.*` and `study/fpa/port_overlap.*` (earlier REA 24) show union shading and port-range overlap missed.

### Studied from documentation only (license forbids reverse engineering)
None of these were downloaded or run. All five EULAs found forbid reverse engineering explicitly.

| Tool | Clause (short quote) | Link |
|---|---|---|
| AlgoSec | s.4.1(iii): "decompile, disassemble, or reverse engineer" (exception only where law allows it without contractual waiver) | https://www.algosec.com/_files/ugd/ec21dd_1a11cdffb5cd4cbea72d9d57789d2892.pdf |
| Tufin | s.2.2(e): "decompile, disassemble, decrypt, reverse engineer, extract, or otherwise attempt to discover the source code" and also non-literal aspects (structure, file formats, non-public APIs). s.2.6: evaluation subscriptions only at Tufin's discretion, separate non-production install | https://www.tufin.com/eula |
| FireMon | s.1.1(iii): "refrain from taking any steps, including, without limitation, copying, decompiling, reverse engineering, reverse assembly or reverse compilation, to derive ... a source code equivalent of the Software" (copy hosted by a reseller, 2021 version) | https://dlt.com/sites/default/files/documents/2021-03/Firemon-EULA.pdf |
| Forward Networks | s.3.2(a) bars reverse engineering/decompiling and finding algorithms or structure; s.3.2(i) bars disclosing "benchmark tests ... or other analysis of the Solution" (quotes are from a paraphrased fetch; read the page before relying on exact wording); s.3.3 trials: 30 days, internal evaluation only, features and performance are confidential | https://forwardnetworks.com/terms-of-service/ |
| Titania Nipper | s.2(i): "reverse engineer, decompile, disassemble, or otherwise attempt to discern the source code, algorithms" (this page covers customers whose contracts predate 2026-04-30; newer terms are linked from https://www.titania.com/legal and were not read) | https://www.titania.com/nipper-eula |

What public material says they do (*unverified, vendor positioning, not fetched in detail*): AlgoSec and Tufin do change workflow (request, risk check, approve, verify) and rule clean-up reports; FireMon does policy and rule-usage analysis; Forward builds a network digital twin from collected device state and answers path/ACL questions; Nipper audits configurations against security benchmarks.
Forward's free 30-day trial (https://forwardnetworks.com/free-trial) is limited to companies with 1,000+ employees in listed countries, and its terms forbid benchmark disclosure, so it is not usable for us.

## 3. Improvements for RuleCheck

Chosen for a non-expert user, pure stdlib, each ≤ ~300 lines.

1. **MUST-HAVE: Safe / unsafe verdict summary (top of `compare`, also `--json`).** One line plus counts: SAFE (all `expect` met, no changes outside requirements), REVIEW (changes outside requirements or unknowns), UNSAFE (a requirement now violated). Source idea: enterprise change-workflow tools (AlgoSec/Tufin "risk check", *unverified*, public positioning) and Batfish's lack of one (F9). Exit code semantics stay as today.
2. **MUST-HAVE: Plain-English explanation per changed region.** One sentence each: "Traffic from 10.2.0.0/16 to 10.9.0.5 on TCP/22 used to be allowed by rule `allow-admin` and is now blocked by `deny-all`." Also for shadowed/redundant rules. Source: gap in Batfish and Aerleon aclcheck output (line names only); fffuu service matrices as readable summary.
3. **MUST-HAVE: Clear "unsupported syntax" report.** After parsing, list every line that became an `unknown` rule with its line number and the reason, and say what that does to the verdict (cannot be SAFE if an unknown is reachable). Source: Batfish silent loss ([#10219](https://github.com/batfish/batfish/issues/10219), F17, F22-F24, iptables multiport/`!` [local]); RuleCheck already keeps unknown rules, this surfaces them.
4. **MUST-HAVE: Requirement templates (`rulecheck init-requirements`).** Emit a starter requirements JSON from a config (one "currently allowed" requirement per distinct allow rule, one "must stay blocked" for the default-deny) and a few canned templates (web server published, admin SSH only from management net, guest isolated). Source: fwunit's "tests for your network" idea; removes the biggest barrier (writing requirements).
5. NICE-TO-HAVE: Redundant/unused rule detection beyond shadowing (already partly present in `analyze`): add "generalisation/correlation" wording from the firewall_policy_analyzer taxonomy so reports use known names.
6. NICE-TO-HAVE: Automatic input-format detection hardening (already `auto`): print which format was chosen and why; error with candidates when ambiguous.
7. NICE-TO-HAVE: Service-matrix style summary (fffuu): for a chosen port, a table of source range x destination range, current vs proposed.
8. NICE-TO-HAVE: Flow lookup command (`RuleCheck why --flow SRC DST PROTO PORT`): the Aerleon/Capirca `aclcheck` use case, one flow, which rule decides.
9. NICE-TO-HAVE: Batfish-iptables differential tests restricted to the subset Batfish models (see section 5).
10. NICE-TO-HAVE: Changed-config-lines view in the CLI text output (hier-config idea), already in the web page.

## 4. Future work

* Multi-firewall path analysis (routing + several filters in sequence, Batfish `reachability` / Forward-style paths).
* Enterprise edition: policy lifecycle workflow, approvals, rule recertification, rule-usage from logs (AlgoSec/Tufin/FireMon positioning, *unverified*).
* Stateful behaviour and conntrack-dependent rules, ipset/nft sets and maps, source-port matches, time ranges, application-aware (App-ID) matches beyond "unknown".
* More vendors (FortiGate, Check Point), reading Fwbuilder and Aerleon outputs for more targets (cisco, junos, paloalto generators).
* Scale benchmark against Batfish at 5,000+ rules (our earlier numbers stop at 500; COMPETITOR_COMPARISON.md section 4).
* License and making the repository public: the project owner decides last (phase 8). `LICENSE` is MIT (chosen 2026-12-22; Apache-2.0 before).

## 5. Oracles

| Oracle | Runs locally | Usable for | Notes |
|---|---|---|---|
| Linux kernel (netns lab, `--verify`) | yes, root + `ip`, `nft`, `iptables-nft` | iptables-save, nft, anything exported to them | The ground truth for those two. IPv6 needs kernel IPv6 (cloud container lacks it). |
| Batfish `testFilters` / `filterLineReachability` / `compareFilters` | yes (docker, :9996, pybatfish) | Cisco IOS ACLs, Cisco ASA, Juniper Junos filters, PAN-OS rules, **iptables only in the limited host form** | IPv4 headers only. Aerleon outputs for cisco, juniper, paloalto can be checked by feeding the generated file. Our existing oracles: `study/batfish/filter_oracle.py`, `ios_oracle.py`, `panos_oracle.py`. Known Batfish bugs: F17, F22, F23, F24, #10219; treat disagreements as "investigate", not "RuleCheck wrong". |
| Batfish for **iptables** | yes | Only rules using `-s -d -p --sport --dport -i -o` and ACCEPT/DROP, loaded via a host JSON (`hosts/h.json` with `iptablesFile`), filter name `filter::FORWARD` | [local] works for simple rules; rules using multiport, state, `!` negation, ICMP types, REJECT, IPv6 are dropped or break conversion. So generate differential cases only from that subset. |
| Batfish for **nftables** | n/a | **Not supported** (grep of source, issue #8965, docs silent) | Use the kernel instead. |
| Batfish for **Aerleon YAML** | n/a | Not a Batfish format. Compile with aclgen and feed the vendor output (cisco/juniper/paloalto) to Batfish | nftables / iptables Aerleon output: kernel only (iptables only in the restricted subset above). |
| Aerleon 1.18.0 (`aclgen`) | yes (`tools/aerleon-venv/bin/aclgen`) | Independent generator: policy -> vendor file; RuleCheck `check-compile` compares with intent; `aclcheck` as a per-flow oracle on policy YAML | Has known bugs (F4-F15, #542): where it disagrees with intent, the kernel decides. |
| hier-config 4.0.0 | yes (pip, MIT) | Only a text-diff cross-check of `export`ed configs (which lines differ). Not a packet oracle. | Low value as an oracle. |
| Capirca / Aerleon `aclcheck` | yes | Per-flow term matching on policies | Good small oracle for the Aerleon importer. |
| fffuu, fwunit, FPA, Firewall Builder | not installed | Not used | fffuu binaries reportedly lived on Bintray (*unverified*, likely gone); others unmaintained or GUI. |
