# RuleCheck: check a firewall change before you make it

RuleCheck compares your **current** firewall rules with the **proposed** ones and tells you what the change
does: which connections stop working, which new ones open up, and which rule is responsible. You can also
list the connections that *must* keep working, and RuleCheck checks each of them. It is for people who edit
firewall rules (network and security engineers, sysadmins, anyone reviewing a rule change) and want an
answer before the change goes live, not after.

It runs on your own computer, needs no account and sends nothing anywhere. It is pure Python (standard
library only). The answer starts with one plain-English verdict: **SAFE**, **NEEDS A LOOK** or **UNSAFE**.

## Quick start (3 steps)

Python 3.10 or newer is the only requirement.

1. **Get the code.** Click **Code > Download ZIP** on GitHub and unzip it, or run `git clone <this repository's URL>`.
2. **Start it.**
   * Windows: double-click `START_RULECHECK.bat`. (If Python is missing it says so and opens the download page.)
   * Linux and macOS: open a terminal in the folder and run `python3 -m rulecheck web`.

   A page opens in your web browser (`http://127.0.0.1:8765/`).
3. **Check a change.** Paste the config as it is **now** in the left box and the config **after** your change in
   the right box (or open or drag the files), then press **Check the change**. Optionally list what must keep
   working in step 2 of the page: a small form, no file needed. The tabs under the verdict show every changed
   connection, the exact rule behind it and an example packet.

New here? The page has **Try an example** buttons: one click loads a real example (a safe change, one that
needs a look, one that breaks something, and one for each supported format) and checks it.

## What you see

![The page with the office example: one-click examples, the two config boxes, the requirements form and a red UNSAFE verdict](docs/screenshots/simple.png)

*The verdict comes first, in colour: green **SAFE**, amber **NEEDS A LOOK**, red **UNSAFE**, with counters
and the reasons in plain words.*

![The details: every changed connection, before and after, with the deciding rule and an example packet](docs/screenshots/details.png)

*The tabs under the verdict: each changed connection with the deciding rule before and after and an example
packet, every requirement, rules that never take effect, lines RuleCheck could not read, and the changed lines.
Click a counter to show only that kind of change. **Download the report** saves the whole result as one
HTML file you can open, print to PDF or attach to a change ticket.*

## Supported formats

RuleCheck reads the format automatically (`--input-format` overrides it).

| Format | Read as | Notes |
|---|---|---|
| RuleCheck JSON (`rulecheck-v1`) | the native format | fully specified, see [docs/REFERENCE.md](docs/REFERENCE.md) |
| `iptables-save` | IPv4 forward rules, plus NAT | |
| `ip6tables-save` | IPv6 forward rules | |
| nftables (`nft list ruleset`) | forward chains, named sets and maps, plus NAT | Docker servers: see [Docker](docs/REFERENCE.md#docker-hosts) |
| Aerleon YAML policy | intent (what the policy should do) | also `check-compile`: did the compiler build it? |
| Cisco IOS / IOS-XE ACLs | access lists | |
| Cisco ASA access lists | access lists | |
| Juniper Junos firewall filters | filters | |
| Palo Alto PAN-OS security rules | rules | |

**"Unknown"** is an answer, not an error. When a rule uses something RuleCheck does not model (for example a
connection-state match, a time range or an application name), RuleCheck says *unknown* for the traffic that
rule could decide, instead of guessing. A change that touches an unknown rule can never be called SAFE, and
the lines RuleCheck could not read are listed under the verdict with their line numbers.

The same goes for parts of the file RuleCheck does not check. If the change touches the INPUT chain, another table,
where a Cisco access list is applied, or anything else outside the rules it evaluates, it names the changed line and
says **NEEDS A LOOK**, not SAFE.

## Command line

```sh
python3 -m rulecheck compare --current A --proposed B --requirements R   # per requirement: before, after, why
python3 -m rulecheck diff    --current A --proposed B                    # every region of traffic that changes
python3 -m rulecheck analyze --config A                                  # shadowed, redundant, never-matching rules
python3 -m rulecheck init-requirements --config A -o requirements.json   # starter requirements from a trusted config
python3 -m rulecheck check-compile --intent POLICY --compiled RULESET    # did the compiler build what the policy says?
python3 -m rulecheck export --config A --format nft                      # cisco-ios | nft | iptables | ip6tables
python3 -m rulecheck web                                                 # the local web page
```

Add `--verify` to `compare`, `diff` or `check-compile` to replay each prediction with real packets on a
real Linux kernel, in throwaway network namespaces (needs Linux with root, or Windows with WSL2). `--json`
and `--html FILE` give machine-readable and single-page reports. Try it on the bundled examples:

```sh
python3 -m rulecheck compare --current fixtures/office/current.json --proposed fixtures/office/proposed.json \
    --requirements fixtures/office/requirements.json
```

Everything else (all options, exit codes, NAT, interfaces, the lab, the formats in detail, the limits of the
model) is in [docs/REFERENCE.md](docs/REFERENCE.md). New to firewalls? Read
the step-by-step guides in [how-to-use/](how-to-use/) (English and Arabic, also as Word files). How it was
built and tested, for the curious: [how-we-make/](how-we-make/) (Arabic).

## How we test it

RuleCheck is checked against things that do not share its code. Details, root causes and the commands to
re-run everything are in [HARD_TESTS_REPORT.md](HARD_TESTS_REPORT.md). Numbers below are from the re-run
after the bug fixes (2026-12-21); the first run found 11 bugs, all fixed.

| Suite | Checked against | Result |
|---|---|---|
| Differential, 1,000 random rulesets per format, 7 formats (Cisco IOS, ASA, Junos, PAN-OS, iptables, Aerleon to Cisco and Juniper) | [Batfish](https://batfish.org) `testFilters` | 2,319,000 packet verdicts, 0 disagreements (21,000 IPv6 packets not run: Batfish filters are IPv4 only) |
| Real Linux kernel: 1,000 iptables, 1,000 nft, 400 NAT and 200 ICMP-with-connection-state rulesets, real packets in namespaces | kernel netfilter | 2,600 of 2,600 rulesets pass: 36,345 packets agree, 0 disagree; 200 IPv6 rulesets not run (that kernel had no IPv6) |
| Linux rulesets written as programs: conditional jumps, RETURN, goto, policy ACCEPT, named sets, maps, Docker-style NAT | kernel netfilter | 390 random rulesets, 9,360 packets: 8,608 agree, 0 disagree, 752 answered "unknown" |
| A real Docker 29 host, three rule formats, real TCP connections | what the connection did | 39 of 39 predicted ([evidence](docs/evidence/docker-2026-12-24.md)) |
| Requirements about a whole network | the same question asked for every address in it | 2,010 random rulesets, 8,040 requirements, 0 differences |
| Mutation: 100 known-bad changes to realistic configs | an independent brute-force evaluator | 100 of 100 reported, with the mutated rule named |
| Fuzzing the parsers: 2,000 hostile inputs per format, 8 formats | `iptables-restore --test`, `nft -c`, no traceback and no hang | 15,982 of 16,000 pass (3,402 failures in the first run); the 18 left are files the kernel refuses for a typo in a line RuleCheck does not need, see the report |
| Scale: 500, 5,000 and 10,000 rules | time and peak memory | 10,000 rules: diff 105-113 s and about 300 MB; analyze 27 s and 100 MB |

RuleCheck answered "unknown" for 26,055 of the 62,400 kernel packets, on purpose: the generator uses syntax
RuleCheck does not model yet (see Limitations). Those are not counted as passes, and none disagree.

A **negative control** shows the comparison can fail: with RuleCheck's answer deliberately flipped for TCP
packets to odd ports, the same Batfish comparison reported 8,800 disagreements in 42,000 cases.

The ordinary test suite (`python3 -m pytest -q`) also runs a small version of the hard tests
(`RULECHECK_HARD_N`, default 20). Tests that need Batfish, root, or network namespaces are skipped, with the
reason shown, when those are missing. Two GitHub Actions workflows (Linux and Windows tests, and the
Batfish and kernel suites) are kept for manual runs from the Actions tab; they do not run automatically.

## Limitations

Please read these before relying on a SAFE verdict.

* **One firewall at a time.** RuleCheck does not follow a connection across several devices or work out routing
  paths between them.
* **Stateless model of forwarded traffic.** Connection tracking state, marks, packet length, TOS/DSCP, ipsets,
  time ranges and App-ID are "unknown", not guessed.
* **Some syntax is read as "unknown" for now:** source ports, ipset, nft sets that change while the firewall runs or
  that join several fields (`ip saddr . tcp dport`), nft `$variables`, two nft forward chains for the same IP version
  (firewalld next to Docker's own nftables mode), CIDRs with host bits set (`10.1.2.3/24`) and port 0. ICMP errors and replies under a connection-state match are "unknown" too, because whether they
  pass depends on a connection RuleCheck cannot see.
* **Traffic to the firewall itself** (the INPUT chain) is not modelled, only forwarded traffic. RuleCheck tells you
  when a change touches it, but not what the change does. The same is true for OUTPUT, routes, NAT on Cisco ASA and PAN-OS, and where an access list is applied.
* **Replies are judged for Linux rulesets only.** A Linux file that lets connections start but drops the replies is
  never SAFE. Other vendors' firewalls track connections themselves, so RuleCheck assumes the replies pass.
* **The Batfish check is IPv4 only**, so IPv6 is checked against the kernel instead. IPv6 kernel checks need a
  machine with IPv6.
* **Big rule sets are slow.** Analysis of tens of thousands of rules takes minutes.
* **`--verify` needs Linux with root, or Windows with WSL2.** It proves how Linux netfilter behaves, not another
  vendor's firewall.
* RuleCheck checks the rules you give it. It cannot know your routing, NAT on other devices, or whether your
  device reads rules the way RuleCheck assumes. Run the device's own policy lookup on a staging copy for the
  requirements that matter most. More in [docs/REFERENCE.md](docs/REFERENCE.md#what-the-model-can-and-cannot-tell-you).

## Future work

The plan is to ship one strong version that anyone can use first, then add the bigger features as a new
stage, so the hard tests find problems before the project grows.

* **Several firewalls checked together as one path** (routing plus a chain of filters).
* **An enterprise edition**: change workflow, approvals, rule recertification, rule usage from logs.
* More vendors (FortiGate, Check Point), and reading more Aerleon targets.
* Stateful rules, ipset, source-port matches, time ranges, application-aware matches.
* A service-matrix summary for one port (source range by destination range, current and proposed).
* A one-flow lookup command (which rule decides this packet?).
* Printing which format was detected and why, and listing candidates when it is ambiguous.
* A scale benchmark against Batfish at 5,000 rules and more.

The full list, with the reasoning, is in [docs/COMPETITOR_STUDY.md](docs/COMPETITOR_STUDY.md).

## Use it in GitHub Actions

`action.yml` makes this repository a GitHub Action that reviews two rule files in a pull request and fails
the job when a requirement changes; see `examples/firewall-review.yml`.

## License

MIT. See [LICENSE](LICENSE).
