# RuleCheck reference

The detailed reference: commands, input formats, the model and its limits. New here? Start with [README.md](../README.md).

Review a proposed firewall change before it is deployed. Give RuleCheck the **current** rules, the
**proposed** rules and your **connectivity requirements**. It tells you which requirements change,
which rule is responsible in each config and why, lists every other region of traffic the change
affects (including ones no requirement covers), finds shadowed rules, checks that a compiler such as
Aerleon produced what the policy says, and can prove its predictions on a real Linux kernel in
throwaway network namespaces.

Pure Python 3.10+ standard library. Optional extras: PyYAML (Aerleon input), root plus `ip`, `nft`
or `iptables-nft` (the `--verify` lab), Batfish and Aerleon (interop tests only).

## Setup

```sh
python3 -m pip install .            # installs the `rulecheck` command (or use `python3 -m rulecheck`)
python3 -m pip install ".[test]"      # tests (pytest, pyyaml); ".[aerleon]" for Aerleon import only
```

Optional, only for the upstream studies and interop tests (skipped automatically when absent):

```sh
python3 -m venv tools/aerleon-venv && tools/aerleon-venv/bin/pip install aerleon==1.18.0
python3 -m venv tools/batfish-venv && tools/batfish-venv/bin/pip install pybatfish==2026.9.17.3748
dockerd --iptables=false --ip6tables=false --bridge=none &   # never let Docker touch host firewall rules
docker run -d --name rulecheck-batfish --network host batfish/allinone
(cd tools/rea && npm install)       # REA 7.1.0, driven by tools/rea_mcp.py
```

## Fastest demos (run from the repository root)

```sh
# 1. Did the compiler build what the policy says? (Aerleon issue #542, reproduced on Aerleon 1.18.0)
sudo python3 -m rulecheck check-compile --intent study/aerleon/exclude/pol/exclude_all.yaml \
    --compiled tests/data/aerleon-1.18.0/exclude_all.nft --verify

# 2. Review a real iptables-save change against requirements and prove it in the lab
sudo python3 -m rulecheck compare --current fixtures/datacenter/current.rules \
    --proposed fixtures/datacenter/proposed.rules \
    --requirements fixtures/datacenter/requirements.json --verify

# 3. The office change: requirements, whole-space impact, shadowed rules
python3 -m rulecheck compare --current fixtures/office/current.json --proposed fixtures/office/proposed.json --requirements fixtures/office/requirements.json
python3 -m rulecheck diff --current fixtures/office/current.json --proposed fixtures/office/proposed.json --requirements fixtures/office/requirements.json
python3 -m rulecheck analyze --config fixtures/office/proposed.json

# 4. Dual stack: a guest rule rewritten with an IPv4 prefix only, and ICMPv6 errors removed
python3 -m rulecheck compare --current fixtures/dualstack/current.json --proposed fixtures/dualstack/proposed.json --requirements fixtures/dualstack/requirements.json

# 5. NAT: a forward rule "tidied" to the public address of a published server, and a new outbound address
python3 -m rulecheck compare --current fixtures/nat/current.json --proposed fixtures/nat/proposed.json --requirements fixtures/nat/requirements.json
python3 -m rulecheck analyze --config fixtures/nat/proposed.json

# 6. Cisco IOS: a hand-edited ACL with a wildcard typo (0.0.255.0) and a removed IPv6 packet-too-big permit
python3 -m rulecheck compare --current fixtures/cisco/current.cfg --proposed fixtures/cisco/proposed.cfg --requirements fixtures/cisco/requirements.json
python3 -m rulecheck diff --current fixtures/cisco/current.cfg --proposed fixtures/cisco/proposed.cfg
```

Drop `sudo` if you are root, or drop `--verify` to skip the lab.

## ufw and firewalld hosts

Both work from what the host already runs. ufw: `iptables-save` on the host (the FORWARD chain, ufw's `before.rules`
and your `ufw route` rules are read in the order the kernel uses; `LOG` rules are skipped). firewalld with the nftables
backend: `nft list ruleset` plus an interfaces file mapping each zone's interface to its addresses
(`fixtures/firewalld/interfaces.json`), then `--interfaces FILE`. Port forwards (`forward-port`, also as rich rules)
are read as DNAT, and firewalld's `ct status dnat accept` as a rule for translated connections only
(`fixtures/firewalld-dnat`). Behaviour checked against the real tools: `docs/evidence/FINDINGS.md` F18, F19 and F20.

```bash
# 7. firewalld: a forward-port opened to the whole zone also redirects transit traffic to other hosts
python3 -m rulecheck compare --current fixtures/firewalld-dnat/current.nft --proposed fixtures/firewalld-dnat/proposed.nft \
  --requirements fixtures/firewalld-dnat/requirements.json --interfaces fixtures/firewalld-dnat/interfaces.json
```

RuleCheck decides forwarded traffic only: a connection to one of the firewall's own addresses that no DNAT rule
translates goes to the INPUT chain, which is not modelled.

Two checks keep the verdict honest about the rest (`rulecheck/scope.py`):

* **Changed lines RuleCheck does not check.** Input lines that can matter but are not evaluated (INPUT and OUTPUT, the
  raw and mangle tables, other nft hooks and sets, `ip access-group`, NAT on ASA and PAN-OS, routes, other access
  lists) are compared as text. A difference is named with its line and the verdict cannot be SAFE. Comments, counters,
  host names, logging and time servers are left out.
* **Replies.** The ruleset is read again the way a packet of an open connection sees it (ESTABLISHED, RELATED,
  INVALID), and the two configs are compared. A difference means the verdict cannot be SAFE. For iptables and nft, a
  requirement that must be allowed is broken when its replies are dropped.
* **A Linux file that lets no replies back.** When connections can start in the proposed iptables or nft file but their
  replies are dropped (usually there is no `ESTABLISHED,RELATED` rule), the verdict cannot be SAFE, also when the current
  file has the same problem. RuleCheck tries one connection of each of the first 50 allow rules.
* **Raw and mangle drops.** A requirement is also checked against the raw and mangle tables and nft prerouting chains.
  Reverse-path checks there (firewalld's `rpfilter`) are assumed to pass correctly routed traffic.

## Commands

**Verdict.** `compare` and `diff` start with one verdict: **SAFE** (nothing changes, or every change is one a requirement
explicitly expects), **REVIEW** (traffic changes no requirement covers, something RuleCheck cannot decide, or a rule it cannot
model is reached) or **UNSAFE** (a requirement is violated), with plain-English sentences and the cause. It is also
`"verdict"` in `--json` and on top of the HTML report. Exit codes are unchanged. Code: `rulecheck/verdict.py`.

Under the verdict, **Unsupported lines** lists every input line RuleCheck could not model (file, line number, text, reason;
`"unsupported_lines"` in `--json`): unknown rules, partly modelled rules, and parts set aside such as unread NAT. A
line that traffic can reach forces the verdict to REVIEW, never SAFE. Line numbers come from iptables-save, nft, Cisco
IOS/ASA and Junos input; PAN-OS XML and Aerleon policies give the rule name and text only. Code: `rulecheck/unsupported.py`.

| Command | What it answers | Exit code |
|---|---|---|
| `compare --current A --proposed B --requirements R [--verify] [--engine nft\|iptables\|both] [--json] [--fail-on-change]` | For each requirement: decision and first matching rule in both configs, what changed and why, whether `expect` is met; then the whole-space impact. `--verify` checks each prediction in the lab. | 0, or 1 with `--fail-on-change` if anything changed, is unknown or violates `expect`, or 2 if a file is unusable |
| `diff --current A --proposed B [--requirements R] [--verify] [--json]` | Every region of traffic (IPv4 and IPv6 source and destination, tcp/udp port or icmp/icmpv6 type and code) whose decision changes, with the rule on each side, an example flow, and whether a requirement covers it. | 0, or 2 if a file is unusable |
| `init-requirements --config A [--template basic\|hardened\|essentials] [-o FILE] [--list-templates]` | Write a starter requirements file from a config you trust: one "must keep working" requirement per allow rule (a sample flow the rule really decides, with a plain-English description) plus one sample the default deny must keep blocking. Templates add Telnet/SMB/RDP/TFTP-stay-blocked or ping/path-MTU checks. Each generated requirement passes against the config it came from; edit it, then use it with `compare`. | 0, or 2 if the config or template is unusable |
| `analyze --config A [--fail-on-shadow] [--json]` | Shadowed (including by a union of earlier rules), redundant, partially overridden and EMPTY rules, and rules written for an address that DNAT rewrites first. | 0, or 1 with `--fail-on-shadow`, or 2 if the file is unusable |
| `check-compile --intent POLICY --compiled RULESET [--verify] [--json]` | Is the compiled nft/iptables ruleset exactly equivalent to the intent? `--verify` loads the compiled file **unmodified** in the lab and sends the mismatch example. | 0 pass, 1 fail, 2 unknown |
| `web [--port 8765] [--host 127.0.0.1] [--no-browser]` | A local web page: paste or open the current and proposed configs (any input format, optional requirements and routing map) and see the same traffic diff as `diff --html`, plus the config lines that changed. See "Web page". | 0 when stopped (Ctrl+C) |
| `export --config A --format cisco-ios\|nft\|iptables\|ip6tables` | Write the rules for a device or for Batfish. `iptables` carries the IPv4 part, `ip6tables` the IPv6 part; `nft` uses a table of family ip, ip6 or inet to match; Cisco gets an `ip access-list` and an `ipv6 access-list`. Refuses to export partially. | 0 |

Every command takes `--input-format auto|RuleCheck|iptables-save|ip6tables-save|nft|aerleon|cisco-ios|cisco-asa|junos|panos` (auto-detected by default),
`--acl NAME[,NAME6]` (which Cisco access lists or Junos filters to read, one ASA access list; the vsys for PAN-OS) and `--interfaces FILE` (see Interfaces). `--verify` needs Linux and root. On Windows with WSL2 installed, RuleCheck runs `--verify` inside WSL
automatically (see "Windows: `--verify` through WSL2"); without WSL, or on macOS, it exits 2 with a clear
message. Every other command works the same on Windows and macOS.

## Input formats

* **rulecheck-v1 JSON** (below): the native, fully specified format.
* **iptables-save**: the `filter` table's FORWARD chain. Jumps to user chains (with any condition), RETURN and `-g` are
  followed exactly; policy ACCEPT is read as a last rule that allows everything; ACCEPT is
  allow, DROP and REJECT are deny, LOG and mark-only rules decide nothing; `-s/-d` (with `!` and comma lists), `-m iprange`,
  `-p tcp|udp|icmp`, `--dport` (with `!`), `multiport`, `--icmp-type` (type, `TYPE/CODE` or a name such as `port-unreachable`), no `-p` (every protocol); a
  `-m comment` becomes the rule id; state/conntrack matches that include NEW are dropped (the lab
  always accepts established traffic). A condition RuleCheck cannot read (source port, rate limit, mark, ipset) makes a
  partly modelled rule: traffic inside its other fields is unknown, the rest is decided. Anything else becomes an unknown rule in place.
  An iptables-save file filters **IPv4 only**, so IPv6 flows against it are unknown, not allowed or denied.
* **ip6tables-save**: the same for IPv6 (detected from the header, IPv6 addresses or `ipv6-icmp`);
  `-p ipv6-icmp --icmpv6-type`. IPv4 flows against it are unknown.
* **nft text** (`nft list ruleset`): one forward base chain per IP version (it can sit in any table), jumps, `goto` and `return` followed, same rules
  as above, plus address ranges, named sets (`@web`), and verdict maps (`tcp dport vmap { 22 : accept, ... }`). A set
  that can change while the firewall runs (`flags dynamic`, `timeout`, or a rule that adds to it) is not trusted: what depends on it is unknown. The table
  family decides what it filters: `ip` IPv4, `ip6` IPv6, `inet` both. `ip saddr`/`ip6 saddr`,
  `meta nfproto ipv4|ipv6` and `ip protocol` limit a rule to one family; `icmp|icmpv6 type` and `code` (numbers or nft's names such as `frag-needed`) are read.
* **Aerleon YAML policy** (`pol/*.yaml`, with `def/` beside or above it): treated as intent. A
  `tcp udp` term becomes one rule per protocol; `icmp-type` and `icmp-code` (with one type, as aclgen requires; aclgen 1.18.0 renders it for iptables only) are read. The address family comes from the
  target, as Aerleon renders it: nftables `inet` (IPv4), `inet6`, `mixed`; iptables `inet` (default) or `inet6`.
  A term that names only addresses of the other family matches nothing, and when the target is nftables
  the import warns that Aerleon 1.18.0 renders such a term without its address match (F15). If the policy targets iptables and allowed tcp, udp or icmp
  traffic has no return-traffic term for that protocol, the import adds a WARNING that `compare`
  prints (Aerleon's iptables output would drop those replies; docs/evidence/FINDINGS.md F7, F12).

* **Cisco IOS / IOS-XE ACLs** (`show running-config` text): named `ip access-list extended|standard`,
  numbered `access-list 1-199 / 1300-2699`, and `ipv6 access-list`. The ACL applied with `ip access-group`
  (and `ipv6 traffic-filter`) is used, or the only one of its family, or the ones named with
  `--acl NAME[,NAME6]`. Wildcard masks are exact: contiguous ones become a prefix, non-contiguous ones
  (such as `0.0.255.0`) are expanded to at most 256 prefixes, beyond that the entry is unknown. Ports:
  `eq` (one or several, numbers or IOS names such as `www`, `domain`), `range`, `lt`, `gt`, `neq`; ICMP and
  ICMPv6 types by number or name, a code after the type (`3 4`), or a message name (`port-unreachable`). A `remark` names the entries below it. `log` and `log-input` are ignored
  (logging only); `established` entries are skipped with a note (they never decide a new connection);
  a source-port match, other protocols and options such as `dscp` make the entry unknown.
  An IPv6 ACL without an explicit `deny ipv6 any any` gets IOS's implicit neighbor-discovery permits
  (NS/NA). Each ACL is read as a filter for the traffic it is applied to; direction and interfaces are
  not modelled.

* **Cisco ASA access lists** (`show running-config`, ASA 8.3+ / 9.x): `access-list NAME extended` entries (with or
  without `line N`). The list in an `access-group NAME in|out interface IF` is used, or the only one, or the one named
  with `--acl NAME`; a list in `access-group NAME global` is evaluated after it, before the implicit deny. One list
  holds IPv4 and IPv6 ("unified" ACLs): `any` is both families, `any4` / `any6` one. Addresses: `host`, address and
  subnet mask (not a wildcard), IPv6 prefixes, `object network` (host, subnet, range) and `object-group network`
  (nested). Protocols `ip`, `tcp`, `udp`, `icmp`, `icmp6` or numbers, `object-group protocol`, and a service object
  or service group in the protocol position (one rule per service, adjacent). Ports `eq`, `neq`, `lt`, `gt`,
  `range` with ASA port names, or a typed `object-group service NAME tcp|udp|tcp-udp`; ICMP types and codes or an
  `object-group icmp-type`. A `remark` names the entry below it; `inactive` entries are skipped; `log` is ignored.
  **Partly modelled:** an entry with a `time-range` (unknown inside its fields, decided past it outside). Source
  ports, `interface IF` addresses, fqdn objects and user / security-group matches make the entry unknown. Access
  lists use real (pre-NAT) addresses; NAT and interface security levels are not read. Checked against Batfish
  (`docs/evidence/FINDINGS.md` F24).

* **Juniper Junos firewall filters** (`show configuration`, or `| display set`): `firewall family inet|inet6 filter`
  (and the legacy `firewall filter`). The filter applied on an interface is used, or the only one of its family, or
  the ones named with `--acl NAME[,NAME6]`. Terms are first match with an implicit discard; address lists with
  `except` follow longest-prefix match; `source-/destination-prefix-list` read `policy-options prefix-list`;
  `address` / `prefix-list` (source or destination) become two adjacent rules; protocol lists one rule per protocol;
  `destination-port` (numbers, ranges, Junos names) with `destination-port-except`; `icmp-type` and `icmp-code`;
  `tcp-established` terms are left out with a note; `inactive:` / `deactivate` are ignored as on the device. `then`
  accept, discard, reject (any message); count, log, syslog and sample don't change the decision; a `then` with no
  action accepts; `next term` alone is skipped. Source ports, interface, fragment, length and DSCP matches, policers
  and other actions make the term unknown. Checked against Batfish (`docs/evidence/FINDINGS.md` F22).

* **Palo Alto PAN-OS security rules** (the XML configuration, or `set` commands from `set cli config-output-format
  set`): one virtual system (vsys1, or `--acl VSYS`). Rules in order, first match, then the predefined
  `intrazone-default` (allow within one zone) and `interzone-default` (deny), each overridable under
  `default-security-rules`. Zones become interface matches: give `--interfaces` keyed by the zone's interfaces
  (`ethernet1/1`, as in `zone ... network layer3`) or, when the file assigns none (Aerleon's output), by the zone's
  name. `rule-type` universal, intrazone and interzone; address objects (ip-netmask, ip-range), addresses written
  in the rule, static address groups, `negate-source` / `negate-destination`; tcp/udp service objects, service
  groups and the predefined `service-http` / `service-https` (a rule with tcp and udp services becomes one rule per
  protocol); allow, and deny / drop / reset-* as deny; disabled rules are skipped. Shared objects are read.
  **Partly modelled rules:** a rule that also names an application (App-ID), `application-default`, users, URL
  categories, HIP profiles or a schedule can only match inside its zones, addresses and services, so traffic
  outside them is decided past it and traffic inside is unknown (`analyze` lists it as "not analysed", and a later
  rule it may hide as "not analysed" rather than shadowed; `--verify` compiles it as a marked drop and reports flows
  that hit it as not tested). FQDN, wildcard and dynamic addresses, other service protocols and source ports make
  the rule unknown as before. NAT rules are not read (a note says so). Checked against Batfish (`docs/evidence/FINDINGS.md` F23).

Unparsed lines are never dropped: they stay in position as unknown rules, so evaluation that reaches
them says "unknown" instead of guessing.

## NAT

RuleCheck follows netfilter's order for forwarded traffic: **destination NAT first** (nat PREROUTING, first match), then
the **filter decides on the rewritten packet**, then **source NAT** (POSTROUTING, first match) for allowed traffic.
So a forward rule must name the translated address and port; a rule for the public address never matches
translated traffic (verified in the kernel, docs/evidence/FINDINGS.md F16). Requirements describe the packet as the client
sends it (to the public address).

```json
"nat": {
  "dnat": [{"id": "publish-web", "dst": "203.0.113.10/32", "protocol": "tcp", "ports": [443],
            "to": "10.30.0.10", "to_port": 8443}],
  "snat": [{"id": "staff-out", "src": "staff", "dst_except": "internal", "to": "203.0.113.2"},
           {"id": "rest-out", "src": "10.0.0.0/8", "to": "masquerade"}]
}
```

A NAT rule matches like a filter rule (`src`, `dst`, `*_except`, `protocol`, `ports`, interfaces; all default to any)
and has `to` (one address, or `"masquerade"` for snat), optional `to_port` (dnat, tcp/udp), or `"no_nat": true` to
exempt matching traffic from later NAT rules of that list. Address or port ranges, load balancing, source-port
translation and hairpin NAT are outside the model: traffic that reaches such a rule is unknown.

* `compare` shows, per requirement, what the filter saw after DNAT and the source after SNAT, and reports
  `unchanged (NAT changed)` when only the translation changed.
* `diff` stays exhaustive: a DNAT config is turned into an equivalent NAT-free rule list over the original packets
  (`rulecheck/nat.py`), and groups are labelled like `allow-web (after DNAT publish-web)`. SNAT never changes a decision.
* `analyze` reports a filter rule that "never matches" because DNAT rewrites everything it names.
* A filter rule with `"ct_status": "dnat"` matches only connections that a DNAT rule translated (nft `ct status dnat`,
  iptables `-m conntrack --ctstate DNAT`; firewalld accepts every port-forwarded connection this way before any zone
  rule, F20). An exemption (`no_nat`) is not a translation.
* Importers read the iptables-save `*nat` table (PREROUTING DNAT, POSTROUTING SNAT/MASQUERADE, ACCEPT/RETURN) and nft
  chains of `type nat hook prerouting|postrouting`, with jumps and interface-conditioned returns flattened (firewalld's
  per-zone nat chains). Exporters write them for nft and iptables; Cisco IOS export refuses
  NAT, because IOS orders ACLs and NAT differently.
* The lab sends to the public address, listens on the predicted DNAT target, and checks the source address the
  server sees against the predicted SNAT.

## Interfaces (`-i` / `-o`)

Rules that match interfaces (`-i eth9`, `! -o eth0`, `eth+`, nft `iifname`/`oifname`, or `in_interface`,
`out_interface`, `in_interface_except`, `out_interface_except` in rulecheck-v1) need to know which addresses sit
behind which interface. Give that as a routing map, either in the config (`"interfaces": {...}`) or for any
input format with `--interfaces FILE`:

```json
{"format": "rulecheck-interfaces-v1",
 "interfaces": {"eth0": ["10.50.0.0/16"], "eth9": ["10.50.8.0/24"], "eth1": ["0.0.0.0/0"]}}
```

The longest matching prefix decides, as in a routing table. A packet is assumed to **arrive on the interface that
routes its source** and **leave on the interface that routes its destination**. That is true for correctly
routed traffic and is what strict reverse-path filtering enforces. Spoofed or asymmetrically routed packets can
differ: the kernel test in docs/evidence/FINDINGS.md F13 shows a spoofed source denied where RuleCheck predicts allow.
Without a map, interface rules stay unknown. Example: `fixtures/datacenter/interfaces.json` makes the
`jump-ssh` requirement known.

## Docker hosts

RuleCheck reads what Docker writes, in both of its modes: `sudo iptables-save` (the default) and `sudo nft list ruleset`
(`--firewall-backend=nftables`). Two things help it answer:

* **The host's own addresses.** Docker publishes a port with "is this packet addressed to me?" (`--dst-type LOCAL`,
  `fib daddr type local`), and the rule file does not say which addresses are the host's. List them in the interfaces
  file; without them, traffic to a published port is unknown:

  ```json
  {"format": "rulecheck-interfaces-v1", "local": ["203.0.113.10", "172.17.0.1"]}
  ```

* **Which network is behind which bridge** is read from Docker's own masquerade rules, so `docker0` and `br-...` do not
  have to be listed.

A requirement is about traffic *through* the host. Traffic to the host itself (INPUT) stays unknown. The examples
"A server that runs Docker containers" on the web page and `fixtures/docker*` show a database published by mistake.

## Reference lab (`--verify`)

Creates three network namespaces (`rulecheck-<random>-src|fw|dst`) joined by veth pairs on link-local
addresses, loads the ruleset with `nft` or `iptables-nft` **only inside the fw namespace** (each rule
tagged so per-rule counters show which rule matched, plus a counted `rulecheck-default-deny`), opens a
real TCP connection (or a UDP datagram that the destination echoes, an ICMP or ICMPv6 echo request, or one ICMP message of another type and code sent one way) for each flow, compares the observed outcome and rule with the prediction, and
deletes everything afterwards. Host firewall rules are never touched. Interface rules are loaded in their
address form (from the routing map), so the lab checks the model's decisions, not the kernel's interface matching. If the request is forwarded but
the reply is dropped (seen in the destination's TCP InSegs / UDP InDatagrams / ICMP InEchos counter), it says so
separately. IPv6 flows use ULA transfer nets and `ip6tables` for the iptables engine; they need a kernel with
IPv6. Where the kernel has none (the cloud container this was built in), IPv6 probes come back
"not-tested" with that reason and IPv4 probes still run.

## Web page (`rulecheck web`)

```sh
python -m rulecheck web            # opens http://127.0.0.1:8765/ in your browser
```

Paste each config into its box, or pick the file; choose the input format (auto-detect by default) and, for Cisco,
Junos or PAN-OS, `--acl`. Optional: requirements, to mark which changes they cover, and a routing map. "Show diff"
shows every region of traffic whose decision changes (the same content as `rulecheck diff --html`), then the config
lines that changed (unified diff). Standard library only, nothing to install. The server listens on this computer
only unless you pass `--host`; each request's files live in a temporary folder that is deleted at once.
`--verify` is not offered on the page (the lab needs root): run it from the command line.

## HTML report and CI

`compare`, `diff` and `analyze` take `--html FILE`: a single self-contained page (no scripts, no network,
light and dark) with the same content as `--json`, for a browser or a change ticket.

`action.yml` makes this repository a GitHub Action: it runs `compare --fail-on-change --html` on two rule
files, writes the text report to the job summary, uploads the HTML report, and fails the job when a
requirement changes. `examples/firewall-review.yml` is a ready workflow for the repository that holds your
rules. `.github/workflows/tests.yml` runs this suite on Linux and Windows for each pull request.

### Windows: `--verify` through WSL2

On Windows, `--verify` hands the whole command to WSL2 and runs it there as root (`wsl.exe -u root`, no
password): RuleCheck copies its own package to a temporary folder, turns absolute paths such as
`C:\Users\me\cur.json` into `/mnt/c/Users/me/cur.json`, and prints the Linux run's output and exit code.
Relative paths work because WSL starts in the same folder. Once, in a WSL terminal:

```sh
sudo apt update && sudo apt install -y python3 iproute2 nftables iptables
```

Then, in PowerShell, the same command as on Linux (no `sudo`):

```powershell
python -m rulecheck compare --current fixtures\office\current.json --proposed fixtures\office\proposed.json `
    --requirements fixtures\office\requirements.json --verify
```

`RULECHECK_WSL_DISTRO=kali-linux` picks a distribution (default: WSL's default one); `RULECHECK_NO_WSL=1` turns
this off. A missing tool in WSL is reported with the command that installs it. Tested here with a stand-in
for `wsl.exe` that runs the same command on Linux (`tests/test_wsl.py`).

## Performance

Analysis is exact and runs in pure Python. On generated rule sets (study/perf/RESULTS.md): 500 rules,
`diff` 0.2 s and `analyze` 0.2 s; 2,000 rules, 3.3 s and 1.6 s; 5,000 rules, 11 s and 7 s; 10,000 rules, 36 s and 21 s. Batfish
2026.08.27.3685 on the same exported rules: compareFilters 0.5 s / 4.2 s / 23.3 s, plus 2 to 13 s to
load the snapshots.

## Tests

```sh
python3 -m pytest -q
```

More than 600 tests: evaluator (rule order, CIDR edges, ports, protocols, default deny, unsupported input), the
sweep analysis engine checked against the evaluator and against the original box-subtraction engine
on random rule sets, importers, CLI, lab tests on real
namespaces (skipped without root), Aerleon and Batfish interop (skipped when absent), and regression
tests for upstream shortcomings (`tests/test_regression_upstream.py`, and R7 in `tests/test_ipv6.py`), NAT tests (`tests/test_nat.py`, including lab checks of DNAT and SNAT), Cisco IOS import tests (`tests/test_cisco.py`, including a Batfish check on the unmodified config), WSL hand-off (`tests/test_wsl.py`) and HTML reports (`tests/test_html.py`).

## Configuration format: `rulecheck-v1` (JSON)

```json
{
  "format": "rulecheck-v1",
  "name": "optional label",
  "default_action": "deny",
  "zones": {
    "staff": ["10.10.0.0/24"],
    "accounting": ["10.30.0.0/28"]
  },
  "rules": [
    {"id": "allow-staff-accounting-https", "action": "allow",
     "src": "staff", "dst": "accounting", "protocol": "tcp", "ports": [443],
     "comment": "optional"}
  ]
}
```

| Field | Meaning |
|---|---|
| `format` | Must be exactly `"rulecheck-v1"`. |
| `default_action` | Optional. Only `"deny"` is accepted; there is always an implicit default deny after the last rule. |
| `zones` | Map of zone name to a non-empty list of IPv4 and/or IPv6 CIDRs (a dual-stack zone lists both). Zones may overlap. `any` is reserved. |
| `families` | Optional. Address families this ruleset filters: `["ipv4", "ipv6"]` (default), `["ipv4"]` (like iptables) or `["ipv6"]`. Flows of a family not listed are unknown: another ruleset decides them. |
| `rules` | Ordered list. **Evaluated top to bottom; the first rule that matches decides.** |
| `rules[].id` | Required, unique. Used to track a rule across the two configs (moved, changed, removed, new). |
| `rules[].action` | `"allow"` or `"deny"`. |
| `rules[].src`, `dst` | A zone name, an IPv4 or IPv6 CIDR (`10.0.0.0/8`, `2001:db8:30::/64`), `"any"` (every address of both families), or a list of these (matches if any element matches). A flow never mixes families. |
| `rules[].family` | Optional. `"ipv4"` or `"ipv6"` limits the rule to one family (like nft `meta nfproto`). |
| `rules[].src_except`, `dst_except` | Optional. Addresses removed from `src`/`dst` (same syntax). Compiled by set subtraction; a rule whose exclusions remove everything is reported as EMPTY. |
| `rules[].protocol` | `"tcp"`, `"udp"`, `"icmp"` (IPv4), `"icmpv6"` (IPv6), or `"any"` (every protocol; `ports` must then be `"any"`). A rule only matches its own protocol. |
| `rules[].icmp_types` | For `"icmp"` and `"icmpv6"` rules, instead of `ports`: `"any"` or a list of types (0-255, `"low-high"`, or names such as `"echo-request"`, `"packet-too-big"`, `"nd-neighbor-solicit"`), each matching every code of the type; `"TYPE/CODE"` or `"TYPE/LOW-HIGH"` for codes (`"3/4"`, `"destination-unreachable/9-10"`), or a message name that fixes both (`"port-unreachable"` = 3/3, `"frag-needed"` = 3/4). |
| `rules[].ports` | **Destination** ports of that protocol: `"any"`, or a list of integers and `"low-high"` ranges, 1 to 65535 inclusive. |

A rule matches when the source IP is in `src`, the destination IP is in `dst`, and the destination
port is in `ports`.

## Requirements format: `rulecheck-requirements-v1` (JSON)

```json
{
  "format": "rulecheck-requirements-v1",
  "requirements": [
    {"id": "staff-https-accounting", "description": "optional",
     "src": "10.10.0.25", "dst": "10.30.0.10", "protocol": "tcp", "port": 443,
     "expect": "allow"}
  ]
}
```

`src` and `dst` are each one address (`10.10.0.25`) or a whole network (`10.10.0.0/24`), IPv4 or IPv6, both of the same
version. A requirement about a network holds only when it holds for **every** address in it: `allow` means all of them
get through, `deny` means none does. The report names one address that breaks it. Nothing is sampled: the network is cut
along the rules and every part is checked. If the rules cut it into more than 5,000 parts, the answer is unknown and a
smaller network is needed. The firewall's own addresses (`"local"` in the interfaces file) are left out of a source
network, because what the firewall sends itself is not forwarded traffic. `--verify` tests the one connection the report names.

`protocol` is `tcp`, `udp`, `icmp` (IPv4) or `icmpv6` (IPv6) (default `tcp`), `port` is
one destination port for tcp/udp, and `icmp_type` (a number or a name such as `"echo-request"`) and optional `icmp_code` (default 0)
replace `port` for icmp and icmpv6. Reports write an ICMP flow as `icmp/8` (code 0) or `icmp/3/4` (type 3, code 4); a rule's
`icmp/3` means every code of type 3. `expect` is optional; when set, the report checks the proposed decision against it.

## When the answer is "unknown"

RuleCheck prefers "unknown" to a guess. It returns unknown when:

* **The requirement** is outside the model: a protocol other than TCP, UDP, ICMP or ICMPv6 (ESP, GRE...), a source and destination of different IP versions, a hostname, a network with host bits set
  (`10.10.0.5/24`), an invalid port, or unrecognised fields (for example a source port).
* **The ruleset does not filter that address family**: an IPv6 flow against an iptables-save file (or an nft
  `table ip`), or an IPv4 flow against ip6tables-save. Another ruleset decides it.
* **Evaluation reaches a rule it cannot interpret**: a protocol other than tcp, udp, icmp or any, a negated ICMP type or code match, an action other than
  allow/deny, `icmp` matched in IPv6 (ICMPv4 inside IPv6), an undefined zone, a CIDR with host bits set (`10.10.0.5/24`, which real devices
  treat inconsistently), or unrecognised fields such as `state`, `log`, `schedule`.
  If an earlier, supported rule already decided the traffic, the result is still reported,
  because a later rule cannot change a first-match outcome.
* **The traffic is inside a partly modelled rule** (a PAN-OS rule with an application, user or URL category, or an
  ASA entry with a `time-range`): it
  may or may not match. Traffic outside that rule's zones, addresses and services is decided normally.
* **The whole file is unusable**: invalid JSON, wrong `format`, missing `rules`, duplicate rule ids,
  unrecognised top-level keys, or a default other than deny. Every requirement is then unknown for
  that config. That includes a `nat` section that is not an object with `dnat`/`snat` lists.
* **The NAT lookup reaches a NAT rule outside the model** (address range, `REDIRECT`, source-port translation...) that the traffic can match:
  where the packet goes is unknown.

If either config is unknown for a requirement, the change is reported as `UNKNOWN`, with the known
side still shown.

## What the model can and cannot tell you

**Follows from the model** (true for the rule sets as written, given the semantics above):

* Which rule is the first match for each requirement in each config, or that none matches.
* Whether a requirement's allow/deny decision changes between the configs.
* The structural cause: a new rule placed earlier, an existing rule shadowed by one above it,
  a rule modified or removed, or a fall-through to the default deny.
* That a change only re-routes the decision through a different rule while the outcome stays the
  same (`unchanged (different rule)`), which is worth a look even though nothing breaks.

**Needs validation against a real device or the network** before you rely on it:

* That the real device evaluates rules exactly like this: strictly first-match, in this order,
  with an implicit deny. Vendors differ (rule hierarchies, global vs. zone policies, implicit
  allows for intra-zone traffic, policy-based routing, best-match engines).
* That the zone and CIDR definitions here match the device's address objects and interface or zone
  bindings, and that the source and destination IPs used in requirements are the ones the firewall
  actually sees (NAT before or after policy lookup, proxies, VPN tunnels, load balancers).
* Anything stateful: return traffic, established-session handling, timeouts, application
  identification, TLS inspection, and whether existing sessions survive the change.
* Traffic that never passes through this firewall, or passes through other filtering devices
  (host firewalls, cloud security groups, other hops) on the way.
* That your device orders NAT and policy like netfilter. Others differ (for example policies written with pre-NAT
  addresses and post-NAT zones), so NAT results for other vendors need checking on the device.
* Other protocols (ESP, GRE...), IPv6 extension headers (RuleCheck matches the upper-layer protocol, like
  nft `meta l4proto`), source ports, and anything else outside the model: those requirements come back
  unknown on purpose.
* That the requirements list is complete. `compare` checks only the flows you list; `diff` does
  enumerate every affected region, but only within the model (IPv4 and IPv6, TCP/UDP destination port, ICMP/ICMPv6 type and code).
* ICMP error messages (types 3, 4, 5, 11, 12) are evaluated as messages on their own. In the kernel an error about an
  existing connection is RELATED (accepted by a `ct state established,related accept` rule before any type or code
  rule), and one about no connection is INVALID, which a `ct state invalid drop` rule drops (F21). The import notes such a rule.
* For UDP the lab judges "allowed" by an echoed datagram. A real UDP service may not answer,
  and devices handle UDP session timeouts differently. ICMP echo-request (type 8, ICMPv6
  type 128) is judged by the echo reply. Other ICMPv4 types and codes are sent one way and judged by their arrival
  at the destination's raw socket; ICMPv6 other than echo is reported as not tested. IPv6 probes need a kernel with IPv6.
* The lab proves how **Linux netfilter** evaluates the rules. It says nothing about another vendor's
  engine, or about NAT and routing on your real network beyond the rules given.

A good final check is the device's own policy lookup (for example a packet-tracer or policy-match
command) for the requirements that changed, run against a staging copy of the proposed config.

## Layout

```
rulecheck/            config, engine (evaluate/explain), space + analyze + sweep (exact box math), importers,
                   cisco (IOS ACL import), nat,
                   export, lab (netns reference), report, html, web (local diff page), cli
fixtures/          office, dualstack, nat (rulecheck-v1), datacenter (iptables-save), cisco (IOS) scenarios
tests/             pytest suite; tests/data/aerleon-1.18.0 holds pinned upstream outputs
study/             upstream scenarios (our study harness), perf/RESULTS.md
docs/evidence/     FINDINGS.md (F1-F24), REA evidence (rea/*.json), captures, Batfish answers
docs/              REFERENCE.md, COMPETITOR_STUDY.md, evidence/
```
