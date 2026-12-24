# Changelog

## Unreleased

- **Large files are about three times faster**: 10,000 rules compare in about 35 s (was about 110 s), with the same answers.
- **Text pasted over a built-in example is read by its content**; the example's `.json` name no longer makes RuleCheck
  refuse an iptables or Cisco file.
- A small file of blank lines no longer hangs the check; a stray `]` in a Junos file and a huge rule name are handled.
- The web page cannot be framed by another site and drops connections that stay silent for 30 s.
- **Docker hosts and nft named sets** (`rulecheck/matches.py`): conditional jumps, RETURN, `goto`, policy ACCEPT, address
  ranges and lists, named sets, verdict maps and per-table chains are read exactly. The interfaces file takes the
  firewall's own addresses (`"local"`), which published ports need. Two new examples hold rules a real Docker 29 wrote.
  Evidence: docs/evidence/docker-2026-12-24.md.
- **Requirements accept whole networks** (`rulecheck/region.py`): `"src": "10.10.0.0/24"` holds only when every address
  does, and a change that covers a whole network can now be SAFE when a requirement expects it.
- **A Linux file that lets no replies back is never SAFE**, and the raw and mangle tables are checked for each requirement.
- **Clearer words for a file RuleCheck cannot read**: what it does read, and what to do for `iptables -L` output,
  FortiGate, Word, PDF and Excel files. The reason is given once.
- Lines nft itself refuses (a mistyped verdict or policy, an empty `{ }`, a backwards range) are no longer skipped.
- **No SAFE for what was not checked** (`rulecheck/scope.py`): removing or moving the return-traffic rule, changing
  INPUT, OUTPUT, raw, mangle or other nft hooks, un-applying a Cisco, ASA or Junos access list, and changing NAT that
  is not read were all reported SAFE. They are now NEEDS A LOOK with the changed line named, and a requirement whose
  replies are blocked is UNSAFE (iptables and nft). Evidence: docs/evidence/false-safe-2026-12-23.md.
- An IPv6 /32 network is no longer shown as "host".

## 0.2.0rc1 (release candidate, unreleased)

Built in phases. Each phase was its own branch; all were merged on 2026-12-21 and 2026-12-22.

- **Phase 7, GitHub-ready:** README rewritten for newcomers (reference moved to docs/REFERENCE.md), CI on Linux
  and Windows with a small hard-test run, weekly hard-test workflow with Batfish, version 0.2.0rc1.
- **Phase 6, one-click start:** `START_NETSIM.bat` finds Python 3.10+ and starts the web page (`--check` mode, Windows CI step).
- **Phase 5, simple GUI:** `netsim web` shows a SAFE / REVIEW / UNSAFE card, a "More details" view with every
  changed flow, the deciding rules, requirements, shadowed rules and changed config lines; Host/Origin guard.
- **Phase 4, fixes from the hard tests:** B1 non-UTF-8 input exits 2 with a message; B2 Aerleon YAML errors with
  file:line:col; B3 iptables-save structure and option validation; B4 nft structure validation; B5 Junos nesting
  cap; B6 PAN-OS non-text elements; B7 linear-time iptables line splitting; B8 memory blow-up in the verdict's
  unsupported-rule check at 5,000 to 10,000 rules; B9 Windows (CRLF) line endings in every format; B10 a NEW
  connection-state match never matches ICMP errors and replies (found by the kernel re-run); B11 Cisco
  sequence-number-only line.
- **Phase 3, hard tests (`tests/hard/`, HARD_TESTS_REPORT.md):** differential test against Batfish (7 formats),
  real Linux kernel ground truth, 100 mutations, parser fuzzing, scale runs.
- **Phase 2, competitor study and improvements:** docs/COMPETITOR_STUDY.md; SAFE/REVIEW/UNSAFE verdict with
  plain-English reasons; "unsupported lines" report with line numbers; `init-requirements` templates.
- **Phase 1, cleanup:** removed overnight logs and stale status files (no vendored code was found), moved evidence under docs/, docs/history/CLEANUP.md
  with a dependency and license table.

## 0.1.0

Earlier work before the overnight phases: the evaluator, sweep analysis engine, importers (iptables-save,
nft, Aerleon, Cisco IOS and ASA, Junos, PAN-OS), NAT, IPv6, the `--verify` kernel lab, the WSL2 hand-off, the
HTML report, the GitHub Action, and `netsim web`.
