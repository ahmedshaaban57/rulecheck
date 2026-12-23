# Performance: netsim vs Batfish (measured 2026-12-12, 09:50Z; netsim re-run 20:10Z with UDP in the model)

Same generated config pairs (`python3 study/perf/gen.py N /tmp`), same cloud VM, Python 3.13.
Batfish 2026.08.27.3685 (Docker `batfish/allinone`, service already running) is given netsim's
Cisco IOS export of each config (500 rules -> 879 ACL lines). netsim times are whole-process
wall clock (`study/perf/measure.py`); Batfish times are per question, plus snapshot loading.

| Rules | netsim diff | Batfish compareFilters | netsim analyze | Batfish filterLineReachability | Batfish load 2 snapshots |
|---|---|---|---|---|---|
| 500 | **0.23 s**, 31 MB | 0.51 s | **0.23 s** | 0.28 s | 1.78 s |
| 2,000 | **3.28 s**, 74 MB | 4.16 s | **1.60 s** | 3.16 s | 6.50 s |
| 5,000 | 24.8 s, 207 MB | **23.3 s** | **6.25 s** | 13.3 s | 12.8 s |

Before the sweep engine (morning build): 500-rule diff 18.6 s, analyze 7.5 s; 5,000 rules ran out of
memory (killed at 13.6 GB).

* End to end (load + question), netsim is faster at every size measured. Per question, Batfish's
  compareFilters is still faster at 5,000 rules (23.3 s vs 24.8 s).
* Output granularity differs: Batfish reports ACL line pairs (132 rows at 5,000 rules), netsim
  changed-traffic groups (66) with an example flow and both responsible rule ids. Batfish's
  unreachable *lines* count is higher because one rule exports to several lines.
* Exactness: `tests/test_analyze.py::test_sweep_engine_matches_reference_engine_exactly` checks the
  sweep engine against the original box-subtraction engine (identical volumes, statuses, takers).

How the sweep engine works: `netsim/sweep.py` (elementary intervals per axis, cached first-match on
the destination axis, and in `diff` only destination ranges where a changed or reordered rule is
active are swept; unchanged rules in unchanged relative order cannot change a decision).

Commands: `python3 study/perf/measure.py diff --current A --proposed B`,
`tools/batfish-venv/bin/python study/perf/batfish_perf.py A B`.

## 2026-12-13: after adding IPv6 to the model

Same generated IPv4 rule sets, same machine: 2,000 rules diff 3.3 s, analyze 2.7 s; 5,000 rules diff 24.8 s,
analyze 8.7 s (was 6.3 s). The cost is filtering every region to real flows (one address family on both ends,
a protocol of that family); boxes already inside one family take a fast path.
