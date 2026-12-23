"""Suite 5 wrapper: diff / compare / analyze on RULECHECK_HARD_SCALE_N rules (default 1,000) in JSON and iptables-save,
each in a subprocess. The 10,000-rule run is `python3 tests/hard/run_hard.py scale`."""

import os

import scale_suite as ss

N = int(os.environ.get("RULECHECK_HARD_SCALE_N", "1000"))


def test_commands_finish_without_traceback_at_scale():
    r = ss.run(N, sizes=(N,))
    assert r["cases"] == 6
    bad = [x for x in r["rows"] if x["timed_out"] or x["traceback"] or x["exit_code"] not in (0, 1)]
    assert not bad, bad
    assert all(x["peak_rss_mb"] > 0 for x in r["rows"])
