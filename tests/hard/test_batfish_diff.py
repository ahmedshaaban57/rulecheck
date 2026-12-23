"""Suite 1 wrapper: small differential run against Batfish (N rulesets per format, RULECHECK_HARD_N, default 20).

The full run (1,000+ rulesets per format) is `python3 tests/hard/run_hard.py batfish`; results in results/batfish.json.
Skipped, with the reason shown, when the Batfish service on localhost:9996 or tools/batfish-venv is missing.
"""

import os

import pytest

import oracle_batfish as ob

N = int(os.environ.get("RULECHECK_HARD_N", "20"))

if not ob.batfish_up():
    pytest.skip("Batfish not reachable on localhost:9996 (or tools/batfish-venv missing): differential suite not run",
                allow_module_level=True)


@pytest.mark.parametrize("fmt", ob.FORMATS)
def test_netsim_agrees_with_batfish(fmt, tmp_path):
    if fmt.startswith("aerleon") and not ob.ACLGEN.exists():
        pytest.skip("tools/aerleon-venv/bin/aclgen missing: Aerleon -> compiled differential not run")
    import batfish_suite as bs
    r = bs.run_format(fmt, N, 4242, tmp_path, pool=(1, 3))
    assert r["not_run"] == 0 and r["cases"] >= N, r["errors"]
    assert r["rulecheck_unknown"] == 0
    assert r["fail"] == 0, [(f["packet"], f["rulecheck"]["verdict"], f["batfish"]["verdict"]) for f in r["failures"][:5]]
