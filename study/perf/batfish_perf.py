"""Time Batfish compareFilters and filterLineReachability on a generated config pair.

Usage: tools/batfish-venv/bin/python study/perf/batfish_perf.py CURRENT.json PROPOSED.json
Each config is exported with RuleCheck's Cisco IOS exporter; the snapshot upload/parse time is
reported separately from question time. Batfish runs in Docker (batfish/allinone) on localhost.
"""
import sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from pybatfish.client.session import Session  # noqa: E402
from rulecheck.config import load_config  # noqa: E402
from rulecheck.export import to_cisco_ios  # noqa: E402


def main(cur, new):
    bf = Session(host="localhost")
    bf.set_network("rulecheck-perf")
    tmp = Path(tempfile.mkdtemp())
    t0 = time.perf_counter()
    for name, path in (("cur", cur), ("new", new)):
        d = tmp / name / "configs"
        d.mkdir(parents=True)
        (d / "edge.cfg").write_text(to_cisco_ios(load_config(path)))
        bf.init_snapshot(str(d.parent), name=name, overwrite=True)
    t1 = time.perf_counter()
    cf = bf.q.compareFilters(filters="RULECHECK").answer(snapshot="new", reference_snapshot="cur").frame()
    t2 = time.perf_counter()
    fl = bf.q.filterLineReachability(filters="RULECHECK").answer(snapshot="new").frame()
    t3 = time.perf_counter()
    print(f"init_snapshots(2) {t1-t0:.2f}s | compareFilters {t2-t1:.2f}s rows={len(cf)} | "
          f"filterLineReachability {t3-t2:.2f}s rows={len(fl)}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
