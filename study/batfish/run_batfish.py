"""Upstream observation: Batfish (batfish/allinone) on the office change, exported as a Cisco IOS ACL.

Questions:
  Q1. For one flow, which line decides in each snapshot, and how is "no line matched" shown?
  Q2. Does compareFilters list every changed flow region, and which lines does it blame?
  Q3. Does filterLineReachability report the shadowed staff allow, including a line covered
      only by the union of two earlier lines (the case Aerleon misses, docs/evidence/FINDINGS.md F5)?
Run with tools/batfish-venv/bin/python. Needs the Batfish service on localhost:9996.
Writes snapshots and JSON answers to docs/evidence/batfish/.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from pybatfish.client.session import Session  # noqa: E402
from pybatfish.datamodel.flow import HeaderConstraints  # noqa: E402

from rulecheck.config import config_from_data, load_config  # noqa: E402
from rulecheck.export import to_cisco_ios  # noqa: E402

import os  # noqa: E402

OUT = Path(os.environ.get("RULECHECK_BATFISH_OUT", ROOT / "docs" / "evidence" / "batfish"))
FIX = ROOT / "fixtures" / "office"

UNION = config_from_data({"format": "rulecheck-v1", "zones": {"acct": ["10.30.0.0/28"]}, "rules": [
    {"id": "deny-staff-low", "action": "deny", "src": "10.10.0.0/25", "dst": "acct", "protocol": "tcp", "ports": "any"},
    {"id": "deny-staff-high", "action": "deny", "src": "10.10.0.128/25", "dst": "acct", "protocol": "tcp", "ports": "any"},
    {"id": "allow-staff-https", "action": "allow", "src": "10.10.0.0/24", "dst": "acct", "protocol": "tcp", "ports": [443]},
]})


def snapshot_dir(name, cfg):
    d = OUT / "snapshots" / name / "configs"
    d.mkdir(parents=True, exist_ok=True)
    (d / "edge.cfg").write_text(to_cisco_ios(cfg))
    return d.parent


def rows(frame):
    return json.loads(frame.to_json(orient="records", default_handler=str))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    bf = Session(host="localhost")
    versions = bf.get_component_versions()
    print("== Batfish component versions:", json.dumps(versions))
    bf.set_network("rulecheck-office")
    snaps = {"current": load_config(FIX / "current.json"), "proposed": load_config(FIX / "proposed.json"),
             "union": UNION}
    for name, cfg in snaps.items():
        bf.init_snapshot(str(snapshot_dir(name, cfg)), name=name, overwrite=True)
    answers = {"versions": versions}

    print("== Q1 testFilters: 10.10.0.25 -> 10.30.0.10 tcp/443 and tcp/22")
    for port in (443, 22):
        hc = HeaderConstraints(srcIps="10.10.0.25", dstIps="10.30.0.10", ipProtocols=["TCP"], dstPorts=str(port))
        for name in ("current", "proposed"):
            r = rows(bf.q.testFilters(headers=hc, filters="RULECHECK").answer(snapshot=name).frame())
            answers[f"testFilters_{name}_{port}"] = r
            for x in r:
                print(f"   {name:8} tcp/{port}: action={x['Action']} line={x['Line_Content']!r}")

    print("== Q2 compareFilters(snapshot=proposed, reference=current)")
    r = rows(bf.q.compareFilters(filters="RULECHECK").answer(snapshot="proposed", reference_snapshot="current").frame())
    answers["compareFilters"] = r
    for x in r:
        print(f"   line_index={x.get('Line_Index')} proposed={x.get('Line_Content')!r} action={x.get('Line_Action')}"
              f" | current={x.get('Reference_Line_Content')!r} action={x.get('Reference_Line_Action')}")

    print("== Q3 filterLineReachability")
    for name in ("proposed", "union"):
        r = rows(bf.q.filterLineReachability(filters="RULECHECK").answer(snapshot=name).frame())
        answers[f"filterLineReachability_{name}"] = r
        if not r:
            print(f"   {name}: no unreachable lines reported")
        for x in r:
            print(f"   {name}: unreachable={x.get('Unreachable_Line')!r} blocking={x.get('Blocking_Lines')}"
                  f" different_action={x.get('Different_Action')} reason={x.get('Reason')}")
    (OUT / "answers.json").write_text(json.dumps(answers, indent=2, default=str))
    print("== answers written to docs/evidence/batfish/answers.json")


if __name__ == "__main__":
    main()
