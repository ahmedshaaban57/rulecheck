"""Batfish-side worker. Runs under tools/batfish-venv/bin/python (pybatfish); imports nothing from rulecheck.

usage: bf_worker.py JOB.json OUT.json
JOB: {"snapshot": dir, "network": name, "mode": "filters"|"panos", "filters": "<filter specifier>",
      "packets": [{"src","dst","proto","port","itype","icode"}], "threads": N}
OUT: {"init_s": ..., "warnings": [...], "versions": {...}, "nodes": [...],
      "answers": [ {"<node>|<filter>": ["PERMIT"|"DENY", "line text"], ...} per packet ],
      "errors": [...], "query_s": ...}
"""
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints


def headers(p):
    kw = {"srcIps": p["src"], "dstIps": p["dst"], "ipProtocols": [p["proto"].upper()]}
    if p["proto"] in ("tcp", "udp"):
        kw["dstPorts"] = str(p["port"])
    else:
        kw["icmpTypes"] = [p["itype"]]
        kw["icmpCodes"] = [p["icode"]]
    return HeaderConstraints(**kw)


def main(job_path, out_path):
    job = json.load(open(job_path))
    bf = Session(host="localhost")
    bf.set_network(job["network"])
    t = time.time()
    bf.init_snapshot(job["snapshot"], name="s", overwrite=True)
    init_s = time.time() - t
    rows = bf.q.parseWarning().answer(snapshot="s").frame()
    warnings = [f"{r.Filename}:{r.Line}: {r.Comment}: {r.Text}" for r in rows.itertuples()]
    issues = bf.q.initIssues().answer(snapshot="s").frame()
    issue_rows = [f"{r.Type}: {str(r.Details)[:200]} (nodes: {len(r.Nodes) if r.Nodes else 0})" for r in issues.itertuples()]
    nodes = sorted(bf.q.nodeProperties().answer(snapshot="s").frame()["Node"].tolist())
    errors = []

    def one(p):
        kw = {"headers": headers(p), "filters": job["filters"]}
        if job["mode"] == "panos":
            kw["startLocation"] = "@enter(/.*/[ethernet1/1])"
        for attempt in range(3):
            try:
                fr = bf.q.testFilters(**kw).answer(snapshot="s").frame()
                return {f"{r.Node}|{r.Filter_Name}": [r.Action, r.Line_Content] for r in fr.itertuples()}
            except Exception as e:  # noqa: BLE001
                err = f"{type(e).__name__}: {e}"[:300]
                time.sleep(1)
        errors.append(err)
        return None

    t = time.time()
    with ThreadPoolExecutor(max_workers=job.get("threads", 1)) as ex:
        answers = list(ex.map(one, job["packets"]))
    json.dump({"init_s": init_s, "query_s": time.time() - t, "warnings": warnings, "init_issues": issue_rows,
               "versions": bf.get_component_versions(), "nodes": nodes, "answers": answers, "errors": errors},
              open(out_path, "w"))


if __name__ == "__main__":
    main(*sys.argv[1:3])
