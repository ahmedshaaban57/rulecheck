"""Ask Batfish (testFilters) for the decision on each flow against a Cisco IOS config, unmodified.

usage: tools/batfish-venv/bin/python study/batfish/ios_oracle.py CONFIG.cfg FLOWS.json ACL[,ACL6] OUT.json
FLOWS.json: [{"src": ..., "dst": ..., "protocol": "tcp|udp|icmp|icmpv6", "port": N}, ...]
OUT.json: [{"action": "PERMIT|DENY", "line": "...", "ok": true}, ...] in the same order.
"""

import json
import sys
import tempfile
from pathlib import Path

from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints


def main(cfg, flows_path, acls, out_path):
    flows = json.loads(Path(flows_path).read_text())
    acl4, _, acl6 = acls.partition(",")
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "configs").mkdir()
        (Path(d) / "configs" / "router.cfg").write_text(Path(cfg).read_text())
        bf = Session(host="localhost")
        bf.set_network("netsim-ios-oracle")
        bf.init_snapshot(d, name="s", overwrite=True)
        out = []
        for f in flows:
            v6 = ":" in f["src"]
            if v6:
                # testFilters answers IPv4 headers only; an IPv6 header ends the work item abnormally.
                out.append({"ok": False, "unsupported": True, "error": "batfish testFilters: IPv4 headers only"})
                continue
            proto = f["protocol"].upper()
            kw = {"srcIps": f["src"], "dstIps": f["dst"], "ipProtocols": [proto]}
            if f["protocol"] in ("tcp", "udp"):
                kw["dstPorts"] = str(f["port"])
            else:
                kw["icmpTypes"] = [f["port"]]
            try:
                hc = HeaderConstraints(**kw)
                fr = bf.q.testFilters(headers=hc, filters=acl6 if v6 else acl4).answer(snapshot="s").frame()
                rows = json.loads(fr.to_json(orient="records", default_handler=str))
                out.append({"action": rows[0]["Action"], "line": rows[0]["Line_Content"], "ok": True} if rows
                           else {"ok": False, "error": "no answer row"})
            except Exception as e:  # noqa: BLE001 - record and continue
                out.append({"ok": False, "error": f"{type(e).__name__}: {e}"[:300]})
        warns = json.loads(bf.q.parseWarning().answer(snapshot="s").frame().to_json(orient="records", default_handler=str))
        print(json.dumps({"warnings": [w["Comment"] + ": " + w["Text"] for w in warns]}))
        print(json.dumps(bf.get_component_versions()))
    Path(out_path).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:5])
