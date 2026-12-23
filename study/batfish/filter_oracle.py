"""Ask Batfish (testFilters) for the decision on each flow against a device config, unmodified (any vendor
Batfish parses: Cisco IOS, Juniper Junos, Palo Alto PAN-OS ...).

usage: tools/batfish-venv/bin/python study/batfish/filter_oracle.py CONFIG FLOWS.json FILTER[,FILTER6] OUT.json
FLOWS.json: [{"src": ..., "dst": ..., "protocol": "tcp|udp|icmp", "port": N, "icmp_code": C}, ...]
  (for icmp, "port" is the ICMP type; "icmp_code" is optional, default 0)
OUT.json: [{"action": "PERMIT|DENY", "line": "...", "ok": true}, ...] in the same order.
Batfish's testFilters answers IPv4 headers only; IPv6 flows come back {"ok": false, "unsupported": true}.
"""

import json
import sys
import tempfile
from pathlib import Path

from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints


def main(cfg, flows_path, filters, out_path):
    flows = json.loads(Path(flows_path).read_text())
    f4, _, f6 = filters.partition(",")
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "configs").mkdir()
        (Path(d) / "configs" / Path(cfg).name).write_text(Path(cfg).read_text())
        bf = Session(host="localhost")
        bf.set_network("netsim-filter-oracle")
        bf.init_snapshot(d, name="s", overwrite=True)
        out = []
        for f in flows:
            if ":" in f["src"]:
                out.append({"ok": False, "unsupported": True, "error": "batfish testFilters: IPv4 headers only"})
                continue
            kw = {"srcIps": f["src"], "dstIps": f["dst"], "ipProtocols": [f["protocol"].upper()]}
            if f["protocol"] in ("tcp", "udp"):
                kw["dstPorts"] = str(f["port"])
            else:
                kw["icmpTypes"] = [f["port"]]
                kw["icmpCodes"] = [f.get("icmp_code", 0)]
            try:
                fr = bf.q.testFilters(headers=HeaderConstraints(**kw), filters=f4).answer(snapshot="s").frame()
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
