"""Ask Batfish (testFilters) for the decision on each flow against an unmodified PAN-OS configuration.

PAN-OS decides on the zone pair, so each flow names the interface it enters by and the one it leaves by;
Batfish evaluates the outgoing interface's security filter with the flow entering the ingress interface.

usage: tools/batfish-venv/bin/python study/batfish/panos_oracle.py CONFIG FLOWS.json OUT.json
FLOWS.json: [{"src", "dst", "protocol": "tcp|udp|icmp", "port", "in": "ethernet1/1", "out": "ethernet1/3"}, ...]
OUT.json: [{"action": "PERMIT|DENY", "line": "...", "rule": "matched security rule or null", "ok": true}, ...]
"""

import json
import re
import sys
import tempfile
from pathlib import Path

from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints


def main(cfg, flows_path, out_path):
    flows = json.loads(Path(flows_path).read_text())
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "configs").mkdir()
        (Path(d) / "configs" / (Path(cfg).stem + ".cfg")).write_text(Path(cfg).read_text())
        bf = Session(host="localhost")
        bf.set_network("netsim-panos-oracle")
        bf.init_snapshot(d, name="s", overwrite=True)
        node = bf.q.nodeProperties().answer(snapshot="s").frame()["Node"][0]
        out = []
        for f in flows:
            kw = {"srcIps": f["src"], "dstIps": f["dst"], "ipProtocols": [f["protocol"].upper()]}
            if f["protocol"] in ("tcp", "udp"):
                kw["dstPorts"] = str(f["port"])
            else:
                kw["icmpTypes"] = [f["port"]]
                kw["icmpCodes"] = [f.get("icmp_code", 0)]
            try:
                fr = bf.q.testFilters(headers=HeaderConstraints(**kw), filters=f"~{f['out']}~OUTGOING_FILTER~",
                                      nodes=node, startLocation=f"@enter({node}[{f['in']}])").answer(snapshot="s").frame()
                rows = json.loads(fr.to_json(orient="records", default_handler=str))
                if not rows:
                    out.append({"ok": False, "error": "no answer row"})
                    continue
                trace = json.dumps(rows[0].get("Trace"))
                rule = re.findall(r"[Mm]atched security rule ([^\s\\]+)", trace) or (
                    ["intrazone-default"] if "Accepted intrazone traffic" in trace else [])
                out.append({"action": rows[0]["Action"], "line": rows[0]["Line_Content"], "ok": True,
                            "rule": rule[-1] if rule else None, "trace": trace[:600]})
            except Exception as e:  # noqa: BLE001 - record and continue
                out.append({"ok": False, "error": f"{type(e).__name__}: {e}"[:300]})
        warns = json.loads(bf.q.parseWarning().answer(snapshot="s").frame().to_json(orient="records", default_handler=str))
        print(json.dumps({"warnings": [w["Comment"] + ": " + w["Text"] for w in warns]}))
        print(json.dumps(bf.get_component_versions()))
    Path(out_path).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:4])
