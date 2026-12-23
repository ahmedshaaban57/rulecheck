"""Batfish oracle for the differential suite: build snapshots (many rulesets each), query, compare with rulecheck.

Main-python side: builds the device files with the writers in gen.py, runs ``bf_worker.py`` with
tools/batfish-venv/bin/python (pybatfish lives only in that venv) and compares its answers with RuleCheck's own
evaluation of the same ruleset text (RuleCheck's importer + engine.evaluate).
"""

from __future__ import annotations

import json
import random
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import gen  # noqa: E402
from gen import Packet, Rule  # noqa: E402

VENV_PY = ROOT / "tools" / "batfish-venv" / "bin" / "python"
ACLGEN = ROOT / "tools" / "aerleon-venv" / "bin" / "aclgen"

FORMATS = ["cisco-ios", "cisco-asa", "junos", "panos", "iptables", "aerleon-cisco", "aerleon-juniper"]


def batfish_up() -> bool:
    if not VENV_PY.exists():
        return False
    try:
        socket.create_connection(("localhost", 9996), timeout=1).close()
        return True
    except OSError:
        return False


@dataclass
class Batch:
    fmt: str
    snapshot: Path
    filters: str                  # filter specifier for testFilters
    mode: str                     # filters | panos
    keys: list[str]               # per ruleset: "<node>|<filter>" in Batfish's answer
    rulesets: list[list[Rule]]
    texts: list[str]              # per ruleset: the text RuleCheck reads (original input)
    paths: list[Path]             # files RuleCheck reads (written next to the snapshot)
    compiled: list[str] = field(default_factory=list)  # Aerleon: what Batfish reads
    extra: dict = field(default_factory=dict)


def seed_for(fmt: str, seed: int, idx: int) -> random.Random:
    return random.Random(f"{fmt}:{seed}:{idx}")


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def build_batch(fmt: str, seed: int, first: int, count: int, work: Path) -> Batch:
    """Rulesets ``first .. first+count-1`` of this format. Layout (all under ``work``):
    snapshot/ (what Batfish reads), rulecheck/ (what RuleCheck reads)."""
    prof = gen.PROFILES[fmt if fmt in gen.PROFILES else "iptables"]
    if work.exists():
        shutil.rmtree(work)
    snap, ns = work / "snapshot", work / "rulecheck"
    rulesets = [gen.gen_ruleset(seed_for(fmt, seed, first + i), prof) for i in range(count)]
    names = [f"A{first + i}" for i in range(count)]
    texts, paths, keys, compiled, extra = [], [], [], [], {}
    if fmt == "cisco-ios":
        body = ""
        for n, rs in zip(names, rulesets):
            t = gen.render_ios(rs, n)
            body += t + "!\n"
            texts.append(t)
        _w(snap / "configs" / "r.cfg", "hostname r\n!\n" + body)
        keys = [f"r|{n}" for n in names]
        filters, mode = ".*", "filters"
        paths = [_w(ns / f"{n}.cfg", "hostname r\n!\n" + t) for n, t in zip(names, texts)]
        texts = ["hostname r\n!\n" + t for t in texts]
    elif fmt == "cisco-asa":
        body = ""
        for n, rs in zip(names, rulesets):
            t = gen.render_asa(rs, n)
            body += t
            texts.append(t)
        head = ": Saved\nASA Version 9.18(4)\n!\nhostname asa\n!\n"
        _w(snap / "configs" / "asa.cfg", head + body)
        keys = [f"asa|{n}" for n in names]
        filters, mode = ".*", "filters"
        paths = [_w(ns / f"{n}.cfg", head + t) for n, t in zip(names, texts)]
        texts = [head + t for t in texts]
    elif fmt == "junos":
        _w(snap / "configs" / "j.cfg", gen.render_junos([(n, rs) for n, rs in zip(names, rulesets)], "j"))
        keys = [f"j|{n}" for n in names]
        filters, mode = ".*", "filters"
        for n, rs in zip(names, rulesets):
            t = gen.render_junos([(n, rs)], "j")
            texts.append(t)
            paths.append(_w(ns / f"{n}.cfg", t))
    elif fmt == "panos":
        for n, rs in zip(names, rulesets):
            h = n.lower()
            t = gen.render_panos(rs, h)
            _w(snap / "configs" / f"{h}.cfg", t)
            texts.append(t)
            paths.append(_w(ns / f"{h}.set", t))
            keys.append(f"{h}|~ethernet1/3~OUTGOING_FILTER~")
        filters, mode = "~ethernet1/3~OUTGOING_FILTER~", "panos"
    elif fmt == "iptables":
        for n, rs in zip(names, rulesets):
            h = n.lower()
            t = gen.render_iptables(rs)
            _w(snap / "hosts" / f"{h}.json", gen.iptables_host_json(h))
            _w(snap / "iptables" / f"{h}.iptables", t)
            texts.append(t)
            paths.append(_w(ns / f"{h}.rules", t))
            keys.append(f"{h}|filter::FORWARD")
        filters, mode = "filter::FORWARD", "filters"
    elif fmt in ("aerleon-cisco", "aerleon-juniper"):
        vend = "cisco" if fmt == "aerleon-cisco" else "juniper"
        pol = ns / "policies" / "pol"
        _w(ns / "def" / "defs.yaml", gen.aerleon_defs(rulesets))
        for n, rs in zip(names, rulesets):
            opt = f"{n} extended" if vend == "cisco" else f"{n} inet"
            t = gen.render_aerleon(rs, n, {vend: opt})
            texts.append(t)
            paths.append(_w(pol / f"{n}.yaml", t))
        out = work / "aclgen"
        out.mkdir(parents=True, exist_ok=True)
        p = subprocess.run([str(ACLGEN), "--base_directory", str(ns / "policies"), "--definitions_directory", str(ns / "def"),
                            "--output_directory", str(out)], capture_output=True, text=True, timeout=600)
        extra["aclgen_rc"] = p.returncode
        extra["aclgen_stderr"] = p.stderr[-1500:]
        suffix = ".acl" if vend == "cisco" else ".jcl"
        inner = []
        for n in names:
            f = out / f"{n}{suffix}"
            c = f.read_text() if f.exists() else ""
            compiled.append(c)
            keys.append(f"a|{n}" if c else "")
            if vend == "juniper" and c:
                head, tail = "    family inet {\n", "\n    }\n}\n"
                assert head in c and c.endswith(tail), n
                inner.append(c[c.index(head) + len(head):-len(tail)] + "\n")
        # all compiled filters go into ONE device file (what Batfish reads); the text of each is kept in `compiled`
        if vend == "cisco":
            _w(snap / "configs" / "a.cfg", "hostname a\n!\n" + "\n".join(compiled))
        else:
            _w(snap / "configs" / "a.cfg", "system {\n    host-name a;\n}\nfirewall {\n    family inet {\n"
               + "".join(inner) + "    }\n}\n")
        filters, mode = ".*", "filters"
    else:
        raise ValueError(fmt)
    return Batch(fmt, snap, filters, mode, keys, rulesets, texts, paths, compiled, extra)


# --------------------------------------------------------------------------- RuleCheck side


def rulecheck_configs(batch: Batch):
    """One RuleCheck Config per ruleset, read through the importer of the format (as `rulecheck diff` would)."""
    from rulecheck.asa import import_asa
    from rulecheck.cisco import import_ios
    from rulecheck.importers import import_aerleon, import_iptables
    from rulecheck.juniper import import_junos
    from rulecheck.panos import import_panos
    out = []
    for i, (t, p) in enumerate(zip(batch.texts, batch.paths)):
        name = p.stem if batch.fmt not in ("panos", "iptables") else None
        acl = f"A{i + int(batch.extra.get('first', 0))}"
        if batch.fmt == "cisco-ios":
            c = import_ios(t, str(p), p.stem)
        elif batch.fmt == "cisco-asa":
            c = import_asa(t, str(p), p.stem)
        elif batch.fmt == "junos":
            c = import_junos(t, str(p), p.stem)
        elif batch.fmt == "panos":
            c = import_panos(t, str(p), None, gen.PAN_IFACES)
        elif batch.fmt == "iptables":
            c = import_iptables(t, str(p))
        else:
            c = import_aerleon(str(p), str(p.parents[2] / "def"))
        out.append(c)
    return out


def requirement(pk: Packet, i: int = 0):
    from rulecheck.config import flow_requirement
    if pk.proto == "icmp":
        return flow_requirement(f"p{i}", pk.src, pk.dst, "icmp", f"{pk.itype}/{pk.icode}")
    return flow_requirement(f"p{i}", pk.src, pk.dst, pk.proto, pk.port)


# --------------------------------------------------------------------------- Batfish side


def query_batfish(batch: Batch, packets: list[Packet], tag: str, threads: int = 4, timeout: int = 3000) -> dict:
    job = {"snapshot": str(batch.snapshot), "network": f"hard-{tag}", "mode": batch.mode, "filters": batch.filters,
           "packets": [{"src": p.src, "dst": p.dst, "proto": p.proto, "port": p.port, "itype": p.itype,
                        "icode": p.icode} for p in packets], "threads": threads}
    jp, op = batch.snapshot.parent / "job.json", batch.snapshot.parent / "out.json"
    jp.write_text(json.dumps(job))
    p = subprocess.run([str(VENV_PY), str(HERE / "bf_worker.py"), str(jp), str(op)], capture_output=True, text=True,
                       timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"bf_worker failed: {p.stderr[-2000:]}")
    return json.loads(op.read_text())


def pool_packets(batch: Batch, seed: int, per_ruleset: int, randoms: int) -> list[Packet]:
    """Packets shared by the whole batch (one testFilters call each covers every ruleset): ``per_ruleset``
    edge-biased packets drawn from each ruleset's own rules, plus ``randoms`` unbiased ones."""
    prof = gen.PROFILES[batch.fmt]
    rng = random.Random(f"pool:{batch.fmt}:{seed}:{batch.keys[0]}")
    out = []
    for rs in batch.rulesets:
        out += [gen.gen_packet(rng, rs, prof, True) for _ in range(per_ruleset)]
    out += [gen.gen_packet(rng, rng.choice(batch.rulesets), prof, False) for _ in range(randoms)]
    seen, uniq = set(), []
    for p in out:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq
