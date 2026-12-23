"""Suite 4: fuzzing RuleCheck's parsers.

Mutates the fixtures (fixtures/, study/aerleon, tests/data and, for iptables/nft, rulesets from our own
generator) with truncation, byte flips, keyword swaps, huge numbers, bad CIDRs, empty/binary files, deep
nesting and very long lines, and runs RuleCheck through ``rulecheck.cli.main`` in-process (SIGALRM guard, 10 s) and,
for a sample, as ``python -m rulecheck`` in a subprocess with a 10 s timeout.

PASS  = exit 0 (parsed) or exit 2 with a message (the file is reported as unusable / unknown).
FAIL  = Python traceback (exception out of main), hang (> 10 s), any other exit code, or, for iptables-save / nft,
        a clean confident result (usable config, every rule modelled) for a file that ``iptables-restore --test`` /
        ``nft -c -f`` rejects (checked inside a throw-away namespace, the host is never touched).

Unknown / bounded-rule handling is fine and counted separately. Run:  python -m tests.hard.fuzz_suite --n 2000
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import random
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
for p in (ROOT, HERE):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

RESULTS = HERE / "results"
FORMATS = ["iptables-save", "nft", "rulecheck", "aerleon", "cisco-ios", "cisco-asa", "junos", "panos"]
TIMEOUT = 10


class _Hang(BaseException):
    pass


# ----------------------------------------------------------------------------------------- seeds


def _read(p: Path) -> bytes:
    return p.read_bytes()


def seeds_for(fmt: str) -> list[tuple[str, bytes, Path | None]]:
    """(name, content, definitions dir for aerleon)."""
    F, S, T = ROOT / "fixtures", ROOT / "study", ROOT / "tests" / "data"
    out: list[tuple[str, bytes, Path | None]] = []

    def add(paths):
        for p in paths:
            if p.is_file():
                out.append((str(p.relative_to(ROOT)), _read(p), None))

    if fmt == "iptables-save":
        add(sorted(F.glob("datacenter/*.rules")) + sorted(F.glob("ufw/*.rules")) + [T / "aerleon-1.18.0" / "office_current_tcp_return",
                                                                                   T / "aerleon-1.18.0" / "office_current"])
    elif fmt == "nft":
        add(sorted(F.glob("firewalld*/*.nft")) + sorted((T / "aerleon-1.18.0").rglob("*.nft")))
    elif fmt == "rulecheck":
        add([p for d in ("office", "nat", "dualstack") for p in sorted((F / d).glob("*.json"))
             if p.name != "requirements.json"])
    elif fmt == "aerleon":
        for pol in sorted(S.glob("aerleon/*/pol/*.yaml")) + sorted((T / "aerleon-1.18.0").rglob("pol/*.yaml")):
            defs = pol.parent.parent / "def"
            if not defs.is_dir():
                defs = S / "aerleon" / "def"
            out.append((str(pol.relative_to(ROOT)), _read(pol), defs))
    elif fmt == "cisco-ios":
        add(sorted(F.glob("cisco/*.cfg")) + [T / "aerleon-1.18.0" / "exclude_all.acl"])
    elif fmt == "cisco-asa":
        add(sorted(F.glob("asa/*.cfg")))
    elif fmt == "junos":
        add(sorted(F.glob("juniper/*.conf")) + sorted(F.glob("juniper/*.set")) + [T / "aerleon-1.18.0" / "office_current.jcl"])
    elif fmt == "panos":
        add(sorted(F.glob("panos/*.xml")) + sorted(F.glob("panos/*.set")) + [T / "aerleon-1.18.0" / "office_current.xml"])
    if fmt in ("iptables-save", "nft"):   # random rulesets of our own generator: more realistic variety
        import gen_netfilter as G
        for i in range(12):
            rs = G.gen_ruleset(900 + i, "iptables" if fmt == "iptables-save" else "nft", nat=i % 3 == 0)
            out.append((f"gen_netfilter:{rs.fmt}:{900 + i}", rs.text.encode(), None))
    return out


# ----------------------------------------------------------------------------------------- mutations

SWAPS = [("permit", "deny"), ("deny", "permit"), ("accept", "drop"), ("drop", "accept"), ("tcp", "udp"), ("udp", "icmp"),
         ("any", "host"), ("host", "any"), ("allow", "deny"), ("ACCEPT", "DROP"), ("DROP", "ACCEPT"), ("ip ", "ipv6 "),
         ("inet", "inet6"), ("source", "destination"), ("destination", "source"), ("-s ", "-d "), ("-A ", "-I "),
         ("eq", "range"), ("established", "new"), ("from", "to"), ("-j ", "-g "), ("forward", "input"), ("dport", "sport"),
         ("saddr", "daddr"), ("in", "out"), ("then", "from"), ("term", "filter"), ("access-list", "access-group"),
         ("object-group", "object"), ("security", "nat"), ("rule", "rules"), ("entry", "ntry"), ("policy", "polcy")]
HUGE = ["99999999999999999999999999", "-1", "65536", "4294967296", "0", "-99999", "1e999", "0x7fffffff", "1" + "0" * 400,
        "NaN", "٣", "65535.5", "2147483648"]
BAD_CIDR = ["10.0.0.0/33", "10.0.0.0/-1", "999.1.1.1/8", "1.2.3/24", "::g/129", "10.0.0.0/", "/24", "10.0.0.0//24",
            "10.0.0.256", "0.0.0.0/0/0", "fe80::1::2/64", "10.0.0.1-10.0.0.0", "10.0.0.0/8/", "1.1.1.1/ 8", "2001:db8::/129",
            "256.256.256.256/32", "10.0.0.0/08", "010.0.0.0/8"]
NEST = ["{", "(", "[", "<a>", "{ ", "[[", "((", "<x>", '{"a":', "- ", "  - ", "chain x { "]
GARBAGE = ["%%%%", "\x00\x00\x00", "}}}}{{{{", "-A FORWARD -j", "table", "chain {", "permit", "access-list", "set security", "<", "--",
           "-A FORWARD ! ! -s 1.2.3.4 -j ACCEPT", "ip saddr { }", "tcp dport { 1-0 }", "icmp type { }", "-p tcp --dport 70000"]


def _lines(b: bytes) -> list[bytes]:
    return b.split(b"\n")


def mutate(b: bytes, r: random.Random, fmt: str) -> tuple[str, bytes]:
    ops = ["truncate", "flip", "del_line", "dup_line", "swap_lines", "keyword", "huge", "badcidr", "garbage_line",
           "empty", "binary", "nest", "longline", "nulls", "strip_close", "crlf", "insert", "multi", "huge_blob", "unicode"]
    weights = [10, 10, 8, 4, 6, 12, 8, 8, 6, 1, 3, 3, 3, 2, 3, 1, 5, 8, 1, 2]
    op = r.choices(ops, weights)[0]
    if op == "multi":
        out, names = b, []
        for _ in range(r.randint(2, 4)):
            n, out = mutate(out, r, fmt) if r.random() < 0.5 else _single(out, r)
            names.append(n)
        return "multi:" + "+".join(names), out
    return _apply(op, b, r)


def _single(b, r):
    return _apply(r.choice(["truncate", "flip", "del_line", "keyword", "huge", "badcidr", "garbage_line", "insert"]), b, r)


def _apply(op: str, b: bytes, r: random.Random) -> tuple[str, bytes]:
    L = _lines(b)
    if op == "truncate":
        return op, b[:r.randint(0, max(0, len(b) - 1))]
    if op == "flip" and b:
        a = bytearray(b)
        for _ in range(r.randint(1, 8)):
            a[r.randrange(len(a))] ^= r.randint(1, 255)
        return op, bytes(a)
    if op == "del_line" and len(L) > 1:
        del L[r.randrange(len(L))]
        return op, b"\n".join(L)
    if op == "dup_line" and len(L) > 1:
        i = r.randrange(len(L))
        L.insert(i, L[i])
        return op, b"\n".join(L)
    if op == "swap_lines" and len(L) > 2:
        i, j = r.randrange(len(L)), r.randrange(len(L))
        L[i], L[j] = L[j], L[i]
        return op, b"\n".join(L)
    if op == "keyword":
        s = b.decode("utf-8", "replace")
        cand = [(a, c) for a, c in SWAPS if a in s]
        if cand:
            a, c = r.choice(cand)
            idx = [m.start() for m in re.finditer(re.escape(a), s)]
            k = r.choice(idx)
            return op, (s[:k] + c + s[k + len(a):]).encode()
    if op == "huge":
        s = b.decode("utf-8", "replace")
        nums = list(re.finditer(r"(?<![\w.])\d+(?![\w.])", s))
        if nums:
            m = r.choice(nums)
            return op, (s[:m.start()] + r.choice(HUGE) + s[m.end():]).encode()
    if op == "badcidr":
        s = b.decode("utf-8", "replace")
        cs = list(re.finditer(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?|[0-9a-f]{1,4}::[0-9a-f:]*(?:/\d+)?", s))
        if cs:
            m = r.choice(cs)
            return op, (s[:m.start()] + r.choice(BAD_CIDR) + s[m.end():]).encode()
    if op == "garbage_line":
        i = r.randrange(len(L))
        L[i] = r.choice(GARBAGE).encode() if r.random() < 0.7 else bytes(r.randrange(256) for _ in range(r.randint(1, 60)))
        return op, b"\n".join(L)
    if op == "empty":
        return op, r.choice([b"", b"\n", b"   \n\t\n", b"#", b"\xef\xbb\xbf", b"\n" * 1000])
    if op == "binary":
        return op, bytes(r.randrange(256) for _ in range(r.randint(1, 4096)))
    if op == "nest":
        n = r.choice([100, 1000, 5000, 20000, 100000, 300000])
        tok = r.choice(NEST).encode()
        pos = r.randint(0, len(b))
        if r.random() < 0.3:
            return op, tok * n
        return op, b[:pos] + tok * n + b[pos:]
    if op == "longline":
        n = r.choice([10_000, 100_000, 1_000_000])
        tok = r.choice([b"A", b"10.0.0.0/8,", b"1 ", b"permit ", b"-s 1.1.1.1 ", b"{ 1, ", b"a" * 50])
        pos = r.randint(0, len(b))
        return op, b[:pos] + tok * (n // len(tok)) + b[pos:]
    if op == "nulls":
        pos = r.randint(0, len(b))
        return op, b[:pos] + b"\x00" * r.randint(1, 20) + b[pos:]
    if op == "strip_close":
        return op, b.replace(r.choice([b"}", b")", b"]", b">", b"COMMIT", b"</entry>"]), b"")
    if op == "crlf":
        return op, b.replace(b"\n", b"\r\n")
    if op == "insert":
        pos = r.randint(0, len(b))
        return op, b[:pos] + r.choice(GARBAGE).encode() + b[pos:]
    if op == "huge_blob":
        return op, b + b"\n" + b"x" * 5_000_000
    if op == "unicode":
        pos = r.randint(0, len(b))
        return op, b[:pos] + r.choice(["é", "\u202e", "０", "\U0001F600", "\ufeff", "ß"]).encode() + b[pos:]
    return "truncate", b[:len(b) // 2]


# ----------------------------------------------------------------------------------------- running RuleCheck


def run_cli(argv: list[str]) -> dict:
    """rulecheck.cli.main in-process. Returns {rc, out, err, exc (traceback text) or None, hang}."""
    from rulecheck import cli
    out, err = io.StringIO(), io.StringIO()

    def on_alarm(signum, frame):
        raise _Hang()
    old = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, TIMEOUT)
    res = {"rc": None, "exc": None, "hang": False}
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                res["rc"] = cli.main(argv)
            except SystemExit as e:  # argparse
                res["rc"] = e.code if isinstance(e.code, int) else 2
    except _Hang:
        res["hang"] = True
    except BaseException as e:  # noqa: BLE001 - a traceback is the finding
        res["exc"] = "".join(traceback.format_exception(type(e), e, e.__traceback__))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    res["out"], res["err"] = out.getvalue(), err.getvalue()
    return res


def run_subprocess(argv: list[str], cwd: Path) -> dict:
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    try:
        p = subprocess.run([sys.executable, "-m", "rulecheck"] + argv, capture_output=True, text=True, timeout=TIMEOUT, cwd=cwd,
                           env=env, errors="replace")
    except subprocess.TimeoutExpired:
        return {"rc": None, "hang": True, "exc": None, "out": "", "err": ""}
    exc = p.stderr if "Traceback (most recent call last)" in p.stderr else None
    return {"rc": p.returncode, "hang": False, "exc": exc, "out": p.stdout, "err": p.stderr}


def signature(exc: str) -> str:
    """Exception type + the deepest RuleCheck frame (else the last frame): one signature per root cause."""
    lines = [l for l in exc.strip().splitlines() if l.strip()]
    etype = next((m.group(1) for l in reversed(lines) if (m := re.match(r"^([\w.]+(?:Error|Exception|Exit|Warning|Interrupt))\b", l))), "?")
    frames = re.findall(r'File "([^"]+)", line (\d+), in (\S+)', exc)
    mine = [f for f in frames if "/rulecheck/" in f[0]]
    f = (mine or frames or [("?", "0", "?")])[-1]
    return f"{etype} @ {f[0].split('/rulecheck/')[-1] if mine else Path(f[0]).name}:{f[2]}"


# ----------------------------------------------------------------------------------------- kernel syntax check


def _as_restore_file(path: Path) -> Path:
    """Aerleon-style files are plain ``-P/-N/-A`` command lists (no ``*filter``/``COMMIT``), which RuleCheck reads on
    purpose but iptables-restore never accepts. Check those in the restore form (``*filter``, ``:CHAIN`` lines,
    ``COMMIT``) so the kernel judges the rules and not the missing framing. Files with a ``*table`` line are
    checked exactly as written."""
    raw = path.read_bytes()
    text = raw.decode("utf-8", "replace")
    if any(l.strip().startswith("*") for l in text.splitlines()):
        return path
    decl, rest = [], []
    for l in text.splitlines():
        t = l.strip().split()
        if len(t) == 3 and t[0] == "-P":
            decl.append(f":{t[1]} {t[2]} [0:0]")
        elif len(t) >= 2 and t[0] == "-N":
            decl.append(f":{t[1]} - [0:0]")
        else:
            rest.append(l)
    out = path.with_name(path.name + ".restore")
    out.write_text("\n".join(["*filter"] + decl + rest + ["COMMIT", ""]), errors="replace")
    return out


class SyntaxNs:
    """A throw-away namespace in which iptables-restore --test / nft -c -f are run."""

    def __init__(self):
        self.name = f"nskfz-{secrets.token_hex(3)}"
        self.ok = False
        if hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("ip"):
            p = subprocess.run(["ip", "netns", "add", self.name], capture_output=True)
            self.ok = p.returncode == 0

    def check(self, fmt: str, path: Path) -> tuple[bool, str] | None:
        """(rejected, error text) or None when not checkable."""
        if not self.ok:
            return None
        data = path.read_bytes()
        if b"\r\n" in data:  # RuleCheck reads CRLF as LF on purpose (Windows files); judge the same text the kernel would
            path = path.with_name(path.name + ".lf")
            path.write_bytes(data.replace(b"\r\n", b"\n"))
        cmd = (["iptables-restore", "--test", str(path)] if fmt == "iptables-save" else ["nft", "-c", "-f", str(path)])
        if fmt == "iptables-save":
            path = _as_restore_file(path)
            cmd = ["sh", "-c", f"iptables-restore --test < '{path}'"]
        try:
            p = subprocess.run(["ip", "netns", "exec", self.name] + cmd, capture_output=True, text=True, timeout=TIMEOUT,
                               errors="replace")
        except subprocess.TimeoutExpired:
            return None   # the kernel's own tool is slow on this input: cannot judge, not a rejection
        return (p.returncode != 0, (p.stderr or p.stdout).strip()[:300])

    def close(self):
        if self.ok:
            subprocess.run(["ip", "netns", "del", self.name], capture_output=True)


def _norm_kernel(msg: str) -> str:
    first = msg.strip().splitlines()[0] if msg.strip() else ""
    first = re.sub(r"^\S*(?:iptables-restore|nft)[^:]*:\s*", "", first)
    first = re.sub(r"^\S+:\d+:\d+-\d+:\s*", "", first)
    first = re.sub(r"`[^']*'|\"[^\"]*\"|\d+", "N", first)
    return first[:60]


def _bad_line(fmt: str, err: str) -> int | None:
    m = re.search(r"line:? (\d+)", err) if fmt == "iptables-save" else re.search(r":(\d+):\d+-\d+: Error", err)
    return int(m.group(1)) if m else None


def _netsim_reads_line(fmt: str, text: str, lineno: int | None) -> bool:
    """Is the rejected line one RuleCheck interprets (FORWARD / nat / reachable user chains, forward / nat hooks)?"""
    if lineno is None:
        return True
    lines = text.splitlines()
    if not 1 <= lineno <= len(lines):
        return True
    s = lines[lineno - 1].strip()
    if fmt == "iptables-save":
        m = re.match(r"-A (\S+)", s)
        if m:
            return m.group(1) not in ("INPUT", "OUTPUT")
        return True
    hook, depth = None, 0
    for l in lines[:lineno - 1]:
        l = l.strip()
        if re.match(r"chain \S+ \{", l):
            hook = None
        hm = re.search(r"hook (\w+)", l)
        if hm:
            hook = hm.group(1)
    return hook in (None, "forward", "prerouting", "postrouting")


def confident(cfg) -> bool:
    """A usable config in which every rule (and NAT rule) was understood: RuleCheck would answer without a caveat."""
    if cfg.error:
        return False
    if any(r.unsupported for r in cfg.rules):
        return False
    if any(n.match.unsupported for n in list(cfg.dnat) + list(cfg.snat)):
        return False
    return True


# ----------------------------------------------------------------------------------------- the suite


def _command(fmt: str, r: random.Random, path: Path, good: Path | None, tmp: Path) -> list[str]:
    k = r.random()
    base = ["--input-format", fmt]
    if k < 0.55:
        return ["analyze", "--config", str(path)] + base
    if k < 0.75 and good is not None:
        return ["diff", "--current", str(path), "--proposed", str(good)] + base
    if k < 0.85:
        return ["export", "--config", str(path), "--format", r.choice(["nft", "iptables", "cisco-ios"])] + base
    if k < 0.93:
        return ["init-requirements", "--config", str(path)] + base
    return ["analyze", "--config", str(path), "--json"]  # format auto-detected


def classify(res: dict) -> tuple[str, str]:
    """('pass-parsed'|'pass-clean-error'|'FAIL-...', detail)."""
    if res["hang"]:
        return "FAIL-hang", f"no result after {TIMEOUT} s"
    if res["exc"]:
        return "FAIL-traceback", res["exc"]
    rc = res["rc"]
    if rc not in (0, 2):
        return "FAIL-exit-code", f"exit code {rc}"
    msg = (res["err"] + res["out"])
    if "Traceback (most recent call last)" in msg:
        return "FAIL-traceback", msg[-1500:]
    if rc == 2:
        if not msg.strip():
            return "FAIL-silent-exit-2", "exit 2 without any message"
        return "pass-clean-error", msg
    return "pass-parsed", ""


def run(n: int = 2000, seed: int = 1, subprocess_every: int = 40, formats: list[str] | None = None, write: bool = True,
        max_minimise: int = 25) -> dict:
    t0 = time.time()
    formats = formats or FORMATS
    # A memory blow-up on hostile input is a finding, not a reason to lose the run: cap the address space so it
    # surfaces as MemoryError (recorded as FAIL-traceback) instead of the kernel OOM-killing the whole suite.
    import resource
    cap = int(os.environ.get("RULECHECK_FUZZ_MEM_MB", "3000")) * 1024 * 1024
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    if soft == resource.RLIM_INFINITY or soft > cap:
        resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
    res: dict = {"suite": "fuzz", "seed": seed, "n": n, "generated": time.strftime("%F %T"), "formats": {}, "failures": [],
                 "signatures": {}, "notes": []}
    work = Path(tempfile.mkdtemp(prefix="nsfuzz-"))
    ns = SyntaxNs()
    if not ns.ok:
        res["notes"].append("kernel syntax check NOT RUN: not root / ip missing / cannot create a namespace")
    sigs: dict[str, dict] = {}
    try:
        for fmt in formats:
            seeds = seeds_for(fmt)
            c = {"cases": 0, "pass": 0, "fail": 0, "not_run": 0, "parsed_ok": 0, "clean_error_exit2": 0, "subprocess_runs": 0,
                 "long_message_warnings": 0, "kernel_checked": 0, "kernel_rejected": 0, "kernel_rejected_netsim_unusable": 0,
                 "kernel_rejected_netsim_caveated": 0, "kernel_rejected_line_not_read": 0, "kernel_rejected_confident_FAIL": 0,
                 "seed_files": len(seeds), "ops": Counter()}
            for i in range(n):
                if i and i % 250 == 0:
                    print(f"[fuzz {time.strftime('%H:%M:%S')}] {fmt}: {i}/{n}, fail {c['fail']}", file=sys.stderr, flush=True)
                r = random.Random(f"{seed}/{fmt}/{i}")
                name, content, defs = seeds[i % len(seeds)]
                op, data = mutate(content, r, fmt)
                c["ops"][op.split(":")[0].split("+")[0]] += 1
                d = work / "case"
                shutil.rmtree(d, ignore_errors=True)
                if fmt == "aerleon":
                    (d / "pol").mkdir(parents=True)
                    path = d / "pol" / "p.yaml"
                    shutil.copytree(defs, d / "def")
                    if r.random() < 0.2:   # fuzz a definitions file instead of the policy
                        dp = sorted((d / "def").glob("*.yaml"))[0]
                        dop, ddata = mutate(dp.read_bytes(), r, fmt)
                        dp.write_bytes(ddata)
                        op = "defs:" + dop
                        path.write_bytes(content)
                    else:
                        path.write_bytes(data)
                else:
                    d.mkdir()
                    path = d / ("config.json" if fmt == "rulecheck" else "config.txt")
                    path.write_bytes(data)
                good = seeds_for_good(fmt, seeds, i)
                argv = _command(fmt, r, path, good, d)
                use_sub = subprocess_every and i % subprocess_every == 0
                out = run_subprocess(argv, d) if use_sub else run_cli(argv)
                c["subprocess_runs"] += bool(use_sub)
                c["cases"] += 1
                kind, detail = classify(out)
                fail = None
                if kind.startswith("FAIL"):
                    fail = {"kind": kind, "detail": detail[-2500:]}
                else:
                    if kind == "pass-parsed":
                        c["parsed_ok"] += 1
                    else:
                        c["clean_error_exit2"] += 1
                        longest = max((len(l) for l in (out["err"] + out["out"]).splitlines()), default=0)
                        if longest > 600:
                            c["long_message_warnings"] += 1
                    if fmt in ("iptables-save", "nft"):
                        kr = ns.check(fmt, path)
                        if kr is not None:
                            c["kernel_checked"] += 1
                            if kr[0]:
                                c["kernel_rejected"] += 1
                                from rulecheck.importers import load_any
                                try:
                                    cfg = load_any(str(path), fmt)
                                    conf = confident(cfg)
                                except Exception as e:  # already covered by the CLI run; do not double count
                                    conf, cfg = False, None
                                if cfg is not None and cfg.error:
                                    c["kernel_rejected_netsim_unusable"] += 1
                                elif not conf:
                                    c["kernel_rejected_netsim_caveated"] += 1
                                elif not _netsim_reads_line(fmt, data.decode("utf-8", "replace"), _bad_line(fmt, kr[1])):
                                    c["kernel_rejected_line_not_read"] += 1
                                else:
                                    c["kernel_rejected_confident_FAIL"] += 1
                                    fail = {"kind": "FAIL-confident-but-kernel-rejects", "detail": kr[1]}
                if fail:
                    c["fail"] += 1
                    sig = fmt + " | " + fail["kind"] + " | " + (signature(fail["detail"]) if fail["kind"] == "FAIL-traceback"
                                                                  else _norm_kernel(fail["detail"]))
                    s = sigs.setdefault(sig, {"count": 0, "examples": []})
                    s["count"] += 1
                    if len(s["examples"]) < 3:
                        files = {str(q.relative_to(d)): q.read_bytes() for q in d.rglob("*") if q.is_file()}
                        s["examples"].append({"seed": f"{seed}/{fmt}/{i}", "op": op, "origin": name, "argv": [a.replace(str(d), "<dir>") for a in argv],
                                              "detail": fail["detail"], "size": len(data), "_data": data, "_files": files,
                                              "_target": str(path.relative_to(d))})
                else:
                    c["pass"] += 1
            c["ops"] = dict(c["ops"])
            res["formats"][fmt] = c
        # minimise the first example of each signature
        done = 0
        for sig, s in sigs.items():
            ex = s["examples"][0]
            if done < max_minimise:
                done += 1
                ex["minimised"] = _minimise(sig, ex, work, ns)
            for e in s["examples"]:
                e["input_head"] = e["_data"][:300].decode("utf-8", "replace")
                e["input_saved"] = _save_repro(sig, e)
                for k in ("_data", "_files", "_target"):
                    e.pop(k, None)
            res["signatures"][sig] = s
        for sig, s in res["signatures"].items():
            res["failures"].append({"signature": sig, "count": s["count"], **s["examples"][0]})
    finally:
        ns.close()
        shutil.rmtree(work, ignore_errors=True)
    tot = Counter()
    for c in res["formats"].values():
        for k, v in c.items():
            if isinstance(v, int):
                tot[k] += v
    res["totals"] = dict(tot)
    res["elapsed_s"] = round(time.time() - t0, 1)
    if write:
        write_results(res)
    return res


def seeds_for_good(fmt, seeds, i):
    """A valid proposed-side file for diff runs (written once per format)."""
    global _GOOD
    key = fmt
    if key not in _GOOD:
        p = Path(tempfile.mkdtemp(prefix="nsgood-")) / ("good.json" if fmt == "rulecheck" else "good.txt")
        if fmt == "aerleon":
            _GOOD[key] = None
            return None
        p.write_bytes(seeds[0][1])
        _GOOD[key] = p
    return _GOOD[key]


_GOOD: dict = {}


def _save_repro(sig: str, e: dict) -> str:
    d = RESULTS / "fuzz-repros"
    d.mkdir(parents=True, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9]+", "_", sig)[:60] + "_" + e["seed"].replace("/", "_") + (".yaml" if "aerleon" in sig else ".txt")
    data = e["_data"]
    if len(data) > 300_000:
        (d / (name + ".head")).write_bytes(data[:2000])
        return f"{d.relative_to(ROOT)}/{name}.head (first 2000 of {len(data)} bytes)"
    (d / name).write_bytes(data)
    return str((d / name).relative_to(ROOT))


def _minimise(sig: str, ex: dict, work: Path, ns: SyntaxNs) -> str:
    """Chunk-removal minimiser of the failing file (and of the mutated definitions file for Aerleon)
    keeping the same failure signature."""
    fmt, want_kind, want_sig = sig.split(" | ", 2)
    d = work / "min"
    deadline = time.time() + 40
    files = dict(ex["_files"])

    def same(target: str, b: bytes) -> bool:
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir()
        for rel, content in {**files, target: b}.items():
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_bytes(content)
        argv = [a.replace("<dir>", str(d)) for a in ex["argv"]]
        out = run_cli(argv)
        kind, detail = classify(out)
        if kind != want_kind:
            return False
        if kind == "FAIL-traceback":
            return signature(detail) == want_sig
        if kind == "FAIL-confident-but-kernel-rejects":
            from rulecheck.importers import load_any
            path = d / ex["_target"]
            kr = ns.check(fmt, path)
            if not (kr and kr[0]) or _norm_kernel(kr[1]) != want_sig:
                return False
            try:
                return confident(load_any(str(path), fmt))
            except Exception:
                return False
        return True

    def shrink(target: str) -> bytes:
        data = files[target]
        parts = data.split(b"\n")
        chunk = max(1, len(parts) // 2)
        while chunk >= 1 and time.time() < deadline:
            i = 0
            while i < len(parts) and time.time() < deadline:
                cand = parts[:i] + parts[i + chunk:]
                if cand and same(target, b"\n".join(cand)):
                    parts = cand
                else:
                    i += chunk
            chunk //= 2
        data = b"\n".join(parts)
        chunk = max(1, len(data) // 4)
        while chunk >= 1 and time.time() < deadline and len(data) > 1:
            i = 0
            while i < len(data) and time.time() < deadline:
                cand = data[:i] + data[i + chunk:]
                if same(target, cand):
                    data = cand
                else:
                    i += chunk
            chunk //= 2
        return data

    target = ex["_target"]
    if not same(target, files[target]):
        return "(not reproducible in the minimiser)"
    if sum(len(v) for v in files.values()) > 3_000_000:
        return "(input too large to minimise)"
    pieces = [(target, shrink(target))]
    # Aerleon: the failure may sit in a definitions file; shrink each one that is still needed
    for rel in sorted(k for k in files if k != target):
        files[target] = pieces[0][1]
        if same(rel, b""):
            files[rel] = b""
            continue
        pieces.append((rel, shrink(rel)))
        files[rel] = pieces[-1][1]
    out = []
    for rel, b in pieces:
        txt = b.decode("utf-8", "replace")
        out.append(f"--- {rel} ({len(b)} bytes)\n" + (txt if len(txt) <= 600 else txt[:600] + "..."))
    return "\n".join(out)


def write_results(res: dict) -> None:
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "fuzz.json").write_text(json.dumps(res, indent=1, default=str) + "\n")
    L = [f"# Suite 4: parser fuzzing ({res['generated']})", "",
         f"seed {res['seed']}, {res['n']} mutated inputs per format; in-process via rulecheck.cli.main (10 s SIGALRM guard) plus a "
         f"subprocess sample (`python -m rulecheck`, 10 s timeout); elapsed {res['elapsed_s']} s", "",
         "| format | cases | PASS | FAIL | NOT RUN | parsed (exit 0) | clean exit 2 | subprocess runs | kernel rejected | of which RuleCheck unusable / caveated / line not read / confident (FAIL) |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for f, c in res["formats"].items():
        kr = (f"{c['kernel_rejected']} of {c['kernel_checked']} | {c['kernel_rejected_netsim_unusable']} / "
              f"{c['kernel_rejected_netsim_caveated']} / {c['kernel_rejected_line_not_read']} / {c['kernel_rejected_confident_FAIL']}"
              if c["kernel_checked"] else "n/a | n/a")
        L.append(f"| {f} | {c['cases']} | {c['pass']} | {c['fail']} | {c['not_run']} | {c['parsed_ok']} | {c['clean_error_exit2']} | "
                 f"{c['subprocess_runs']} | {kr} |")
    t = res["totals"]
    L += ["", f"Totals: {t.get('cases', 0)} cases, PASS {t.get('pass', 0)}, FAIL {t.get('fail', 0)}, NOT RUN {t.get('not_run', 0)}; "
          f"error messages longer than 600 characters (warning only): {t.get('long_message_warnings', 0)}."]
    for n in res["notes"]:
        L.append(f"- NOTE: {n}")
    if res["failures"]:
        L += ["", f"## Failure signatures ({len(res['failures'])})"]
        for f in res["failures"]:
            L += ["", f"### {f['signature']}  (x{f['count']})", f"- seed {f['seed']}, op {f['op']}, from {f['origin']}, argv `{' '.join(f['argv'])}`",
                  f"- repro file: {f.get('input_saved')}", "```", (f["detail"] or "")[-700:], "```"]
            if f.get("minimised"):
                L += ["minimised input:", "```", f["minimised"], "```"]
    (RESULTS / "fuzz.md").write_text("\n".join(L) + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--formats", default=",".join(FORMATS))
    ap.add_argument("--no-write", action="store_true")
    a = ap.parse_args()
    r = run(a.n, a.seed, formats=a.formats.split(","), write=not a.no_write)
    print(json.dumps({"totals": r["totals"], "elapsed_s": r["elapsed_s"], "signatures": len(r["signatures"])}, indent=1))
