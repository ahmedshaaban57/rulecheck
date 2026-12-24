"""Suite 2: Linux kernel ground truth for RuleCheck's iptables-save / nft importers (and their NAT model).

For every random ruleset (gen_netfilter.py) the ORIGINAL text is loaded into a throw-away namespace router
with ``iptables-restore`` / ``nft -f`` (nothing of RuleCheck's rule compiler is used) and >= 20 real packets are
sent through it; RuleCheck imports the same text through its importers and decides each packet with
``engine.evaluate``. The kernel verdict is "the packet came out of the far side of the router" (an AF_PACKET
sniffer on the destination veth sees it), together with the addresses/port it carries there (DNAT/SNAT).

    src ns --s0 == fs-- fw ns (forwarding, ruleset under test) --fd == d0-- dst ns (sniffer)

Packets are hand-built Ethernet frames sent with AF_PACKET (so any source address works, IPv4 and IPv6, and
conntrack/NAT see ordinary new flows). Everything runs inside namespaces named nsk*; the host is untouched.

IPv6 kernel cases need a kernel with IPv6 (/proc/sys/net/ipv6); without it they are counted NOT RUN with the
reason "cloud kernel has no IPv6; run in WSL" and run unchanged when IPv6 exists.

Run:  python -m tests.hard.kernel_suite --n 1000 --seed 1     (writes tests/hard/results/kernel.{json,md})
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import gen_flow as F  # noqa: E402
import gen_netfilter as G  # noqa: E402

RESULTS = HERE / "results"
NO_V6 = "cloud kernel has no IPv6; run in WSL"
MASQ4, MASQ6 = "169.254.2.1", "fd00:2::1"      # fw's addresses on the destination side
MARK = b"NSIM"


class Unavailable(Exception):
    pass


def have_ipv6() -> bool:
    return os.path.isdir("/proc/sys/net/ipv6")


def check_environment() -> None:
    if not sys.platform.startswith("linux") or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise Unavailable("not root on Linux (network namespaces need root)")
    for tool in ("ip", "nft", "iptables-restore"):
        if not shutil.which(tool):
            raise Unavailable(f"{tool} not installed")
    if not hasattr(os, "setns"):
        raise Unavailable("python without os.setns (needs 3.12+)")
    t = f"nsk-probe-{secrets.token_hex(2)}"
    p = subprocess.run(["ip", "netns", "add", t], capture_output=True, text=True)
    subprocess.run(["ip", "netns", "del", t], capture_output=True)
    if p.returncode != 0:
        raise Unavailable(f"cannot create network namespaces: {p.stderr.strip()}")


# ----------------------------------------------------------------------------------------- packets on the wire


def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _l4(pk: G.Packet, ident: int, pseudo: bytes | None) -> tuple[int, bytes]:
    """(IP protocol number, L4 header+payload) with a correct checksum. ``pseudo`` = checksum pseudo-header
    builder prefix for IPv6/IPv4 TCP/UDP (without the length), filled in by the caller via closure."""
    payload = MARK + struct.pack("!I", ident) + b"\0" * pk.plen
    if pk.proto == "tcp":
        h = struct.pack("!HHIIBBHHH", pk.sport, pk.dport, ident, 0, 5 << 4, 0x02, 8192, 0, 0)
        proto = 6
    elif pk.proto == "udp":
        h = struct.pack("!HHHH", pk.sport, pk.dport, 8 + len(payload), 0)
        proto = 17
    elif pk.proto == "icmp":
        h = struct.pack("!BBHHH", pk.itype, pk.icode, 0, ident & 0xFFFF, 1)
        proto = 1
    else:  # icmpv6
        h = struct.pack("!BBHHH", pk.itype, pk.icode, 0, ident & 0xFFFF, 1)
        proto = 58
    seg = h + payload
    if pseudo is not None:
        c = _csum(pseudo + struct.pack("!I", len(seg)) + b"\0\0\0" + bytes([proto]) + seg) if pk.v6 else \
            _csum(pseudo + bytes([0, proto]) + struct.pack("!H", len(seg)) + seg)
    elif pk.proto == "icmp":
        c = _csum(seg)
    else:
        c = 0
    off = {"tcp": 16, "udp": 6, "icmp": 2, "icmpv6": 2}[pk.proto]
    if pk.proto == "udp" and c == 0:
        c = 0xFFFF
    seg = seg[:off] + struct.pack("!H", c) + seg[off + 2:]
    return proto, seg


def build_frame(pk: G.Packet, ident: int, dst_mac: bytes, src_mac: bytes) -> bytes:
    if not pk.v6:
        s, d = socket.inet_aton(pk.src), socket.inet_aton(pk.dst)
        pseudo = None if pk.proto == "icmp" else s + d
        proto, seg = _l4(pk, ident, pseudo)
        total = 20 + len(seg)
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident & 0xFFFF, 0x4000, 64, proto, 0, s, d)
        hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
        return dst_mac + src_mac + b"\x08\x00" + hdr + seg
    s, d = socket.inet_pton(socket.AF_INET6, pk.src), socket.inet_pton(socket.AF_INET6, pk.dst)
    proto, seg = _l4(pk, ident, s + d)
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(seg), proto, 64, s, d)
    return dst_mac + src_mac + b"\x86\xdd" + hdr + seg


def parse_frame(data: bytes) -> dict | None:
    """The packet as the destination side sees it: addresses, port / ICMP type+code, tag id."""
    et = data[12:14]
    if et == b"\x08\x00":
        ihl = (data[14] & 0x0F) * 4
        proto, off = data[23], 14 + ihl
        if data[22] != 63:      # forwarded packets left with TTL 64 - 1; the firewall's own REJECT replies carry 64
            return None
        src, dst = socket.inet_ntoa(data[26:30]), socket.inet_ntoa(data[30:34])
    elif et == b"\x86\xdd":
        proto, off = data[20], 14 + 40
        if data[21] != 63:
            return None
        src, dst = socket.inet_ntop(socket.AF_INET6, data[22:38]), socket.inet_ntop(socket.AF_INET6, data[38:54])
    else:
        return None
    i = data.find(MARK, off)
    if i < 0 or len(data) < i + 8:
        return None
    ident = struct.unpack("!I", data[i + 4:i + 8])[0]
    if proto in (6, 17):
        key = struct.unpack("!H", data[off + 2:off + 4])[0]
    elif proto in (1, 58):
        key = data[off] * 256 + data[off + 1]
    else:
        return None
    return {"id": ident, "src": src, "dst": dst, "key": key}


# ----------------------------------------------------------------------------------------- namespaces


def sh(cmd: list[str], ns: str | None = None, input: str | None = None, check=True, timeout=30) -> subprocess.CompletedProcess:
    full = (["ip", "netns", "exec", ns] if ns else []) + cmd
    p = subprocess.run(full, capture_output=True, text=True, input=input, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(full)} failed ({p.returncode}): {p.stderr.strip()}")
    return p


def _colon_mac(hexmac: str) -> str:
    """'7a3731f1134a' -> '7a:37:31:f1:13:4a' (``ip neigh`` wants colons; _mac() returns bare hex for bytes.fromhex)."""
    return ":".join(hexmac[i:i + 2] for i in range(0, 12, 2))


class KernelLab:
    """src -- fw -- dst namespace router with a packet sender (in src) and a sniffer (in dst)."""

    def __init__(self):
        tag = secrets.token_hex(3)
        self.ns = {k: f"nsk{tag}-{k}" for k in ("src", "fw", "dst")}
        self.v6 = have_ipv6()
        self.up = False
        self.ctr = int(time.time()) % 1000 * 1000 + 1
        self.tx = self.rx = None

    def __enter__(self):
        try:
            self._create()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *a):
        self.close()

    def _create(self):
        s, f, d = self.ns["src"], self.ns["fw"], self.ns["dst"]
        for n in (s, f, d):
            sh(["ip", "netns", "add", n])
            self.up = True
            sh(["ip", "link", "set", "lo", "up"], n)
        sh(["ip", "link", "add", "s0", "netns", s, "type", "veth", "peer", "name", "fs", "netns", f])
        sh(["ip", "link", "add", "d0", "netns", d, "type", "veth", "peer", "name", "fd", "netns", f])
        for n, dev in ((s, "s0"), (f, "fs"), (f, "fd"), (d, "d0")):
            sh(["ip", "link", "set", dev, "up"], n)
        sh(["ip", "addr", "add", "169.254.1.1/30", "dev", "fs"], f)
        sh(["ip", "addr", "add", "169.254.1.2/30", "dev", "s0"], s)
        sh(["ip", "addr", "add", "169.254.2.1/30", "dev", "fd"], f)
        sh(["ip", "addr", "add", "169.254.2.2/30", "dev", "d0"], d)
        sh(["ip", "route", "add", "default", "via", "169.254.1.1"], s)
        sh(["ip", "route", "add", "default", "via", "169.254.2.2"], f)   # everything is "behind" the dst side
        sh(["sysctl", "-qw", "net.ipv4.ip_forward=1"], f)
        for dev in ("all", "default", "fs", "fd"):
            sh(["sysctl", "-qw", f"net.ipv4.conf.{dev}.rp_filter=0"], f)
        if self.v6:
            for n in (s, f, d):
                sh(["sysctl", "-qw", "net.ipv6.conf.all.accept_dad=0"], n)
                sh(["sysctl", "-qw", "net.ipv6.conf.default.accept_dad=0"], n)
            sh(["ip", "-6", "addr", "add", "fd00:1::1/64", "dev", "fs", "nodad"], f)
            sh(["ip", "-6", "addr", "add", "fd00:1::2/64", "dev", "s0", "nodad"], s)
            sh(["ip", "-6", "addr", "add", "fd00:2::1/64", "dev", "fd", "nodad"], f)
            sh(["ip", "-6", "addr", "add", "fd00:2::2/64", "dev", "d0", "nodad"], d)
            sh(["ip", "-6", "route", "add", "default", "via", "fd00:1::1"], s)
            sh(["ip", "-6", "route", "add", "default", "via", "fd00:2::2"], f)
            sh(["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"], f)
            # The fw must reach its IPv6 next hop. Neighbour discovery is ICMPv6, which the silent dst below
            # would drop (ARP is not IP, so IPv4 never had this problem): pin the next hop's MAC instead.
            sh(["ip", "-6", "neigh", "replace", "fd00:2::2", "lladdr", _colon_mac(self._mac("d0", d)), "dev", "fd",
                "nud", "permanent"], f)
        # the destination host stays silent: nothing it receives is answered (the sniffer sees frames first)
        sh(["nft", "-f", "-"], d, input="table inet quiet {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n")
        self.fs_mac = bytes.fromhex(self._mac("fs", f))
        self.s0_mac = bytes.fromhex(self._mac("s0", s))
        self._open_sockets()

    @staticmethod
    def _mac_of(ns, dev):
        return json.loads(sh(["ip", "-j", "link", "show", dev], ns).stdout)[0]["address"].replace(":", "")

    def _mac(self, dev, ns):
        return self._mac_of(ns, dev)

    def _in_ns(self, name: str, fn):
        here = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        target = os.open(f"/var/run/netns/{name}", os.O_RDONLY)
        try:
            os.setns(target, os.CLONE_NEWNET)
            return fn()
        finally:
            os.setns(here, os.CLONE_NEWNET)
            os.close(here)
            os.close(target)

    def _open_sockets(self):
        def mk(dev):
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            s.bind((dev, 0))
            return s
        self.tx = self._in_ns(self.ns["src"], lambda: mk("s0"))
        self.rx = self._in_ns(self.ns["dst"], lambda: mk("d0"))
        self.rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.rx.setblocking(False)

    def close(self):
        for s in (self.tx, self.rx):
            if s:
                s.close()
        self.tx = self.rx = None
        if self.up:
            for n in self.ns.values():
                sh(["ip", "netns", "del", n], check=False)
            self.up = False

    # ruleset ----------------------------------------------------------------------------------
    def load(self, fmt: str, family: int, text: str) -> str | None:
        """Load the original text in the fw namespace. Returns an error message or None."""
        fw = self.ns["fw"]
        sh(["nft", "flush", "ruleset"], fw)
        if fmt == "nft":
            p = sh(["nft", "-f", "-"], fw, input=text, check=False)
        else:
            p = sh(["iptables-restore" if family == 4 else "ip6tables-restore"], fw, input=text, check=False)
        return None if p.returncode == 0 else (p.stderr.strip() or f"exit {p.returncode}")[:400]

    def path_control(self, family: int) -> tuple[int, int]:
        """Load an accept-everything ruleset and send a few packets of ``family``: (sent, came out). Every one
        must come out, or the lab itself cannot forward that family and its verdicts mean nothing."""
        cmd = "iptables-restore" if family == 4 else "ip6tables-restore"
        sh(["nft", "flush", "ruleset"], self.ns["fw"])
        sh([cmd], self.ns["fw"], input="*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
        if family == 4:
            pks = [G.Packet("10.1.0.10", "10.2.0.20", "tcp", dport=443), G.Packet("10.1.0.11", "192.168.5.9", "udp", dport=53),
                   G.Packet("172.16.0.1", "10.2.0.7", "icmp", itype=8)]
        else:
            pks = [G.Packet("2001:db8:1::10", "2001:db8:2::20", "tcp", dport=443),
                   G.Packet("2001:db8:1:5::9b", "fd12:3456::35c", "udp", dport=53),
                   G.Packet("fd12:3456::1", "2001:db8:2::7", "icmpv6", itype=128)]
        pks = pks * 2
        obs = self.send(pks, wait=0.3)
        return len(pks), len(obs)

    def own_addresses(self, addrs: list[str]) -> None:
        """Give the firewall these addresses of its own (and take away the ones of the ruleset before)."""
        if getattr(self, "own", []) == addrs:
            return
        fw = self.ns["fw"]
        for a in getattr(self, "own", []):
            sh(["ip", "addr", "del", f"{a}/32", "dev", "lo"], fw)
        for a in addrs:
            sh(["ip", "addr", "add", f"{a}/32", "dev", "lo"], fw)
        self.own = list(addrs)

    # packets ----------------------------------------------------------------------------------
    def send(self, packets: list[G.Packet], wait: float = 0.05) -> dict[int, dict]:
        """Send each packet as a fresh flow; return {index: observation at the far side}."""
        self._drain(0)
        ids = {}
        for i, pk in enumerate(packets):
            self.ctr += 1
            ident = self.ctr
            pk.sport = pk.sport or 1024 + (ident * 7 % 60000)
            ids[ident] = i
            self.tx.send(build_frame(pk, ident, self.fs_mac, self.s0_mac))
        got = self._drain(wait)
        return {ids[o["id"]]: o for o in got if o["id"] in ids}

    def _drain(self, wait: float) -> list[dict]:
        out = []
        while True:
            r, _, _ = select.select([self.rx], [], [], wait)
            if not r:
                return out
            try:
                while True:
                    o = parse_frame(self.rx.recv(65535))
                    if o:
                        out.append(o)
            except BlockingIOError:
                pass


# ----------------------------------------------------------------------------------------- RuleCheck side


def rulecheck_decide(text: str, rs_fmt: str, family: int, packets: list[G.Packet], tmp: Path, interfaces: dict | None = None):
    """(config error or None, [Decision or Exception])."""
    from rulecheck.config import flow_requirement
    from rulecheck.engine import evaluate
    from rulecheck.importers import load_any
    fmt = "nft" if rs_fmt == "nft" else ("iptables-save" if family == 4 else "ip6tables-save")
    tmp.write_text(text)
    cfg = load_any(str(tmp), fmt, interfaces)
    out = []
    for i, pk in enumerate(packets):
        try:
            port = f"{pk.itype}/{pk.icode}" if pk.proto.startswith("icmp") else pk.dport
            req = flow_requirement(f"p{i}", pk.src, pk.dst, pk.proto, port, i + 1)
            out.append(evaluate(cfg, req))
        except Exception as e:  # a RuleCheck crash is a finding, never a pass
            out.append(e)
    return cfg.error, out, cfg


def expected_obs(dec, pk: G.Packet) -> dict:
    """What the far side should see if RuleCheck says allow."""
    dst, key, src = pk.dst, pk.key(), pk.src
    if dec.translated is not None:
        dst = str(dec.translated.dst)
        key = dec.translated.port if not pk.proto.startswith("icmp") else key
    if dec.snat is not None:
        src = (MASQ6 if pk.v6 else MASQ4) if dec.snat.masquerade else str(dec.snat.to)
    return {"src": src, "dst": dst, "key": key}


def _norm(a: str) -> str:
    import ipaddress
    return str(ipaddress.ip_address(a))


def judge(dec, pk: G.Packet, obs: dict | None) -> tuple[str, str]:
    """('agree'|'unknown'|'disagree'|'exception', detail)."""
    if isinstance(dec, Exception):
        return "exception", f"{type(dec).__name__}: {dec}"
    if dec.outcome == "unknown":
        return "unknown", dec.reason
    kernel = "allow" if obs else "deny"
    if dec.outcome != kernel:
        return "disagree", f"RuleCheck {dec.outcome} ({dec.rule_label}); kernel {kernel}"
    if kernel == "allow":
        exp = expected_obs(dec, pk)
        keys = ("src", "dst", "key") if not dec.snat_unknown else ("dst", "key")   # SNAT unknown: RuleCheck says so
        diffs = [f"{k}: RuleCheck {exp[k]} kernel {obs[k]}" for k in keys
                 if (_norm(exp[k]) != _norm(obs[k]) if k != "key" else exp[k] != obs[k])]
        if diffs:
            return "disagree", "NAT translation: " + "; ".join(diffs) + f" ({dec.nat_summary()})"
    return "agree", ""


# ----------------------------------------------------------------------------------------- minimiser


def rule_line_indexes(fmt: str, text: str) -> list[int]:
    lines = text.splitlines()
    out = []
    for i, l in enumerate(lines):
        s = l.strip()
        if fmt == "iptables":
            if s.startswith("-A "):
                out.append(i)
        elif s and not s.startswith(("table ", "chain ", "type ", "}", "#")):
            out.append(i)
    return out


def minimise(lab: KernelLab, rs: G.Ruleset, pk: G.Packet, tmp: Path) -> str:
    """Greedy line removal while the kernel/RuleCheck disagreement on this packet persists."""
    def disagrees(text: str) -> bool:
        if lab.load(rs.fmt, rs.family, text) is not None:
            return False
        p = G.Packet(**{**pk.to_dict(), "sport": 0})
        obs = lab.send([p], wait=0.08).get(0)
        _, decs, _ = rulecheck_decide(text, rs.fmt, rs.family, [p], tmp, rs.interfaces)
        return judge(decs[0], p, obs)[0] in ("disagree", "exception")

    text = rs.text
    if not disagrees(text):
        return text
    changed = True
    while changed:
        changed = False
        for idx in reversed(rule_line_indexes(rs.fmt, text)):
            lines = text.splitlines()
            cand = "\n".join(lines[:idx] + lines[idx + 1:]) + "\n"
            if disagrees(cand):
                text, changed = cand, True
    return text


# ----------------------------------------------------------------------------------------- the suite


def _empty():
    return Counter()


def run(n: int = 1000, seed: int = 1, packets: int = 24, nat_n: int | None = None, v6_n: int | None = None,
        write: bool = True, max_minimise: int = 40, only: str | None = None) -> dict:
    """n iptables-save + n nft rulesets, nat_n (default n/5) NAT rulesets per format and v6_n (default n/10)
    IPv6 rulesets per format, ``packets`` packets each."""
    t0 = time.time()
    nat_n = max(1, n // 5) if nat_n is None else nat_n
    v6_n = max(1, n // 10) if v6_n is None else v6_n
    res: dict = {"suite": "kernel", "seed": seed, "n": n, "packets_per_ruleset": packets, "generated": time.strftime("%F %T"),
                 "classes": {}, "failures": [], "notes": []}
    plan = []   # (class, fmt, nat, family, count)
    for fmt in ("iptables", "nft"):
        plan.append((f"{fmt}-v4", fmt, False, 4, n))
        plan.append((f"{fmt}-v4-newicmp", fmt, False, 4, max(1, n // 10)))
        plan.append((f"{fmt}-v4-nat", fmt, True, 4, nat_n))
        plan.append((f"{fmt}-v6", fmt, False, 6, v6_n))
        plan.append((f"{fmt}-v4-flow", fmt, False, 4, max(1, n // 2)))       # gen_flow.py: conditional jumps, RETURN,
        plan.append((f"{fmt}-v4-flownat", fmt, True, 4, max(1, n // 4)))     # goto, policy ACCEPT, named sets, vmaps
    if only:   # e.g. "v6": just the classes whose name ends in -v6
        plan = [p for p in plan if p[0].endswith("-" + only)]
    try:
        check_environment()
        env_err = None
    except Unavailable as e:
        env_err = str(e)
    ipv6 = have_ipv6()
    res["ipv6_in_kernel"] = ipv6
    res["environment"] = {"kernel": os.uname().release, "iptables": _ver(["iptables", "--version"]),
                          "nft": _ver(["nft", "--version"])}
    tmp = Path(tempfile.mkdtemp(prefix="nsk-")) / "rules.txt"
    lab = None
    lab_ok: dict = {}
    n_minimised = 0
    counters = Counter()
    reasons: Counter = Counter()
    try:
        for cname, fmt, nat, fam, count in plan:
            c = res["classes"][cname] = {"rulesets": 0, "pass": 0, "fail": 0, "not_run": 0, "packets": 0,
                                         "agree": 0, "disagree": 0, "rulecheck_unknown": 0, "exceptions": 0,
                                         "nat_translations_confirmed": 0, "forwarded_by_kernel": 0, "dropped_by_kernel": 0, "declined_rulesets": 0,
                                         "reason": ""}
            for k in range(count):
                rseed = _rseed(seed, cname, k)
                flow = "-flow" in cname
                rs = (F.gen_flow(rseed, fmt, nat=nat) if flow else
                      G.gen_ruleset(rseed, fmt, nat=nat, family=fam, new_icmp=cname.endswith("newicmp")))
                pks = G.gen_packets(rs, packets, rseed)
                c["rulesets"] += 1
                if fam == 6 and not ipv6:
                    c["not_run"] += 1
                    c["reason"] = NO_V6
                    continue
                if env_err:
                    c["not_run"] += 1
                    c["reason"] = env_err
                    continue
                if lab is None or counters["since_reset"] >= 150:   # fresh namespaces also reset conntrack
                    if lab:
                        lab.close()
                    lab = KernelLab().__enter__()
                    counters["since_reset"] = 0
                    # control: with an accept-everything ruleset every packet must come out. If not, the lab
                    # (not RuleCheck) is broken for that family and its rulesets are NOT RUN, never PASS or FAIL.
                    lab_ok = {}
                    for f in ((4, 6) if ipv6 else (4,)):
                        sent, out = lab.path_control(f)
                        lab_ok[f] = sent == out
                        res.setdefault("path_controls", []).append({"family": f, "sent": sent, "came_out": out})
                if not lab_ok.get(fam):
                    c["not_run"] += 1
                    c["reason"] = f"lab could not forward IPv{fam}: accept-all control lost packets (setup, not RuleCheck)"
                    continue
                counters["since_reset"] += 1
                lab.own_addresses(F.LOCAL if flow and nat else [])
                err = lab.load(fmt, fam, rs.text)
                if err:
                    c["fail"] += 1
                    res["failures"].append({"kind": "generator: kernel rejected the ruleset", "class": cname, "seed": rseed,
                                            "ruleset": rs.text, "error": err})
                    continue
                obs = lab.send(pks)
                cfg_err, decs, cfg = rulecheck_decide(rs.text, fmt, fam, pks, tmp, rs.interfaces)
                bad = []
                declined = True
                for i, pk in enumerate(pks):
                    kind, detail = judge(decs[i], pk, obs.get(i))
                    if flow and nat and F.for_the_firewall(decs[i], pk):
                        kind, detail = "unknown", "traffic to the firewall itself (INPUT) is not modelled"
                    if kind in ("disagree", "exception"):   # re-send alone with a long wait: rule out timing
                        o2 = lab.send([G.Packet(**{**pk.to_dict(), "sport": 0})], wait=0.25).get(0)
                        kind, detail = judge(decs[i], pk, o2)
                        if o2 is not None and obs.get(i) is None or (o2 is None and obs.get(i) is not None):
                            counters["timing_flakes"] += 1
                        obs[i] = o2
                    c["packets"] += 1
                    c["forwarded_by_kernel" if obs.get(i) else "dropped_by_kernel"] += 1
                    if kind == "agree":
                        c["agree"] += 1
                        declined = False
                        o = obs.get(i)
                        if o and (_norm(o["dst"]) != _norm(pk.dst) or _norm(o["src"]) != _norm(pk.src)):
                            c["nat_translations_confirmed"] += 1
                    elif kind == "unknown":
                        c["rulecheck_unknown"] += 1
                        reasons[_reason_key(detail)] += 1
                    elif kind == "exception":
                        c["exceptions"] += 1
                        bad.append((i, pk, kind, detail))
                    else:
                        c["disagree"] += 1
                        declined = False
                        bad.append((i, pk, kind, detail))
                if k % 8 == 0 and not bad:
                    _control(lab, rs, pks, decs, counters)
                if bad:
                    c["fail"] += 1
                    f = {"kind": bad[0][2], "class": cname, "seed": rseed, "ruleset": rs.text,
                         "disagreeing_packets": [{"packet": p.to_dict(), "label": p.label(), "detail": d,
                                                  "kernel": (obs.get(i) or "dropped")} for i, p, _, d in bad],
                         "rulecheck_config_error": cfg_err}
                    if n_minimised < max_minimise:
                        n_minimised += 1
                        i, pk = bad[0][0], bad[0][1]
                        f["minimised_ruleset"] = minimise(lab, rs, pk, tmp)
                        f["minimised_packet"] = pk.label()
                    res["failures"].append(f)
                else:
                    c["pass"] += 1
                if declined:
                    c["declined_rulesets"] += 1
    finally:
        if lab:
            lab.close()
        shutil.rmtree(tmp.parent, ignore_errors=True)
    tot = Counter()
    for c in res["classes"].values():
        for k, v in c.items():
            if isinstance(v, int):
                tot[k] += v
    res["totals"] = dict(tot)
    res["timing_flakes"] = counters["timing_flakes"]
    res["controls"] = {"run": counters["controls_run"], "detected": counters["controls_detected"],
                       "note": "positive controls: the kernel ruleset had one rule's verdict flipped behind RuleCheck's back; "
                               "the comparison must report a disagreement whenever that flip changes a packet's fate"}
    res["rulecheck_unknown_reasons"] = dict(reasons.most_common(25))
    res["elapsed_s"] = round(time.time() - t0, 1)
    if write:
        write_results(res)
    return res


def _mutate_verdict(fmt: str, text: str) -> str | None:
    """Positive control: flip the verdict of the first filter rule that has one (the kernel then runs a
    ruleset RuleCheck has not been told about, so the comparison must light up)."""
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if fmt == "iptables" and l.startswith("-A FORWARD ") and " -j " in l and "-j UC" not in l:
            if l.endswith("-j ACCEPT"):
                lines[i] = l[:-6] + "DROP"
                return "\n".join(lines) + "\n"
            if l.endswith("-j DROP"):
                lines[i] = l[:-4] + "ACCEPT"
                return "\n".join(lines) + "\n"
        if fmt == "nft" and l.strip().startswith(("ip ", "tcp ", "udp ", "icmp ", "meta ")) and "counter" in l:
            if " counter accept " in l:
                lines[i] = l.replace(" counter accept ", " counter drop ")
                return "\n".join(lines) + "\n"
            if " counter drop " in l:
                lines[i] = l.replace(" counter drop ", " counter accept ")
                return "\n".join(lines) + "\n"
    return None


def _control(lab, rs, pks, decs, counters) -> None:
    mut = _mutate_verdict(rs.fmt, rs.text)
    if mut is None or lab.load(rs.fmt, rs.family, mut) is not None:
        return
    obs = lab.send([G.Packet(**{**p.to_dict(), "sport": 0}) for p in pks])
    counters["controls_run"] += 1
    if any(judge(decs[i], pk, obs.get(i))[0] == "disagree" for i, pk in enumerate(pks)):
        counters["controls_detected"] += 1


def _reason_key(d: str) -> str:
    import re
    d = re.sub(r"#\d+ ", "", d)
    d = re.sub(r"[0-9a-f:.]+/\d+|\b\d+(\.\d+){3}\b", "ADDR", d)
    d = re.sub(r"\b(?:rule )?(?:line-\d+|\w+\d+)\b", "RULE", d)
    return d[:150]


def _rseed(seed: int, cname: str, k: int) -> int:
    base = {"iptables-v4": 1, "iptables-v4-nat": 2, "iptables-v6": 3, "nft-v4": 4, "nft-v4-nat": 5, "nft-v6": 6,
            "iptables-v4-newicmp": 7, "nft-v4-newicmp": 8,
            "iptables-v4-flow": 9, "nft-v4-flow": 10, "iptables-v4-flownat": 11, "nft-v4-flownat": 12}[cname]
    return seed * 10_000_000 + base * 1_000_000 + k


def _ver(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    except OSError:
        return "n/a"


def write_results(res: dict) -> None:
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "kernel.json").write_text(json.dumps(res, indent=1, default=str) + "\n")
    (RESULTS / "kernel.md").write_text(render_md(res))


def render_md(res: dict) -> str:
    L = [f"# Suite 2: Linux kernel ground truth ({res['generated']})", "",
         f"seed {res['seed']}, n={res['n']} rulesets per format, {res['packets_per_ruleset']} packets each; kernel "
         f"{res['environment']['kernel']}, {res['environment']['iptables']}, {res['environment']['nft']}; "
         f"IPv6 in kernel: {res['ipv6_in_kernel']}; elapsed {res['elapsed_s']} s", "",
         "| class | rulesets | PASS | FAIL | NOT RUN | packets | agree | disagree | RuleCheck unknown | kernel fwd/drop | reason |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for k, c in res["classes"].items():
        L.append(f"| {k} | {c['rulesets']} | {c['pass']} | {c['fail']} | {c['not_run']} | {c['packets']} | {c['agree']} | "
                 f"{c['disagree']} | {c['rulecheck_unknown']} | {c['forwarded_by_kernel']}/{c['dropped_by_kernel']} | {c['reason']} |")
    t = res["totals"]
    L += ["", f"Totals: {t.get('rulesets', 0)} rulesets, PASS {t.get('pass', 0)}, FAIL {t.get('fail', 0)}, "
          f"NOT RUN {t.get('not_run', 0)}; {t.get('packets', 0)} packets compared, {t.get('agree', 0)} agree, "
          f"{t.get('disagree', 0)} disagree, {t.get('rulecheck_unknown', 0)} rulecheck-unknown (not a failure), "
          f"{res['timing_flakes']} timing flakes re-sent.", ""]
    pcs = res.get("path_controls", [])
    if pcs:
        bad = [p for p in pcs if p["sent"] != p["came_out"]]
        L += [f"Accept-all path controls: {len(pcs)} run, {len(bad)} lost packets"
              + (f" (first: IPv{bad[0]['family']} {bad[0]['came_out']}/{bad[0]['sent']} came out)" if bad else "") + ".", ""]
    if res["failures"]:
        L.append(f"## Failures ({len(res['failures'])})")
        for f in res["failures"][:60]:
            L += ["", f"### {f['class']} seed {f['seed']}: {f['kind']}"]
            for d in f.get("disagreeing_packets", [])[:3]:
                L.append(f"- {d['label']}: {d['detail']}; kernel saw {d['kernel']}")
            if f.get("error"):
                L.append(f"- kernel error: {f['error']}")
            L += ["```", f.get("minimised_ruleset") or f["ruleset"], "```"]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--packets", type=int, default=24)
    ap.add_argument("--no-write", action="store_true")
    ap.add_argument("--only", help="run only the classes ending in -ONLY (e.g. v6); prints the report, writes nothing")
    a = ap.parse_args()
    r = run(a.n, a.seed, a.packets, write=not (a.no_write or a.only), only=a.only)
    if a.only:
        print(render_md(r))
    print(json.dumps({"totals": r["totals"], "elapsed_s": r["elapsed_s"], "failures": len(r["failures"])}, indent=1))
