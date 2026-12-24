"""Local reference environment: replay requirements through a real Linux firewall.

The lab builds three throw-away network namespaces joined by veth pairs:

    [ns src] --veth-- [ns fw: forwarding + firewall] --veth-- [ns dst]

The rulecheck-v1 config is compiled to a ruleset loaded *only inside the fw
namespace* (nftables or iptables-nft). For each requirement the source and
destination IPs are put on the outer namespaces, a TCP listener is started on
the destination port, and a real connect() is attempted from the source IP.
Per-rule packet counters then show which rule the kernel actually matched.

Nothing touches the host's own namespace or ruleset. Every namespace name is
prefixed with ``rulecheck-`` and a random id, and all of them are deleted on exit.

What this proves: how the Linux netfilter engine evaluates *the compiled
ruleset* for that packet. What it does not prove: how a vendor firewall would
evaluate the same intent (see README).
"""

from __future__ import annotations

import json
import re
import os
import secrets
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field

from .config import Config, Requirement, Rule, flow_port_label

ENGINES = ("nft", "iptables")
DEFAULT_RULE = "rulecheck-default-deny"
TRUNCATED = "rulecheck-truncated-at-unsupported-rule"


class LabUnavailable(Exception):
    """The host cannot run the lab (not root, no netns, missing tools)."""


@dataclass
class LabResult:
    req_id: str
    engine: str
    outcome: str  # allow | deny | not-tested
    matched_rule: str | None  # rule id from counters, DEFAULT_RULE, or None
    detail: str = ""
    counters: dict[str, int] = field(default_factory=dict)
    request_forwarded: bool | None = None  # did the first packet reach the destination?
    seen_src: str | None = None  # source address the destination saw (tcp/udp; shows SNAT)
    expected_src: str | None = None  # source the model predicts the destination sees


def _run(cmd: list[str], *, ns: str | None = None, check: bool = True, input: str | None = None,
         timeout: float = 20) -> subprocess.CompletedProcess:
    full = (["ip", "netns", "exec", ns] if ns else []) + cmd
    p = subprocess.run(full, capture_output=True, text=True, input=input, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(full)} failed ({p.returncode}): {p.stderr.strip()}")
    return p


def ipv6_available() -> bool:
    """True when the kernel has IPv6 (some minimal or cloud kernels are built without it)."""
    return os.path.isdir("/proc/sys/net/ipv6")


def check_available(engine: str = "nft") -> None:
    if engine not in ENGINES:
        raise LabUnavailable(f"unknown engine {engine!r}; choose one of {', '.join(ENGINES)}")
    if not sys.platform.startswith("linux") or not hasattr(os, "geteuid"):
        raise LabUnavailable(f"the reference lab needs Linux network namespaces (this is {sys.platform}); "
                             "on Windows install WSL2 (wsl --install -d Ubuntu) and RuleCheck runs --verify there "
                             "automatically; or run it on Linux as root. Analysis without --verify works here.")
    if os.geteuid() != 0:
        raise LabUnavailable("the reference lab needs root (network namespaces)")
    need = ["ip", "nft"] if engine == "nft" else ["ip", "iptables"] + (["ip6tables"] if ipv6_available() else [])
    for tool in need:
        if not shutil.which(tool):
            raise LabUnavailable(f"{tool} is not installed")


# --------------------------------------------------------------------------
# compilation


def comment_tag(rule_id: str) -> str:
    """A rule id as an nft/iptables comment: nft strings cannot hold a double quote and comments are
    limited to 128 bytes (imported firewalld ids quote interface names: 'iifname "fs" ...')."""
    return rule_id.replace('"', "'").encode()[:120].decode(errors="ignore")   # "ignore": a letter cut in half goes


def compilable(rule: Rule) -> bool:
    return rule.unsupported is None or rule.bounded


def _nft_set(cidrs: list[str] | None) -> str | None:
    return None if cidrs is None else "{ " + ", ".join(cidrs) + " }"


_FAM_PROTOS = {"ipv4": ("tcp", "udp", "icmp", "any"), "ipv6": ("tcp", "udp", "icmpv6", "any")}


def rule_parts(r: Rule, families) -> list[tuple[str, list[str] | None, list[str] | None]]:
    """(family, src cidrs or None for the whole family, dst cidrs or None) for each family in
    which the rule can match anything. The exact compile of the rule is one line per part."""
    from .space import axis_cidrs
    out = []
    for fam in families:
        if r.protocol not in _FAM_PROTOS[fam]:
            continue
        src, dst = axis_cidrs(r, "src", fam), axis_cidrs(r, "dst", fam)
        if src == [] or dst == []:
            continue
        out.append((fam, src, dst))
    return out


def _empty_rule(r: Rule, families=("ipv4", "ipv6")) -> bool:
    return not rule_parts(r, families)


def nft_table_family(cfg: Config) -> str:
    fams = tuple(cfg.families)
    return {("ipv4",): "ip", ("ipv6",): "ip6"}.get(fams, "inet")


def icmp_pieces(ports) -> tuple[list[tuple[int, int]], list[tuple[int, int, int]]]:
    """Split encoded ICMP ranges into whole types [(t_lo, t_hi)] and partial types [(t, c_lo, c_hi)]."""
    from .space import merge
    whole, part = [], []
    for lo, hi in merge([(p.low, p.high) for p in ports]):
        while lo <= hi:
            t, c = divmod(lo, 256)
            if c == 0 and hi >= lo + 255:
                last = hi // 256 if hi % 256 == 255 else hi // 256 - 1
                whole.append((t, last))
                lo = (last + 1) * 256
            else:
                end = min(hi, t * 256 + 255)
                part.append((t, c, end - t * 256))
                lo = end + 1
    return whole, part


def _rng(a: int, b: int) -> str:
    return str(a) if a == b else f"{a}-{b}"


def _nft_matches(r: Rule, families, table: str) -> list[str]:
    """nft match expressions for a rule, one string per line needed (see rule_parts)."""
    parts_by_fam = rule_parts(r, families)
    if len(parts_by_fam) == 2 and all(s is None and d is None for _, s, d in parts_by_fam):
        parts_by_fam = [(None, None, None)]  # both families, every address: one line
    out = []
    for fam, src, dst in parts_by_fam:
        # nft refuses meta nfproto outside the inet family (observed: "only useful in the inet family")
        parts = [f"meta nfproto {fam}"] if fam and table == "inet" else []
        kw = "ip6" if fam == "ipv6" else "ip"
        if src:
            parts.append(f"{kw} saddr {_nft_set(src)}")
        if dst:
            parts.append(f"{kw} daddr {_nft_set(dst)}")
        if r.protocol == "any":
            l4 = [""]
        elif r.ports is None:
            l4 = [f"meta l4proto {r.protocol}"]
        elif r.protocol in ("icmp", "icmpv6"):
            whole, part = icmp_pieces(r.ports)
            l4 = ([f"{r.protocol} type {{ " + ", ".join(_rng(a, b) for a, b in whole) + " }"] if whole else []) + [
                f"{r.protocol} type {t} {r.protocol} code {{ {_rng(a, b)} }}" for t, a, b in part]
        else:
            l4 = [f"{r.protocol} dport {{ " + ", ".join(str(p) for p in r.ports) + " }"]
        out += [" ".join(parts + ([x] if x else [])) for x in l4]
    return out


def _nft_nat_statement(n) -> str:
    if n.no_nat:
        return "accept"
    if n.masquerade:
        return "masquerade"
    kw = "ip6" if n.to.version == 6 else "ip"
    addr = (f"[{n.to}]" if n.to.version == 6 else str(n.to)) if n.to_port else str(n.to)
    return f"{n.kind} {kw} to {addr}" + (f":{n.to_port}" if n.to_port else "")


def compile_nft(cfg: Config) -> str:
    """Compile a usable config to an nftables ruleset (stops at the first unsupported rule).

    Table family follows the families the config filters: ip, ip6 or inet (dual stack).
    A rule whose addresses are the whole of both families becomes one line; otherwise one
    line per family, limited with ``meta nfproto``. DNAT/SNAT rules go to nat chains hooked at
    prerouting/postrouting in the same table (each tagged "nat:<id>")."""
    table = nft_table_family(cfg)
    lines = [f"table {table} rulecheck {{"]
    for kind, hook, prio, rules in (("dnat", "prerouting", "dstnat", cfg.dnat), ("snat", "postrouting", "srcnat", cfg.snat)):
        if not rules:
            continue
        lines += [f"  chain {hook} {{", f"    type nat hook {hook} priority {prio}; policy accept;"]
        for n in rules:
            if n.unsupported:
                lines.append(f"    # {n.id}: outside the model ({n.unsupported}); nat chain truncated here")
                break
            for m in _nft_matches(n.match, cfg.families, table):
                lines.append("    " + " ".join(([m] if m else []) + ["counter", _nft_nat_statement(n), "comment", f'"{comment_tag("nat:" + n.id)}"']))
        lines.append("  }")
    lines += [
        "  chain forward {",
        "    type filter hook forward priority filter; policy drop;",
        "    ct state established,related accept comment \"rulecheck-return-traffic\"",
    ]
    for r in cfg.rules:
        if not compilable(r):
            lines.append(f"    counter drop comment \"{TRUNCATED}\"")
            break
        matches = _nft_matches(r, cfg.families, table)
        if not matches:
            lines.append(f"    # {r.id}: exclusions remove every address of the filtered families; matches no traffic")
            continue
        verdict = "accept" if r.action == "allow" and not r.bounded else "drop"  # bounded: probes there are not-tested
        ct = ["ct status dnat"] if r.dnat_only else []
        for m in matches:
            lines.append("    " + " ".join(ct + ([m] if m else []) + ["counter", verdict, "comment", f'"{comment_tag(r.id)}"']))
    else:
        lines.append(f"    counter drop comment \"{DEFAULT_RULE}\"")
    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


def compile_iptables_nat(cfg: Config, family: str = "ipv4") -> list[list[str]]:
    """nat table commands (-t nat -A PREROUTING ... -j DNAT, -A POSTROUTING ... -j SNAT/MASQUERADE)."""
    cmds: list[list[str]] = []
    for kind, chain, rules in (("dnat", "PREROUTING", cfg.dnat), ("snat", "POSTROUTING", cfg.snat)):
        for n in rules:
            if n.unsupported:
                break
            if n.no_nat:
                target = ["-j", "ACCEPT"]
            elif n.masquerade:
                target = ["-j", "MASQUERADE"]
            else:
                if f"ipv{n.to.version}" != family:
                    continue
                addr = (f"[{n.to}]" if n.to.version == 6 else str(n.to)) if n.to_port else str(n.to)
                addr += f":{n.to_port}" if n.to_port else ""
                target = ["-j", "DNAT", "--to-destination", addr] if kind == "dnat" else ["-j", "SNAT", "--to-source", addr]
            for c in _ipt_lines(n.match, family, chain, ["-m", "comment", "--comment", comment_tag(f"nat:{n.id}")] + target):
                cmds.append(["-t", "nat"] + c)
    return cmds


def _ipt_lines(r: Rule, family: str, chain: str, tail: list[str]) -> list[list[str]]:
    """iptables has no anonymous sets: one line per (src, dst, port group), all ending in ``tail``."""
    parts = rule_parts(r, [family])
    if not parts:
        return []
    _, srcs, dsts = parts[0]
    srcs, dsts = srcs or [None], dsts or [None]
    if r.ports is None:
        port_args: list[list[str]] = [[]]
    elif r.protocol in ("icmp", "icmpv6"):  # --icmp-type takes one type or TYPE/CODE: one line each
        opt = "--icmp-type" if r.protocol == "icmp" else "--icmpv6-type"
        whole, part = icmp_pieces(r.ports)
        port_args = [[opt, str(t)] for a, b in whole for t in range(a, b + 1)] + [
            [opt, f"{t}/{c}"] for t, a, b in part for c in range(a, b + 1)]
    else:
        port_args = [["-m", "multiport", "--dports",
                      ",".join(f"{p.low}:{p.high}" if p.low != p.high else str(p.low) for p in r.ports)]]
    proto = {"icmpv6": "ipv6-icmp"}.get(r.protocol, r.protocol)
    out = []
    for s_ in srcs:
        for d in dsts:
            for pa in port_args:
                c = ["-A", chain] + ([] if r.protocol == "any" else ["-p", proto])
                if s_:
                    c += ["-s", s_]
                if d:
                    c += ["-d", d]
                out.append(c + pa + tail)
    return out


def compile_iptables(cfg: Config, family: str = "ipv4") -> list[list[str]]:
    """Compile one address family to iptables (ipv4) or ip6tables (ipv6) argument lists for the
    FORWARD chain (filter table). A dual-stack config needs both. Rules of one RuleCheck rule
    carry the same comment so counters can be summed per rule."""
    cmds = [["-P", "FORWARD", "DROP"],
            ["-A", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED",
             "-m", "comment", "--comment", "rulecheck-return-traffic", "-j", "ACCEPT"]]
    for r in cfg.rules:
        if not compilable(r):
            cmds.append(["-A", "FORWARD", "-m", "comment", "--comment", TRUNCATED, "-j", "DROP"])
            break
        if family not in cfg.families:
            continue
        ct = ["-m", "conntrack", "--ctstate", "DNAT"] if r.dnat_only else []
        cmds += _ipt_lines(r, family, "FORWARD", ct + ["-m", "comment", "--comment", comment_tag(r.id),
                                                       "-j", "ACCEPT" if r.action == "allow" and not r.bounded else "DROP"])
    else:
        cmds.append(["-A", "FORWARD", "-m", "comment", "--comment", DEFAULT_RULE, "-j", "DROP"])
    return cmds


# --------------------------------------------------------------------------
# environment


LISTENER = r"""
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(16); print("ready", flush=True)
while True:
    c, peer = s.accept(); print("peer", peer[0], flush=True); c.close()
"""

UDP_LISTENER = r"""
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2]))); print("ready", flush=True)
while True:
    data, peer = s.recvfrom(2048); print("peer", peer[0], flush=True); s.sendto(data, peer)
"""

# UDP has no handshake: the probe counts as forwarded and answered when the echo comes back.
UDP_SEND = r"""
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(float(sys.argv[4]))
s.bind((sys.argv[1], 0))
try:
    s.sendto(b"rulecheck-probe", (sys.argv[2], int(sys.argv[3])))
    s.recvfrom(2048); print("connected")
except socket.timeout:
    print("timeout")
except OSError as e:
    print("error:" + (e.strerror or str(e)))
"""

# ICMP other than echo: one message one way; the destination reports what its raw socket received.
ICMP_LISTEN = r"""
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.bind((sys.argv[1], 0))
print("ready", flush=True)
while True:
    data, peer = s.recvfrom(2048)
    ihl = (data[0] & 0x0f) * 4
    if data[ihl + 8:ihl + 23] == b"rulecheck-probe":
        print("peer", peer[0], data[ihl], data[ihl + 1], flush=True)
"""

ICMP_ONEWAY = r"""
import socket, struct, sys
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
src, dst, value = sys.argv[1], sys.argv[2], int(sys.argv[3])
t, c = divmod(value, 256)
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.bind((src, 0))
body = b"rulecheck-probe"
hdr = struct.pack("!BBHI", t, c, 0, 0)
s.sendto(struct.pack("!BBHI", t, c, csum(hdr + body), 0) + body, (dst, 0))
print("sent")
"""

# ICMP: the destination kernel answers echo requests itself; nothing to listen with.
ICMP_IDLE = r"""
import time; print("ready", flush=True); time.sleep(600)
"""

# One ICMP echo request from the source address; "connected" when the matching echo reply arrives.
ICMP_SEND = r"""
import os, socket, struct, sys, time
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
src, dst, timeout = sys.argv[1], sys.argv[2], float(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.bind((src, 0))
ident = os.getpid() & 0xffff
body = b"rulecheck-probe"
hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
s.sendto(struct.pack("!BBHHH", 8, 0, csum(hdr + body), ident, 1) + body, (dst, 0))
end = time.time() + timeout
try:
    while True:
        s.settimeout(max(0.01, end - time.time()))
        data, peer = s.recvfrom(2048)
        ihl = (data[0] & 0x0f) * 4
        t, _, _, i, _ = struct.unpack("!BBHHH", data[ihl:ihl + 8])
        if peer[0] == dst and t == 0 and i == ident:
            print("connected"); break
except socket.timeout:
    print("timeout")
except OSError as e:
    print("error:" + (e.strerror or str(e)))
"""

# ICMPv6 echo (type 128, reply 129). The kernel fills in the ICMPv6 checksum on raw
# IPPROTO_ICMPV6 sockets, and received packets carry no IPv6 header.
ICMP6_SEND = r"""
import os, socket, struct, sys, time
src, dst, timeout = sys.argv[1], sys.argv[2], float(sys.argv[4])
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6); s.bind((src, 0))
ident = os.getpid() & 0xffff
s.sendto(struct.pack("!BBHHH", 128, 0, 0, ident, 1) + b"rulecheck-probe", (dst, 0))
end = time.time() + timeout
try:
    while True:
        s.settimeout(max(0.01, end - time.time()))
        data, peer = s.recvfrom(2048)
        t, _, _, i, _ = struct.unpack("!BBHHH", data[:8])
        if peer[0] == dst and t == 129 and i == ident:
            print("connected"); break
except socket.timeout:
    print("timeout")
except OSError as e:
    print("error:" + (e.strerror or str(e)))
"""

CONNECT = r"""
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET); s.settimeout(float(sys.argv[4]))
s.bind((sys.argv[1], 0))
try:
    s.connect((sys.argv[2], int(sys.argv[3]))); print("connected")
except socket.timeout:
    print("timeout")
except OSError as e:
    print("error:" + (e.strerror or str(e)))
"""


class Lab:
    def __init__(self, engine: str = "nft", connect_timeout: float = 1.0):
        check_available(engine)
        self.engine = engine
        self.timeout = connect_timeout
        tag = secrets.token_hex(3)
        self.ns = {k: f"rulecheck-{tag}-{k}" for k in ("src", "fw", "dst")}
        self._up = False
        self.ipv6 = ipv6_available()

    # context manager -------------------------------------------------------
    def __enter__(self) -> "Lab":
        try:
            self._create()
        except Exception:
            self.close()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _create(self) -> None:
        src, fw, dst = self.ns["src"], self.ns["fw"], self.ns["dst"]
        for n in (src, fw, dst):
            _run(["ip", "netns", "add", n])
            _run(["ip", "link", "set", "lo", "up"], ns=n)
        self._up = True
        # veth pairs created directly inside their namespaces
        _run(["ip", "link", "add", "s0", "netns", src, "type", "veth", "peer", "name", "fs", "netns", fw])
        _run(["ip", "link", "add", "d0", "netns", dst, "type", "veth", "peer", "name", "fd", "netns", fw])
        for n, dev in ((src, "s0"), (fw, "fs"), (fw, "fd"), (dst, "d0")):
            _run(["ip", "link", "set", dev, "up"], ns=n)
        # link-local transfer nets so routes have a next hop
        _run(["ip", "addr", "add", "169.254.1.1/30", "dev", "fs"], ns=fw)
        _run(["ip", "addr", "add", "169.254.1.2/30", "dev", "s0"], ns=src)
        _run(["ip", "addr", "add", "169.254.2.1/30", "dev", "fd"], ns=fw)
        _run(["ip", "addr", "add", "169.254.2.2/30", "dev", "d0"], ns=dst)
        _run(["ip", "route", "add", "default", "via", "169.254.1.1"], ns=src)
        _run(["ip", "route", "add", "default", "via", "169.254.2.1"], ns=dst)
        # IPv6 transfer nets (ULA), without duplicate address detection so they are usable at once.
        # Some kernels are built without IPv6 (this cloud container's is): then IPv6 probes are not-tested.
        self.ipv6 = ipv6_available()
        for n in ((src, fw, dst) if self.ipv6 else ()):
            _run(["sysctl", "-qw", "net.ipv6.conf.all.accept_dad=0"], ns=n)
            _run(["sysctl", "-qw", "net.ipv6.conf.default.accept_dad=0"], ns=n)
        if self.ipv6:
            _run(["ip", "-6", "addr", "add", "fd00:1::1/64", "dev", "fs", "nodad"], ns=fw)
            _run(["ip", "-6", "addr", "add", "fd00:1::2/64", "dev", "s0", "nodad"], ns=src)
            _run(["ip", "-6", "addr", "add", "fd00:2::1/64", "dev", "fd", "nodad"], ns=fw)
            _run(["ip", "-6", "addr", "add", "fd00:2::2/64", "dev", "d0", "nodad"], ns=dst)
            _run(["ip", "-6", "route", "add", "default", "via", "fd00:1::1"], ns=src)
            _run(["ip", "-6", "route", "add", "default", "via", "fd00:2::1"], ns=dst)
            _run(["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"], ns=fw)
        _run(["sysctl", "-qw", "net.ipv4.ip_forward=1"], ns=fw)
        for dev in ("all", "default", "fs", "fd"):
            _run(["sysctl", "-qw", f"net.ipv4.conf.{dev}.rp_filter=0"], ns=fw)

    def close(self) -> None:
        if not self._up:
            return
        for n in self.ns.values():
            _run(["ip", "netns", "pids", n], check=False)
            pids = _run(["ip", "netns", "pids", n], check=False).stdout.split()
            for pid in pids:
                try:
                    os.kill(int(pid), 9)
                except (ProcessLookupError, ValueError):
                    pass
            _run(["ip", "netns", "del", n], check=False)
        self._up = False

    # firewall --------------------------------------------------------------
    def load(self, cfg: Config) -> str:
        fw = self.ns["fw"]
        self._tags = {comment_tag(r.id): r.id for r in cfg.rules}
        self.families = tuple(cfg.families)
        if self.engine == "nft":
            text = compile_nft(cfg)
            self._table = nft_table_family(cfg)
            _run(["nft", "flush", "ruleset"], ns=fw)
            _run(["nft", "-f", "-"], ns=fw, input=text)
            return text
        self._ipt_cmds = {("iptables" if f == "ipv4" else "ip6tables"): compile_iptables_nat(cfg, f) + compile_iptables(cfg, f)
                          for f in cfg.families if f == "ipv4" or self.ipv6}
        self._ipt_load()
        return "".join("\n".join(f"{tool} " + " ".join(c) for c in cmds) + "\n"
                       for tool, cmds in self._ipt_cmds.items())

    def load_raw(self, engine_text: str) -> None:
        """Load a ruleset produced by another tool (e.g. Aerleon) into the fw namespace.

        nft: a complete `nft -f` file. iptables: lines of iptables arguments
        (`-P ...`, `-N ...`, `-A ...`); comment lines are ignored. Per-rule
        counters are not available for foreign rulesets, so probes report only
        the decision.
        """
        fw = self.ns["fw"]
        self._foreign = True
        if self.engine == "nft":
            _run(["nft", "flush", "ruleset"], ns=fw)
            _run(["nft", "-f", "-"], ns=fw, input=engine_text)
            m = re.search(r"^[^\S\n]*table (\S+) ", engine_text, re.M)
            fam = m.group(1) if m else "inet"
            self.families = {"ip": ("ipv4",), "ip6": ("ipv6",)}.get(fam, ("ipv4", "ipv6"))
            return
        tool = "ip6tables" if re.search(r"^ip6tables\s|ip6tables-save", engine_text, re.M) else "iptables"
        cmds = [l.split() for l in engine_text.splitlines() if l.strip().startswith("-")]
        self._ipt_cmds = {tool: cmds}
        self.families = ("ipv6",) if tool == "ip6tables" else ("ipv4",)
        self._ipt_load()

    def _ipt_load(self) -> None:
        fw = self.ns["fw"]
        for tool, cmds in self._ipt_cmds.items():
            _run([tool, "-F", "FORWARD"], ns=fw)
            _run([tool, "-t", "nat", "-F"], ns=fw, check=False)
            for c in cmds:
                _run([tool] + c, ns=fw)

    def _reset_counters(self) -> None:
        fw = self.ns["fw"]
        if getattr(self, "_foreign", False):
            return
        if self.engine == "nft":
            _run(["nft", "reset", "counters", "table", self._table, "rulecheck"], ns=fw, check=False)
            _run(["nft", "reset", "rules", "table", self._table, "rulecheck"], ns=fw, check=False)
        else:
            # Observed (docs/evidence/FINDINGS.md, F3): on iptables-nft 1.8.10 `iptables -Z` fails with
            # "RULE_REPLACE failed (Invalid argument)" once a multiport rule has counted
            # packets, so reload the chain to zero counters instead.
            self._ipt_load()

    def counters(self) -> dict[str, int]:
        fw = self.ns["fw"]
        out: dict[str, int] = {}
        if getattr(self, "_foreign", False):
            return out
        if self.engine == "nft":
            data = json.loads(_run(["nft", "-j", "list", "chain", self._table, "rulecheck", "forward"], ns=fw).stdout)
            for item in data.get("nftables", []):
                rule = item.get("rule")
                if not rule or "comment" not in rule:
                    continue
                for e in rule.get("expr", []):
                    if "counter" in e:
                        out[rule["comment"]] = out.get(rule["comment"], 0) + e["counter"]["packets"]
            return self._untag(out)
        for tool in self._ipt_cmds:
            text = _run([tool, "-L", "FORWARD", "-v", "-n", "-x"], ns=fw).stdout
            for line in text.splitlines()[2:]:
                cols = line.split()
                if "/*" in line and cols and cols[0].isdigit():
                    comment = line.split("/*", 1)[1].split("*/", 1)[0].strip()
                    out[comment] = out.get(comment, 0) + int(cols[0])
        return self._untag(out)

    def _untag(self, counts: dict[str, int]) -> dict[str, int]:
        tags = getattr(self, "_tags", {})
        return {tags.get(k, k): v for k, v in counts.items()}

    # probing ---------------------------------------------------------------
    @staticmethod
    def _rx(ns: str, proto: str = "tcp", v6: bool = False) -> int:
        """TCP segments / UDP datagrams / echo requests received by the namespace's IP stack
        (kernel SNMP counters; TCP is counted for both families in /proc/net/snmp)."""
        if v6 and proto != "tcp":
            name = {"udp": "Udp6InDatagrams", "icmpv6": "Icmp6InEchos"}[proto]
            for line in _run(["cat", "/proc/net/snmp6"], ns=ns).stdout.splitlines():
                k, _, v = line.partition(" ")
                if k == name:
                    return int(v.strip())
            return 0
        key, field = {"tcp": ("Tcp:", "InSegs"), "udp": ("Udp:", "InDatagrams"),
                      "icmp": ("Icmp:", "InEchos")}[proto]
        text = _run(["cat", "/proc/net/snmp"], ns=ns).stdout.splitlines()
        hdr = next(l for l in text if l.startswith(key))
        val = next(l for l in text if l.startswith(key) and l != hdr)
        return int(dict(zip(hdr.split()[1:], val.split()[1:]))[field])

    _rx_tcp = _rx

    def probe(self, req: Requirement, listen: tuple[str, int] | None = None) -> LabResult:
        """Send one flow. ``listen`` is where the destination really is when the model predicts DNAT
        (translated address and port); the client still sends to the original destination."""
        src, fw, dst = self.ns["src"], self.ns["fw"], self.ns["dst"]
        if req.unsupported:
            return LabResult(req.id, self.engine, "not-tested", None, f"requirement outside model: {req.unsupported}")
        if req.src == req.dst:
            return LabResult(req.id, self.engine, "not-tested", None, "source equals destination; never forwarded")
        if req.protocol == "icmpv6" and req.port != 128 * 256:
            return LabResult(req.id, self.engine, "not-tested", None,
                             f"only ICMPv6 echo-request (type 128, code 0) can be probed; "
                             f"{flow_port_label('icmpv6', req.port)} has no reply to observe")
        v6 = req.src.version == 6
        fam = "ipv6" if v6 else "ipv4"
        if v6 and not self.ipv6:
            return LabResult(req.id, self.engine, "not-tested", None,
                             "this machine's kernel has no IPv6 support, so IPv6 flows cannot be probed")
        if fam not in getattr(self, "families", ("ipv4", "ipv6")):
            return LabResult(req.id, self.engine, "not-tested", None,
                             f"the loaded ruleset does not filter {fam}")
        s_ip, to_ip = str(req.src), str(req.dst)
        d_ip, d_port = listen if listen else (to_ip, req.port)
        plen, ip_ = ("128", ["ip", "-6"]) if v6 else ("32", ["ip"])
        hop_s, hop_d = ("fd00:1::2", "fd00:2::2") if v6 else ("169.254.1.2", "169.254.2.2")
        _run(ip_ + ["addr", "add", f"{s_ip}/{plen}", "dev", "s0"] + (["nodad"] if v6 else []), ns=src)
        _run(ip_ + ["addr", "add", f"{d_ip}/{plen}", "dev", "d0"] + (["nodad"] if v6 else []), ns=dst)
        _run(ip_ + ["route", "add", f"{s_ip}/{plen}", "via", hop_s], ns=fw)
        _run(ip_ + ["route", "add", f"{d_ip}/{plen}", "via", hop_d], ns=fw)
        oneway = req.protocol == "icmp" and req.port != 8 * 256  # not an echo request: no reply
        listener = subprocess.Popen(["ip", "netns", "exec", dst, "python3", "-I", "-c",
                                     ICMP_LISTEN if oneway else
                                     {"tcp": LISTENER, "udp": UDP_LISTENER, "icmp": ICMP_IDLE,
                                      "icmpv6": ICMP_IDLE}[req.protocol],
                                     d_ip, str(d_port)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = listener.stdout.readline().strip()
            if ready != "ready":
                return LabResult(req.id, self.engine, "not-tested", None,
                                 f"listener failed: {listener.stderr.read().strip()[:200]}")
            _run(["conntrack", "-F"], ns=fw, check=False)
            self._reset_counters()
            rx_before = self._rx(dst, req.protocol, v6)
            script = ICMP_ONEWAY if oneway else {"tcp": CONNECT, "udp": UDP_SEND, "icmp": ICMP_SEND,
                                                 "icmpv6": ICMP6_SEND}[req.protocol]
            p = _run(["python3", "-I", "-c", script, s_ip, to_ip, str(req.port), str(self.timeout)],
                     ns=src, timeout=self.timeout + 10)
            result = p.stdout.strip()
            seen_src = None
            if oneway and result == "sent":
                import select
                t, c = divmod(req.port, 256)
                result = "timeout"
                end = time.time() + self.timeout
                while time.time() < end and select.select([listener.stdout], [], [], max(0.0, end - time.time()))[0]:
                    line = listener.stdout.readline().split()
                    if line[:1] == ["peer"] and line[2:] == [str(t), str(c)]:
                        result, seen_src = "connected", line[1]
                        break
            time.sleep(0.05)
            if req.protocol in ("tcp", "udp"):
                import select
                if select.select([listener.stdout], [], [], 0.3)[0]:
                    line = listener.stdout.readline().split()
                    if line[:1] == ["peer"] and len(line) == 2:
                        seen_src = line[1]
            counts = self.counters()
            reached = self._rx(dst, req.protocol, v6) - rx_before
        finally:
            listener.kill()
            listener.wait()
            _run(ip_ + ["route", "del", f"{s_ip}/{plen}"], ns=fw, check=False)
            _run(ip_ + ["route", "del", f"{d_ip}/{plen}"], ns=fw, check=False)
            _run(ip_ + ["addr", "del", f"{s_ip}/{plen}", "dev", "s0"], ns=src, check=False)
            _run(ip_ + ["addr", "del", f"{d_ip}/{plen}", "dev", "d0"], ns=dst, check=False)

        hit = [k for k, v in counts.items() if v > 0 and k != "rulecheck-return-traffic"]
        matched = hit[0] if len(hit) == 1 else None
        detail = (f"icmp {flow_port_label('icmp', req.port)} one way (arrival at the destination)" if oneway else
                  {"tcp": "connect()", "udp": "udp echo", "icmp": "icmp echo",
                   "icmpv6": "icmpv6 echo"}[req.protocol]) + f": {result}"
        if len(hit) > 1:
            detail += f"; several rules counted packets: {', '.join(hit)}"
        if result == "connected":
            outcome = "allow"
        elif result == "timeout":
            outcome = "deny"
            if reached > 0 and not oneway:
                unit = {"tcp": "TCP segment(s)", "udp": "UDP datagram(s)", "icmp": "ICMP echo request(s)",
                        "icmpv6": "ICMPv6 echo request(s)"}[req.protocol]
                detail += (f"; {reached} {unit} reached the destination, so the request was "
                           "forwarded but the reply was blocked (return traffic not permitted)")
        else:
            outcome = "not-tested"
            detail += " (unexpected socket error, not interpreted)"
        if listen and (d_ip, d_port) != (to_ip, req.port):
            detail += f" (sent to {to_ip}:{req.port}; destination listens on {d_ip}:{d_port}, the predicted DNAT target)"
        return LabResult(req.id, self.engine, outcome, matched, detail,
                         {k: v for k, v in counts.items() if v},
                         request_forwarded=(result == "connected") or reached > 0, seen_src=seen_src)


MASQ_V4, MASQ_V6 = "169.254.2.1", "fd00:2::1"  # fw's addresses towards the destination namespace


def run_lab(cfg: Config, reqs: list[Requirement], engine: str = "nft",
            connect_timeout: float = 1.0) -> tuple[str, list[LabResult]]:
    """Load cfg into a fresh lab and probe each requirement. Returns (ruleset_text, results)."""
    if cfg.error:
        return "", [LabResult(r.id, engine, "not-tested", None, f"config not usable: {cfg.error}") for r in reqs]
    first_bad = next((r for r in cfg.rules if not compilable(r)), None)
    with Lab(engine, connect_timeout) as lab:
        text = lab.load(cfg)
        from .engine import evaluate
        results = []
        for r in reqs:
            pred = evaluate(cfg, r) if not r.unsupported else None
            listen = None
            if pred is not None and pred.translated is not None:
                listen = (str(pred.translated.dst), pred.translated.port)
            res = lab.probe(r, listen)
            if pred is not None and pred.outcome == "allow":
                if pred.snat is None:
                    res.expected_src = str(r.src)
                elif pred.snat.masquerade:  # the fw's address on the destination side of the lab
                    res.expected_src = MASQ_V6 if r.src.version == 6 else MASQ_V4
                else:
                    res.expected_src = str(pred.snat.to)
            hit = next((x for x in cfg.rules if x.bounded and x.id == res.matched_rule), None)
            if hit is not None:
                res = LabResult(r.id, engine, "not-tested", None,
                                f"reached rule {hit.id}, which is only partly modelled ({hit.unsupported}); "
                                f"the lab drops what it matches", res.counters)
            elif first_bad is not None and res.matched_rule == TRUNCATED:
                # The compiled ruleset was truncated at an unsupported rule, so a
                # fall-through here does not represent the real config.
                res = LabResult(r.id, engine, "not-tested", None,
                                f"reached rule {first_bad.id}, which cannot be compiled ({first_bad.unsupported})",
                                res.counters)
            results.append(res)
        return text, results
