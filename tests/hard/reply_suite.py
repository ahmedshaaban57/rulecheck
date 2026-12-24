#!/usr/bin/env python3
"""Do whole TCP connections work? RuleCheck's answer (the first packet is allowed and its replies are not blocked)
against a real Linux kernel, on random iptables FORWARD chains that mix connection-state rules and ordinary rules. A
connection works when one byte goes to the server and comes back. Every ruleset has at least one state rule: without
any, RuleCheck does not judge replies (see the limitations in README.md).

usage: python3 tests/hard/reply_suite.py [--n 100] [--seed 1]   (needs root, ip, iptables)
"""

from __future__ import annotations

import argparse
import itertools
import random
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from rulecheck.config import parse_requirement  # noqa: E402
from rulecheck.engine import compare  # noqa: E402
from rulecheck.importers import load_any  # noqa: E402

CLIENT, SERVER = "10.0.0.2", "10.1.0.5"
NS = ("rcr-c", "rcr-r", "rcr-s")
SERVE = ("import socket,threading\n"
         "def one(c):\n c.settimeout(1)\n try: c.send(c.recv(1))\n except OSError: pass\n c.close()\n"
         "def f(s):\n while 1: threading.Thread(target=one,args=(s.accept()[0],)).start()\n"
         "[threading.Thread(target=f,args=(socket.create_server(('10.1.0.5',p)),)).start() for p in (443,80)]\n"
         "print('up',flush=True)")
PROBE = ("import socket,sys\n"
         "s=socket.socket();s.setsockopt(1,2,1);s.settimeout(1.0);s.bind(('10.0.0.2',int(sys.argv[2])))\n"
         "s.setsockopt(1,13,b'\\1\\0\\0\\0\\0\\0\\0\\0')\n"
         "try: s.connect(('10.1.0.5',int(sys.argv[1])));s.send(b'x');ok=s.recv(1)==b'x'\n"
         "except OSError: ok=False\n"
         "sys.exit(0 if ok else 1)")


def sh(cmd: str, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def ruleset(rng: random.Random) -> str:
    text = _ruleset(rng)
    while "--ctstate" not in text:
        text = _ruleset(rng)
    return text


def _ruleset(rng: random.Random) -> str:
    rules = []
    for _ in range(rng.randint(1, 6)):
        r = []
        if rng.random() < .5:
            r.append("-s " + rng.choice([CLIENT + "/32", SERVER + "/32", "10.0.0.0/24", "10.1.0.0/24", "10.0.0.0/8"]))
        if rng.random() < .5:
            r.append("-d " + rng.choice([CLIENT + "/32", SERVER + "/32", "10.0.0.0/24", "10.1.0.0/24", "10.0.0.0/8"]))
        if rng.random() < .5:
            r.append("-p tcp -m tcp" + rng.choice(["", " --dport 443", " --dport 80", " --dport 1024:65535"]))
        if rng.random() < .55:
            r.append("-m conntrack --ctstate " + rng.choice(["NEW", "ESTABLISHED", "RELATED,ESTABLISHED", "NEW,ESTABLISHED",
                                                             "INVALID", "RELATED"]))
        rules.append(" ".join(["-A FORWARD", *r, "-j", rng.choice(["ACCEPT", "ACCEPT", "ACCEPT", "DROP"])]))
    return "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n" + "\n".join(rules) + "\nCOMMIT\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    c, r, s = NS
    for n in NS:
        sh(f"ip netns del {n}")
    server = None
    try:
        for cmd in (*[f"ip netns add {n}" for n in NS], f"ip link add c0 netns {c} type veth peer name rc netns {r}",
                    f"ip link add s0 netns {s} type veth peer name rs netns {r}", f"ip -n {c} addr add {CLIENT}/24 dev c0",
                    f"ip -n {r} addr add 10.0.0.1/24 dev rc", f"ip -n {r} addr add 10.1.0.1/24 dev rs",
                    f"ip -n {s} addr add {SERVER}/24 dev s0", f"ip -n {c} link set c0 up", f"ip -n {r} link set rc up",
                    f"ip -n {r} link set rs up", f"ip -n {s} link set s0 up", f"ip -n {c} route add default via 10.0.0.1",
                    f"ip -n {s} route add default via 10.1.0.1", f"ip netns exec {r} sysctl -w net.ipv4.ip_forward=1"):
            p = sh(cmd)
            if p.returncode:
                print(f"lab not available: {cmd}: {p.stderr.strip()}")
                return 2
        server = subprocess.Popen(["ip", "netns", "exec", s, sys.executable, "-c", SERVE], stdout=subprocess.PIPE, text=True)
        server.stdout.readline()
        agree = works = replies = 0
        ports = itertools.count(40000)   # client ports, all above 1023 like a real client's
        wrong = []
        with tempfile.TemporaryDirectory() as d:
            for i in range(a.n):
                text = ruleset(rng)
                f = Path(d) / f"{i}.rules"
                f.write_text(text)
                p = sh(f"ip netns exec {r} iptables-restore {f}")
                assert p.returncode == 0, p.stderr
                cfg = load_any(str(f))
                for port in (443, 80):
                    req = parse_requirement({"id": "x", "src": CLIENT, "dst": SERVER, "protocol": "tcp", "port": port,
                                             "expect": "allow"}, 1)
                    got = compare(cfg, cfg, [req])[0]
                                        # a new client port for every connection: a reused one can meet the server's half-open socket
                    # from an earlier ruleset that dropped its replies, and the kernel then refuses it
                    k = False
                    for _ in range(2):   # one retry: a lone lost packet must not count as "blocked"
                        cport = next(ports)
                        k = k or subprocess.run(["ip", "netns", "exec", c, sys.executable, "-c", PROBE, str(port),
                                                 str(cport)]).returncode == 0
                    works += k
                    replies += got.reply_note is not None
                    if (got.expectation == "met") == k:
                        agree += 1
                    else:
                        wrong.append((port, got.expectation, got.reply_note, k, text))
        print(f"{a.n} rulesets, {2 * a.n} connections: {agree} agree, {len(wrong)} disagree "
              f"({works} work on the kernel; {replies} fail only because of later packets)")
        for w in wrong[:5]:
            print(*w)
        return bool(wrong)
    finally:
        if server:
            server.kill()
        for n in NS:
            sh(f"ip netns del {n}")


if __name__ == "__main__":
    sys.exit(main())
