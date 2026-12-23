# REA research

REA is `rea-agents` 7.1.0 (MIT). Findings F1 to F11 are in `docs/evidence/FINDINGS.md`, saved responses in
`docs/evidence/rea/`, and the competitor comparison in `docs/COMPETITOR_STUDY.md`.

## In the cloud (Linux)
REA ran there as a project-local server through `tools/rea_mcp.py`: `cd tools/rea && npm install`.
`docs/evidence/rea/00-list-tools.json` lists 285 tools.

| Evidence | Subject | Finding |
|---|---|---|
| 10, 12 | nftables 1.0.9 | F1: first match wins; the trace names the rule |
| 11 | iptables-nft 1.8.10 | F2, F3: policy counter; counter reset fails after a multiport match |
| 13 | the .deb packages | package inspection |
| 20, 21 | Aerleon 1.18.0 | F4, F5: shading only warns; union shading is missed |
| 22 | Aerleon 1.18.0 | F7: iptables output lacks a return-traffic rule |
| 23 | Aerleon 1.18.0 | F11: an exclude that empties a term compiles to "allow any source" in nftables |
| 24 | firewall_policy_analyzer a8e5c42 | misses union shading and port overlaps |
| 30 | Batfish 2026.08.27.3685 | F8 to F10 |

F6 and the performance timings are not REA evidence.

## On the Windows laptop
Artifact and Python bytecode inspection work. Ghidra and JADX are blocked by Smart App Control, and process
capture and packet inspection are unsupported by REA on Windows, so run those in Linux.
