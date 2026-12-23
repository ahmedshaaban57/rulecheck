# REA Analysis Report: netsim

Audit date: 2026-12-12 (Cairo morning). Audited snapshot: git commit `880c837` from `netsim.bundle`.
Every claim below points at a saved file. Nothing here comes from a simulated REA response.

> **عربي (ملخص):** التقرير ده بيقول بالظبط REA اتعمل بيه إيه في المشروع. كل جملة هنا ليها ملف دليل محفوظ.
> مفيش ولا نتيجة REA "متخيَّلة" أو متألفة.

---

## 1. The short answer

| Question | Answer | Evidence |
|---|---|---|
| Was REA installed? | **Yes.** npm package `rea-agents` **7.1.0** (MIT), pinned in `tools/rea/package.json`. Installed in the cloud build container, and separately on your laptop the Windows test laptop. | `tools/rea/package.json`, REA_LAPTOP_CHECK.md (removed in phase 1, see docs/CLEANUP.md) |
| Was REA connected to the session? | **Not as a built-in connector.** The cloud chat had no REA connector, so the build thread wrote `tools/rea_mcp.py`, a small client that starts the real `rea mcp` server process and talks to it over **MCP stdio** using the official `mcp` Python SDK. On your laptop REA is registered in Claude Code as MCP server `rea` and reported "connected". | `tools/rea_mcp.py`, `docs/evidence/rea/00-list-tools.json` (`server: rea`, `server_version: 7.1.0`, protocol `2025-11-25`, 285 tools) |
| Was REA actually used? | **Yes, for real.** 12 tool calls plus a tool listing during the overnight build, 3 calls on your laptop, and **during this audit I re-ran REA myself** (1 listing + 2 captures) and got the same results. | `docs/evidence/rea/*.json`; `docs/evidence/rea/audit-2026-12-12/A0..A2*.json` |
| Was it deep binary reverse engineering (disassembly, decompilation)? | **No.** This is the most important honest point. REA was used mainly as a **controlled behaviour-capture harness** (`capture_process_scenario`: run a scenario, record every output frame, exit code and filesystem effect as signed evidence), plus **package inventory** (`.deb`, wheel) and **pcap inspection**. No Ghidra decompilation, no disassembly of `nft`, `iptables` or Aerleon was done. On your laptop Ghidra is installed but blocked by Windows Smart App Control. | REA_LAPTOP_CHECK.md (removed in phase 1, see docs/CLEANUP.md); tool names in the evidence files |

> **عربي:**
> * **هل REA اتسطّب؟** أيوه. نسخة `rea-agents 7.1.0` اتسطبت على سيرفر الكلاود اللي اتبنى عليه المشروع، وكمان على اللابتوب بتاعك.
> * **هل كان متوصّل بالجلسة؟** مش كـ "connector" جاهز في الشات. فالـ build thread كتب سكريبت صغير اسمه `tools/rea_mcp.py` بيشغّل سيرفر REA الحقيقي ويكلمه بـ **MCP** (بروتوكول بيخلي الـ AI يستدعي أدوات خارجية) عن طريق **stdio** (يعني الإدخال والإخراج النصي للبرنامج). على اللابتوب REA متسجل في Claude Code باسم `rea` وحالته connected.
> * **هل اتستخدم فعلاً؟** أيوه، 12 استدعاء حقيقي بالليل + 3 على اللابتوب + أنا بنفسي النهارده شغّلته تاني 3 مرات وطلعت نفس النتايج.
> * **هل ده كان reverse engineering عميق (يعني فك البرنامج لكود assembly أو decompile)؟** **لأ.** ودي أهم نقطة بصراحة. REA اتستخدم أساساً كـ "كاميرا مراقبة" بتسجّل سلوك البرامج وهي شغالة (`capture_process_scenario`) وبتطلع دليل موقّع، وكمان جرد لمحتويات الحزم (`.deb` و wheel) وتحليل ملف شبكة (pcap). مفيش Ghidra ولا decompile لأي برنامج. Ghidra موجود على اللابتوب بس Windows Smart App Control بيمنعه.

---

## 2. How REA was reached (architecture)

```mermaid
flowchart LR
  A[Claude build thread] -->|python3 tools/rea_mcp.py call TOOL JSON| B[rea_mcp.py<br/>official mcp SDK]
  B -->|JSON-RPC over stdio| C[rea mcp<br/>rea-agents 7.1.0, Node.js]
  C -->|runs| D[scenario script<br/>study/scenarios/*.sh]
  D --> E[isolated network namespaces<br/>nft / iptables-nft / Aerleon / netsim]
  C -->|evidence JSON<br/>ev_... id, frames, exit code| B
  B -->|saved verbatim| F[docs/evidence/rea/NN-*.json]
```

`rea_mcp.py` saves the request **and the full response** verbatim, so anyone can audit what REA returned.

> **عربي:** الرسم ده بيوضح السلسلة: Claude بيشغّل `rea_mcp.py` ← اللي بيكلم سيرفر REA ← اللي بيشغّل سكريبت التجربة جوه "network namespaces" (دي شبكات وهمية معزولة جوه لينكس، كإنها 3 كمبيوترات صغيرين متوصلين ببعض ومش بيلمسوا الشبكة الحقيقية) ← وREA بيرجع دليل JSON بيتحفظ زي ما هو في `docs/evidence/rea/`.

---

## 3. Every REA call, one by one

### 3a. Overnight build (cloud, Linux, 2026-12-12 01:29–02:03 UTC)

| # | Evidence file | REA tool | Target | Evidence id | Result |
|---|---|---|---|---|---|
| 00 | `00-list-tools.json` | (MCP `tools/list`) | REA itself | n/a | 285 tools, server `rea` 7.1.0 |
| 01 | `01-search-guidance.json` | `search_guidance` | query "process capture" | n/a | status `matches` |
| 10 | `10-nft-overlap-capture.json` | `capture_process_scenario` | nftables 1.0.9, 3 rule orderings | `ev_82b224d4…` | F1 |
| 11 | `11-iptables-overlap-capture.json` | `capture_process_scenario` | iptables-nft 1.8.10 | `ev_62e385c7…` | F2, F3 |
| 12 | `12-nft-overlap-pcap.json` | `inspect_packet_capture` | pcap from run 10 | `ev_46dafa3d…` | SYN unanswered vs SYN-ACK |
| 13 | `13-deb-iptables.json` | `inspect_deb_package` | `iptables_1.8.10-3ubuntu2_amd64.deb` | `ev_2de69e53…` | file inventory + hashes |
| 13 | `13-deb-nftables.json` | `inspect_deb_package` | `nftables_1.0.9-1ubuntu0.2_amd64.deb` | `ev_01547833…` | file inventory + hashes |
| 20 | `20-aerleon-shading-capture.json` | `capture_process_scenario` | Aerleon 1.18.0 `--shade_check` | `ev_73093724…` | F4, F5 |
| 21 | `21-aerleon-wheel-inventory.json` | `inspect_artifact` | `aerleon-1.18.0-py3-none-any.whl` | `ev_c6c4fe9f…` | 245 entries |
| 22 | `22-aerleon-return-traffic-capture.json` | `capture_process_scenario` | Aerleon output loaded in a real kernel | `ev_8fc92e06…` | F7 |
| 23 | `23-aerleon-exclude-vs-netsim-capture.json` | `capture_process_scenario` | Aerleon exclude bug vs netsim | `ev_d222c168…` | F11 |
| 24 | `24-fpa-vs-netsim-capture.json` | `capture_process_scenario` | firewall_policy_analyzer a8e5c42 vs netsim | `ev_defbabe7…` | FPA misses union shading + port overlap |
| 30 | `30-batfish-capture.json` | `capture_process_scenario` | Batfish 2026.08.27.3685 questions | `ev_4661fac8…` | F8, F9, F10 |

All 12 calls returned `isError: false`. Capture files carry `provider: rea-process v3`, `confidence: observed`, `authority: controlled-replay`.

### 3b. Your laptop (Windows, the Windows test laptop)

| REA tool | Target | Result |
|---|---|---|
| `binary_session` | REA itself | 285 tools, no target open |
| `inspect_artifact` | zip of netsim commit `0e1bef3` | 30-node inventory (`ev_69cc5bc6…`) |
| `inspect_python_pyc` | compiled `netsim/engine.py` | CPython 3.13, 18 code objects (`ev_0da715d1…`) |

These targets are **our own code**: they prove REA works on the laptop, not anything about upstream products. Plain Python (`zipfile`, `marshal`) agreed with both results.

### 3c. Re-run during this audit (cloud, today 09:47 UTC) — done for real

I installed `rea-agents@7.1.0` from npm into the audit snapshot and called it through the same `tools/rea_mcp.py`:

| File (in `docs/evidence/rea/audit-2026-12-12/`) | Call | Result |
|---|---|---|
| `A0-list-tools.json` | list tools | server `rea` 7.1.0, protocol 2025-11-25, **285 tools** (same as overnight) |
| `A1-aerleon-exclude-rerun.json` | `capture_process_scenario` on `study/scenarios/aerleon_exclude_vs_netsim.sh` | `ev_55256eaa…`, exit 0. **Reproduced F11 exactly**: Aerleon 1.18.0 prints no warning; its nftables output `tcp dport 443 ct state new accept` forwards 198.51.100.10 → 203.0.113.10:443 on a real kernel; netsim `check-compile` FAIL (exit 1) and the lab confirms. |
| `A2-nft-overlap-rerun.json` | `capture_process_scenario` on `study/scenarios/nft_overlap.sh` | `ev_4344ab66…`, exit 0. **Reproduced F1**: deny-first → TIMEOUT with `broad-deny` counter 1; allow-first → CONNECTED; neither → `policy drop` with no rule counter. (The script claims "pcap written" but no pcap was produced because `tcpdump` is not installed in the audit container: a small bug in the study script, not in REA.) |

> **عربي:** النهارده أنا نزّلت REA تاني وشغّلته بجد (مش محاكاة). طلّع نفس عدد الأدوات (285)، وأعاد نفس نتيجتين مهمين: باج Aerleon (F11) وقاعدة "أول قاعدة بتطابق هي اللي بتكسب" في nftables (F1). لقيت باج صغير: سكريبت التجربة بيقول إنه كتب ملف pcap حتى لو مكتبهوش.

---

## 4. Findings, and which came from where

Legend: **REA** = observed in a REA capture. **Source** = direct reading of upstream source code (not REA). **Docs** = documentation / issue tracker. **Own** = our own design.

| ID | Finding | Kind | Feature it caused in netsim |
|---|---|---|---|
| F1 | nftables: first match wins; trace names the rule; a chain *policy* drop has **no counter** | REA (10, 12); re-verified today (A2) | Strict first-match engine; lab tags every rule with a counter and adds a counted `netsim-default-deny` rule |
| F2 | iptables-nft: the policy **does** have a counter | REA (11) | Default deny reported the same way in both engines |
| F3 | iptables-nft 1.8.10: `iptables -Z` fails after a multiport rule matched (`RULE_REPLACE failed`) | REA (11) | Lab reloads the chain to reset counters (`Lab._reset_counters`) |
| F4 | Aerleon `--shade_check` only warns, exits 0 | REA (20) + Source (`policy.py _DetectShading`) | `netsim analyze --fail-on-shadow` for CI |
| F5 | Aerleon misses a rule hidden by the **union** of two earlier rules | REA (20) + Source | Exact union-shadow detection in `analyze` |
| F6 | Aerleon rejects iptables term names > 24 chars | **non-REA** observation | interop note only |
| F7 | Aerleon iptables output has no return-traffic rule; nftables output does | REA (22) + Source | Lab always allows replies and reports "request forwarded but reply blocked" |
| F8 | Batfish testFilters agrees with netsim; implicit deny is `no-match` | REA (30) | Agreement test |
| F9 | Batfish compareFilters gives line pairs but no example flow | REA (30) | `diff` adds region, example flow, requirement coverage; test checks set equality with Batfish |
| F10 | Batfish detects union shading (disagrees with Aerleon) | REA (30) | netsim follows Batfish; test checks equality |
| F11 | Aerleon 1.18.0: one exclude term → three different policies; nft output allows **any source** | REA (23); re-verified today (A1). Lead from Docs (aerleon issue #542) | `check-compile` + `src_except`/`dst_except` exact subtraction + EMPTY rule warning |
| FPA | firewall_policy_analyzer misses union shading and port overlap | REA (24) | Regression tests R2/R4 |
| Perf | Batfish 30x faster at 500 rules | **non-REA** timing (`study/perf/RESULTS.md`), re-measured today | none yet: listed as top gap |

> **عربي:** الجدول ده بيفرّق بين كل مصدر معلومة:
> * **REA** = اتشاف بعينه في تسجيل REA.
> * **Source** = أنا (أو الـ build thread) قريت كود المشروع التاني بنفسي، مش REA.
> * **Docs** = من التوثيق أو الـ issues على GitHub.
> * **Own** = تصميمنا إحنا.
>
> أهم اكتشاف: **F11**. Aerleon (أداة بتحوّل سياسة فايروال مكتوبة بلغة بسيطة لقواعد حقيقية) لما تكتبله "اسمح لعملاء الـ VPN ما عدا العناوين الخاصة"، والنتيجة المفروض تبقى "متسمحش لحد"، بيطلّع قاعدة nftables بتسمح **لأي حد في الدنيا** على بورت 443، ومن غير أي تحذير. netsim بيكتشف ده وبيثبته على kernel لينكس حقيقي. ده اللي اتبنى عليه أمر `check-compile`.

---

## 5. Required table: Application | Version | REA Tool | Analysis | Findings | Feature | Evidence

| Application | Version | REA Tool | Analysis Performed | Findings | Feature Implemented | Evidence |
|---|---|---|---|---|---|---|
| nftables | 1.0.9 (deb 1.0.9-1ubuntu0.2) | `capture_process_scenario`, `inspect_packet_capture`, `inspect_deb_package` | 3 rule orderings, trace, counters, pcap, package inventory | F1 | First-match engine, counted default deny in lab | 10, 12, 13-deb-nftables, A2 |
| iptables-nft | 1.8.10-3ubuntu2 | `capture_process_scenario`, `inspect_deb_package` | same orderings, counter reset | F2, F3 | Lab counter-reset workaround | 11, 13-deb-iptables |
| Aerleon | 1.18.0 | `capture_process_scenario`, `inspect_artifact` | shade check, return traffic, exclude terms, wheel inventory | F4, F5, F7, F11 | `analyze --fail-on-shadow`, union shadow, reply-blocked diagnostic, `check-compile` | 20, 21, 22, 23, A1 |
| Batfish | 2026.08.27.3685 | `capture_process_scenario` | testFilters, compareFilters, filterLineReachability | F8, F9, F10 | `diff` example flows + coverage; agreement tests | 30, `docs/evidence/batfish/answers.json` |
| firewall_policy_analyzer | a8e5c42 | `capture_process_scenario` | union shade + port overlap cases | misses both | regression tests R2, R4 | 24 |
| netsim (our own) | 0e1bef3 | `inspect_artifact`, `inspect_python_pyc` (laptop) | inventory + bytecode | REA works on Windows | none (connectivity proof) | REA_LAPTOP_CHECK.md (removed in phase 1, see docs/CLEANUP.md) |

---

## 6. What REA could **not** do here

* **Decompilation / disassembly** (Ghidra, JADX): blocked on your laptop by Windows **Smart App Control** blocking `rea-windows-x64.node` (CodeIntegrity events 3033/3077). Not attempted in the cloud.
* **`capture_process_scenario` and `inspect_packet_capture` on Windows**: REA supports them only on Linux/macOS.
* **Commercial products** (Tufin, AlgoSec, FireMon, Forward Networks, Palo Alto, Fortinet): no access, not analysed.
* **Evidence ids** live in REA's session memory and do not survive a server restart; the saved JSON files are the durable record.

## 7. What more REA work would help

| Idea | REA tools | Why it helps netsim |
|---|---|---|
| Decompile/inspect a real vendor CLI parser (e.g. open-source VyOS or pfSense rule compiler) | `open_binary`, `decompile_all`, `inspect_elf_*` (Linux host) | Learn exact vendor evaluation semantics before writing importers |
| Capture UDP and ICMP behaviour on nft/iptables (conntrack timeouts, ICMP errors) | `capture_process_scenario`, `inspect_packet_capture` | Ground truth for the UDP work now in progress |
| Capture NAT ordering (DNAT before filter) | same | Needed before modelling NAT |
| Batfish at 5,000 rules under `capture_process_scenario` | same | Fair performance comparison after the speed work |
| Turn off Smart App Control only if you decide to (it cannot be turned back on without reinstalling Windows) | n/a | Unblocks Ghidra on the laptop. **I do not recommend doing this on your main laptop**; use the Linux cloud container instead. |

> **عربي:** REA مقدرش يعمل decompile على اللابتوب بسبب Smart App Control في ويندوز. ومفيش أي منتج تجاري اتحلل. لو عايزين نستفيد أكتر من REA: نسجّل سلوك UDP وICMP وNAT على لينكس قبل ما نضيفهم للبرنامج. **ماأنصحكش** تقفل Smart App Control على لابتوبك الأساسي، لأن ويندوز مش بيسمح ترجّعه تاني من غير إعادة تسطيب؛ الأحسن نستخدم سيرفر لينكس في الكلاود.

---

## 8. Source of each kind of work (required distinction)

| Kind | What |
|---|---|
| **Actual REA analysis** | The 12 + 3 + 3 calls above (behaviour captures, package/wheel inventory, pcap, pyc) |
| **Direct source inspection (non-REA)** | Aerleon `policy.py` `_DetectShading`, `iptables.py` state handling; Capirca, fwunit, ITVal, Iptables_Semantics, FirewallFabrik, nftables-tracer read only |
| **Documentation research** | Aerleon issues #542/#524/#516, Batfish issue #10219, netfilter mailing list |
| **Third-party libraries used at runtime** | none in the core (Python stdlib only). Optional: PyYAML (Aerleon input), `mcp` SDK (REA client), pybatfish (tests) |
| **External tools driven, no code reused** | nft, iptables-nft, iproute2, Aerleon, Batfish, REA |
| **Independently developed** | the whole `netsim/` package: evaluator, box arithmetic, analyzer, importers, exporter, lab, report, CLI |
| **Inspired by competitors** | exhaustive diff (Batfish compareFilters), "which rule decided" (nft trace), policy-as-intent format (Aerleon YAML) |

## 9. Is the REA requirement complete?

**Partly.** REA was genuinely installed, connected (via a local stdio client), used, and its findings shaped four features. What is **not** done is classic reverse engineering of a closed binary. If your requirement means "REA must decompile something", that remains open: the realistic next target is an open-source Linux firewall binary on the cloud container, since the laptop blocks Ghidra.

> **عربي:** **متطلب REA متحقق جزئياً.** REA اتسطب واتوصل واتستخدم بجد، ونتايجه أثرت على 4 مميزات في البرنامج. اللي لسه ماحصلش هو "reverse engineering" بالمعنى الكلاسيكي (فك برنامج مقفول). لو ده شرط عندك، الخطوة الجاية إننا نعمله على لينكس في الكلاود.
