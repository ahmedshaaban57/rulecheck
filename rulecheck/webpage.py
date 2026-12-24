"""The page served by ``rulecheck web``: HTML + CSS + inline JavaScript, no external resources, nothing leaves the
computer.

All text that comes from a config, a file name or an example is put on the page with ``textContent`` (never
``innerHTML``), so a config containing ``<script>`` is shown as text.
"""

APP_NAME = "RuleCheck"   # the product name shown on the page (one place to change it)

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="data:,">
<title>__APP__: check a firewall change before you make it</title>
<style>
:root{--bg:#f4f6fb;--panel:#fff;--fg:#18202f;--muted:#5b6578;--line:#dfe3ec;--soft:#eef1f7;
--brand1:#4338ca;--brand2:#0e9f9a;--acc:#4338ca;--acc-fg:#fff;--focus:#f59e0b;
--add:#e3f6ec;--del:#fde8e6;--hunk:#e8ecfb;
--safe:#12a150;--safe-bg:#e6f7ee;--safe-fg:#075e2f;
--review:#e08a00;--review-bg:#fff4dc;--review-fg:#6e4200;
--unsafe:#dc2626;--unsafe-bg:#fdeaea;--unsafe-fg:#8a1414;
--unk:#6b7280;--unk-bg:#eef0f3;--unk-fg:#374151;
--shadow:0 1px 2px rgba(16,24,40,.06),0 4px 14px rgba(16,24,40,.06)}
@media (prefers-color-scheme:dark){:root{--bg:#0f131b;--panel:#171c26;--fg:#e7eaf0;--muted:#a3abba;--line:#2b3240;
--soft:#1e2431;--acc:#8b93ff;--acc-fg:#0b0f1a;--add:#15301f;--del:#3a1b1b;--hunk:#1d2440;
--safe:#34d07a;--safe-bg:#10291b;--safe-fg:#9ff0c2;--review:#f5a524;--review-bg:#33260a;--review-fg:#ffd889;
--unsafe:#f87171;--unsafe-bg:#3a1414;--unsafe-fg:#ffc1c1;--unk:#9ca3af;--unk-bg:#232833;--unk-fg:#d1d5db;
--shadow:0 1px 2px rgba(0,0,0,.4)}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header.top{background:linear-gradient(120deg,var(--brand1),var(--brand2));color:#fff}
header.top .in{max-width:1180px;margin:0 auto;padding:18px 22px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.logo{width:42px;height:42px;flex:none}
.brand{font-size:24px;font-weight:800;letter-spacing:.01em}
.tagline{opacity:.92;font-size:14.5px}
.local{margin-left:auto;background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.35);border-radius:999px;
padding:4px 12px;font-size:13px;font-weight:600}
main{max-width:1180px;margin:0 auto;padding:20px 22px 70px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow);padding:16px 18px;margin:14px 0}
h2{font-size:17px;margin:0 0 4px;display:flex;align-items:center;gap:10px}
.step{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:50%;background:var(--acc);color:var(--acc-fg);
font-size:14px;font-weight:800;flex:none}
.muted{color:var(--muted)}.small{font-size:13px}
.ex{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.chip{font:inherit;font-size:13.5px;border:1px solid var(--line);background:var(--soft);color:var(--fg);border-radius:999px;
padding:6px 12px;cursor:pointer;display:inline-flex;gap:6px;align-items:center}
.chip:hover{border-color:var(--acc)}.chip .k{color:var(--muted);font-size:12px}
.chip .dot{width:9px;height:9px;border-radius:50%}
.grid{display:grid;grid-template-columns:1fr auto 1fr;gap:12px;align-items:stretch}
@media (max-width:860px){.grid{grid-template-columns:1fr}.swap{justify-self:center}}
.ed{display:flex;flex-direction:column;border:2px dashed transparent;border-radius:12px;transition:border-color .15s}
.ed.drag{border-color:var(--acc);background:var(--soft)}
.edh{display:flex;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap}
.edh label{font-weight:700}
.badge{font-size:12px;font-weight:700;border-radius:999px;padding:2px 9px;background:var(--soft);color:var(--muted);border:1px solid var(--line)}
textarea{width:100%;min-height:230px;flex:1;font:12.5px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;background:var(--panel);
color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:10px;resize:vertical}
textarea:focus,button:focus-visible,select:focus,input:focus,.chip:focus-visible,summary:focus-visible{outline:3px solid var(--focus);outline-offset:1px}
textarea.short{min-height:110px}
.edf{display:flex;justify-content:space-between;align-items:center;margin-top:6px;gap:8px}
.lnk{font:inherit;font-size:13px;background:none;border:0;color:var(--acc);cursor:pointer;padding:2px 4px;font-weight:600}
.filebtn{position:relative;overflow:hidden}.filebtn input{position:absolute;inset:0;opacity:0;cursor:pointer}
.swap{align-self:center;font:inherit;font-size:20px;width:42px;height:42px;border-radius:50%;border:1px solid var(--line);
background:var(--panel);color:var(--acc);cursor:pointer}
details.box{border:1px solid var(--line);border-radius:12px;padding:10px 14px;margin-top:12px;background:var(--panel)}
details.box>summary{cursor:pointer;font-weight:700}
.rb{display:grid;grid-template-columns:2fr 1.3fr 1.3fr .9fr .8fr 1fr auto;gap:8px;align-items:end;margin:10px 0}
@media (max-width:860px){.rb{grid-template-columns:1fr 1fr}}
.rb label{font-size:12.5px;font-weight:600;color:var(--muted);display:block}
input[type=text],select{font:inherit;width:100%;padding:7px 9px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--fg)}
.reqs{display:flex;flex-direction:column;gap:6px;margin:8px 0}
.req{display:flex;gap:10px;align-items:center;background:var(--soft);border-radius:8px;padding:6px 10px;font-size:14px}
.req .x{margin-left:auto}.req .pill{white-space:nowrap}
@media (max-width:600px){.req{flex-wrap:wrap}.vcard{flex-direction:column;text-align:center}.vcard .ttl{font-size:23px}.local{margin-left:0}}
.pill{font-size:12px;font-weight:800;border-radius:999px;padding:1px 9px}
.pill.allow{background:var(--safe-bg);color:var(--safe-fg)}.pill.deny{background:var(--unsafe-bg);color:var(--unsafe-fg)}
.go{display:flex;align-items:center;gap:14px;margin:18px 0 6px;flex-wrap:wrap}
button.main{font:inherit;font-size:17px;font-weight:800;padding:13px 30px;border:0;border-radius:12px;color:#fff;cursor:pointer;
background:linear-gradient(120deg,var(--brand1),var(--brand2));box-shadow:var(--shadow)}
button.main:disabled{opacity:.6;cursor:wait}
.spin{width:18px;height:18px;border:3px solid var(--line);border-top-color:var(--acc);border-radius:50%;animation:sp 0.8s linear infinite;display:none}
.busy .spin{display:inline-block}@keyframes sp{to{transform:rotate(360deg)}}
.err{color:var(--unsafe);font-weight:700}
.vcard{border-radius:16px;padding:22px 24px;margin:18px 0 12px;display:flex;gap:20px;align-items:center;border:2px solid;box-shadow:var(--shadow)}
.vcard .ic{width:76px;height:76px;border-radius:50%;display:grid;place-items:center;font-size:40px;font-weight:900;color:#fff;flex:none}
.vcard .lab{font-size:13px;font-weight:900;letter-spacing:.1em}
.vcard .ttl{font-size:28px;font-weight:850;line-height:1.2;margin:2px 0 4px}
.vcard.safe{background:var(--safe-bg);color:var(--safe-fg);border-color:var(--safe)}.vcard.safe .ic{background:var(--safe)}
.vcard.review{background:var(--review-bg);color:var(--review-fg);border-color:var(--review)}.vcard.review .ic{background:var(--review)}
.vcard.unsafe{background:var(--unsafe-bg);color:var(--unsafe-fg);border-color:var(--unsafe)}.vcard.unsafe .ic{background:var(--unsafe)}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:10px 0}
@media (max-width:860px){.tiles{grid-template-columns:1fr 1fr}}
.tile{font:inherit;text-align:left;background:var(--panel);border:1px solid var(--line);border-top:5px solid;border-radius:12px;padding:10px 14px;cursor:pointer;color:var(--fg)}
.tile .n{font-size:28px;font-weight:850;line-height:1.1}.tile .t{font-size:13.5px;color:var(--muted)}
.tile.r{border-top-color:var(--unsafe)}.tile.r .n{color:var(--unsafe)}
.tile.a{border-top-color:var(--review)}.tile.a .n{color:var(--review)}
.tile.u{border-top-color:var(--unk)}.tile.u .n{color:var(--unk)}
.tile.g{border-top-color:var(--safe)}.tile.g .n{color:var(--safe)}
.tile[aria-pressed=true]{outline:3px solid var(--acc)}
ul.why{margin:6px 0 4px;padding-left:22px}ul.why li{margin:6px 0}
.fmt{font-size:13px;color:var(--muted)}
.tabs{display:flex;gap:4px;flex-wrap:wrap;border-bottom:2px solid var(--line);margin-top:18px}
.tab{font:inherit;font-weight:700;background:none;border:0;border-bottom:3px solid transparent;margin-bottom:-2px;padding:9px 12px;cursor:pointer;color:var(--muted)}
.tab[aria-selected=true]{color:var(--acc);border-bottom-color:var(--acc)}
.tab .c{font-size:12px;background:var(--soft);border-radius:999px;padding:0 7px;margin-left:5px;color:var(--fg)}
.pane{padding-top:10px}
.item{background:var(--panel);border:1px solid var(--line);border-left:6px solid var(--unk);border-radius:10px;padding:12px 14px;margin:10px 0}
.item.violation,.item.broken{border-left-color:var(--unsafe)}.item.not-covered{border-left-color:var(--review)}
.item.unknown{border-left-color:var(--unk)}.item.expected,.item.met{border-left-color:var(--safe)}
.tag{display:inline-block;font-size:12px;font-weight:800;border-radius:999px;padding:1px 10px;margin-right:8px}
.tag.violation,.tag.broken{background:var(--unsafe-bg);color:var(--unsafe-fg)}.tag.not-covered{background:var(--review-bg);color:var(--review-fg)}
.tag.unknown{background:var(--unk-bg);color:var(--unk-fg)}.tag.expected,.tag.met{background:var(--safe-bg);color:var(--safe-fg)}
.sides{display:grid;grid-template-columns:1fr auto 1fr;gap:10px;margin:10px 0 6px;align-items:center}
@media (max-width:860px){.sides{grid-template-columns:1fr}}
.side{border:1px solid var(--line);border-radius:8px;padding:8px 12px;background:var(--soft);font-size:14px}
.side .d{font-weight:800}.side .d.allow{color:var(--safe)}.side .d.deny{color:var(--unsafe)}.side .d.unknown{color:var(--unk)}
.arrow{font-size:22px;color:var(--muted);text-align:center}
code,.mono{font:12.5px ui-monospace,SFMono-Regular,Consolas,monospace}
code.cfg{display:block;white-space:pre-wrap;overflow-wrap:anywhere;background:var(--panel);border:1px solid var(--line);padding:4px 7px;border-radius:6px;margin-top:5px}
.exm{font-size:13.5px;color:var(--muted)}.exm b{color:var(--fg)}
table.tdiff{width:100%;border-collapse:collapse;font-size:12.5px}table.tdiff td{padding:1px 8px;white-space:pre-wrap;word-break:break-all}
tr.add{background:var(--add)}tr.del{background:var(--del)}tr.hunk{background:var(--hunk);color:var(--muted)}
.empty{padding:18px;text-align:center;color:var(--muted);background:var(--soft);border-radius:10px}
.gloss{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin-top:8px}
.gloss div{background:var(--soft);border-radius:10px;padding:10px 12px;font-size:13.5px}.gloss b{display:block}
footer{max-width:1180px;margin:0 auto;padding:0 22px 30px;color:var(--muted);font-size:13px}
kbd{font:12px ui-monospace,Consolas,monospace;border:1px solid var(--line);border-bottom-width:2px;border-radius:5px;padding:0 5px;background:var(--panel)}
.sr{position:absolute;left:-9999px}
</style></head><body>
<header class="top"><div class="in">
 <svg class="logo" viewBox="0 0 48 48" aria-hidden="true"><path d="M24 3 6 10v13c0 11 7.6 19.7 18 22 10.4-2.3 18-11 18-22V10z" fill="rgba(255,255,255,.18)" stroke="#fff" stroke-width="2.5"/>
 <path d="M15 24.5l6 6 12-13" fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>
 <div><div class="brand">__APP__</div><div class="tagline">Check a firewall change before you make it.</div></div>
 <div class="local" title="The page talks only to the __APP__ program on this computer. Nothing is uploaded.">&#128274; Runs only on this computer</div>
</div></header>
<main>
<section class="panel" aria-labelledby="exh">
 <h2 id="exh">New here? Try an example</h2>
 <div class="muted small">One click fills both configs and checks them. Green means safe, amber means a person should look, red means something will break.</div>
 <div class="ex" id="examples"></div>
</section>

<section class="panel" aria-labelledby="cfgh">
 <h2 id="cfgh"><span class="step">1</span>Your firewall config, before and after</h2>
 <div class="muted small" style="margin-bottom:10px">Paste the text, open a file, or drag a file onto a box. The format (iptables, nftables, Cisco, Juniper, Palo Alto and more) is detected for you.</div>
 <div class="grid">
  <div class="ed" id="ed-cur"><div class="edh"><label for="cur">Now</label><span class="muted small">the config running today</span>
    <span class="badge" id="b-cur" hidden></span></div>
   <textarea id="cur" spellcheck="false" placeholder="Paste the current config here, or drop a file"></textarea>
   <div class="edf"><span class="muted small" id="n-cur">empty</span><span>
    <span class="lnk filebtn">Open file<input type="file" id="curf" aria-label="Open the current config file"></span>
    <button class="lnk" data-clear="cur">Clear</button></span></div></div>
  <button class="swap" id="swap" title="Swap before and after" aria-label="Swap before and after">&#8646;</button>
  <div class="ed" id="ed-new"><div class="edh"><label for="new">After</label><span class="muted small">the change you want to make</span>
    <span class="badge" id="b-new" hidden></span></div>
   <textarea id="new" spellcheck="false" placeholder="Paste the proposed config here, or drop a file"></textarea>
   <div class="edf"><span class="muted small" id="n-new">empty</span><span>
    <span class="lnk filebtn">Open file<input type="file" id="newf" aria-label="Open the proposed config file"></span>
    <button class="lnk" data-clear="new">Clear</button></span></div></div>
 </div>
</section>

<section class="panel" aria-labelledby="rqh">
 <h2 id="rqh"><span class="step">2</span>What must keep working? <span class="muted small" style="font-weight:400">optional, but it turns "needs a look" into a clear answer</span></h2>
 <div class="rb" id="rbuild">
  <div><label for="r-desc">What is it?</label><input type="text" id="r-desc" placeholder="Staff reach the mail server"></div>
  <div><label for="r-src">From (address or network)</label><input type="text" id="r-src" placeholder="10.10.0.25 or 10.10.0.0/24"></div>
  <div><label for="r-dst">To (address or network)</label><input type="text" id="r-dst" placeholder="10.30.0.10"></div>
  <div><label for="r-proto">Type</label><select id="r-proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ping</option></select></div>
  <div><label for="r-port">Port</label><input type="text" id="r-port" placeholder="443"></div>
  <div><label for="r-exp">It must be</label><select id="r-exp"><option value="allow">allowed</option><option value="deny">blocked</option></select></div>
  <button class="chip" id="r-add" style="justify-content:center">+ Add</button>
 </div>
 <div class="err small" id="r-err"></div>
 <div class="reqs" id="reqlist"></div>
 <details class="box"><summary>Edit as a file (JSON) or open a requirements file</summary>
  <div class="edf" style="margin:8px 0"><span class="muted small">rulecheck-requirements-v1 JSON; the list above is made from it</span>
   <span class="lnk filebtn">Open file<input type="file" id="reqf" aria-label="Open a requirements file"></span></div>
  <textarea id="req" class="short" spellcheck="false" placeholder='{"format": "rulecheck-requirements-v1", "requirements": []}'></textarea></details>
 <details class="box"><summary>Advanced settings</summary>
  <div class="grid" style="grid-template-columns:1fr 1fr;margin-top:10px">
   <div><label for="fmt" class="small"><b>File format</b></label><select id="fmt">__FORMATS__</select>
    <label for="acl" class="small" style="display:block;margin-top:10px"><b>ACL or policy name</b> (Cisco, Juniper, PAN-OS; optional)</label>
    <input type="text" id="acl"></div>
   <div><div class="edf" style="margin:0 0 6px"><label for="ifc" class="small"><b>Interfaces / routing map</b> (JSON, optional)</label>
    <span class="lnk filebtn">Open file<input type="file" id="ifcf" aria-label="Open an interfaces file"></span></div>
    <textarea id="ifc" class="short" spellcheck="false"></textarea></div>
  </div></details>
</section>

<div class="go" id="gobar"><button class="main" id="go"><span aria-hidden="true">&#9654;</span> Check the change</button>
 <span class="spin" aria-hidden="true"></span><span id="status" class="muted" role="status"></span>
 <span class="muted small">or press <kbd>Ctrl</kbd>+<kbd>Enter</kbd></span></div>

<section id="out" hidden aria-live="polite">
 <div id="vcard" class="vcard" role="status"><div class="ic" id="vic" aria-hidden="true"></div>
  <div><div class="lab" id="vlab"></div><div class="ttl" id="vttl"></div><div id="vdet"></div></div></div>
 <div class="tiles" id="tiles"></div>
 <div class="go" style="margin:6px 0"><button class="chip" id="dl">&#11015; Download the report</button>
  <span class="muted small">one HTML file you can open, print to PDF or attach to a change ticket</span></div>
 <div class="panel"><h2>In plain words</h2><ul class="why" id="vwhy"></ul><div class="fmt" id="fmts"></div></div>
 <div class="tabs" role="tablist" id="tabs"></div>
 <div id="panes"></div>
 <div class="panel"><h2>Words used here</h2><div class="gloss">
  <div><b>Requirement</b>A connection you say must keep working, or must stay blocked. With them, the answer can be a clear "safe".</div>
  <div><b>Needs a look</b>Something changes that no requirement mentions, or that RuleCheck cannot judge. It may be fine: a person should decide.</div>
  <div><b>Default deny</b>Traffic that no rule allows is blocked.</div>
  <div><b>Overridden (shadowed) rule</b>A rule that never takes effect because an earlier rule already decides all of its traffic.</div>
  <div><b>Example packet</b>One real connection inside the changed traffic, so you can test it yourself.</div>
 </div></div>
</section>
</main>
<footer>__APP__ reads your configs on this computer only and never changes any firewall.</footer>
<script>
"use strict";
const $ = (id) => document.getElementById(id);
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
const names = {cur: "current", new: "proposed", req: "requirements.json", ifc: "interfaces.json"};
let last = null, filter = null;

// ---------- editors: line counts, open file, drag and drop, clear, swap
function count(id) {
  const t = $(id).value, n = t ? t.split("\n").length : 0;
  const c = $("n-" + id); if (c) c.textContent = n ? n + " line" + (n === 1 ? "" : "s") + (names[id] && names[id] !== (id === "cur" ? "current" : "proposed") ? " \u00b7 " + names[id] : "") : "empty";
}
async function loadFile(id, f) { $(id).value = await f.text(); names[id] = f.name; count(id); if (id === "req") fromJson(); }
for (const id of ["cur", "new", "req", "ifc"]) {
  $(id + "f").addEventListener("change", (ev) => { const f = ev.target.files[0]; if (f) loadFile(id, f); ev.target.value = ""; });
  $(id).addEventListener("paste", (e) => {  // other text pasted over the whole box: the old file name no longer fits
    const t = e.target; if ((id === "cur" || id === "new") && t.selectionStart === 0 && t.selectionEnd === t.value.length)
      names[id] = id === "cur" ? "current" : "proposed"; });
  $(id).addEventListener("input", () => { count(id); if (id === "req") fromJson(); });
}
for (const id of ["cur", "new"]) {
  const box = $("ed-" + id);
  box.addEventListener("dragover", (e) => { e.preventDefault(); box.classList.add("drag"); });
  box.addEventListener("dragleave", () => box.classList.remove("drag"));
  box.addEventListener("drop", (e) => { e.preventDefault(); box.classList.remove("drag");
    const f = e.dataTransfer.files[0]; if (f) loadFile(id, f); });
}
document.querySelectorAll("[data-clear]").forEach((b) => b.addEventListener("click", () => {
  const id = b.dataset.clear; $(id).value = ""; names[id] = id === "cur" ? "current" : "proposed"; count(id); $(id).focus();
}));
$("swap").addEventListener("click", () => {
  const a = $("cur").value; $("cur").value = $("new").value; $("new").value = a;
  const n = names.cur; names.cur = names.new; names.new = n; count("cur"); count("new");
});

// ---------- requirements builder <-> JSON
let reqs = [];
function toJson() {
  $("req").value = reqs.length ? JSON.stringify({format: "rulecheck-requirements-v1", requirements: reqs}, null, 2) : "";
}
function fromJson() {
  const t = $("req").value.trim();
  if (!t) { reqs = []; drawReqs(); $("r-err").textContent = ""; return; }
  try {
    const d = JSON.parse(t);
    if (!Array.isArray(d.requirements)) throw new Error("no \"requirements\" list");
    reqs = d.requirements; $("r-err").textContent = ""; drawReqs();
  } catch (e) { $("r-err").textContent = "The requirements file is not valid JSON yet: " + e.message; }
}
function drawReqs() {
  const L = $("reqlist"); L.replaceChildren();
  if (!reqs.length) { L.append(el("div", "muted small", "No requirements yet. Add one above, or load an example.")); return; }
  reqs.forEach((r, i) => {
    const row = el("div", "req");
    row.append(el("span", "pill " + (r.expect === "deny" ? "deny" : "allow"), r.expect === "deny" ? "must be blocked" : "must work"));
    const what = (r.protocol === "icmp" || r.protocol === "icmpv6") ? "ping" : String(r.protocol || "").toUpperCase() + (r.port ? " " + r.port : "");
    row.append(el("span", null, (r.description || r.id || "requirement") + ": "));
    row.append(el("span", "mono muted", (r.src || "?") + " \u2192 " + (r.dst || "?") + " " + what));
    const x = el("button", "lnk x", "Remove"); x.setAttribute("aria-label", "Remove requirement " + (r.id || i + 1));
    x.addEventListener("click", () => { reqs.splice(i, 1); toJson(); drawReqs(); }); row.append(x);
    L.append(row);
  });
}
$("r-add").addEventListener("click", () => {
  const v = (id) => $(id).value.trim(), proto = v("r-proto"), port = v("r-port");
  const ip = /^[0-9a-fA-F:.]+(\/\d{1,3})?$/;
  if (!ip.test(v("r-src")) || !ip.test(v("r-dst"))) { $("r-err").textContent = "Type the From and To as an address like 10.10.0.25, or a network like 10.10.0.0/24."; return; }
  if (proto !== "icmp" && !/^\d{1,5}$/.test(port)) { $("r-err").textContent = "Type the port as a number, like 443."; return; }
  const n = reqs.length + 1, r = {id: "req-" + n, description: v("r-desc") || ("Requirement " + n), src: v("r-src"), dst: v("r-dst"),
    protocol: proto, expect: v("r-exp")};
  if (proto === "icmp") r.icmp_type = "echo-request"; else r.port = parseInt(port, 10);
  reqs.push(r); toJson(); drawReqs(); $("r-err").textContent = "";
  for (const id of ["r-desc", "r-port"]) $(id).value = "";
});

// ---------- examples
const DOT = {safe: "var(--safe)", review: "var(--review)", office: "var(--unsafe)"};
(async () => {
  try {
    const r = await fetch("/api/examples"); const d = await r.json(); const box = $("examples");
    if (!d.examples.length) { box.append(el("span", "muted small", "No examples are installed with this copy.")); return; }
    for (const x of d.examples) {
      const b = el("button", "chip"); b.title = x.title + " (" + x.kind + ")";
      const dot = el("span", "dot"); dot.style.background = DOT[x.id] || "var(--acc)"; b.append(dot);
      b.append(el("span", null, x.title)); b.append(el("span", "k", x.kind));
      b.addEventListener("click", () => loadExample(x.id)); box.append(b);
    }
  } catch (e) { /* the page still works without examples */ }
})();
async function loadExample(id, thenDetails) {
  const r = await fetch("/api/demo?name=" + encodeURIComponent(id)); if (!r.ok) return;
  const p = await r.json();
  $("cur").value = p.current.text; names.cur = p.current.name; $("new").value = p.proposed.text; names.new = p.proposed.name;
  $("req").value = (p.requirements || {}).text || ""; $("ifc").value = (p.interfaces || {}).text || "";
  $("fmt").value = "auto"; $("acl").value = "";
  count("cur"); count("new"); fromJson();
  await run();
  if (thenDetails) openTab("changes");
  $("out").scrollIntoView({behavior: "smooth", block: "start"});
}

// ---------- results
const ICON = {safe: "\u2714", unsafe: "\u2716", review: "!"};
const TAG = {violation: "Breaks a requirement", "not-covered": "Not in your requirements", expected: "Expected",
  unknown: "Cannot judge", broken: "Broken", met: "Still fine"};
const DEC = {allow: "Allowed", deny: "Blocked", unknown: "Unknown"};
function ruleText(r) {
  if (!r) return "unknown";
  if (r.default) return "no rule matches, so the default deny blocks it";
  return (r.position ? "rule #" + r.position + " " : "rule ") + r.name;
}
function sideBox(title, s) {
  const b = el("div", "side");
  const h = el("div"); h.append(el("span", "muted", title + ": ")); h.append(el("span", "d " + s.decision, DEC[s.decision])); b.append(h);
  b.append(el("div", "small", "decided by " + ruleText(s.rule)));
  if (s.rule && !s.rule.default && s.rule.text) b.append(el("code", "cfg", (s.rule.line ? "line " + s.rule.line + ": " : "") + s.rule.text));
  return b;
}
function tile(cls, n, text, f) {
  const t = el("button", "tile " + cls); t.append(el("div", "n", n)); t.append(el("div", "t", text));
  t.setAttribute("aria-pressed", "false");
  t.addEventListener("click", () => { filter = filter === f ? null : f; drawChanges(); openTab("changes");
    document.querySelectorAll(".tile").forEach((x) => x.setAttribute("aria-pressed", "false"));
    if (filter) t.setAttribute("aria-pressed", "true"); });
  return t;
}
const PANES = [["changes", "Traffic changes"], ["reqs", "Requirements"], ["shadow", "Overridden rules"],
  ["unread", "Lines not understood"], ["text", "Changed lines"]];
function openTab(k) {
  for (const [id] of PANES) {
    $("tab-" + id).setAttribute("aria-selected", String(id === k));
    $("pane-" + id).hidden = id !== k;
  }
}
function drawChanges() {
  const P = $("pane-changes"); P.replaceChildren(); const d = last;
  let list = d.changes;
  if (filter) list = list.filter((c) => filter.includes(c.status));
  if (filter) { const f = el("div", "small muted"); f.append(el("span", null, "Showing " + list.length + " of " + d.changes.length + ". "));
    const a = el("button", "lnk", "Show all"); a.addEventListener("click", () => { filter = null; drawChanges();
      document.querySelectorAll(".tile").forEach((x) => x.setAttribute("aria-pressed", "false")); }); f.append(a); P.append(f); }
  if (!list.length) P.append(el("div", "empty", d.changes.length ? "Nothing of this kind." : "No connection is decided differently. The change does not affect any traffic."));
  for (const c of list) {
    const it = el("div", "item " + c.status);
    const h = el("div"); h.append(el("span", "tag " + c.status, TAG[c.status])); h.append(el("strong", null, c.sentence)); it.append(h);
    const sd = el("div", "sides"); sd.append(sideBox("Before", c.before), el("div", "arrow", "\u2192"), sideBox("After", c.after)); it.append(sd);
    if (c.cause) it.append(el("div", "small", "Why: " + c.cause));
    const ex = c.example, e = el("div", "exm"); e.append(el("span", null, "Example packet: "));
    e.append(el("b", "mono", ex.src + " \u2192 " + ex.dst)); e.append(el("span", null, " on " + ex.service)); it.append(e);
    if (c.regions > 1) it.append(el("div", "exm", "This covers " + c.regions + " separate address/port ranges."));
    if (c.requirements.length) it.append(el("div", "exm", "Requirements involved: " + c.requirements.join(", ")));
    P.append(it);
  }
}
function render(d) {
  last = d; filter = null;
  const card = d.verdict.card, k = d.verdict.counts;
  $("vcard").className = "vcard " + card.level;
  $("vic").textContent = ICON[card.level]; $("vlab").textContent = card.label;
  $("vttl").textContent = card.title; $("vdet").textContent = card.detail;
  const T = $("tiles"); T.replaceChildren();
  T.append(tile("r", k.requirements_violated, "required connections break", ["violation"]),
    tile("a", d.changes.filter((c) => c.status === "not-covered").length, "changes no requirement covers", ["not-covered"]),
    tile("u", d.changes.filter((c) => c.status === "unknown").length, "changes RuleCheck cannot judge", ["unknown"]),
    tile("g", d.changes.filter((c) => c.status === "expected").length, "changes you expect", ["expected"]));
  const why = $("vwhy"); why.replaceChildren();
  const shown = d.verdict.explanations.filter((e) => e.kind !== "expected").slice(0, 4);
  if (!shown.length) why.append(el("li", null, card.level === "safe" ? "Nothing you did not ask for changes." : card.detail));
  for (const e of shown) why.append(el("li", null, e.text + (e.cause ? " Why: " + e.cause : "")));
  if (d.error && !shown.some((e) => (e.cause || "").includes(d.error))) why.append(el("li", "err", d.error));
  const df = d.detected_formats;
  $("fmts").textContent = "Read as: now = " + df.current.label + ", after = " + df.proposed.label + ".";
  for (const [id, side] of [["cur", "current"], ["new", "proposed"]]) { const b = $("b-" + id); b.hidden = false; b.textContent = df[side].label; }

  const tabs = $("tabs"), panes = $("panes"); tabs.replaceChildren(); panes.replaceChildren();
  const n = {changes: d.changes.length, reqs: d.requirements.length, shadow: d.shadowed.length, unread: d.unsupported.length,
    text: d.text_diff.filter((x) => x.op === "add" || x.op === "del").length};
  for (const [id, label] of PANES) {
    const t = el("button", "tab", label); t.id = "tab-" + id; t.setAttribute("role", "tab"); t.append(el("span", "c", n[id]));
    t.addEventListener("click", () => openTab(id)); tabs.append(t);
    const p = el("div", "pane"); p.id = "pane-" + id; p.setAttribute("role", "tabpanel"); panes.append(p);
  }
  drawChanges();

  let P = $("pane-reqs");
  if (!d.requirements.length) P.append(el("div", "empty", "No requirements were given. Add some in step 2 to get a clear safe or unsafe answer."));
  for (const r of d.requirements) {
    const it = el("div", "item " + r.status); const h = el("div");
    h.append(el("span", "tag " + r.status, TAG[r.status] || r.status)); h.append(el("strong", null, r.description || r.id)); it.append(h);
    it.append(el("div", "small", "Must be " + (r.expect === "allow" ? "allowed" : "blocked") + ": " + r.flow));
    if (r.why) it.append(el("div", "exm", r.why));
    P.append(it);
  }
  P = $("pane-shadow");
  if (!d.shadowed.length) P.append(el("div", "empty", "Every rule in the new config can take effect."));
  for (const f of d.shadowed) {
    const it = el("div", "item " + (f.status === "REDUNDANT" || f.status === "redundant" ? "met" : "not-covered"));
    it.append(el("span", "tag " + (/redundant/i.test(f.status) ? "met" : "not-covered"), /redundant/i.test(f.status) ? "Harmless extra" : "Never used"));
    it.append(el("span", null, f.plain)); P.append(it);
  }
  P = $("pane-unread");
  if (!d.unsupported.length) P.append(el("div", "empty", "Every line was understood."));
  for (const u of d.unsupported) {
    const it = el("div", "item " + (u.reachable ? "unknown" : "met"));
    it.append(el("strong", null, (u.side === "current" ? "Now" : "After") + (u.line ? ", line " + u.line : "") + ": "));
    it.append(el("span", null, u.reason));
    it.append(el("div", "exm", u.reachable ? "Traffic reaches this line, so RuleCheck will not call the change safe." : "No traffic reaches this line, so it does not change the answer."));
    if (u.text) it.append(el("code", "cfg", u.text));
    P.append(it);
  }
  P = $("pane-text");
  if (!d.text_diff.length) P.append(el("div", "empty", "The two files have the same text."));
  else { const t = el("table", "tdiff");
    for (const ln of d.text_diff) { const tr = el("tr", ln.op), td = el("td"); td.append(el("code", null, ln.text)); tr.append(td); t.append(tr); }
    P.append(t); }
  openTab(d.changes.length ? "changes" : (d.requirements.length ? "reqs" : "text"));
  $("out").hidden = false;
}
async function run() {
  const btn = $("go"), st = $("status"), v = (id) => $(id).value;
  if (!v("cur").trim() || !v("new").trim()) { st.className = "err"; st.textContent = "Fill in both boxes first (or try an example)."; return; }
  btn.disabled = true; $("gobar").classList.add("busy"); st.className = "muted"; st.textContent = "Checking every possible connection\u2026";
  try {
    const r = await fetch("/api/check", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({current: {name: names.cur, text: v("cur")}, proposed: {name: names.new, text: v("new")},
        requirements: {text: v("req")}, interfaces: {text: v("ifc")}, input_format: v("fmt"), acl: v("acl")})});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || r.statusText);
    render(d); st.textContent = "";
  } catch (e) { st.className = "err"; st.textContent = "Could not check: " + e.message; $("out").hidden = true; }
  btn.disabled = false; $("gobar").classList.remove("busy");
}
// ---------- downloadable report: one self-contained HTML file; every value is escaped
function esc(v) {
  return String(v === undefined || v === null ? "" : v).replace(/[&<>"']/g,
    (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
}
function reportHtml(d) {
  const card = d.verdict.card, when = new Date();
  const col = {safe: ["#e6f7ee", "#075e2f", "#12a150"], review: ["#fff4dc", "#6e4200", "#e08a00"], unsafe: ["#fdeaea", "#8a1414", "#dc2626"]}[card.level];
  const side = (t, s) => "<td><b>" + esc(t) + ": " + esc(DEC[s.decision]) + "</b><br>decided by " + esc(ruleText(s.rule)) +
    (s.rule && !s.rule.default && s.rule.text ? "<br><code>" + esc((s.rule.line ? "line " + s.rule.line + ": " : "") + s.rule.text) + "</code>" : "") + "</td>";
  const h = [];
  h.push("<!doctype html><html lang='en'><head><meta charset='utf-8'><title>" + esc(document.title.split(":")[0]) + " report: " + esc(card.label) + "</title>",
    "<style>body{font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;color:#18202f;max-width:980px;margin:24px auto;padding:0 18px}",
    "h1{font-size:22px;margin:0}h2{font-size:17px;margin:26px 0 8px;border-bottom:2px solid #dfe3ec;padding-bottom:4px}",
    ".v{border:2px solid " + col[2] + ";background:" + col[0] + ";color:" + col[1] + ";border-radius:12px;padding:14px 18px;margin:16px 0}",
    ".v .l{font-weight:800;letter-spacing:.08em;font-size:12px}.v .t{font-size:22px;font-weight:800}",
    "table{border-collapse:collapse;width:100%;margin:6px 0}td,th{border:1px solid #dfe3ec;padding:6px 8px;vertical-align:top;text-align:left}",
    "code{font:12px ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all}.m{color:#5b6578}",
    ".tag{font-weight:800;font-size:12px}.add{background:#e3f6ec}.del{background:#fde8e6}.hunk{background:#e8ecfb;color:#5b6578}</style></head><body>");
  h.push("<h1>Firewall change report</h1><div class='m'>Made " + esc(when.toLocaleString()) + " by " + esc(document.querySelector(".brand").textContent) +
    ". Now: " + esc(names.cur) + " (" + esc(d.detected_formats.current.label) + "). After: " + esc(names.new) + " (" + esc(d.detected_formats.proposed.label) + ").</div>");
  h.push("<div class='v'><div class='l'>" + esc(card.label) + "</div><div class='t'>" + esc(card.title) + "</div><div>" + esc(card.detail) + "</div></div>");
  const why = d.verdict.explanations.filter((e) => e.kind !== "expected");
  h.push("<h2>In plain words</h2><ul>" + (why.length ? why.map((e) => "<li>" + esc(e.text + (e.cause ? " Why: " + e.cause : "")) + "</li>").join("") : "<li>Nothing you did not ask for changes.</li>") + "</ul>");
  h.push("<h2>Traffic changes (" + d.changes.length + ")</h2>");
  if (!d.changes.length) h.push("<p class='m'>No connection is decided differently.</p>");
  for (const c of d.changes) {
    h.push("<p><span class='tag'>[" + esc(TAG[c.status]) + "]</span> <b>" + esc(c.sentence) + "</b></p><table><tr>" + side("Before", c.before) + side("After", c.after) + "</tr></table>");
    h.push("<div class='m'>" + (c.cause ? "Why: " + esc(c.cause) + "<br>" : "") + "Example packet: <code>" + esc(c.example.src + " -> " + c.example.dst) + "</code> on " + esc(c.example.service) +
      (c.requirements.length ? "<br>Requirements involved: " + esc(c.requirements.join(", ")) : "") + "</div>");
  }
  h.push("<h2>Requirements (" + d.requirements.length + ")</h2>");
  if (d.requirements.length) h.push("<table><tr><th>Status</th><th>Requirement</th><th>Must be</th><th>Connection</th></tr>" + d.requirements.map((r) =>
    "<tr><td class='tag'>" + esc(TAG[r.status] || r.status) + "</td><td>" + esc(r.description || r.id) + "</td><td>" + (r.expect === "allow" ? "allowed" : "blocked") + "</td><td>" + esc(r.flow) + "</td></tr>").join("") + "</table>");
  else h.push("<p class='m'>No requirements were given.</p>");
  h.push("<h2>Overridden rules (" + d.shadowed.length + ")</h2>" + (d.shadowed.length ? "<ul>" + d.shadowed.map((f) => "<li>" + esc(f.plain) + "</li>").join("") + "</ul>" : "<p class='m'>None.</p>"));
  h.push("<h2>Lines not understood (" + d.unsupported.length + ")</h2>" + (d.unsupported.length ? "<ul>" + d.unsupported.map((u) => "<li>" + esc((u.side === "current" ? "Now" : "After") +
    (u.line ? ", line " + u.line : "") + ": " + u.reason + (u.reachable ? " (traffic reaches it)" : "")) + (u.text ? " <code>" + esc(u.text) + "</code>" : "") + "</li>").join("") + "</ul>" : "<p class='m'>Every line was understood.</p>"));
  h.push("<h2>Changed lines</h2>" + (d.text_diff.length ? "<table>" + d.text_diff.map((x) => "<tr class='" + esc(x.op) + "'><td><code>" + esc(x.text) + "</code></td></tr>").join("") + "</table>" : "<p class='m'>The two files have the same text.</p>"));
  h.push("</body></html>");
  return h.join("\n");
}
$("dl").addEventListener("click", () => {
  if (!last) return;
  const blob = new Blob([reportHtml(last)], {type: "text/html"}), a = document.createElement("a");
  const t = new Date(), pad = (n) => String(n).padStart(2, "0");
  a.href = URL.createObjectURL(blob);
  a.download = "firewall-change-report-" + t.getFullYear() + pad(t.getMonth() + 1) + pad(t.getDate()) + "-" + pad(t.getHours()) + pad(t.getMinutes()) + ".html";
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
});
$("go").addEventListener("click", run);
document.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); run(); } });
drawReqs(); count("cur"); count("new");
(async () => {
  const q = new URLSearchParams(location.search), demo = q.get("demo");
  if (demo) await loadExample(demo, location.hash === "#details");
})();
</script></body></html>
"""
