"""Draw the figures of this folder: python3 render.py (needs Google Chrome or Chromium)."""
import pathlib
import shutil
import subprocess
import tempfile

OUT = pathlib.Path(__file__).resolve().parent.parent
INK, MUTED, LINE = "#1f2937", "#6b7280", "#94a3b8"
BLUE, GREEN, RED, AMBER = "#4338ca", "#15803d", "#b91c1c", "#b45309"


def text(x, y, s, size=17, color=INK, weight=400, anchor="middle"):
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" '
            f'text-anchor="{anchor}">{s}</text>')


def box(x, y, w, h, title, sub="", fill="#eef2ff", stroke=BLUE):
    subs = sub.split("|") if sub else []
    top = y + h / 2 + 6 - 11 * len(subs)
    out = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
    out += text(x + w / 2, top, title, 18, INK, 700)
    for i, s in enumerate(subs):
        out += text(x + w / 2, top + 23 * (i + 1), s, 15, MUTED)
    return out


def arrow(x1, y1, x2, y2, color=LINE):
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="3" marker-end="url(#a)"/>'


def pipeline():
    s = box(20, 30, 180, 80, "Current config", "iptables, Cisco, ...")
    s += box(20, 130, 180, 80, "Proposed config", "after the change")
    s += box(20, 230, 180, 80, "Requirements", "optional", "#f8fafc", LINE)
    s += arrow(200, 70, 246, 150) + arrow(200, 170, 246, 170) + arrow(200, 270, 246, 192)
    s += box(250, 120, 150, 100, "Importer", "reads the|file format") + arrow(400, 170, 436, 170)
    s += box(440, 120, 150, 100, "Model", "rules as|boxes") + arrow(590, 170, 626, 170)
    s += box(630, 120, 160, 100, "Analysis", "every possible|connection") + arrow(790, 170, 826, 170)
    s += box(830, 40, 150, 70, "SAFE", "", "#dcfce7", GREEN)
    s += box(830, 135, 150, 70, "REVIEW", "", "#fef3c7", AMBER)
    s += box(830, 230, 150, 70, "UNSAFE", "", "#fee2e2", RED)
    return 1000, 340, s


def packet_path():
    s = box(20, 80, 130, 90, "Client", "sends the|packet", "#f8fafc", LINE) + arrow(150, 125, 186, 125)
    s += box(190, 80, 180, 90, "1. DNAT", "may change the|destination") + arrow(370, 125, 406, 125)
    s += box(410, 80, 180, 90, "2. Filter rules", "allow or deny", "#fef3c7", AMBER) + arrow(590, 125, 626, 125)
    s += box(630, 80, 180, 90, "3. SNAT", "may change the|source") + arrow(810, 125, 846, 125)
    s += box(850, 80, 130, 90, "Server", "receives it", "#f8fafc", LINE)
    s += f'<rect x="175" y="25" width="650" height="180" rx="14" fill="none" stroke="{LINE}" stroke-width="2" stroke-dasharray="7 6"/>'
    s += text(500, 53, "Inside the firewall (Linux order)", 17, MUTED, 600)
    return 1000, 230, s


def boxes():
    def px(p):
        return 130 + (p - 75) * 22

    def py(host):
        return 40 + host * 1.25
    s = f'<line x1="130" y1="360" x2="800" y2="360" stroke="{INK}" stroke-width="2"/>'
    s += f'<line x1="130" y1="40" x2="130" y2="360" stroke="{INK}" stroke-width="2"/>'
    s += (f'<rect x="{px(80)}" y="{py(0)}" width="{21 * 22}" height="{256 * 1.25}" fill="#dcfce7" stroke="{GREEN}" stroke-width="2"/>')
    s += (f'<rect x="{px(90)}" y="{py(64)}" width="{6 * 22}" height="{64 * 1.25}" fill="#fecaca" stroke="{RED}" stroke-width="2"/>')
    s += text(px(85), py(210), "ALLOW 80-100", 18, GREEN, 700)
    s += text(px(93), py(92), "DENY", 18, RED, 700) + text(px(93), py(110), "90-95", 16, RED, 600)
    for p, end in ((80, 0), (90, 0), (95, 1), (100, 1)):
        s += text(px(p + end), 384, p, 16)
    s += text(465, 415, "destination port", 17, MUTED, 600)
    for h, off in ((0, 12), (64, 5), (127, 5), (255, 4)):
        s += text(120, py(h) + off, f"10.0.0.{h}", 15, INK, 400, "end")
    s += text(715, py(80), "The red box is exactly", 16, INK, 600, "start") + text(715, py(98), "the traffic that changed.", 16, INK, 600, "start")
    return 1000, 435, s


def sweep():
    xs = [(1, 60), (80, 240), (90, 420), (96, 600), (101, 780), ("65535", 940)]
    s = ""
    segs = [("default", "deny", "#f1f5f9", MUTED), ("#2", "allow", "#dcfce7", GREEN), ("#1", "deny", "#fee2e2", RED),
            ("#2", "allow", "#dcfce7", GREEN), ("default", "deny", "#f1f5f9", MUTED)]
    s += f'<rect x="420" y="30" width="180" height="34" rx="5" fill="#fecaca" stroke="{RED}"/>' + text(510, 53, "#1 deny 90-95", 16, RED, 700)
    s += f'<rect x="240" y="78" width="540" height="34" rx="5" fill="#dcfce7" stroke="{GREEN}"/>' + text(510, 101, "#2 allow 80-100", 16, GREEN, 700)
    for i, (who, act, fill, col) in enumerate(segs):
        a, b = xs[i][1], xs[i + 1][1]
        s += f'<rect x="{a}" y="150" width="{b - a}" height="70" fill="{fill}" stroke="#cbd5e1"/>'
        s += text((a + b) / 2, 180, act, 18, col, 700) + text((a + b) / 2, 204, "by " + who, 15, MUTED)
    for lab, x in xs:
        s += f'<line x1="{x}" y1="20" x2="{x}" y2="228" stroke="{LINE}" stroke-width="1.5" stroke-dasharray="5 5"/>' + text(x, 250, lab, 16)
    s += text(500, 282, "port (not to scale): the sweep stops only at these lines", 16, MUTED, 600)
    return 1000, 300, s


def lab():
    s = f'<rect x="15" y="15" width="970" height="215" rx="14" fill="none" stroke="{LINE}" stroke-width="2" stroke-dasharray="7 6"/>'
    s += text(500, 45, "One Linux machine, three throwaway network namespaces", 17, MUTED, 600)
    s += box(50, 85, 220, 100, "src", "plays the client", "#f8fafc", LINE) + arrow(270, 135, 376, 135)
    s += text(323, 120, "real packet", 15, MUTED)
    s += box(380, 85, 240, 100, "fw", "the rules are loaded|only here", "#fef3c7", AMBER) + arrow(620, 135, 726, 135)
    s += text(673, 120, "arrives?", 15, MUTED)
    s += box(730, 85, 220, 100, "dst", "plays the server", "#f8fafc", LINE)
    return 1000, 245, s


def branches():
    s = ""
    for y, name, col in ((50, "main", GREEN), (140, "cloud-dev", BLUE), (230, "feature/...", AMBER)):
        s += text(130, y + 6, name, 18, col, 700, "end")
    s += f'<line x1="150" y1="50" x2="960" y2="50" stroke="{GREEN}" stroke-width="4"/>'
    s += f'<line x1="150" y1="140" x2="960" y2="140" stroke="{BLUE}" stroke-width="4"/>'
    s += f'<path d="M230 140 C270 140 260 230 300 230 L470 230 C520 230 500 140 550 140" fill="none" stroke="{AMBER}" stroke-width="4"/>'
    s += f'<line x1="760" y1="140" x2="830" y2="58" stroke="{GREEN}" stroke-width="4" stroke-dasharray="7 5"/>'
    for x, y, c in ((230, 140, BLUE), (330, 230, AMBER), (430, 230, AMBER), (550, 140, BLUE), (760, 140, BLUE), (170, 50, GREEN), (835, 50, GREEN)):
        s += f'<circle cx="{x}" cy="{y}" r="9" fill="{c}" stroke="#fff" stroke-width="2"/>'
    s += text(380, 262, "commits", 15, MUTED) + text(565, 168, "Pull Request merged", 15, MUTED, 600, "start")
    s += text(840, 100, "fast-forward", 15, MUTED, 600, "start") + text(230, 122, "new branch", 15, MUTED)
    return 1000, 280, s


def main():
    chrome = next(filter(None, map(shutil.which, ("google-chrome", "chromium", "chromium-browser", "chrome"))))
    for name, fn in (("pipeline", pipeline), ("packet-path", packet_path), ("boxes", boxes), ("sweep", sweep),
                     ("lab", lab), ("branches", branches)):
        w, h, body = fn()
        page = (f'<body style="margin:0;background:#fff"><svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
                f'font-family="Arial,Liberation Sans,sans-serif"><defs><marker id="a" viewBox="0 0 10 10" refX="8" refY="5" '
                f'markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0L10 5L0 10z" fill="{LINE}"/></marker></defs>{body}</svg></body>')
        with tempfile.TemporaryDirectory() as tmp:
            src = pathlib.Path(tmp, "f.html")
            src.write_text(page, encoding="utf-8")
            subprocess.run([chrome, "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                            "--force-device-scale-factor=2", f"--window-size={w},{h}",
                            f"--screenshot={OUT / (name + '.png')}", src.as_uri()], check=True, capture_output=True)


if __name__ == "__main__":
    main()
