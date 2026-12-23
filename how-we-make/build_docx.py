"""Build the Word files of how-we-make/ and how-to-use/ from their Markdown.

    python3 -m pip install python-docx markdown-it-py
    python3 how-we-make/build_docx.py
"""
import pathlib
import re
import tempfile
import zipfile

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.opc.constants import RELATIONSHIP_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from markdown_it import MarkdownIt

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
LRM, RLM = "\u200e", "\u200f"
ARABIC = re.compile(r"[\u0600-\u06ff]")
# A Latin/number stretch: starts and ends with a letter or digit, no Arabic inside.
LATIN = re.compile(r"[A-Za-z0-9#$+/](?:[^\u0600-\u06ff\n]*[A-Za-z0-9%+])?")
TEXT_WIDTH_CM = 17.0
INK, ACCENT, LINK = RGBColor(0x1F, 0x29, 0x37), RGBColor(0x31, 0x2E, 0x81), RGBColor(0x1D, 0x4E, 0xD8)


def element(tag, **attrs):
    e = OxmlElement(tag)
    for k, v in attrs.items():
        e.set(qn("w:" + k), str(v))
    return e


def isolate(s):
    """Digits and signs at the edge of a Latin stretch take the direction of the Arabic around them: pin them.

    Plain numbers and addresses need no mark, and a mark next to a space can make a line break inside the word.
    """
    if re.fullmatch(r"[\d.,/:]*\d", s) and s[0].isdigit():
        return s
    return (LRM if not s[0].isalpha() else "") + s + (LRM if not s[-1].isalnum() else "")


def set_fonts(rpr, name):
    old = rpr.find(qn("w:rFonts"))
    if old is not None:
        rpr.remove(old)
    rpr.insert(0, element("w:rFonts", ascii=name, hAnsi=name, cs=name, eastAsia=name))


def add_ppr(p, child):
    """Insert a paragraph property where the schema wants it."""
    order = ["pStyle", "keepNext", "keepLines", "pageBreakBefore", "widowControl", "numPr", "pBdr", "shd", "tabs",
             "bidi", "spacing", "ind", "contextualSpacing", "jc", "rPr"]
    ppr = p._p.get_or_add_pPr()
    rank = order.index(child.tag.split("}")[1])
    for i, c in enumerate(ppr):
        name = c.tag.split("}")[1]
        if name == child.tag.split("}")[1]:
            ppr.remove(c)
            ppr.insert(i, child)
            return
        if name in order and order.index(name) > rank:
            ppr.insert(i, child)
            return
    ppr.append(child)


class Book:
    def __init__(self, title, rtl):
        self.rtl = rtl
        self.doc = Document()
        self.bookmarks, self.next_id = {}, 1
        self.setup(title)

    # ---------- document-wide settings
    def setup(self, title):
        d = self.doc
        s = d.sections[0]
        s.page_width, s.page_height = Cm(21), Cm(29.7)
        s.left_margin = s.right_margin = s.top_margin = s.bottom_margin = Cm(2)
        d.core_properties.title, d.core_properties.author = title, ""
        d.core_properties.comments = ""
        for name, size, before, after in (("Normal", 11.5, 0, 6), ("Title", 26, 0, 10), ("Heading 1", 20, 0, 10),
                                          ("Heading 2", 15, 16, 6), ("Heading 3", 13, 12, 4)):
            st = d.styles[name]
            st.font.size, st.font.color.rgb = Pt(size), INK if name == "Normal" else ACCENT
            rpr = st.element.get_or_add_rPr()
            set_fonts(rpr, "Arial")
            for tag in ("w:szCs",):
                old = rpr.find(qn(tag))
                if old is not None:
                    rpr.remove(old)
            sz = rpr.find(qn("w:sz"))
            sz.addnext(element("w:szCs", val=int(size * 2)))
            st.paragraph_format.space_before, st.paragraph_format.space_after = Pt(before), Pt(after)
            if name == "Normal":
                st.paragraph_format.line_spacing = 1.2
            else:
                st.font.bold, st.paragraph_format.keep_with_next = True, True
                if rpr.find(qn("w:bCs")) is None:
                    rpr.find(qn("w:b")).addnext(element("w:bCs"))
        ppr = d.styles["Title"].element.pPr
        for b in ppr.findall(qn("w:pBdr")):
            ppr.remove(b)
        zoom = d.settings.element.find(qn("w:zoom"))
        if zoom is not None:
            zoom.set(qn("w:percent"), "100")
        self.setup_numbering()
        p = s.footer.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for kind, txt in (("begin", None), (None, "PAGE"), ("end", None)):
            r = p.add_run()
            if kind:
                r._r.append(element("w:fldChar", fldCharType=kind))
            else:
                t = OxmlElement("w:instrText")
                t.text = txt
                r._r.append(t)

    def setup_numbering(self):
        root = self.doc.part.numbering_part.element
        for c in list(root):
            root.remove(c)
        self.numbering = root
        for aid, fmt, txt in ((1, "bullet", "\u2022"), (2, "decimal", "%1.")):
            a = element("w:abstractNum", abstractNumId=aid)
            a.append(element("w:multiLevelType", val="hybridMultilevel"))
            for lvl in range(3):
                e = element("w:lvl", ilvl=lvl)
                e.append(element("w:start", val=1))
                e.append(element("w:numFmt", val=fmt))
                e.append(element("w:lvlText", val=txt.replace("1", str(lvl + 1))))
                e.append(element("w:lvlJc", val="left"))
                ppr = OxmlElement("w:pPr")
                ppr.append(element("w:ind", left=500 * (lvl + 1), hanging=360))
                e.append(ppr)
                rpr = OxmlElement("w:rPr")
                set_fonts(rpr, "Arial")
                e.append(rpr)
                a.append(e)
            root.append(a)
        self.num_id = 0

    def new_list(self, ordered):
        self.num_id += 1
        n = element("w:num", numId=self.num_id)
        n.append(element("w:abstractNumId", val=2 if ordered else 1))
        if ordered:
            o = element("w:lvlOverride", ilvl=0)
            o.append(element("w:startOverride", val=1))
            n.append(o)
        self.numbering.append(n)
        return self.num_id

    # ---------- paragraphs and runs
    def paragraph(self, style=None, where=None, rtl=None):
        p = (where or self.doc).add_paragraph(style=style)
        if self.rtl if rtl is None else rtl:
            add_ppr(p, element("w:bidi"))
        return p

    def run(self, parent, text, rtl=False, bold=False, italic=False, code=False, link=False, size=None):
        r = OxmlElement("w:r")
        rpr = OxmlElement("w:rPr")
        if code:
            set_fonts(rpr, "Consolas")
        for on, tag in ((bold, "w:b"), (bold, "w:bCs"), (italic, "w:i"), (italic, "w:iCs")):
            if on:
                rpr.append(OxmlElement(tag))
        if code or link:
            rpr.append(element("w:color", val="1D4ED8" if link else "9D174D"))
        size = size or (10 if code else None)
        if size:
            rpr.append(element("w:sz", val=int(size * 2)))
            rpr.append(element("w:szCs", val=int(size * 2)))
        if link:
            rpr.append(element("w:u", val="single"))
        if rtl:
            rpr.append(OxmlElement("w:rtl"))
        r.append(rpr)
        t = OxmlElement("w:t")
        t.text = text
        t.set(qn("xml:space"), "preserve")
        r.append(t)
        parent.append(r)

    def text(self, parent, s, **fmt):
        """Write prose. In Arabic paragraphs, Latin stretches become left-to-right runs of their own."""
        s = s.replace(LRM, "").replace(RLM, "")
        if not self.rtl:
            self.run(parent, s, **fmt)
            return
        pos = 0
        for m in LATIN.finditer(s):
            if m.start() > pos:
                self.run(parent, s[pos:m.start()], rtl=True, **fmt)
            self.run(parent, isolate(m.group()), **fmt)
            pos = m.end()
        if pos < len(s):
            self.run(parent, s[pos:], rtl=True, **fmt)

    def code_span(self, parent, s, **fmt):
        self.run(parent, isolate(s) if self.rtl else s, code=True, **fmt)

    def inline(self, p, tokens, size=None, bold=False):
        parent, fmt = p._p, {"bold": bold, "size": size}
        for t in tokens:
            if t.type == "text":
                self.text(parent, t.content, **fmt)
            elif t.type in ("softbreak", "hardbreak"):
                self.text(parent, " ", **fmt)
            elif t.type == "code_inline":
                f = {k: v for k, v in fmt.items() if k != "size"}
                self.code_span(parent, t.content, size=(size - 1) if size else None, **f)
            elif t.type in ("strong_open", "strong_close"):
                fmt["bold"] = bold or t.type == "strong_open"
            elif t.type in ("em_open", "em_close"):
                fmt["italic"] = t.type == "em_open"
            elif t.type == "link_open":
                href = t.attrGet("href")
                target = self.anchor(href)
                if target or href.startswith("http"):
                    h = OxmlElement("w:hyperlink")
                    if target:
                        h.set(qn("w:anchor"), target)
                    else:
                        h.set(qn("r:id"), self.doc.part.relate_to(href, RELATIONSHIP_TYPE.HYPERLINK, is_external=True))
                    p._p.append(h)
                    parent, fmt["link"] = h, True
            elif t.type == "link_close":
                parent = p._p
                fmt.pop("link", None)
            elif t.type == "image":
                self.picture(p, t)
            else:
                raise ValueError("unhandled inline token " + t.type)

    def anchor(self, href):
        return self.bookmarks.get(href.split("#")[0].split("/")[-1])

    def picture(self, p, t):
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = False
        p.add_run().add_picture(str(self.base / t.attrGet("src")), width=Cm(TEXT_WIDTH_CM - 0.4))
        for e in p._p.iter(qn("wp:docPr")):
            e.set("descr", t.content)

    def mark(self, p, name):
        i = self.next_id
        self.next_id += 1
        first = p._p.find(qn("w:r"))
        start = element("w:bookmarkStart", id=i, name=name)
        first.addprevious(start)
        p._p.append(element("w:bookmarkEnd", id=i))

    # ---------- blocks
    def code_block(self, content):
        lines = content.rstrip("\n").split("\n")
        size = 9 if max(map(len, lines)) <= 92 else 8
        p = self.paragraph(rtl=False)
        add_ppr(p, element("w:bidi", val=0))
        border = OxmlElement("w:pBdr")
        for side in ("top", "left", "bottom", "right"):
            border.append(element("w:" + side, val="single", sz=4, space=6, color="CBD5E1"))
        add_ppr(p, border)
        add_ppr(p, element("w:shd", val="clear", color="auto", fill="F1F5F9"))
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        f = p.paragraph_format
        f.left_indent = f.right_indent = Cm(0.25)
        f.space_before, f.space_after, f.line_spacing = Pt(6), Pt(12), 1.0
        f.keep_together = len(lines) <= 40
        for i, line in enumerate(lines):
            r = p.add_run(line)
            set_fonts(r._r.get_or_add_rPr(), "Consolas")
            r.font.size = Pt(size)
            if i < len(lines) - 1:
                r.add_break()

    def table(self, rows):
        cols = len(rows[0])
        plain = [[re.sub(r"[`*]|\]\([^)]*\)|\[", "", c.content) for c in r] for r in rows]
        need = [max(max((len(w) for w in r[i].split()), default=1) for r in plain) for i in range(cols)]
        want = [min(60, max(len(r[i]) for r in plain)) for i in range(cols)]
        weight = [max(n * 1.25 + 2, w, 4) for n, w in zip(need, want)]
        widths = [TEXT_WIDTH_CM * w / sum(weight) for w in weight]
        # Never narrower than the longest unbreakable word (about 0.23 cm a character at 10 pt), when that fits.
        floor = [min(8.0, n * 0.23 + 0.5) for n in need]
        for i in range(cols):
            if widths[i] < floor[i]:
                spare = [j for j in range(cols) if widths[j] - floor[j] > 0]
                lack, total = floor[i] - widths[i], sum(widths[j] - floor[j] for j in spare)
                if total > lack:
                    for j in spare:
                        widths[j] -= lack * (widths[j] - floor[j]) / total
                    widths[i] = floor[i]
        t = self.doc.add_table(rows=len(rows), cols=cols)
        t.style, t.autofit = "Table Grid", False
        pr = t._tbl.tblPr
        if self.rtl:
            pr.find(qn("w:tblStyle")).addnext(element("w:bidiVisual"))
        borders = OxmlElement("w:tblBorders")
        for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
            borders.append(element("w:" + side, val="single", sz=4, space=0, color="CBD5E1"))
        margins = OxmlElement("w:tblCellMar")
        for side, w in (("top", 50), ("left", 100), ("bottom", 50), ("right", 100)):
            margins.append(element("w:" + side, w=w, type="dxa"))
        look = pr.find(qn("w:tblLook"))
        layout = pr.find(qn("w:tblLayout"))
        layout.addprevious(borders)
        look.addprevious(margins)
        for g, w in zip(t._tbl.tblGrid.findall(qn("w:gridCol")), widths):
            g.set(qn("w:w"), str(int(w * 567)))
        for i, row in enumerate(rows):
            trpr = t.rows[i]._tr.get_or_add_trPr()
            trpr.append(OxmlElement("w:cantSplit"))
            if i == 0:
                trpr.append(OxmlElement("w:tblHeader"))
            for j, cell in enumerate(row):
                c = t.cell(i, j)
                c.width = Cm(widths[j])
                if i == 0:
                    c._tc.get_or_add_tcPr().append(element("w:shd", val="clear", color="auto", fill="E0E7FF"))
                p = c.paragraphs[0]
                if self.rtl:
                    add_ppr(p, element("w:bidi"))
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.1
                p.paragraph_format.keep_with_next = i == 0
                self.inline(p, cell.children or [], size=10, bold=i == 0)
        gap = self.paragraph()
        gap.paragraph_format.space_after = Pt(4)
        gap.paragraph_format.line_spacing = 0.7

    def render(self, path, first_h1="Heading 1", break_before=False):
        self.base = path.parent
        tokens = MarkdownIt("commonmark").enable("table").parse(path.read_text(encoding="utf-8"))
        lists, i, fresh = [], 0, False
        while i < len(tokens):
            t = tokens[i]
            if t.type == "heading_open":
                level = int(t.tag[1])
                p = self.paragraph(first_h1 if level == 1 else f"Heading {level}")
                if level == 1 and break_before:
                    p.paragraph_format.page_break_before = True
                self.inline(p, tokens[i + 1].children)
                if level == 1:
                    self.mark(p, self.bookmarks[path.name])
                i += 2
            elif t.type in ("bullet_list_open", "ordered_list_open"):
                lists.append(self.new_list(t.type.startswith("ordered")))
            elif t.type in ("bullet_list_close", "ordered_list_close"):
                lists.pop()
            elif t.type == "list_item_open":
                fresh = True
            elif t.type == "paragraph_open":
                p = self.paragraph()
                if lists:
                    num = OxmlElement("w:numPr")
                    num.append(element("w:ilvl", val=len(lists) - 1))
                    num.append(element("w:numId", val=lists[-1]))
                    if fresh:
                        add_ppr(p, num)
                    p.paragraph_format.space_after = Pt(4)
                    fresh = False
                elif i and tokens[i - 1].type == "blockquote_open":
                    p.paragraph_format.left_indent = p.paragraph_format.right_indent = Cm(0.8)
                kids = [k for k in tokens[i + 1].children if k.type != "text" or k.content]
                self.inline(p, kids)
                after = tokens[i + 3].type if i + 3 < len(tokens) else ""
                question = len(kids) >= 3 and kids[0].type == "strong_open" and kids[-1].type == "strong_close"
                if question or after in ("fence", "table_open", "bullet_list_open", "ordered_list_open"):
                    p.paragraph_format.keep_with_next = True
                i += 2
            elif t.type == "fence":
                self.code_block(t.content)
            elif t.type == "table_open":
                rows = []
                while tokens[i].type != "table_close":
                    if tokens[i].type == "tr_open":
                        rows.append([])
                    elif tokens[i].type == "inline":
                        rows[-1].append(tokens[i])
                    i += 1
                self.table(rows)
            elif t.type not in ("list_item_close", "blockquote_open", "blockquote_close"):
                raise ValueError("unhandled block token " + t.type)
            i += 1

    def save(self, path):
        with tempfile.TemporaryDirectory() as tmp:
            raw = pathlib.Path(tmp, "raw.docx")
            self.doc.save(raw)
            with zipfile.ZipFile(raw) as src, zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as out:
                for item in src.infolist():
                    # Fixed timestamps: an unchanged text gives an unchanged file.
                    if not item.is_dir():
                        out.writestr(zipfile.ZipInfo(item.filename, (2026, 1, 1, 0, 0, 0)), src.read(item),
                                     zipfile.ZIP_DEFLATED)
        print("wrote", path.relative_to(ROOT))


def guide(source, target, rtl):
    book = Book(source.read_text(encoding="utf-8").split("\n", 1)[0].lstrip("# "), rtl)
    book.bookmarks[source.name] = "guide"
    book.render(source, first_h1="Title")
    book.save(target)


def full_book(target):
    chapters = sorted(HERE.glob("[0-9][0-9]-*.md"))
    title = "إزاي عملنا المشروع"
    book = Book(title, True)
    for c in chapters:
        book.bookmarks[c.name] = "ch" + c.name[:2]
    p = book.paragraph("Title")
    book.text(p._p, title)
    p = book.paragraph()
    book.text(p._p, "كتاب بيشرح مشروع RuleCheck من الصفر: المفاهيم، والأدوات، وكل خطوة اتعملت، والحاجات اللي فشلت. "
                    "الهدف إنك تقدر تجاوب على أي سؤال في المناقشة.")
    p = book.paragraph("Heading 2")
    book.text(p._p, "الفصول")
    for c in chapters:
        p = book.paragraph()
        h = OxmlElement("w:hyperlink")
        h.set(qn("w:anchor"), book.bookmarks[c.name])
        p._p.append(h)
        book.text(h, c.read_text(encoding="utf-8").split("\n", 1)[0].lstrip("# "), link=True)
    p = book.paragraph("Heading 2")
    book.text(p._p, "تذاكره إزاي؟")
    num = book.new_list(True)
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    plan = readme.split("## تذاكره إزاي؟")[1].split("\n## ")[0]
    for line in re.findall(r"^\d+\. (.*)$", plan, re.M):
        p = book.paragraph()
        n = OxmlElement("w:numPr")
        n.append(element("w:ilvl", val=0))
        n.append(element("w:numId", val=num))
        add_ppr(p, n)
        book.inline(p, MarkdownIt("commonmark").parseInline(line)[0].children)
    for c in chapters:
        book.render(c, break_before=True)
    book.save(target)


def main():
    use = ROOT / "how-to-use"
    guide(use / "HOW_TO_USE_EN.md", use / "HOW_TO_USE_EN.docx", False)
    guide(use / "HOW_TO_USE_AR.md", use / "HOW_TO_USE_AR.docx", True)
    full_book(HERE / "HOW_WE_MADE_IT_AR.docx")


if __name__ == "__main__":
    main()
