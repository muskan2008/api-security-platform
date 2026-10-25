"""Builds the dissertation report (Word .docx) from the content modules in this folder.

    python build_report.py            -> API_Security_Platform_Final_Report.docx
    python finalize_report.py         -> updates fields (TOC, lists) and exports PDF with Word
"""
import os
import re

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_COLOR_INDEX, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

HERE = os.path.dirname(os.path.abspath(__file__))
FIG = os.path.join(HERE, "figures")
OUTPUT = os.path.join(HERE, "API_Security_Platform_Final_Report.docx")

FONT = "Times New Roman"
INLINE = re.compile(r"(\*\*.+?\*\*|\*[^*\s][^*]*?\*|\[\[.+?\]\]|`.+?`|\{cite:[\w,\-]+\})")


def _field(paragraph, instruction, cached=""):
    """Insert a Word field (TOC, SEQ, PAGE...) with an optional cached result."""
    def run_with(child):
        r = OxmlElement("w:r")
        r.append(child)
        paragraph._p.append(r)
        return r

    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    run_with(begin)
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {instruction} "
    run_with(instr)
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    run_with(sep)
    if cached:
        t = OxmlElement("w:t")
        t.set(qn("xml:space"), "preserve")
        t.text = cached
        run_with(t)
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run_with(end)


def _shade(cell, color):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), color)
    tc_pr.append(shd)


def _repeat_header(row):
    tr_pr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    tr_pr.append(el)


class Report:
    def __init__(self, refs):
        self.doc = Document()
        self.refs = refs              # key -> APA reference text
        self.cited = []               # keys in order of first citation
        self.fig_no = 0
        self.tab_no = 0
        self._setup()

    # ------------------------------------------------------------------ setup
    def _setup(self):
        d = self.doc
        sec = d.sections[0]
        sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
        sec.left_margin = sec.right_margin = Inches(1)
        sec.top_margin = sec.bottom_margin = Inches(1)
        sec.different_first_page_header_footer = True
        normal = d.styles["Normal"]
        normal.font.name = FONT
        normal.font.size = Pt(12)
        normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        pf = normal.paragraph_format
        pf.line_spacing = 1.5
        pf.space_after = Pt(6)
        for name, size in (("Heading 1", 16), ("Heading 2", 14), ("Heading 3", 12.5), ("Title", 20)):
            st = d.styles[name]
            st.font.name = FONT
            st.font.size = Pt(size)
            st.font.bold = True
            st.font.color.rgb = RGBColor(0x1A, 0x23, 0x7E)
            st.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
            st.element.rPr.rFonts.set(qn("w:ascii"), FONT)
            st.element.rPr.rFonts.set(qn("w:hAnsi"), FONT)
            st.paragraph_format.space_before = Pt(12)
            st.paragraph_format.space_after = Pt(6)
            st.paragraph_format.line_spacing = 1.15
            st.paragraph_format.keep_with_next = True
        for name in ("Heading 1", "Heading 2", "Heading 3", "Title"):
            rfonts = d.styles[name].element.rPr.rFonts
            for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
                if rfonts.get(qn(attr)) is not None:
                    del rfonts.attrib[qn(attr)]
        cap = d.styles["Caption"]
        cap.font.name = FONT
        cap.font.size = Pt(10.5)
        cap.font.bold = True
        cap.font.italic = False
        cap.font.color.rgb = RGBColor(0x26, 0x32, 0x38)
        cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap.paragraph_format.space_after = Pt(10)
        # Page number in the footer (not on the title page).
        footer = sec.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        _field(footer, "PAGE", "1")

    # ----------------------------------------------------------------- inline
    def cite(self, keys):
        nums = []
        for key in keys.split(","):
            key = key.strip()
            if key not in self.refs:
                raise KeyError(f"unknown reference {key}")
            if key not in self.cited:
                self.cited.append(key)
            nums.append(self.cited.index(key) + 1)
        return "[" + ", ".join(str(n) for n in sorted(nums)) + "]"

    def _runs(self, paragraph, text, size=None, bold=False, italic=False):
        for part in INLINE.split(text):
            if not part:
                continue
            if part.startswith("{cite:"):
                run = paragraph.add_run(self.cite(part[6:-1]))
            elif part.startswith("**"):
                run = paragraph.add_run(part[2:-2])
                run.bold = True
            elif part.startswith("*") and part.endswith("*") and len(part) > 2:
                run = paragraph.add_run(part[1:-1])
                run.italic = True
            elif part.startswith("[["):
                run = paragraph.add_run("[" + part[2:-2] + "]")
                run.font.highlight_color = WD_COLOR_INDEX.YELLOW
                run.bold = True
            elif part.startswith("`"):
                run = paragraph.add_run(part[1:-1])
                run.font.name = "Consolas"
                run.font.size = Pt((size or 12) - 1.5)
            else:
                run = paragraph.add_run(part)
            if bold:
                run.bold = True
            if italic:
                run.italic = True
            if size and not part.startswith("`"):
                run.font.size = Pt(size)
        return paragraph

    # ----------------------------------------------------------------- blocks
    def h1(self, text, new_page=True):
        heading = self.doc.add_heading(text, level=1)
        heading.paragraph_format.page_break_before = new_page
        return heading

    def h2(self, text):
        return self.doc.add_heading(text, level=2)

    def h3(self, text):
        return self.doc.add_heading(text, level=3)

    def p(self, text, align=None, size=None, bold=False, italic=False, space_after=None, keep=False, spacing=None):
        para = self.doc.add_paragraph()
        if spacing:
            para.paragraph_format.line_spacing = spacing
        self._runs(para, text, size=size, bold=bold, italic=italic)
        para.paragraph_format.alignment = align if align is not None else WD_ALIGN_PARAGRAPH.JUSTIFY
        if space_after is not None:
            para.paragraph_format.space_after = Pt(space_after)
        if keep:
            para.paragraph_format.keep_with_next = True
        return para

    def center(self, text, size=12, bold=False, space_after=6):
        return self.p(text, align=WD_ALIGN_PARAGRAPH.CENTER, size=size, bold=bold, space_after=space_after)

    def bullets(self, items, style="List Bullet"):
        for item in items:
            para = self.doc.add_paragraph(style=style)
            self._runs(para, item)
            para.paragraph_format.space_after = Pt(3)
            para.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT

    def numbered(self, items):
        for i, item in enumerate(items, 1):
            para = self.doc.add_paragraph()
            para.paragraph_format.left_indent = Cm(0.9)
            para.paragraph_format.first_line_indent = Cm(-0.6)
            para.paragraph_format.space_after = Pt(3)
            self._runs(para, f"{i}.\u00a0{item}")

    def page_break(self):
        self.doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    def caption(self, kind, text):
        if kind == "Figure":
            self.fig_no += 1
            num = self.fig_no
        else:
            self.tab_no += 1
            num = self.tab_no
        para = self.doc.add_paragraph(style="Caption")
        para.add_run(f"{kind} ")
        _field(para, f"SEQ {kind} \\* ARABIC", str(num))
        self._runs(para, f": {text}")
        return num

    def table(self, headers, rows, caption=None, widths=None, size=10, header_fill="1A237E"):
        if caption:
            # Table captions go above the table.
            cap = self.caption("Table", caption)
            self.doc.paragraphs[-1].paragraph_format.keep_with_next = True
        t = self.doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        hdr = t.rows[0]
        _repeat_header(hdr)
        for i, h in enumerate(headers):
            cell = hdr.cells[i]
            cell.text = ""
            self._runs(cell.paragraphs[0], h, size=size, bold=True)
            cell.paragraphs[0].runs[0].font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
            for r in cell.paragraphs[0].runs:
                r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
            _shade(cell, header_fill)
        for ri, row in enumerate(rows):
            cells = t.add_row().cells
            for i, value in enumerate(row):
                cells[i].text = ""
                para = cells[i].paragraphs[0]
                self._runs(para, str(value), size=size)
                para.paragraph_format.line_spacing = 1.0
                para.paragraph_format.space_after = Pt(2)
                if ri % 2:
                    _shade(cells[i], "EEF3FB")
        for row in t.rows:
            for c in row.cells:
                for para in c.paragraphs:
                    para.paragraph_format.line_spacing = 1.0
                    para.paragraph_format.space_after = Pt(2)
        if widths:
            for row in t.rows:
                for i, w in enumerate(widths):
                    row.cells[i].width = Cm(w)
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)
        return t

    def figure(self, filename, caption, width_cm=15.5):
        path = os.path.join(FIG, filename)
        para = self.doc.add_paragraph()
        para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        para.paragraph_format.keep_with_next = True
        para.add_run().add_picture(path, width=Cm(width_cm))
        return self.caption("Figure", caption)

    def placeholder_figure(self, caption, instruction):
        para = self.doc.add_paragraph()
        para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        para.paragraph_format.keep_with_next = True
        para.paragraph_format.space_before = Pt(18)
        para.paragraph_format.space_after = Pt(18)
        run = para.add_run(f"[Insert screenshot: {instruction}]")
        run.bold = True
        run.font.highlight_color = WD_COLOR_INDEX.YELLOW
        return self.caption("Figure", caption)

    def code(self, text, caption=None):
        t = self.doc.add_table(rows=1, cols=1)
        t.style = "Table Grid"
        cell = t.rows[0].cells[0]
        _shade(cell, "F5F5F5")
        cell.text = ""
        para = cell.paragraphs[0]
        lines = text.strip("\n").split("\n")
        for i, line in enumerate(lines):
            run = para.add_run(line)
            run.font.name = "Consolas"
            run.font.size = Pt(8.5)
            if i < len(lines) - 1:
                run.add_break()
        para.paragraph_format.line_spacing = 1.0
        if caption:
            self.caption("Figure", caption)
        else:
            self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def toc(self, title, instruction):
        self.center(title, size=16, bold=True, space_after=12).paragraph_format.page_break_before = True
        para = self.doc.add_paragraph()
        _field(para, instruction, "Right-click and choose Update Field to build this list.")

    def references(self):
        for i, key in enumerate(self.cited, 1):
            para = self.doc.add_paragraph()
            para.paragraph_format.left_indent = Cm(1.0)
            para.paragraph_format.first_line_indent = Cm(-1.0)
            para.paragraph_format.line_spacing = 1.15
            para.paragraph_format.space_after = Pt(6)
            para.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            self._runs(para, f"[{i}]\u00a0{self.refs[key]}", size=11)
        unused = [k for k in self.refs if k not in self.cited]
        if unused:
            raise ValueError(f"references never cited in the text: {unused}")

    def save(self, path=OUTPUT):
        self.doc.save(path)
        return path


def build():
    import content_front
    import content_core
    import content_impl
    import content_back

    r = Report(content_back.REFERENCES)
    content_front.build(r)
    content_core.build(r)
    content_impl.build(r)
    content_back.build(r)
    path = r.save()
    print(f"saved {path}: {r.fig_no} figures, {r.tab_no} tables, {len(r.cited)} references")


if __name__ == "__main__":
    import sys
    sys.path.insert(0, HERE)
    build()
