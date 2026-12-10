"""A Persian Markdown document as a right-to-left A4 PDF, through a Word file.

The Markdown stays the source. Each document is laid out as a .docx in the Vazirmatn font with a
cover, a table of contents with real page numbers, the text, the logo at the top and the page
number at the bottom of every page, and LibreOffice turns that into the PDF. The PDF is built in
two passes: the first pass learns on which page each heading lands, the second writes those
numbers into the table of contents.

    python scripts/md_to_pdf.py                      # -> dist/docs/*.pdf
    python scripts/md_to_pdf.py --out /tmp/pdf
    python scripts/md_to_pdf.py --doc docs/fa/USER_GUIDE.md

This is the browser-free path used where no Chromium is allowed; scripts/docs_pdf.py renders the
same documents through the browser where it is.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Mm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "docs/assets"
PRODUCT = "NGCorion"
FONT = "Vazirmatn"
MONO = "DejaVu Sans Mono"
BRAND = RGBColor(0x01, 0x30, 0xA6)
INK = RGBColor(0x0B, 0x24, 0x70)
GREY = RGBColor(0x52, 0x60, 0x6D)
FAINT = RGBColor(0x7B, 0x87, 0x94)
REVIEW = "مستندات معرفی و آموزش"

# source -> document id, the line under the title on the cover, the PDF name. The title is the
# document's first heading.
DOCS = {
    "docs/fa/CHANGES_2.5_TO_2.9.md": ("NGC-INT-CHG", REVIEW, "NGCorion-Changes-2.5-to-2.9-fa.pdf"),
    "docs/fa/PRODUCT_OVERVIEW.md": ("NGC-INT-OVR", REVIEW, "NGCorion-Product-Overview-fa.pdf"),
    "docs/fa/USER_GUIDE.md": ("NGC-AGD-OPE-U", REVIEW, "NGCorion-User-Guide-fa.pdf"),
    "docs/fa/ADMIN_GUIDE.md": ("NGC-AGD-PRE-OPE", REVIEW, "NGCorion-Admin-Guide-fa.pdf"),
    "docs/fa/TRAINING_GUIDE.md": ("NGC-INT-TRN", REVIEW, "NGCorion-Training-Course-fa.pdf"),
}

PERSIAN_DIGITS = "۰۱۲۳۴۵۶۷۸۹"
WORK_WIDTH = 174  # mm between the margins of an A4 page with 18 mm sides


def fa(text: str) -> str:
    """Latin digits as Persian ones; the document itself is written that way."""
    return "".join(PERSIAN_DIGITS[int(c)] if c.isdigit() else c for c in text)


def has_persian(text: str) -> bool:
    return bool(re.search(r"[؀-ۿ‌]", text))


def jalali(day: date) -> str:
    """A Gregorian date as a Persian (Jalali) one, so the cover reads in the document's calendar."""
    gy, gm, gd = day.year, day.month, day.day
    month_days = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    gy2, gm2, gd2 = gy - 1600, gm - 1, gd - 1
    days = 365 * gy2 + (gy2 + 3) // 4 - (gy2 + 99) // 100 + (gy2 + 399) // 400
    days += month_days[gm2] + gd2
    if gm > 2 and ((gy % 4 == 0 and gy % 100 != 0) or gy % 400 == 0):
        days += 1
    days -= 79
    cycle, days = divmod(days, 12053)
    jy = 979 + 33 * cycle + 4 * (days // 1461)
    days %= 1461
    if days >= 366:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        jm, jd = 1 + days // 31, 1 + days % 31
    else:
        jm, jd = 7 + (days - 186) // 30, 1 + (days - 186) % 30
    return fa(f"{jy}/{jm:02d}/{jd:02d}")


def product_version() -> str:
    text = (ROOT / "app/core/config.py").read_text(encoding="utf-8")
    m = re.search(r'^\s*VERSION:\s*str\s*=\s*"([^"]+)"', text, re.M)
    return m.group(1) if m else "?"


# --- the Word layer -----------------------------------------------------------------------------

# pPr children that come after w:bidi, and rPr children that come after w:rtl; inserting before
# them keeps the file valid instead of appending past the end of the schema's sequence.
AFTER_BIDI = ("w:adjustRightInd", "w:snapToGrid", "w:spacing", "w:ind", "w:contextualSpacing",
              "w:mirrorIndents", "w:suppressOverlap", "w:jc", "w:textDirection", "w:textAlignment",
              "w:textboxTightWrap", "w:outlineLvl", "w:divId", "w:cnfStyle", "w:rPr", "w:sectPr")
AFTER_RTL = ("w:cs", "w:em", "w:lang", "w:eastAsianLayout", "w:specVanish")


def _insert(parent, tag: str, successors: tuple[str, ...]):
    if parent.find(qn(tag)) is not None:
        return parent.find(qn(tag))
    el = OxmlElement(tag)
    parent.insert_element_before(el, *successors)
    return el


def style_run(run, size: float | None = None, bold: bool | None = None, color=None,
              font: str = FONT, rtl: bool | None = None, italic: bool | None = None):
    """A run in the given font at the given size, in the complex-script properties too, because
    Word sizes Persian text from w:szCs and w:bCs rather than from w:sz and w:b."""
    run.font.name = font
    rPr = run._r.get_or_add_rPr()
    fonts = rPr.find(qn("w:rFonts"))
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(attr), font)
    if size:
        run.font.size = Pt(size)
        _insert(rPr, "w:szCs", ("w:highlight", "w:u", "w:effect", "w:bdr", "w:shd", "w:fitText",
                                "w:vertAlign", "w:rtl", "w:cs", "w:em", "w:lang", "w:oMath")).set(
            qn("w:val"), str(int(size * 2)))
    if bold:
        run.font.bold = True
        _insert(rPr, "w:bCs", ("w:outline", "w:shadow", "w:emboss", "w:imprint", "w:noProof",
                               "w:snapToGrid", "w:vanish", "w:webHidden", "w:color", "w:spacing",
                               "w:w", "w:kern", "w:position", "w:sz", "w:szCs", "w:highlight",
                               "w:u", "w:effect", "w:bdr", "w:shd", "w:fitText", "w:vertAlign",
                               "w:rtl", "w:cs", "w:em", "w:lang", "w:oMath")).set(qn("w:val"), "1")
    if italic:
        run.font.italic = True
    if color is not None:
        run.font.color.rgb = color
    if rtl is None:
        rtl = has_persian(run.text or "")
    if rtl:
        _insert(rPr, "w:rtl", AFTER_RTL).set(qn("w:val"), "1")
    return run


def rtl_paragraph(paragraph, align=WD_ALIGN_PARAGRAPH.RIGHT, space_after: float = 6,
                  line: float = 1.55):
    """A right-to-left paragraph. In a bidi paragraph w:jc is read from the start of the line, so
    "left" is the right-hand edge; the two values are swapped here to keep the caller's meaning."""
    pPr = paragraph._p.get_or_add_pPr()
    _insert(pPr, "w:bidi", AFTER_BIDI).set(qn("w:val"), "1")
    if align == WD_ALIGN_PARAGRAPH.RIGHT:
        align = WD_ALIGN_PARAGRAPH.LEFT
    elif align == WD_ALIGN_PARAGRAPH.LEFT:
        align = WD_ALIGN_PARAGRAPH.RIGHT
    paragraph.alignment = align
    paragraph.paragraph_format.space_after = Pt(space_after)
    paragraph.paragraph_format.line_spacing = line
    return paragraph


def tab_stop(paragraph, from_start_mm: float):
    """A tab stop measured from the start of the line, which for these paragraphs is the right."""
    pPr = paragraph._p.get_or_add_pPr()
    tabs = OxmlElement("w:tabs")
    tab = OxmlElement("w:tab")
    tab.set(qn("w:val"), "left")
    tab.set(qn("w:pos"), str(int(from_start_mm * 56.7)))
    tabs.append(tab)
    pPr.insert_element_before(tabs, "w:suppressAutoHyphens", "w:kinsoku", "w:wordWrap",
                              "w:overflowPunct", "w:topLinePunct", "w:autoSpaceDE",
                              "w:autoSpaceDN", *AFTER_BIDI)


def indent(paragraph, start_mm: float, hanging_mm: float):
    pPr = paragraph._p.get_or_add_pPr()
    ind = pPr.find(qn("w:ind"))
    if ind is None:
        ind = OxmlElement("w:ind")
        pPr.insert_element_before(ind, "w:contextualSpacing", "w:mirrorIndents",
                                  "w:suppressOverlap", "w:jc", "w:textDirection",
                                  "w:textAlignment", "w:outlineLvl", "w:rPr", "w:sectPr")
    twips = lambda mm: str(int(mm * 56.7))  # 1 mm = 56.7 twips
    ind.set(qn("w:start"), twips(start_mm))
    ind.set(qn("w:left"), twips(start_mm))
    ind.set(qn("w:hanging"), twips(hanging_mm))


def field(paragraph, instruction: str, size: float = 8, color=FAINT):
    """A Word field (the page number), which LibreOffice evaluates on export."""
    run = paragraph.add_run()
    style_run(run, size=size, color=color, rtl=False)
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {instruction} "
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    for el in (begin, instr, end):
        run._r.append(el)


def shade(cell, fill: str):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tcPr.append(shd)


def cell_borders(table, color="C9D3DF"):
    tblPr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        borders.append(el)
    tblPr.append(borders)


def fixed_layout(table, widths_mm: list[float]):
    tblPr = table._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.append(layout)
    bidi = OxmlElement("w:bidiVisual")  # first column on the right
    tblPr.append(bidi)
    # the grid is what LibreOffice lays out by; the cell width alone is ignored
    for column, width in zip(table.columns, widths_mm):
        column.width = Mm(width)
    for row in table.rows:
        for cell, width in zip(row.cells, widths_mm):
            cell.width = Mm(width)


def page_setup(doc):
    section = doc.sections[0]
    section.page_width, section.page_height = Mm(210), Mm(297)
    section.top_margin, section.bottom_margin = Mm(20), Mm(18)
    section.left_margin = section.right_margin = Mm(18)
    section.header_distance, section.footer_distance = Mm(10), Mm(10)
    sectPr = section._sectPr
    bidi = OxmlElement("w:bidi")  # a right-to-left page: gutter and columns mirror
    sectPr.insert_element_before(bidi, "w:rtlGutter", "w:docGrid", "w:printerSettings")


def no_borders(table):
    tblPr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "none")
        el.set(qn("w:sz"), "0")
        borders.append(el)
    tblPr.append(borders)


def tiny(paragraph):
    """The empty paragraph a table leaves behind in a header or footer: one point tall, so the
    table is the only thing that takes height."""
    paragraph.paragraph_format.space_after = Pt(0)
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.line_spacing = 1.0
    pPr = paragraph._p.get_or_add_pPr()
    rPr = pPr.find(qn("w:rPr"))
    if rPr is None:
        rPr = OxmlElement("w:rPr")
        pPr.append(rPr)
    for tag in ("w:sz", "w:szCs"):
        el = OxmlElement(tag)
        el.set(qn("w:val"), "2")
        rPr.append(el)


def header_footer(doc, kind: str, title: str, doc_id: str, version: str):
    """The logo at the top right of every page, and one centred line at the bottom; a table here
    would have to be mirrored by hand, and a centred line needs no direction at all."""
    header = doc.sections[0].header.paragraphs[0]
    header.text = ""
    rtl_paragraph(header, space_after=0, line=1.0)
    logo = ASSETS / "ngcorion-logo-small.png"
    if logo.exists():
        header.add_run().add_picture(str(logo), height=Mm(6.5))
    footer = doc.sections[0].footer.paragraphs[0]
    footer.text = ""
    paragraph = rtl_paragraph(footer, WD_ALIGN_PARAGRAPH.CENTER, space_after=0, line=1.0)
    style_run(paragraph.add_run(f"{title}  ·  {doc_id}  ·  {version}  ·  صفحهٔ "), size=7.5,
              color=FAINT)
    field(paragraph, "PAGE", size=7.5)
    style_run(paragraph.add_run(" از "), size=7.5, color=FAINT)
    field(paragraph, "NUMPAGES", size=7.5)


def normal_style(doc):
    style = doc.styles["Normal"]
    style.font.name = FONT
    style.font.size = Pt(10.5)
    rPr = style.element.get_or_add_rPr()
    fonts = rPr.find(qn("w:rFonts"))
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(attr), FONT)
    _insert(rPr, "w:szCs", ("w:highlight", "w:u", "w:effect", "w:bdr", "w:shd", "w:fitText",
                            "w:vertAlign", "w:rtl", "w:cs", "w:em", "w:lang", "w:oMath")
            ).set(qn("w:val"), "21")
    for name, size in (("Heading 1", 22), ("Heading 2", 15), ("Heading 3", 12.5),
                       ("Heading 4", 11)):
        heading = doc.styles[name]
        heading.font.name = FONT
        heading.font.size = Pt(size)
        heading.font.bold = True
        heading.font.color.rgb = INK
        hrPr = heading.element.get_or_add_rPr()
        hfonts = hrPr.find(qn("w:rFonts"))
        for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            hfonts.set(qn(attr), FONT)


# --- the Markdown layer -------------------------------------------------------------------------

INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")


def add_inline(paragraph, text: str, size: float = 10.5, color=None):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            style_run(paragraph.add_run(part[2:-2]), size=size, bold=True, color=color)
        elif part.startswith("`") and part.endswith("`"):
            code = style_run(paragraph.add_run(part[1:-1]), size=size - 1.5, font=MONO,
                             color=RGBColor(0x1F, 0x29, 0x33), rtl=False)
            code.font.highlight_color = None
        else:
            style_run(paragraph.add_run(part), size=size, color=color)


def parse(text: str):
    """Markdown blocks: heading, paragraph, list, table, code, rule."""
    lines = text.split("\n")
    blocks, i = [], 0
    is_table_row = lambda s: s.lstrip().startswith("|")
    is_separator = lambda s: bool(re.match(r"^\s*\|[\s:|-]+\|\s*$", s))
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("```"):
            j = i + 1
            body = []
            while j < len(lines) and not lines[j].startswith("```"):
                body.append(lines[j])
                j += 1
            blocks.append(("code", body))
            i = j + 1
            continue
        if line.strip() == "---":
            blocks.append(("rule", None))
            i += 1
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            blocks.append(("h", (len(m.group(1)), m.group(2).strip())))
            i += 1
            continue
        if is_table_row(line) and i + 1 < len(lines) and is_separator(lines[i + 1]):
            rows = []
            while i < len(lines) and is_table_row(lines[i]):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                rows.append(cells)
                i += 1
            blocks.append(("table", [rows[0]] + rows[2:]))
            continue
        if re.match(r"^\s*[-*]\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*]\s+", "", lines[i]).strip())
                i += 1
            blocks.append(("ul", items))
            continue
        if re.match(r"^\s*\d+[.)]\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\s*\d+[.)]\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+[.)]\s+", "", lines[i]).strip())
                i += 1
            blocks.append(("ol", items))
            continue
        body = [line.strip()]
        j = i + 1
        while (j < len(lines) and lines[j].strip() and lines[j].strip() != "---"
               and not re.match(r"^(#{1,4}\s|>|```)", lines[j])
               and not re.match(r"^\s*[-*]\s+", lines[j]) and not is_table_row(lines[j])):
            body.append(lines[j].strip())
            j += 1
        blocks.append(("p", " ".join(body)))
        i = j
    return blocks


def spacer(doc, height_mm: float):
    """An exact vertical gap on the cover, in millimetres, so the cover ends where it should."""
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.line_spacing = Mm(height_mm)
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.space_after = Pt(0)


def cover(doc, title: str, doc_id: str, kind: str, version: str, source: Path, built: date):
    logo = ASSETS / "ngcorion-logo.png"
    top = doc.add_paragraph()
    top.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    top.paragraph_format.space_after = Pt(0)
    if logo.exists():
        top.add_run().add_picture(str(logo), width=Mm(46))
    spacer(doc, 62)
    band = doc.add_paragraph()
    rtl_paragraph(band, space_after=2)
    band.paragraph_format.space_before = Pt(10)
    pPr = band._p.get_or_add_pPr()
    bdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "24")
    bottom.set(qn("w:space"), "6")
    bottom.set(qn("w:color"), "0130A6")
    bdr.append(bottom)
    pPr.append(bdr)
    style_run(band.add_run(title), size=24, bold=True, color=INK)

    subtitle = rtl_paragraph(doc.add_paragraph(), space_after=18)
    style_run(subtitle.add_run(kind), size=12, color=GREY)

    rows = [("محصول", PRODUCT), ("نسخهٔ محصول", fa(version).replace(".", "٫")),
            ("شناسهٔ سند", doc_id),
            ("تاریخ تولید", f"{jalali(built)} شمسی ({built.isoformat()})"),
            ("منبع", source.relative_to(ROOT).as_posix())]
    table = doc.add_table(rows=len(rows), cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.RIGHT
    cell_borders(table, "D5DDE8")
    fixed_layout(table, [34, 66])
    for r, (label, value) in enumerate(rows):
        name, cell = table.rows[r].cells
        rtl_paragraph(name.paragraphs[0], space_after=2)
        style_run(name.paragraphs[0].add_run(label), size=10, bold=True, color=INK)
        shade(name, "E8EEF5")
        rtl_paragraph(cell.paragraphs[0], space_after=2)
        style_run(cell.paragraphs[0].add_run(value), size=10, rtl=has_persian(value))

    spacer(doc, 58)
    note = rtl_paragraph(doc.add_paragraph())
    style_run(note.add_run("این PDF به‌طور خودکار از متن Markdown مخزن ساخته شده است؛ مرجع، همان متن است."
                           ), size=8.5, color=FAINT)
    doc.add_page_break()


def toc(doc, entries: list[tuple[int, str]], pages: dict[str, int] | None):
    rtl_paragraph(doc.add_heading("فهرست مطالب", level=1), space_after=14)
    for level, text in entries:
        entry = rtl_paragraph(doc.add_paragraph(), space_after=3, line=1.3)
        indent(entry, start_mm=0 if level == 2 else 7, hanging_mm=0)
        tab_stop(entry, WORK_WIDTH - 4)
        style_run(entry.add_run(text), size=10, bold=(level == 2),
                  color=INK if level == 2 else None)
        entry.add_run().add_tab()
        number = pages.get(text) if pages else None
        style_run(entry.add_run(fa(str(number)) if number else ""), size=10, bold=(level == 2),
                  color=INK if level == 2 else GREY)
    doc.add_page_break()


def build(source: Path, out_docx: Path, meta, version: str, pages=None,
          built: date | None = None) -> tuple[str, list[tuple[int, str]]]:
    built = built or date.today()
    doc_id, kind, _ = meta
    text = source.read_text(encoding="utf-8")
    m = re.search(r"^# (.+)$", text, re.M)
    title = m.group(1).strip() if m else source.stem
    if m:
        text = text[:m.start()] + text[m.end():]
    blocks = parse(text)
    entries = [(level, heading) for kind_, (level, heading) in ((b, b[1]) for b in blocks
                                                               if b[0] == "h")]

    doc = Document()
    normal_style(doc)
    page_setup(doc)
    header_footer(doc, kind, title, doc_id, version)
    cover(doc, title, doc_id, kind, version, source, built)
    toc(doc, [(lvl, body) for lvl, body in entries], pages)

    done_pages: list[str] = []
    seen_body = False
    previous = None  # the paragraph a table would otherwise leave behind at the foot of a page
    for kind_, payload in blocks:
        if kind_ == "h":
            level, heading = payload
            if level == 1:
                continue  # the title is on the cover; a document is flat from here
            paragraph = doc.add_heading("", level=min(level - 1, 4))
            rtl_paragraph(paragraph, space_after=6 if level > 2 else 10, line=1.35)
            # the table of contents already ended its page; a break here would leave a blank one
            paragraph.paragraph_format.page_break_before = level == 2 and seen_body
            paragraph.paragraph_format.keep_with_next = True
            _plain_heading(paragraph, heading, level)
            done_pages.append(re.sub(r"[*`]", "", heading))
            previous = paragraph
        else:
            seen_body = True
        if kind_ == "p":
            paragraph = rtl_paragraph(doc.add_paragraph(), WD_ALIGN_PARAGRAPH.JUSTIFY)
            add_inline(paragraph, payload)
            previous = paragraph
        elif kind_ in ("ul", "ol"):
            for number, item in enumerate(payload, 1):
                bullet = "•" if kind_ == "ul" else fa(f"{number}.")
                paragraph = rtl_paragraph(doc.add_paragraph(), WD_ALIGN_PARAGRAPH.JUSTIFY,
                                          space_after=3)
                indent(paragraph, start_mm=7, hanging_mm=5)
                style_run(paragraph.add_run(f"{bullet}  "), size=10.5, bold=(kind_ == "ol"),
                          color=INK if kind_ == "ol" else None)
                add_inline(paragraph, item)
            previous = paragraph
        elif kind_ == "table":
            if previous is not None:
                previous.paragraph_format.keep_with_next = True
            add_table(doc, payload)
            previous = None
        elif kind_ == "code":
            add_code(doc, payload)
            previous = None
        elif kind_ == "rule":
            paragraph = doc.add_paragraph()
            pPr = paragraph._p.get_or_add_pPr()
            bdr = OxmlElement("w:pBdr")
            bottom = OxmlElement("w:bottom")
            bottom.set(qn("w:val"), "single")
            bottom.set(qn("w:sz"), "4")
            bottom.set(qn("w:space"), "1")
            bottom.set(qn("w:color"), "D5DDE8")
            bdr.append(bottom)
            pPr.append(bdr)

    doc.core_properties.title = title
    doc.core_properties.subject = kind
    doc.core_properties.author = PRODUCT
    doc.core_properties.category = doc_id
    props = doc.core_properties
    props.comments = f"Built from {source.relative_to(ROOT).as_posix()}"
    out_docx.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_docx))
    return title, [(level, re.sub(r"[*`]", "", heading)) for level, heading in entries]


def _plain_heading(paragraph, heading: str, level: int):
    plain = re.sub(r"[*`]", "", heading)
    style_run(paragraph.add_run(plain), size=(15 if level == 2 else 12.5 if level == 3 else 11),
              bold=True, color=INK)


def add_table(doc, rows: list[list[str]]):
    columns = max(len(r) for r in rows)
    rows = [r + [""] * (columns - len(r)) for r in rows]
    table = doc.add_table(rows=len(rows), cols=columns)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell_borders(table)
    # column widths follow the text: the longest cell of a column, held between 8 and 34 shares,
    # so a name column gets room and a number column does not
    weights = []
    for c in range(columns):
        lengths = [len(re.sub(r"[*`]", "", r[c])) for r in rows]
        weights.append(max(8, min(34, max(lengths))))
    share = WORK_WIDTH / sum(weights)
    fixed_layout(table, [w * share for w in weights])
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            cell = table.rows[r].cells[c]
            paragraph = cell.paragraphs[0]
            rtl_paragraph(paragraph, align=WD_ALIGN_PARAGRAPH.RIGHT, space_after=2, line=1.25)
            if r == 0:
                style_run(paragraph.add_run(re.sub(r"[*`]", "", value)), size=9, bold=True,
                          color=INK)
                shade(cell, "E8EEF5")
            else:
                add_inline(paragraph, value, size=9)
        trPr = table.rows[r]._tr.get_or_add_trPr()
        if r == 0:
            trPr.append(OxmlElement("w:tblHeader"))  # the header repeats on every page
        trPr.append(OxmlElement("w:cantSplit"))
        if r < len(rows) - 1:  # the table stays together unless it is taller than a page
            for cell in table.rows[r].cells:
                for paragraph in cell.paragraphs:
                    paragraph.paragraph_format.keep_with_next = True
    doc.add_paragraph().paragraph_format.space_after = Pt(4)


def add_code(doc, lines: list[str]):
    paragraph = doc.add_paragraph()
    pPr = paragraph._p.get_or_add_pPr()
    bdr = OxmlElement("w:pBdr")
    for edge in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "4")
        el.set(qn("w:color"), "D5DDE8")
        bdr.append(el)
    pPr.append(bdr)
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), "F1F4F8")
    pPr.append(shd)
    paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
    paragraph.paragraph_format.space_before = Pt(6)
    paragraph.paragraph_format.space_after = Pt(8)
    paragraph.paragraph_format.line_spacing = 1.15
    for index, line in enumerate(lines):
        run = paragraph.add_run(line)
        style_run(run, size=8.5, font=MONO, rtl=False, color=RGBColor(0x1F, 0x29, 0x33))
        if index < len(lines) - 1:
            run.add_break()
    indent(paragraph, start_mm=6, hanging_mm=0)


# --- the PDF layer ------------------------------------------------------------------------------

def to_pdf(docx: Path, out_dir: Path) -> Path:
    profile = Path(tempfile.mkdtemp(prefix="lo-profile-"))
    env = dict(os.environ, HOME=str(profile))
    command = ["soffice", "--headless", "--norestore", "--nolockcheck",
               f"-env:UserInstallation=file://{profile}", "--convert-to",
               "pdf:writer_pdf_Export", "--outdir", str(out_dir), str(docx)]
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=600)
    pdf = out_dir / (docx.stem + ".pdf")
    if result.returncode != 0 or not pdf.exists():
        sys.exit(f"LibreOffice failed: {result.stdout}{result.stderr}")
    shutil.rmtree(profile, ignore_errors=True)
    return pdf


def _letters(text: str) -> str:
    """A string reduced to the letters a heading keeps wherever it is read back from.

    The digits and punctuation of a heading come out in a different order once the page is laid
    out right-to-left (۲٫۵ against ۵٫۲), and a lam-alef comes back as alef-lam ("اصلاح" reads as
    "اصالح"), so neither is compared. The lam-alef is undone word by word: doing it after the
    spaces are gone would join the end of one word to the start of the next ("حل" + "اقدام" would
    read as "حالقدم") and hide the heading behind the body text that follows it."""
    spaced = re.sub(r"[\W\d_]+", " ", text)
    return "".join(word.replace("لا", "ال") for word in spaced.split())


def page_numbers(pdf: Path, headings: list[str], first_page: int = 3) -> dict[str, int]:
    """Which page each heading starts on, read back from the laid-out PDF, compared on
    `_letters` alone."""
    text = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True,
                          text=True, check=True).stdout
    letters = _letters
    pages = [letters(page) for page in text.split("\f")]
    found: dict[str, int] = {}
    start = first_page - 1
    for heading in headings:
        needle = letters(heading)
        if not needle:
            continue
        for index in range(start, len(pages)):
            if needle in pages[index]:
                found[heading] = index + 1
                start = index
                break
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(ROOT / "dist/docs"), help="output directory")
    parser.add_argument("--doc", action="append", help="a Markdown file to build (repeatable)")
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    sources = [Path(d).resolve() for d in args.doc] if args.doc else [ROOT / p for p in DOCS]
    version = product_version()
    with tempfile.TemporaryDirectory(prefix="md-to-pdf-") as tmp:
        tmp = Path(tmp)
        for source in sources:
            relative = source.relative_to(ROOT).as_posix()
            doc_id, kind, pdf_name = DOCS.get(
                relative, ("NGC-DOC", REVIEW, source.stem + ".pdf"))
            meta = (doc_id, kind, pdf_name)
            title, headings = build(source, tmp / "pass1.docx", meta, version)
            first = to_pdf(tmp / "pass1.docx", tmp)
            pages = page_numbers(first, [re.sub(r"[*`]", "", h) for _, h in headings])
            build(source, tmp / "final.docx", meta, version, pages=pages)
            final = to_pdf(tmp / "final.docx", tmp)
            target = out / pdf_name
            shutil.move(str(final), target)
            info = subprocess.run(["pdfinfo", str(target)], capture_output=True, text=True)
            count = re.search(r"Pages:\s+(\d+)", info.stdout)
            missing = [h for _, h in headings if h not in pages]
            print(f"{target.relative_to(ROOT) if target.is_relative_to(ROOT) else target}"
                  f"  ({target.stat().st_size // 1024} KB, {count.group(1) if count else '?'} pages)"
                  f"  {title}")
            if missing:
                print(f"  no page found for {len(missing)} heading(s): {missing[:3]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
