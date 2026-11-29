#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the RGR report (.docx) per DSTU 3008:2015 for variant 7 (Juice Shop, injections)."""
import json
import os

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = os.path.dirname(os.path.abspath(__file__))
D = json.load(open(os.path.join(HERE, "report_data.json"), encoding="utf-8"))
FIG = os.path.join(HERE, "fig")
EVID = os.path.join(HERE, "evidence")

doc = Document()

# ---- base styles ----------------------------------------------------------
normal = doc.styles["Normal"]
normal.font.name = "Times New Roman"
normal.font.size = Pt(14)
normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
pf = normal.paragraph_format
pf.line_spacing = 1.5
pf.space_after = Pt(0)
pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

for sec in doc.sections:
    sec.page_height = Cm(29.7)
    sec.page_width = Cm(21.0)
    sec.left_margin = Cm(2.5)
    sec.right_margin = Cm(1.0)
    sec.top_margin = Cm(2.0)
    sec.bottom_margin = Cm(2.0)


def _set(run, size=14, bold=False, italic=False, font="Times New Roman", color=None):
    run.font.name = font
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    if color:
        run.font.color.rgb = color
    run._element.rPr.rFonts.set(qn("w:eastAsia"), font)


def para(text="", bold=False, italic=False, align="justify", indent=True, size=14, space_after=0):
    p = doc.add_paragraph()
    a = {"justify": WD_ALIGN_PARAGRAPH.JUSTIFY, "center": WD_ALIGN_PARAGRAPH.CENTER,
         "left": WD_ALIGN_PARAGRAPH.LEFT, "right": WD_ALIGN_PARAGRAPH.RIGHT}[align]
    p.paragraph_format.alignment = a
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_after = Pt(space_after)
    if indent and align == "justify":
        p.paragraph_format.first_line_indent = Cm(1.25)
    if text:
        r = p.add_run(text)
        _set(r, size=size, bold=bold, italic=italic)
    return p


def h1(text):
    doc.add_page_break()
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_after = Pt(12)
    _set(p.add_run(text.upper()), size=14, bold=True)
    return p


def h2(text):
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(6)
    _set(p.add_run(text), size=14, bold=True)
    return p


def bullet(text, size=14):
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.line_spacing = 1.5
    _set(p.add_run(text), size=size)
    return p


def code_block(text, size=10):
    for line in text.split("\n"):
        p = doc.add_paragraph()
        p.paragraph_format.line_spacing = 1.0
        p.paragraph_format.left_indent = Cm(0.5)
        p.paragraph_format.space_after = Pt(0)
        _set(p.add_run(line if line else " "), size=size, font="Courier New")


def caption(text, before=4, after=8):
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.space_before = Pt(before)
    p.paragraph_format.space_after = Pt(after)
    _set(p.add_run(text), size=12)


def tbl_caption(text):
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    _set(p.add_run(text), size=12)


def table(headers, rows, widths=None, size=11):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for i, hdr in enumerate(headers):
        c = t.rows[0].cells[i]
        c.paragraphs[0].paragraph_format.line_spacing = 1.0
        c.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
        _set(c.paragraphs[0].add_run(hdr), size=size, bold=True)
    for row in rows:
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].paragraphs[0].paragraph_format.line_spacing = 1.0
            _set(cells[i].paragraphs[0].add_run(str(val)), size=size)
    if widths:
        for i, w in enumerate(widths):
            for r in t.rows:
                r.cells[i].width = Cm(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def figure(path, width_cm=16):
    if os.path.exists(path):
        p = doc.add_paragraph()
        p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(path, width=Cm(width_cm))


def listing_file(path, size=9, max_lines=None):
    if not os.path.exists(path):
        code_block("[файл буде додано після прогону: %s]" % os.path.basename(path), size)
        return
    txt = open(path, encoding="utf-8", errors="replace").read()
    if max_lines:
        lines = txt.split("\n")
        if len(lines) > max_lines:
            txt = "\n".join(lines[:max_lines]) + "\n... (скорочено)"
    code_block(txt, size)
