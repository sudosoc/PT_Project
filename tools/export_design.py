#!/usr/bin/env python3
"""Export the design documents to the format(s) the user picks.

Usage:
    python tools/export_design.py                 # asks which formats you want
    python tools/export_design.py --format pdf
    python tools/export_design.py --format html,xlsx
    python tools/export_design.py --format all --output output/design
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

import markdown
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "design"
FORMATS = ["md", "html", "pdf", "xlsx"]
TITLE = "Network Reconnaissance and Attack Surface Assessment - Design Documentation"

CSS = """
body{font-family:Segoe UI,Arial,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;
color:#1b1f24;line-height:1.55}
h1{border-bottom:3px solid #0b5cad;padding-bottom:.3rem;color:#0b5cad;page-break-before:always}
h1:first-of-type{page-break-before:avoid}
h2{color:#0b5cad;margin-top:1.8rem}
table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.88rem}
th,td{border:1px solid #c8d1dc;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#0b5cad;color:#fff}tr:nth-child(even) td{background:#f3f6fa}
pre{background:#10151c;color:#e6edf3;padding:.8rem;border-radius:6px;overflow-x:auto;font-size:.82rem}
code{font-family:Consolas,monospace}
.cover{text-align:center;margin:30vh 0 20vh}.cover h1{border:0;font-size:2rem;page-break-before:avoid}
"""


def docs():
    files = sorted(SRC.glob("*.md"))
    if not files:
        sys.exit(f"No design documents found in {SRC}")
    return files


def combined_markdown():
    parts = [f"# {TITLE}\n\n*Authorized laboratory only: Kali Linux and Metasploitable 2.*\n"]
    parts += [f.read_text(encoding="utf-8") for f in docs()]
    return "\n\n---\n\n".join(parts)


def to_html():
    body = markdown.markdown(
        combined_markdown(), extensions=["tables", "fenced_code", "sane_lists"]
    )
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{TITLE}</title>"
            f"<style>{CSS}</style></head><body>{body}</body></html>")


def find_browser():
    for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe"):
        if Path(p).exists():
            return p
    return None


def export_md(out):
    path = out / "design_documentation.md"
    path.write_text(combined_markdown(), encoding="utf-8")
    return path


def export_html(out):
    path = out / "design_documentation.html"
    path.write_text(to_html(), encoding="utf-8")
    return path


def export_pdf(out):
    browser = find_browser()
    if not browser:
        sys.exit("PDF export needs Microsoft Edge or Google Chrome installed.")
    html = export_html(out)
    pdf = out / "design_documentation.pdf"
    subprocess.run([browser, "--headless", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={pdf}", html.resolve().as_uri()],
                   check=True, capture_output=True, timeout=120)
    return pdf


def split_row(line):
    cells = re.split(r"(?<!\\)\|", line.strip().strip("|"))
    return [c.strip().replace("\\|", "|") for c in cells]


def export_xlsx(out):
    wb = Workbook()
    wb.remove(wb.active)
    head_fill = PatternFill("solid", fgColor="0B5CAD")
    for f in docs():
        title = f.stem.split("_", 1)[0] + "_" + f.stem.split("_", 1)[1][:24]
        ws = wb.create_sheet(title[:31])
        row, in_code = 1, False
        lines = f.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("```"):
                in_code = not in_code
            elif in_code:
                ws.cell(row, 1, line).font = Font(name="Consolas", size=9)
                row += 1
            elif line.startswith("#"):
                level = len(line) - len(line.lstrip("#"))
                ws.cell(row, 1, line.lstrip("# ").strip()).font = Font(
                    bold=True, size=16 if level == 1 else 12, color="0B5CAD")
                row += 1
            elif line.startswith("|"):
                block = []
                while i < len(lines) and lines[i].startswith("|"):
                    block.append(lines[i])
                    i += 1
                i -= 1
                for n, bl in enumerate(block):
                    if n == 1 and set(bl.replace("|", "").strip()) <= set("-: "):
                        continue
                    for c, val in enumerate(split_row(bl), 1):
                        cell = ws.cell(row, c, val)
                        cell.alignment = Alignment(wrap_text=True, vertical="top")
                        if n == 0:
                            cell.font = Font(bold=True, color="FFFFFF")
                            cell.fill = head_fill
                    row += 1
                row += 1
            elif line.strip():
                ws.cell(row, 1, line.strip())
                row += 1
            elif row > 1:
                row += 0
            i += 1
        for col in range(1, ws.max_column + 1):
            ws.column_dimensions[get_column_letter(col)].width = 32 if col > 1 else 26
    path = out / "design_documentation.xlsx"
    wb.save(path)
    return path


EXPORTERS = {"md": export_md, "html": export_html, "pdf": export_pdf, "xlsx": export_xlsx}


def ask_formats():
    print("Available formats:", ", ".join(FORMATS), "| all")
    raw = input("Choose format(s), comma separated: ").strip()
    return raw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--format", help="md,html,pdf,xlsx or all (asks if omitted)")
    ap.add_argument("--output", default=str(ROOT / "output" / "design"))
    args = ap.parse_args()

    raw = args.format or ask_formats()
    chosen = FORMATS if raw.lower() == "all" else [x.strip().lower() for x in raw.split(",") if x.strip()]
    bad = [x for x in chosen if x not in EXPORTERS]
    if bad or not chosen:
        sys.exit(f"Unknown format(s): {bad or raw}. Choose from {FORMATS} or 'all'.")

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    for fmt in chosen:
        print(f"[+] {fmt}: {EXPORTERS[fmt](out)}")


if __name__ == "__main__":
    main()
