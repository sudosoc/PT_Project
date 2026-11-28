"""Report writers: json, csv, xlsx, md, html, pdf (all built from reportdata.build)."""
from __future__ import annotations

import base64
import csv
import html as htmllib
import json
import mimetypes
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List

from .constants import PRIORITY_LABELS, SEVERITIES, SEVERITY_COLORS
from .reportdata import HOST_COLUMNS, SERVICE_COLUMNS

FORMATS = ["html", "pdf", "xlsx", "md", "json", "csv"]


def _esc(x) -> str:
    return htmllib.escape("" if x is None else str(x))


def _scanner(data: Dict) -> str:
    loc = data.get("local", {})
    return f"{loc.get('ip', '')} ({loc['interface']})" if loc.get("interface") else loc.get("ip", "")


def _stamp(data: Dict) -> str:
    return data["meta"].get("created", "")


# ------------------------------------------------------------------- json/csv
def write_json(data: Dict, out: Path, name: str) -> List[Path]:
    p = out / f"{name}.json"
    slim = {k: v for k, v in data.items() if k != "screenshots"}
    p.write_text(json.dumps(slim, indent=2, ensure_ascii=False), encoding="utf-8")
    return [p]


def write_csv(data: Dict, out: Path, name: str) -> List[Path]:
    paths = []
    for suffix, cols, rows in (("services", SERVICE_COLUMNS, data["services"]),
                               ("hosts", HOST_COLUMNS, data["hosts"])):
        p = out / f"{name}_{suffix}.csv"
        with p.open("w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow([c[0] for c in cols])
            for r in rows:
                w.writerow([_cell(r.get(c[1], "")) for c in cols])
        paths.append(p)
    return paths


def _cell(v):
    return "" if v is None else v


# ------------------------------------------------------------------- markdown
def _md_table(cols, rows) -> str:
    def cell(v):
        return str(_cell(v)).replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(c[0] for c in cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        lines.append("| " + " | ".join(cell(r.get(c[1], "")) for c in cols) + " |")
    return "\n".join(lines)


def write_md(data: Dict, out: Path, name: str) -> List[Path]:
    s, m = data["summary"], data["meta"]
    L = [f"# {data['title']}", "",
         f"*Session {m.get('id', '')} - {_stamp(data)} - ReconKit {data['tool_version']}*", "",
         f"> {data['disclaimer']}", "", "## 1. Executive summary", "", s["text"], "",
         "| Severity | Count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in s["severity"].items()]
    L += ["", "## 2. Scope and environment", ""]
    sc = data["scope"]
    L += [f"- Authorized networks: {', '.join(sc.get('authorized_networks', [])) or '-'}",
          f"- Authorized targets: " + (", ".join(
              t.get("name", "") or t.get("address", "") for t in sc.get("authorized_targets", []))
              or "-"),
          f"- Excluded: {', '.join(sc.get('excluded', [])) or '-'}",
          f"- Scanner: {_scanner(data)}", "",
          "## 3. Hosts", "", _md_table(HOST_COLUMNS, data["hosts"]), "",
          "## 4. Priority findings (P1/P2)", ""]
    L += [_md_table(SERVICE_COLUMNS[:-1], data["priorities"])] if data["priorities"] \
        else ["No P1/P2 findings."]
    L += ["", "## 5. All discovered services", "", _md_table(SERVICE_COLUMNS, data["services"]), "",
          "## 6. Finding details", ""]
    for r in data["services"]:
        if r["state"] != "open":
            continue
        L += [f"### {r['finding_id']} - {r['host']}:{r['port_proto']} {r['service']}", "",
              f"- Product/version: {r['product_version'] or 'unknown'}",
              f"- Severity: **{r['severity']}** ({r['cvss']}), priority {r['priority']}",
              f"- Reason: {r['risk_reason']}", f"- Banner: `{r['banner'] or '-'}`",
              f"- Recommendation: {r['recommendation']}", ""]
    L += ["## 7. Recommendations to reduce the attack surface", ""]
    for i, rec in enumerate(data["recommendations"], 1):
        L.append(f"{i}. {rec['recommendation']}  \n   Affected: {', '.join(rec['affected'])}")
    L += ["", "## 8. DNS and network information", ""]
    if data["dns"]:
        L += ["| Host | Query | Answer | Source |", "|---|---|---|---|"]
        L += [f"| {d['host']} | {d['query']} | {str(d['answer']).replace('|', '/')} | {d['source']} |"
              for d in data["dns"]]
    else:
        L.append("No DNS data collected.")
    L += ["", "## 9. Methodology", ""]
    L += [f"- **{t}:** {d}" for t, d in data["methodology"]]
    L += ["", "## 10. Scan log", "", "| Time | Step | Command |", "|---|---|---|"]
    L += [f"| {c['time']} | {c['label']} | `{c['command']}` |" for c in data["commands"]]
    if data["warnings"]:
        L += ["", "## 11. Warnings and limitations", ""] + [f"- {w}" for w in data["warnings"]]
    if data["screenshots"]:
        L += ["", "## 12. Screenshots", ""]
        for p in data["screenshots"]:
            L += [f"![{Path(p).name}]({Path(p).as_posix()})", ""]
    p = out / f"{name}.md"
    p.write_text("\n".join(L) + "\n", encoding="utf-8")
    return [p]


# ----------------------------------------------------------------------- html
_CSS = """
:root{--c:#0b5cad;--bg:#fff;--fg:#1b1f24;--mut:#5b6573;--line:#d5dce6;--row:#f4f7fb}
@media (prefers-color-scheme:dark){:root{--bg:#10151c;--fg:#e6edf3;--mut:#9aa7b6;--line:#2b3644;--row:#161d27;--c:#5aa7ff}}
body{font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--fg);margin:0;line-height:1.5}
main{max-width:1200px;margin:0 auto;padding:1.5rem}
h1{color:var(--c);border-bottom:3px solid var(--c);padding-bottom:.4rem}
h2{color:var(--c);margin-top:2rem;border-bottom:1px solid var(--line);padding-bottom:.2rem}
.meta{color:var(--mut)}.disc{border-left:4px solid var(--c);background:var(--row);padding:.6rem 1rem;margin:1rem 0}
.cards{display:flex;flex-wrap:wrap;gap:.8rem;margin:1rem 0}
.card{flex:1;min-width:120px;border:1px solid var(--line);border-radius:8px;padding:.7rem;text-align:center}
.card b{display:block;font-size:1.8rem}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.86rem;margin:.6rem 0}
th,td{border:1px solid var(--line);padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:var(--c);color:#fff;position:sticky;top:0}tr:nth-child(even) td{background:var(--row)}
.b{display:inline-block;padding:.05rem .5rem;border-radius:10px;color:#fff;font-size:.78rem;font-weight:600}
.bar{display:flex;height:22px;border-radius:6px;overflow:hidden;margin:.5rem 0}
.bar span{color:#fff;font-size:.75rem;text-align:center;line-height:22px}
code,pre{font-family:Consolas,monospace;font-size:.82rem}pre{background:var(--row);padding:.6rem;overflow-x:auto}
img{max-width:100%;border:1px solid var(--line);margin:.5rem 0}
.rec li{margin:.4rem 0}@media print{h2{page-break-after:avoid}.tw{overflow:visible}}
"""


def _badge(sev: str) -> str:
    return f'<span class="b" style="background:#{SEVERITY_COLORS.get(sev, "607D8B")}">{_esc(sev)}</span>'


def _html_table(cols, rows, badge_cols=("severity", "highest")) -> str:
    head = "".join(f"<th>{_esc(c[0])}</th>" for c in cols)
    body = []
    for r in rows:
        tds = []
        for _, key in cols:
            v = r.get(key, "")
            tds.append(f"<td>{_badge(v) if key in badge_cols and v in SEVERITY_COLORS else _esc(_cell(v))}</td>")
        body.append("<tr>" + "".join(tds) + "</tr>")
    return f'<div class="tw"><table><tr>{head}</tr>{"".join(body)}</table></div>'


def write_html(data: Dict, out: Path, name: str) -> List[Path]:
    s, m, sc = data["summary"], data["meta"], data["scope"]
    total = max(1, sum(s["severity"].values()))
    bar = "".join(
        f'<span style="background:#{SEVERITY_COLORS[k]};width:{v / total * 100:.1f}%">{k} {v}</span>'
        for k, v in s["severity"].items() if v)
    cards = "".join(f'<div class="card"><b>{v}</b>{_esc(k)}</div>' for k, v in [
        ("Hosts found", s["hosts"]), ("Hosts scanned", s["scanned_hosts"]),
        ("Open services", s["open_services"]), ("Critical", s["severity"]["Critical"]),
        ("High", s["severity"]["High"]), ("P1 findings", s["priority"].get("P1", 0))])
    parts = [f"<h1>{_esc(data['title'])}</h1>",
             f"<p class='meta'>Session {_esc(m.get('id'))} &middot; {_esc(_stamp(data))} &middot; "
             f"ReconKit {_esc(data['tool_version'])}</p>",
             f"<div class='disc'>{_esc(data['disclaimer'])}</div>",
             "<h2>1. Executive summary</h2>", f"<p>{_esc(s['text'])}</p>",
             f"<div class='cards'>{cards}</div>", f"<div class='bar'>{bar}</div>",
             "<h2>2. Scope and environment</h2><ul>",
             f"<li>Authorized networks: {_esc(', '.join(sc.get('authorized_networks', [])) or '-')}</li>",
             "<li>Authorized targets: " + _esc(", ".join(
                 t.get('name') or t.get('address', '') for t in sc.get('authorized_targets', [])) or "-") + "</li>",
             f"<li>Excluded: {_esc(', '.join(sc.get('excluded', [])) or '-')}</li>",
             f"<li>Scanner: {_esc(_scanner(data))}</li></ul>",
             "<h2>3. Hosts</h2>", _html_table(HOST_COLUMNS, data["hosts"]),
             "<h2>4. Priority findings (P1/P2)</h2>",
             _html_table(SERVICE_COLUMNS[:-1], data["priorities"]) if data["priorities"]
             else "<p>No P1/P2 findings.</p>",
             "<h2>5. All discovered services</h2>", _html_table(SERVICE_COLUMNS, data["services"]),
             "<h2>6. Finding details</h2>"]
    for r in data["services"]:
        if r["state"] != "open":
            continue
        parts.append(
            f"<h3>{_esc(r['finding_id'])} &mdash; {_esc(r['host'])}:{_esc(r['port_proto'])} "
            f"{_esc(r['service'])} {_badge(r['severity'])}</h3><ul>"
            f"<li>Product/version: {_esc(r['product_version'] or 'unknown')}</li>"
            f"<li>CVSS: {_esc(r['cvss'])} &middot; priority {_esc(r['priority'])} "
            f"({_esc(PRIORITY_LABELS.get(r['priority'], ''))})</li>"
            f"<li>Reason: {_esc(r['risk_reason'])}</li>"
            f"<li>Banner: <code>{_esc(r['banner'] or '-')}</code> ({_esc(r['banner_source'] or '-')})</li>"
            f"<li>Recommendation: {_esc(r['recommendation'])}</li></ul>")
    parts.append("<h2>7. Recommendations to reduce the attack surface</h2><ol class='rec'>")
    for rec in data["recommendations"]:
        parts.append(f"<li>{_esc(rec['recommendation'])}<br><small>Affected: "
                     f"{_esc(', '.join(rec['affected']))}</small></li>")
    parts.append("</ol><h2>8. DNS and network information</h2>")
    parts.append(_html_table([("Host", "host"), ("Query", "query"), ("Answer", "answer"),
                              ("Source", "source")], data["dns"]) if data["dns"]
                 else "<p>No DNS data collected.</p>")
    parts.append("<h2>9. Methodology</h2><ul>" + "".join(
        f"<li><b>{_esc(t)}:</b> {_esc(d)}</li>" for t, d in data["methodology"]) + "</ul>")
    parts.append("<h2>10. Scan log</h2>" + _html_table(
        [("Time", "time"), ("Step", "label"), ("Command", "command")], data["commands"]))
    if data["warnings"]:
        parts.append("<h2>11. Warnings and limitations</h2><ul>" + "".join(
            f"<li>{_esc(w)}</li>" for w in data["warnings"]) + "</ul>")
    if data["screenshots"]:
        parts.append("<h2>12. Screenshots</h2>")
        for p in data["screenshots"]:
            mime = mimetypes.guess_type(p)[0] or "image/png"
            b64 = base64.b64encode(Path(p).read_bytes()).decode()
            parts.append(f"<figure><img alt='{_esc(Path(p).name)}' src='data:{mime};base64,{b64}'>"
                         f"<figcaption>{_esc(Path(p).name)}</figcaption></figure>")
    doc = (f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
           f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>{_esc(data['title'])}</title><style>{_CSS}</style></head>"
           f"<body><main>{''.join(parts)}</main></body></html>")
    p = out / f"{name}.html"
    p.write_text(doc, encoding="utf-8")
    return [p]


# ----------------------------------------------------------------------- xlsx
def write_xlsx(data: Dict, out: Path, name: str) -> List[Path]:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    head_fill = PatternFill("solid", fgColor="0B5CAD")

    def sheet(title, cols, rows, widths=None, sev_key=None):
        ws = wb.create_sheet(title)
        ws.append([c[0] for c in cols])
        for c in ws[1]:
            c.font, c.fill = Font(bold=True, color="FFFFFF"), head_fill
            c.alignment = Alignment(vertical="center", wrap_text=True)
        for r in rows:
            ws.append([_x(r.get(k, "")) for _, k in cols])
        if sev_key is not None:
            idx = [k for _, k in cols].index(sev_key) + 1
            for row in ws.iter_rows(min_row=2, min_col=idx, max_col=idx):
                for c in row:
                    if c.value in SEVERITY_COLORS:
                        c.fill = PatternFill("solid", fgColor=SEVERITY_COLORS[c.value])
                        c.font = Font(bold=True, color="FFFFFF")
        for i, (label, _) in enumerate(cols, 1):
            w = (widths or {}).get(label, min(40, max(10, len(label) + 4)))
            ws.column_dimensions[get_column_letter(i)].width = w
        for row in ws.iter_rows(min_row=2):
            for c in row:
                c.alignment = Alignment(wrap_text=True, vertical="top")
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        return ws

    # Summary
    ws = wb.active
    ws.title = "Summary"
    s, m = data["summary"], data["meta"]
    rows = [(data["title"], ""), ("Session", m.get("id", "")), ("Created", _stamp(data)),
            ("ReconKit version", data["tool_version"]), ("", ""), ("Summary", s["text"]), ("", ""),
            ("Hosts found", s["hosts"]), ("Hosts scanned", s["scanned_hosts"]),
            ("Open services", s["open_services"]), ("", "")]
    rows += [(f"Severity: {k}", v) for k, v in s["severity"].items()]
    rows += [("", "")] + [(f"Priority {k} ({PRIORITY_LABELS[k]})", v) for k, v in s["priority"].items()]
    rows += [("", ""), ("Disclaimer", data["disclaimer"])]
    for r in rows:
        ws.append(list(r))
    ws["A1"].font = Font(bold=True, size=14, color="0B5CAD")
    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 90
    for row in ws.iter_rows():
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
    for row in ws.iter_rows(min_row=2):
        if str(row[0].value or "").startswith("Severity: "):
            sev = row[0].value.split(": ")[1]
            row[0].fill = PatternFill("solid", fgColor=SEVERITY_COLORS[sev])
            row[0].font = Font(bold=True, color="FFFFFF")

    sheet("Hosts", HOST_COLUMNS, data["hosts"], sev_key="highest")
    sheet("Services", SERVICE_COLUMNS, data["services"],
          {"Banner": 45, "CVEs": 36, "Exposure flags": 30, "Product / Version": 28}, "severity")
    detail_cols = [("ID", "finding_id"), ("Host", "host"), ("Port", "port_proto"),
                   ("Priority", "priority"), ("Severity", "severity"), ("CVSS", "cvss"),
                   ("Reason", "risk_reason"), ("Recommendation", "recommendation")]
    sheet("Priorities", detail_cols, [r for r in data["services"] if r["state"] == "open"],
          {"Reason": 60, "Recommendation": 70}, "severity")
    sheet("Recommendations", [("Recommendation", "recommendation"), ("Affected", "affected")],
          [{"recommendation": r["recommendation"], "affected": "; ".join(r["affected"])}
           for r in data["recommendations"]], {"Recommendation": 80, "Affected": 60})
    sheet("CVEs", [("Finding", "finding"), ("Host", "host"), ("Port", "port"), ("CVE", "id"),
                   ("CVSS v3", "v3"), ("CVSS v2", "v2"), ("KEV", "kev"), ("Possible", "possible")],
          [{"finding": r["finding_id"], "host": r["host"], "port": r["port_proto"], **c}
           for r in data["services"] for c in r.get("cve_detail", [])] or [])
    sheet("DNS", [("Host", "host"), ("Query", "query"), ("Answer", "answer"), ("Source", "source")],
          data["dns"], {"Query": 40, "Answer": 50})
    sheet("Scan log", [("Time", "time"), ("Step", "label"), ("Command", "command"),
                       ("Seconds", "duration_s"), ("RC", "returncode")], data["commands"],
          {"Command": 90, "Step": 34})
    if data["warnings"]:
        sheet("Warnings", [("Warning", "w")], [{"w": w} for w in data["warnings"]], {"Warning": 120})
    p = out / f"{name}.xlsx"
    wb.save(p)
    return [p]


def _x(v):
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False)
    return v


# ------------------------------------------------------------------------ pdf
def write_pdf(data: Dict, out: Path, name: str) -> List[Path]:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
                                    Spacer, Table, TableStyle)

    def t(x) -> str:
        s = "" if x is None else str(x)
        s = htmllib.escape(s).encode("latin-1", "replace").decode("latin-1")
        return "".join(ch if ch >= " " else " " for ch in s)

    ss = getSampleStyleSheet()
    base = ParagraphStyle("b", parent=ss["BodyText"], fontSize=8.5, leading=11)
    cellst = ParagraphStyle("c", parent=base, fontSize=7.5, leading=9)
    headst = ParagraphStyle("h", parent=cellst, textColor=colors.white, fontName="Helvetica-Bold")
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], textColor=colors.HexColor("#0B5CAD"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#0B5CAD"))
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10)
    blue = colors.HexColor("#0B5CAD")

    def table(cols, rows, widths, sev_keys=("severity", "highest")):
        data_rows = [[Paragraph(t(c[0]), headst) for c in cols]]
        for r in rows:
            data_rows.append([Paragraph(t(_cell(r.get(k, ""))), cellst) for _, k in cols])
        tb = Table(data_rows, colWidths=[w * cm for w in widths], repeatRows=1)
        style = [("BACKGROUND", (0, 0), (-1, 0), blue), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                 ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7FB")])]
        for ci, (_, k) in enumerate(cols):
            if k in sev_keys:
                for ri, r in enumerate(rows, 1):
                    sev = r.get(k)
                    if sev in SEVERITY_COLORS:
                        style += [("BACKGROUND", (ci, ri), (ci, ri), colors.HexColor("#" + SEVERITY_COLORS[sev])),
                                  ("TEXTCOLOR", (ci, ri), (ci, ri), colors.white)]
                        data_rows[ri][ci] = Paragraph(
                            f'<font color="white"><b>{t(sev)}</b></font>', cellst)
        tb.setStyle(TableStyle(style))
        return tb

    s, m, sc = data["summary"], data["meta"], data["scope"]
    story = [Paragraph(t(data["title"]), h1),
             Paragraph(t(f"Session {m.get('id', '')} - {_stamp(data)} - ReconKit {data['tool_version']}"), base),
             Spacer(1, 6), Paragraph(t(data["disclaimer"]), base), Spacer(1, 8),
             Paragraph("1. Executive summary", h2), Paragraph(t(s["text"]), base), Spacer(1, 6)]
    sev_rows = [[Paragraph("Severity", headst), Paragraph("Count", headst)]] + \
               [[Paragraph(t(k), cellst), Paragraph(str(v), cellst)] for k, v in s["severity"].items()]
    sv = Table(sev_rows, colWidths=[4 * cm, 2.5 * cm])
    st = [("BACKGROUND", (0, 0), (-1, 0), blue), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey)]
    for i, k in enumerate(s["severity"], 1):
        st += [("BACKGROUND", (0, i), (0, i), colors.HexColor("#" + SEVERITY_COLORS[k])),
               ("TEXTCOLOR", (0, i), (0, i), colors.white)]
        sev_rows[i][0] = Paragraph(f'<font color="white"><b>{t(k)}</b></font>', cellst)
    sv.setStyle(TableStyle(st))
    story += [sv, Paragraph("2. Scope and environment", h2)]
    story += [Paragraph(t(x), base) for x in (
        "Authorized networks: " + (", ".join(sc.get("authorized_networks", [])) or "-"),
        "Authorized targets: " + (", ".join(x.get("name") or x.get("address", "")
                                            for x in sc.get("authorized_targets", [])) or "-"),
        "Excluded: " + (", ".join(sc.get("excluded", [])) or "-"),
        "Scanner: " + _scanner(data))]
    story += [Paragraph("3. Hosts", h2), table(HOST_COLUMNS, data["hosts"],
                                               [3, 3.8, 3.5, 3.5, 2.2, 5, 1.7, 1.7, 2.6])]
    cols = SERVICE_COLUMNS[:-1]
    widths = [1.7, 2.7, 1.6, 2.2, 4.2, 2.3, 1.8, 1.7, 4.5, 3.7]
    story += [Paragraph("4. Priority findings (P1/P2)", h2)]
    story += [table(cols, data["priorities"], widths)] if data["priorities"] \
        else [Paragraph("No P1/P2 findings.", base)]
    story += [Paragraph("5. All discovered services", h2), table(cols, data["services"], widths),
              Paragraph("6. Finding details", h2)]
    for r in data["services"]:
        if r["state"] != "open":
            continue
        story.append(KeepTogether([
            Paragraph(t(f"{r['finding_id']} - {r['host']}:{r['port_proto']} {r['service']} "
                        f"[{r['severity']}, {r['priority']}]"), h3),
            Paragraph(t(f"Product/version: {r['product_version'] or 'unknown'} | CVSS: {r['cvss']} | "
                        f"Banner: {r['banner'] or '-'}"), base),
            Paragraph(t("Reason: " + r["risk_reason"]), base),
            Paragraph(t("Recommendation: " + r["recommendation"]), base), Spacer(1, 4)]))
    story += [Paragraph("7. Recommendations to reduce the attack surface", h2)]
    for i, rec in enumerate(data["recommendations"], 1):
        story.append(Paragraph(t(f"{i}. {rec['recommendation']}  Affected: {', '.join(rec['affected'])}"), base))
    story += [Paragraph("8. DNS and network information", h2)]
    story += [table([("Host", "host"), ("Query", "query"), ("Answer", "answer"), ("Source", "source")],
                    data["dns"], [3, 7, 12, 3])] if data["dns"] else [Paragraph("No DNS data collected.", base)]
    story += [Paragraph("9. Methodology", h2)]
    story += [Paragraph(t(f"{a}: {b}"), base) for a, b in data["methodology"]]
    story += [Paragraph("10. Scan log", h2),
              table([("Time", "time"), ("Step", "label"), ("Command", "command")], data["commands"],
                    [3.2, 5, 18.5])]
    if data["warnings"]:
        story += [Paragraph("11. Warnings and limitations", h2)] + \
                 [Paragraph(t("- " + w), base) for w in data["warnings"]]
    if data["screenshots"]:
        story += [PageBreak(), Paragraph("12. Screenshots", h2)]
        for p in data["screenshots"]:
            try:
                img = Image(p)
                scale = min(24 * cm / img.imageWidth, 14 * cm / img.imageHeight, 1)
                img.drawWidth, img.drawHeight = img.imageWidth * scale, img.imageHeight * scale
                story += [Paragraph(t(Path(p).name), base), img, Spacer(1, 8)]
            except Exception:
                story.append(Paragraph(t(f"(could not embed {Path(p).name})"), base))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(1.2 * cm, 0.8 * cm, "ReconKit - authorized use only")
        canvas.drawRightString(landscape(A4)[0] - 1.2 * cm, 0.8 * cm, f"Page {doc.page}")
        canvas.restoreState()

    p = out / f"{name}.pdf"
    SimpleDocTemplate(str(p), pagesize=landscape(A4), leftMargin=1.2 * cm, rightMargin=1.2 * cm,
                      topMargin=1.2 * cm, bottomMargin=1.5 * cm, title=data["title"]
                      ).build(story, onFirstPage=footer, onLaterPages=footer)
    return [p]


WRITERS: Dict[str, Callable] = {"html": write_html, "pdf": write_pdf, "xlsx": write_xlsx,
                                "md": write_md, "json": write_json, "csv": write_csv}


def write_all(data: Dict, formats: List[str], out: Path, name: str = "") -> List[Path]:
    out.mkdir(parents=True, exist_ok=True)
    name = name or "recon_report_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    paths: List[Path] = []
    for f in formats:
        paths += WRITERS[f](data, out, name)
    return paths
