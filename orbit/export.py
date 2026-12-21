from __future__ import annotations

import csv
import json
import os

from .colours import C, clr
from .constants import AUTHOR, VERSION, WEBSITE
from .ui import info, ok, timestamp_fname, ts, warn

def _ask_output_path(default_name: str) -> str:
    """Prompt user for directory and return full file path (without extension)."""
    print()
    print(clr("  ┌─ Save Location", C.YELLOW + C.BOLD))
    cwd = os.getcwd()
    raw = input(clr(f"  │  Output directory [{cwd}]: ", C.CYAN)).strip()
    directory = raw if raw else cwd
    # create if needed
    try:
        os.makedirs(directory, exist_ok=True)
    except Exception as e:
        warn(f"Cannot create directory: {e} — using current directory.")
        directory = cwd
    return os.path.join(directory, default_name)

def _write_txt(path: str, title: str, rows: list, columns: list):
    with open(path + ".txt", "w") as f:
        f.write(f"ORBIT v{VERSION}  —  {title}\n")
        f.write(f"Generated : {ts()}\n")
        f.write(f"Author    : {AUTHOR}  |  {WEBSITE}\n")
        f.write("=" * 80 + "\n\n")
        if not rows:
            f.write("No results captured.\n")
            return
        col_widths = [max(len(str(c)), max((len(str(r.get(c,"") if isinstance(r,dict) else "")) for r in rows), default=0))
                      for c in columns]
        header = "  ".join(str(c).ljust(w) for c, w in zip(columns, col_widths))
        f.write(header + "\n")
        f.write("-" * len(header) + "\n")
        for row in rows:
            if isinstance(row, dict):
                line = "  ".join(str(row.get(c,"")).ljust(w) for c, w in zip(columns, col_widths))
            else:
                line = "  ".join(str(v).ljust(w) for v, w in zip(row, col_widths))
            f.write(line + "\n")

def _write_json(path: str, title: str, rows: list, columns: list):
    payload = {
        "tool"      : f"ORBIT v{VERSION}",
        "module"    : title,
        "generated" : ts(),
        "count"     : len(rows),
        "results"   : rows,
    }
    with open(path + ".json", "w") as f:
        json.dump(payload, f, indent=2, default=str)

def _write_csv(path: str, title: str, rows: list, columns: list):
    with open(path + ".csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            if isinstance(row, dict):
                w.writerow(row)
            else:
                w.writerow(dict(zip(columns, row)))

def _write_html(path: str, title: str, rows: list, columns: list):
    import html as _html
    cells = ""
    head  = "".join(f"<th>{_html.escape(str(c))}</th>" for c in columns)
    for row in rows:
        if isinstance(row, dict):
            vals = [row.get(c, "") for c in columns]
        else:
            vals = list(row)
        cells += "<tr>" + "".join(
            f"<td>{_html.escape(str(v))}</td>" for v in vals
        ) + "</tr>\n"
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>ORBIT v{VERSION} — {_html.escape(title)}</title>
<style>
  body{{background:#0d1117;color:#c9d1d9;font-family:'Courier New',monospace;margin:24px}}
  h1{{color:#58a6ff}} .meta{{color:#8b949e;font-size:12px;margin-bottom:16px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{background:#161b22;color:#58a6ff;padding:8px;text-align:left;border-bottom:2px solid #30363d}}
  td{{padding:6px 8px;border-bottom:1px solid #21262d}}
  tr:hover td{{background:#161b22}}
</style></head><body>
<h1>ORBIT — {_html.escape(title)}</h1>
<div class="meta">Generated: {ts()} &nbsp;|&nbsp; {_html.escape(AUTHOR)} &nbsp;|&nbsp; {_html.escape(WEBSITE)} &nbsp;|&nbsp; {len(rows)} row(s)</div>
<table><tr>{head}</tr>
{cells}</table>
</body></html>"""
    with open(path + ".html", "w", encoding="utf-8") as f:
        f.write(doc)


def prompt_export(title: str, rows: list, columns: list):
    if not rows:
        warn("Nothing to export.")
        return

    print()
    print(clr("  ╔════════════════════════════════════════╗", C.CYAN))
    print(clr("  ║        EXPORT RESULTS                  ║", C.CYAN + C.BOLD))
    print(clr("  ╠════════════════════════════════════════╣", C.CYAN))
    for key, label in [("1","TXT  — Plain text report"),
                        ("2","JSON — Structured data"),
                        ("3","CSV  — Spreadsheet table"),
                        ("5","HTML — Styled report"),
                        ("4","ALL  — Export all formats"),
                        ("0","Skip — Do not save")]:
        print(f"  {clr('║', C.CYAN)}  [{clr(key, C.ORANGE)}]  {clr(label, C.WHITE)}")
    print(clr("  ╚════════════════════════════════════════╝", C.CYAN))
    print()

    choice = input(clr("  [»] Select export format: ", C.CYAN)).strip()
    if choice == "0" or not choice:
        info("Export skipped.")
        return

    fname   = f"orbit_{title.lower().replace(' ', '_').replace('/', '_')}_{timestamp_fname()}"
    basepath = _ask_output_path(fname)
    saved   = []

    if choice in ("1", "4"):
        _write_txt(basepath, title, rows, columns)
        saved.append(basepath + ".txt")
    if choice in ("2", "4"):
        _write_json(basepath, title, rows, columns)
        saved.append(basepath + ".json")
    if choice in ("3", "4"):
        _write_csv(basepath, title, rows, columns)
        saved.append(basepath + ".csv")
    if choice in ("5", "4"):
        _write_html(basepath, title, rows, columns)
        saved.append(basepath + ".html")

    if saved:
        print()
        ok("Saved results:")
        for s in saved:
            print(clr(f"     → {s}", C.TEAL))
    else:
        warn("Unrecognised format choice — export skipped.")
