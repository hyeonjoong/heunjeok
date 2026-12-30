"""Command line."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

from . import __version__
from .audit import as_dict, audit
from .report import END, as_html, as_text
from .signs import mask
from .transcript import find_sessions, read_session


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="heunjeok", description="Look back through Claude Code sessions for outside text that may have steered the agent into doing harm. Reads only."
    )
    p.add_argument("paths", nargs="*", type=Path, help="session files or folders (default: ~/.claude/projects)")
    p.add_argument("--days", type=float, help="only sessions changed in the last N days")
    p.add_argument("--all", action="store_true", help="also show sessions with a low score")
    p.add_argument("--untrusted", action="append", default=[], metavar="FOLDER", help="treat files in this folder as outside text (can be repeated)")
    p.add_argument("--private", action="append", default=[], metavar="PATH", help="treat this file or folder as private (can be repeated)")
    p.add_argument("--json", action="store_true", help="print plain data")
    p.add_argument("--html", type=Path, metavar="FILE", help="write a timeline page")
    p.add_argument("--counts", action="store_true", help="print numbers only, no names or contents")
    p.add_argument("--version", action="version", version=__version__)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    a = parser().parse_args(argv)
    folders = [tuple(str(Path(p).expanduser().absolute()) for p in v) for v in (a.untrusted, a.private)]
    if a.html and a.html.exists():
        print(f"heunjeok: {a.html} exists and was left as it is. Choose another name.", file=sys.stderr)
        return 2
    try:
        files = find_sessions([p.expanduser() for p in a.paths] or [Path.home() / ".claude" / "projects"], time.time() - a.days * 86400 if a.days else None)
    except OSError as e:
        print(f"heunjeok: {e}", file=sys.stderr)
        return 2
    if not files:
        print("heunjeok: no session files (*.jsonl) found there", file=sys.stderr)
        return 2
    rows, errors = [], Counter()
    for f in files:
        try:
            rows.append(as_dict(audit(read_session(f), *folders)))
        except Exception as e:  # one odd file must not hide the others, and must not pass unseen
            errors[type(e).__name__] += 1
            if not a.counts:
                print(f"heunjeok: could not read {mask(f.name)}: {type(e).__name__}", file=sys.stderr)
    failed = sum(errors.values())
    rows.sort(key=lambda r: -r["score"])
    shown = [r for r in rows if r["level"] in ("high", "medium") or a.all and r["level"] == "low"]
    if a.html:
        try:
            with a.html.open("x", encoding="utf-8") as h:
                h.write(as_html(rows, shown, failed))
        except OSError as e:
            print(f"heunjeok: could not write the page: {e}", file=sys.stderr)
            return 2
    if a.counts:
        total = Counter()
        for r in rows:
            total.update(r["counts"])
        levels = Counter(r["level"] for r in rows)
        print(
            json.dumps(
                {
                    "sessions": len(rows),
                    "levels": {k: levels[k] for k in ("high", "medium", "low", "none")},
                    "totals": dict(total),
                    "unreadable_lines": sum(r["unreadable_lines"] for r in rows),
                    "errors": dict(errors),
                },
                indent=1,
            )
        )
    elif a.json:
        data = {
            "version": __version__,
            "note": END,
            "sessions_read": len(rows),
            "sessions_failed": failed,
            "broken_lines_skipped": sum(r["unreadable_lines"] for r in rows),
            "low_sessions_not_shown": len([r for r in rows if r["level"] != "none"]) - len(shown),
            "sessions": shown,
        }
        print(json.dumps(data, ensure_ascii=False, indent=1))
    else:
        print(as_text(rows, shown, failed))
        if a.html:
            print(f"Page written to {a.html}")
    return 1 if failed and not rows else 0
