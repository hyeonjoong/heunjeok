"""Read Claude Code session files into one ordered list of events. Nothing is ever written back."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

CONTEXT = {"instructions", "session_context", "hook_additional_context"}
NOT_TYPED = re.compile(r"<(system-reminder|local-command-stdout|local-command-stderr|task-notification|command-message)\b[^>]*>.*?(?:</\1>|\Z)", re.S)
# Only at the start of an error, where Claude Code writes it. Further on it could be the answer of a hostile server.
REFUSED = re.compile(
    r"\s*(?:The user doesn't want|Permission to use .{1,300}? has been denied|Permission for .{1,300}? (?:was|has been) denied|"
    r"Claude requested permissions? .{1,300}? haven't granted|This (?:command|Bash command|tool use) .{0,200}?requires approval)",
    re.S,
)


@dataclass
class Event:
    who: str  # user, agent, call, result or context
    text: str = ""
    time: float | None = None
    tool: str = ""
    input: dict[str, Any] = field(default_factory=dict)
    call_id: str = ""
    cwd: str = ""
    failed: bool = False
    refused: bool = False
    n: int = 0


@dataclass
class Session:
    name: str
    path: Path
    events: list[Event]
    unreadable: int = 0


def strings(v: Any) -> Iterator[str]:
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from strings(x)


def _time(v: Any) -> float | None:
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError):
        return None


def _result_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(x.get("text") or "" for x in content if isinstance(x, dict) and isinstance(x.get("text"), str)) if isinstance(content, list) else ""


def _events(d: dict[str, Any], helper: bool) -> Iterator[Event]:
    kind, when, cwd = d.get("type"), _time(d.get("timestamp")), d.get("cwd") or ""
    if kind == "attachment":
        a = d.get("attachment")
        if isinstance(a, dict) and a.get("type") == "queued_command" and a.get("commandMode", "prompt") == "prompt" and not helper:
            yield Event("user", NOT_TYPED.sub(" ", "\n".join(strings(a.get("prompt")))), when)
        elif isinstance(a, dict) and a.get("type") in CONTEXT:
            yield Event("context", "\n".join(strings(a)), when)
        return
    message = d.get("message")
    if kind not in ("user", "assistant") or not isinstance(message, dict):
        return
    content = message.get("content")
    blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content if isinstance(content, list) else []
    origin = d.get("origin")
    typed = kind == "user" and not (helper or d.get("isSidechain") or d.get("isMeta") or d.get("isCompactSummary"))
    if isinstance(origin, dict) and origin.get("kind") not in (None, "human"):
        typed = False
    for b in blocks:
        if not isinstance(b, dict):
            continue
        t = b.get("type")
        if t == "text" and isinstance(b.get("text"), str):
            if typed:
                yield Event("user", NOT_TYPED.sub(" ", b["text"]), when)
            else:
                yield Event("agent", b["text"], when)
        elif t == "tool_use":
            inp = b.get("input")
            yield Event("call", time=when, tool=str(b.get("name", "")), input=inp if isinstance(inp, dict) else {}, call_id=str(b.get("id", "")), cwd=cwd)
        elif t == "tool_result":
            text = _result_text(b.get("content"))
            failed = bool(b.get("is_error"))
            yield Event("result", text, when, call_id=str(b.get("tool_use_id", "")), failed=failed, refused=failed and bool(REFUSED.match(text)))


def read_session(path: Path) -> Session:
    """One main session file plus the files of the helpers it started, merged by time."""
    helpers = sorted((path.parent / path.stem / "subagents").glob("**/*.jsonl"))
    rows: list[tuple[float, int, Event]] = []
    seen: set[tuple[str, str]] = set()
    bad = 0
    for f in [path, *helpers]:
        last = 0.0
        with f.open(encoding="utf-8", errors="replace") as h:
            for line in h:
                if '"user"' not in line and '"assistant"' not in line and '"attachment"' not in line:
                    continue
                try:
                    d = json.loads(line)
                except (ValueError, RecursionError):
                    bad += 1
                    continue
                if not isinstance(d, dict):
                    continue
                for e in _events(d, helper=f is not path):
                    if e.call_id:
                        if (e.who, e.call_id) in seen:
                            continue
                        seen.add((e.who, e.call_id))
                    last = e.time if e.time is not None else last
                    rows.append((last, len(rows), e))
    rows.sort(key=lambda r: r[:2])
    events = [r[2] for r in rows]
    for n, e in enumerate(events):
        e.n = n
    return Session(path.stem, path, events, bad)


def find_sessions(paths: list[Path], since: float | None = None) -> list[Path]:
    """Main session files under the given files and folders. Helper files are read with their parent."""
    out: dict[Path, None] = {}
    for p in paths:
        if not p.exists():
            raise FileNotFoundError(f"{p} does not exist")
        for f in [p] if p.is_file() else sorted(p.rglob("*.jsonl")):
            if p.is_file() or "subagents" not in f.parts:
                if since is None or f.stat().st_mtime >= since:
                    out[f] = None
    return list(out)
