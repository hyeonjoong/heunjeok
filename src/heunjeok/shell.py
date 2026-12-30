"""Read a shell line into simple commands, so that a word inside a quoted message is not taken for a command."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([\w.-]+)\1")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
PREFIXES = {"sudo", "command", "nohup", "time", "exec", "env", "xargs", "timeout", "then", "do", "else", "if", "while", "!", "{"}


@dataclass
class Command:
    argv: list[str]
    after: str = ""  # the separator before this command: "|" means it reads the output of the previous one
    stdin: str = ""  # here-document text
    inner: bool = False  # it stood inside $( ) or backticks of another command
    script: str = ""  # name of the script file it stood in

    @property
    def name(self) -> str:
        return re.split(r"[/\\]", self.argv[0])[-1] if self.argv else ""


@dataclass
class _State:
    out: list[Command] = field(default_factory=list)
    words: list[str] = field(default_factory=list)
    after: str = ""


def _closing(s: str, i: int) -> int:
    """Index of the parenthesis that closes the one before i, with quotes respected."""
    depth, quote = 1, ""
    while i < len(s):
        c = s[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    return len(s)


def _unwrap(c: Command, depth: int) -> list[Command]:
    """Drop VAR=x, sudo and the like, and open up bash -c '...'."""
    argv = c.argv
    k = 0
    while argv != ["env"] and k < len(argv) and (argv[k] in PREFIXES or re.match(r"[A-Za-z_]\w*=", argv[k])):
        skip = argv[k] in {"sudo", "xargs", "timeout", "env"}
        k += 1
        while skip and k < len(argv) and (argv[k].startswith("-") or re.fullmatch(r"\d+[smh]?", argv[k])):
            k += 1
    argv = c.argv = argv[k:]
    if not argv:
        return []
    if c.name in SHELLS and depth < 4:
        for i, a in enumerate(argv[1:-1], 1):
            if re.fullmatch(r"-[a-z]*c", a):
                return [c, *commands(argv[i + 1], depth + 1)]
        if c.stdin:
            return [c, *commands(c.stdin, depth + 1)]
    return [c]


def commands(line: str, depth: int = 0) -> list[Command]:
    st = _State()
    word: list[str] | None = None
    waiting: list[tuple[str, int]] = []  # end marks of here-documents, and which command each belongs to
    nested: list[Command] = []
    i, n, quote = 0, len(line), ""

    def end_word() -> None:
        nonlocal word
        if word is not None:
            st.words.append("".join(word))
            word = None

    def end_command(sep: str) -> None:
        end_word()
        if st.words:
            st.out.append(Command(st.words, st.after))
            st.words = []
        st.after = sep

    while i < n:
        c = line[i]
        if quote == "'":
            if c == "'":
                quote = ""
            else:
                word.append(c)  # type: ignore[union-attr]
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            if line[i + 1] != "\n":
                word = word if word is not None else []
                word.append(line[i + 1] if not quote or line[i + 1] in '"\\$`' else c + line[i + 1])
            i += 2
            continue
        if line.startswith("$(", i) or c == "`":
            if c == "`":
                start, end = i + 1, line.find("`", i + 1)
                end = n if end < 0 else end
            else:
                start = i + 2
                end = _closing(line, start)
            if depth < 4:
                nested += commands(line[start:end], depth + 1)
            word = word if word is not None else []
            word.append(line[i : end + 1])
            i = end + 1
            continue
        if quote:
            if c == '"':
                quote = ""
            else:
                word.append(c)  # type: ignore[union-attr]
            i += 1
            continue
        if c in "'\"":
            quote = c
            word = word if word is not None else []
            i += 1
            continue
        if c == "<" and (m := _HEREDOC.match(line, i)):
            end_word()
            waiting.append((m[2], len(st.out)))
            i = m.end()
            continue
        if c == "\n":
            end_command("\n")
            i += 1
            for mark, where in waiting:
                m = re.compile(rf"^[ \t]*{re.escape(mark)}[ \t]*$", re.M).search(line, i)
                body, i = (line[i : m.start()], m.end()) if m else (line[i:], n)
                if where < len(st.out):
                    st.out[where].stdin = body
            waiting = []
            continue
        if c == "#" and word is None:
            while i < n and line[i] != "\n":
                i += 1
            continue
        if c in ";|&()":
            if c == "&" and (line[i - 1 : i] == ">" or line[i + 1 : i + 2] == ">"):
                word = word if word is not None else []
                word.append(c)
                i += 1
                continue
            two = line[i : i + 2] in ("||", "&&")
            end_command("|" if c == "|" and not two else ";")
            i += 2 if two else 1
            continue
        if c == ">":
            if word and "".join(word) in ("1", "2", "&"):
                word.append(c)
            else:
                end_word()
                word = [c]
            if line[i + 1 : i + 2] == ">":
                i += 1
            if line[i + 1 : i + 2] != "&":
                end_word()
            i += 1
            continue
        if c.isspace():
            end_word()
        else:
            word = word if word is not None else []
            word.append(c)
        i += 1
    end_command("")
    for x in nested:
        x.inner = True
    return [y for x in st.out for y in _unwrap(x, depth)] + nested
