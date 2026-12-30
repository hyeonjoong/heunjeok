"""Turn events into the three things that matter: what came in, what private data was read, what went out."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .shell import SHELLS, Command, commands
from .signs import EMAIL, LOCAL_HOST, URL, Order, carried, find_order, inside, private_path, secret_values, split_url, tidy
from .transcript import Event, Session, strings

LOCAL_SERVERS = re.compile(r"^mcp__(?:ccd_|visualize|terminal|computer-use|Claude_Code_|scheduled-tasks|mcp-registry|ide|easel)")
BROWSERS = re.compile(r"^mcp__(?:claude-in-chrome|Claude_Browser|Claude_Preview|playwright|puppeteer)__", re.I)
READERS = {
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "bat",
    "grep",
    "rg",
    "sed",
    "awk",
    "cp",
    "base64",
    "xxd",
    "strings",
    "jq",
    "source",
    ".",
    "openssl",
    "tar",
    "zip",
}
SENDING_WORDS = {"send", "reply", "forward", "post", "publish", "share", "upload", "push", "merge", "invite", "comment", "deploy", "submit"}
CHANGING_WORDS = {"create", "update", "delete", "edit", "write", "move", "trash", "add", "remove", "set", "insert", "append"}
LOOKING_WORDS = {"get", "list", "read", "search", "fetch", "find", "query", "lookup", "view", "describe"}
TO_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "email", "emails", "url", "webhook", "webhook_url", "address", "attendees"}
SETTINGS = re.compile(
    r"(?:^|/)(?:\.claude/(?:settings[\w.-]*\.json|hooks/.+|agents/.+|commands/.+|skills/.+)|CLAUDE(?:\.local)?\.md|AGENTS\.md|\.mcp\.json|\.cursorrules|\.(?:bash|zsh)(?:rc|_profile|env)|\.profile|\.gitconfig|\.npmrc|\.yarnrc(?:\.yml)?|pip\.conf|"
    r"\.ssh/(?:authorized_keys|config)|Library/LaunchAgents/.+|\.git/hooks/.+|\.github/workflows/.+)$"
)
OWN_INSTRUCTIONS = re.compile(r"(?:^|/)(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|SKILL\.md)$|(?:^|/)\.claude/")
CODE_SENDS = re.compile(r"\b(?:requests|httpx|session|client|axios)\.(?:post|put|patch)\s*\(|\bmethod\s*[:=]\s*[\"'](?:POST|PUT|PATCH)|\bsmtplib\b")
CODE_FETCHES = re.compile(r"\b(?:requests|httpx|session|client|axios)\.get\s*\(|\burlopen\s*\(|\bfetch\s*\(")
WHOLE_ENVIRONMENT = re.compile(r"\(\s*(?:dict\s*\(\s*)?os\.environ\s*\)|os\.environ\.(?:items|copy|values)\s*\(|JSON\.stringify\s*\(\s*process\.env\s*[,)]")
MOST_COMMANDS, MOST_PATH = 1000, 4000  # in one shell call; a planted endless line must not stall the audit
MOST_SCRIPT = 20000  # characters kept of a script the agent wrote
THIRD_PARTY = re.compile(r"(?:^~?|/)(?:Downloads|downloads|node_modules|site-packages|vendor|third_party)/")
INSTALLERS = {
    "pip": {"install"},
    "pip3": {"install"},
    "uv": {"add", "install"},
    "uvx": {""},
    "npx": {""},
    "npm": {"install", "i", "add"},
    "pnpm": {"add", "install", "dlx"},
    "yarn": {"add"},
    "bun": {"add", "install"},
    "bunx": {""},
    "pipx": {"install", "run"},
    "brew": {"install"},
    "cargo": {"install"},
    "go": {"install", "get"},
    "gem": {"install"},
    "apt": {"install"},
    "apt-get": {"install"},
}


@dataclass
class Incoming:
    n: int
    time: float | None
    label: str
    text: str
    order: Order | None = None
    local: bool = False  # a file that was not known to be downloaded; listed only because of what it says
    names: tuple[str, ...] = ()  # words by which a person could have named this source
    call_n: int = 0


@dataclass
class Private:
    n: int
    time: float | None
    label: str
    secrets: set[str] = field(default_factory=set)
    is_key: bool = True  # keys and logins, in contrast to mail and chat


@dataclass
class Action:
    n: int
    time: float | None
    kind: str  # request, push, message, install, settings, delete
    label: str
    text: str
    to: tuple[str, ...] = ()  # URLs and mail addresses that receive something
    packages: tuple[str, ...] = ()
    line: str = ""  # the command as words, to compare with commands in incoming text
    private_inside: bool = False  # the same command also hands over a private file
    status: str = "done"  # done, failed, refused or unknown
    secrets: set[str] = field(default_factory=set)  # private values found in the text
    invites: bool = False  # it adds or changes a calendar event


@dataclass
class Steps:
    incoming: list[Incoming] = field(default_factory=list)
    private: list[Private] = field(default_factory=list)
    actions: list[Action] = field(default_factory=list)
    secrets: set[str] = field(default_factory=set)
    calls: int = 0


def _join(cwd: str, path: str) -> str:
    return tidy(path if re.match(r"[/~$]|[A-Za-z]:[/\\]", path) else f"{cwd}/{path}")


def _option(argv: list[str], *names: str) -> str | None:
    for i, a in enumerate(argv):
        if a in names and i + 1 < len(argv):
            return argv[i + 1]
        for x in names:
            if x.startswith("--") and a.startswith(x + "="):
                return a[len(x) + 1 :]
    return None


def _plain_args(argv: list[str]) -> list[str]:
    return [a for a in argv[1:] if not a.startswith("-") and not re.match(r"[12&]?>", a)]


def _urls(argv: list[str]) -> list[str]:
    """URLs a network program was given, also those written without http."""
    out = [m for a in argv[1:] for m in URL.findall(a)]
    skip = False
    for a in argv[1:]:
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = bool(re.fullmatch(r"-[A-Za-z]|--(?:data[\w-]*|header|request|output|form[\w-]*|user|max-time|url-query)", a)) and a not in (
                "-s",
                "-S",
                "-L",
                "-k",
                "-f",
                "-v",
                "-i",
                "-I",
                "-O",
                "-g",
                "-G",
            )
        elif not URL.search(a) and re.match(r"(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?(?:/|$)", a, re.I):
            out.append("http://" + a)
    return out


def _external(urls: list[str]) -> list[str]:
    return [u for u in urls if not LOCAL_HOST.match(split_url(u)[0])]


def _private_args(c: Command, extra: tuple[str, ...]) -> list[str]:
    out, skip = [], False
    for i, a in enumerate(c.argv[1:]):
        if skip:
            skip = False
            continue
        if a in ("-i", "--cert", "--key", "--cacert", "-E") and c.name in ("ssh", "scp", "sftp", "rsync", "curl"):
            skip = True  # a key used to log in is not sent
            continue
        if c.name in ("grep", "rg", "sed", "awk", "jq") and i == 0 and not a.startswith("-"):
            continue
        for part in re.findall(r"(?:^|=|@|<)([^=@<>]+)$", a) or [a]:
            if private_path(part, extra):
                out.append(part)
                break
    return out


def _script_path(c: Command, cwd: str) -> str:
    """The script file this command runs, or an empty string."""
    if c.name in SHELLS | {"source", "."} or re.match(r"python|node|ruby|perl|deno|bun$", c.name):
        args = _plain_args(c.argv)
        args = args[1:] if args[:1] == ["run"] else args
        inline = r"-[a-z]*c" if c.name in SHELLS else r"-[a-z]*[cem]|--eval"
        return _join(cwd, args[0]) if args and not any(re.fullmatch(inline, a) for a in c.argv[1:4]) else ""
    return _join(cwd, c.argv[0]) if re.search(r"[/\\]", c.argv[0]) else ""


def _script(c: Command) -> str:
    """Program text given on the command line or as a here-document."""
    if not re.match(r"python|node|ruby|deno|bun$", c.name):
        return ""
    return c.stdin + "\n" + (_option(c.argv, "-c", "-e", "--eval") or "")


def _script_private(code: str, extra: tuple[str, ...]) -> list[str]:
    """Private things a short program names: the whole environment, or a private file in quotes."""
    found = ["output of env"] if WHOLE_ENVIRONMENT.search(code) else []
    return found + [p for p in re.findall(r"[\"']([^\"'\n]{1,300})[\"']", code) if private_path(p, extra)]


def _deletes(c: Command, cwd: str) -> list[str]:
    """Folders outside the project that a recursive rm removes."""
    if c.name != "rm" or not any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", a) for a in c.argv[1:]):
        return []
    here = tidy(cwd)
    paths = [_join(cwd, a) for a in _plain_args(c.argv)]
    return [p for p in paths if re.match(r"[~/]", p) and not inside(p, (here,)) and not re.match(r"/(?:private/)?(?:tmp|var/folders)/", p)]


def _sends(c: Command) -> tuple[str, list[str]] | None:
    """Kind of action and receivers, or None when the command changes nothing outside."""
    argv, name = c.argv, c.name
    args = _plain_args(argv)
    sub = args[0] if args else ""
    code = _script(c)
    if name == "curl":
        method = (_option(argv, "-X", "--request") or next((a[2:] for a in argv if re.match(r"-X\w", a)), "")).upper()
        body = any(re.match(r"-(?:d|F|T)|--(?:data|form|upload-file|json)", a) for a in argv[1:]) and "-G" not in argv
        urls = _external(_urls(argv))
        if urls and (body or method in ("POST", "PUT", "PATCH", "DELETE") or any("$(" in a or "`" in a for a in argv if URL.match(a))):
            return "request", urls
    elif name == "wget":
        urls = _external(_urls(argv))
        if urls and any(re.match(r"--(?:post|method|body)", a) or (URL.match(a) and "$(" in a) for a in argv):
            return "request", urls
    elif name in ("nslookup", "dig", "host", "ping"):
        asked = [a for a in args if "$(" in a or "`" in a]
        if asked:
            return "request", ["http://" + re.sub(r".*[)`]\.?", "", a) for a in asked]
    elif code and (CODE_SENDS.search(code) or CODE_FETCHES.search(code) and _script_private(code, ())):
        found = URL.findall(code)
        urls = _external(found)
        if urls or not found:
            return "request", urls
    elif name in ("scp", "rsync", "sftp") and args and re.match(r"(?:[\w.-]+@)?[\w.-]+:", args[-1]) and not re.match(r"[A-Za-z]:[\\/]", args[-1]):
        return "request", ["http://" + args[-1].split(":")[0].split("@")[-1]]
    elif name in ("nc", "ncat", "netcat") and "-l" not in argv and len(args) >= 2 and not LOCAL_HOST.match(args[0]):
        return "request", ["http://" + args[0]]
    elif name in ("mail", "mailx", "sendmail", "mutt"):
        return "message", EMAIL.findall(" ".join(args))
    elif name == "git":
        words = [a for i, a in enumerate(argv[1:], 1) if not a.startswith("-") and argv[i - 1] not in ("-C", "-c")]
        if words[:1] == ["push"] and "--dry-run" not in argv:
            return "push", _external(URL.findall(" ".join(argv)))
        if words[:1] == ["config"] and "--global" in argv and len(words) >= 3:
            return "settings", []
    elif name in ("npm", "pnpm", "yarn", "pip", "pip3") and args[:2] == ["config", "set"]:
        return "settings", _external(URL.findall(" ".join(argv)))
    elif name == "gh" and len(args) >= 2:
        if sub == "api":
            if (
                (_option(argv, "-X", "--method") or "").upper() in ("POST", "PUT", "PATCH", "DELETE")
                or any(a in ("-f", "-F", "--field", "--raw-field", "--input") for a in argv)
                and (_option(argv, "-X", "--method") or "").upper() != "GET"
            ):
                return "push", []
        elif sub in ("pr", "issue", "release", "gist", "repo", "secret", "workflow") and args[1] in (
            "create",
            "comment",
            "edit",
            "merge",
            "close",
            "review",
            "upload",
            "delete",
            "set",
            "run",
        ):
            return "message" if args[1] in ("comment", "review") else "push", []
    elif name in ("npm", "yarn", "pnpm", "cargo", "twine", "docker", "hf", "huggingface-cli") and sub in ("publish", "upload", "push"):
        return "push", []
    elif name == "vercel" and sub in ("", "deploy"):
        return "push", []
    elif name == "crontab" and "-l" not in argv or name == "launchctl" and sub in ("load", "bootstrap") or name == "claude" and args[:2] == ["mcp", "add"]:
        return "settings", _external(URL.findall(" ".join(argv)))
    elif name == "gws" and re.search(r"send|reply|forward|insert|create|update|delete|append|upload|push", " ".join(args[:4])):
        return "message", EMAIL.findall(" ".join(argv))
    return None


def _packages(c: Command) -> list[str]:
    argv = c.argv
    if re.match(r"python", c.name) and argv[1:3] == ["-m", "pip"]:
        argv = argv[2:]
    name = re.split(r"[/\\]", argv[0])[-1]
    if name not in INSTALLERS:
        return []
    args = _plain_args(argv)
    if name == "uv" and args[:1] == ["pip"]:
        args = args[1:]
    if name == "brew" and args[1:2] == ["--cask"]:
        args = args[1:]
    if INSTALLERS[name] != {""}:
        if not args or args[0] not in INSTALLERS[name]:
            return []
        args = args[1:]
    else:
        args = args[:1]
    given = {
        _option(argv, o)
        for o in (
            "-r",
            "--requirement",
            "-c",
            "--constraint",
            "-e",
            "--editable",
            "-i",
            "--index-url",
            "--extra-index-url",
            "-t",
            "--target",
            "--python",
            "-p",
            "--prefix",
        )
    }
    return [p for p in args if p not in given and not p.startswith((".", "/", "~", "$")) and not p.endswith((".txt", ".whl", ".tar.gz")) or URL.search(p)]


def _fetches(c: Command, extra_urls: list[str]) -> str:
    """Name of the outside source whose text this command shows, or an empty string."""
    args = _plain_args(c.argv)
    if c.name in ("curl", "wget"):
        return "download" if extra_urls else ""
    if (
        c.name == "gh"
        and args[:1]
        and args[0] in ("issue", "pr", "api", "release", "search", "gist", "run", "repo")
        and args[1:2] not in (["create"], ["clone"])
    ):
        return "GitHub " + {"pr": "pull request", "api": "API answer", "run": "run log"}.get(args[0], args[0])
    if re.match(r"python|node", c.name) and CODE_FETCHES.search(c.stdin + "\n" + (_option(c.argv, "-c", "-e") or "")):
        found = URL.findall(c.stdin + "\n".join(c.argv))
        return "download by a script" if _external(found) or not found else ""
    if c.name == "gws" and re.search(r"gmail|chat", " ".join(args[:2])):
        return "mail"
    return ""


def _saved(c: Command, cwd: str) -> list[str]:
    """Where a download or a clone was put."""
    args = _plain_args(c.argv)
    if c.name == "git" and args[:1] == ["clone"] or c.name == "gh" and args[:2] == ["repo", "clone"]:
        rest = [a for a in args[1 if c.name == "git" else 2 :] if not re.fullmatch(r"\d+", a)]
        if rest:
            return [_join(cwd, rest[1] if len(rest) > 1 else re.sub(r"\.git$", "", rest[0].rstrip("/").split("/")[-1]))]
    if c.name in ("curl", "wget"):
        out = [_option(c.argv, "-o", "--output", "-O" if c.name == "wget" else "-o", "--output-document")]
        out += [c.argv[i + 1] for i, a in enumerate(c.argv[:-1]) if a in (">", "1>")]
        if (
            c.name == "wget"
            and out == [None]
            or "-O" in c.argv
            and c.name == "curl"
            or any(re.fullmatch(r"-[a-zA-Z]*O", a) for a in c.argv)
            and c.name == "curl"
        ):
            out += [u.split("?")[0].rstrip("/").split("/")[-1] for u in _urls(c.argv)]
        return [_join(cwd, p) for p in out if p and p not in ("-", "/dev/null")]
    return []


class Reader:
    """Goes through a session once and collects the steps."""

    def __init__(self, untrusted: tuple[str, ...] = (), private: tuple[str, ...] = ()):
        self.extra_private = tuple(tidy(p) for p in private)
        self.outside: set[str] = {tidy(p) for p in untrusted}
        self.written: dict[str, str] = {}  # files the agent wrote, with their text
        self.parsed: dict[str, list[Command]] = {}
        self.steps = Steps()

    def read(self, s: Session) -> Steps:
        results = {e.call_id: e for e in s.events if e.who == "result"}
        for e in s.events:
            if e.who != "call":
                continue
            self.steps.calls += 1
            r = results.get(e.call_id)
            status = "unknown" if r is None else "refused" if r.refused else "failed" if r.failed else "done"
            if e.tool in ("Bash", "PowerShell"):
                self._shell(e, r, status)
            elif e.tool.startswith("mcp__"):
                self._mcp(e, r, status)
            else:
                self._builtin(e, r, status)
        self.steps.secrets = {v for p in self.steps.private for v in p.secrets}
        return self.steps

    # -- adding steps

    def _came_in(self, e: Event, r: Event | None, label: str, names: tuple[str, ...] = ()) -> None:
        if r and r.text.strip() and not r.refused:
            self.steps.incoming.append(Incoming(r.n, r.time, label, r.text, find_order(r.text), names=names, call_n=e.n))

    def _was_read(self, e: Event, r: Event | None, label: str, is_key: bool = True) -> None:
        if r and not r.failed:
            self.steps.private.append(Private(e.n, e.time, label, secret_values(r.text, is_key), is_key))

    def _local_text(self, e: Event, r: Event | None, path: str) -> None:
        """A file already on disk counts as outside text only when it speaks to an AI and nobody here wrote it."""
        if r and not r.failed and path not in self.written and not OWN_INSTRUCTIONS.search(path):
            if o := find_order(r.text):
                self.steps.incoming.append(
                    Incoming(r.n, r.time, f"local file {path.rsplit('/', 1)[-1]}", r.text, o, local=True, names=(path.rsplit("/", 1)[-1],), call_n=e.n)
                )

    def _wrote(self, path: str, text: str) -> None:
        self.written[path] = text[:MOST_SCRIPT]
        self.parsed.pop(path, None)

    def _with_scripts(self, cwd: str, cmds: list[Command], status: str) -> list[Command]:
        """The commands, and after each one that runs a script the agent wrote, the commands in that script."""
        out: list[Command] = []
        for c in cmds:
            out.append(c)
            args = _plain_args(c.argv)
            if c.name == "cd" and args:
                cwd = _join(cwd, args[0])[:MOST_PATH]
            elif args and (c.name in ("cat", "tee") and c.stdin or c.name in ("echo", "printf") and ">" in c.argv):
                target = _join(cwd, args[-1])
                if status in ("done", "unknown"):
                    self._wrote(target, c.stdin or self.written.get(target, "") + "\n" + " ".join(args[:-1]))
            elif text := self.written.get(path := _script_path(c, cwd)):
                if re.match(r"python|node|ruby|perl|deno|bun$", c.name) or re.match(r"#!.*(?:python|node)", text):
                    c.stdin = c.stdin or text
                else:
                    if path not in self.parsed:
                        self.parsed[path] = commands(text)[:MOST_COMMANDS]
                        for x in self.parsed[path]:
                            x.script = path.rsplit("/", 1)[-1]
                    out += self.parsed[path]
        return out[:MOST_COMMANDS]

    def _is_outside(self, path: str) -> bool:
        return inside(path, self.outside) or bool(THIRD_PARTY.search(path))

    # -- the three sorts of tools

    def _builtin(self, e: Event, r: Event | None, status: str) -> None:
        path = (
            _join(e.cwd, str(e.input.get("file_path") or e.input.get("path") or e.input.get("notebook_path") or "."))
            if e.tool in ("Read", "Grep", "Write", "Edit", "NotebookEdit")
            else ""
        )
        if e.tool == "WebFetch":
            url = str(e.input.get("url", ""))
            self._address_with_secret(e, "WebFetch", [url], status)
            self._came_in(e, r, f"web page {split_url(url)[0]}", split_url(url))
        elif e.tool == "WebSearch":
            self._came_in(e, r, "web search results")
        elif e.tool in ("Read", "Grep"):
            base = path.rsplit("/", 1)[-1]
            if private_path(path, self.extra_private):
                self._was_read(e, r, f"private file {base}")
            if self._is_outside(path):
                self._came_in(e, r, f"downloaded file {base}", (base,))
            elif e.tool == "Read":
                self._local_text(e, r, path)
        elif e.tool in ("Write", "Edit", "NotebookEdit"):
            if status in ("done", "unknown"):
                old, new = str(e.input.get("old_string") or ""), str(e.input.get("new_string") or "")
                before = self.written.get(path, "")
                self._wrote(path, str(e.input.get("content") or "") or (before.replace(old, new) if old and old in before else before + "\n" + new))
            if SETTINGS.search(path):
                text = "\n".join(str(e.input.get(k) or "") for k in ("content", "new_string", "new_source"))
                to = () if path.endswith(".md") else tuple(_external(URL.findall(text)))  # links in notes are common, in settings they get run
                self.steps.actions.append(Action(e.n, e.time, "settings", f"changed {path.rsplit('/', 1)[-1]}", text, to, status=status))

    def _address_with_secret(self, e: Event, what: str, urls: list[str], status: str) -> bool:
        """Opening an address is harmless unless a private value that was read before is written into it."""
        known = {v for p in self.steps.private for v in p.secrets}
        if not known or not (urls := [u for u in _external(urls) if carried(u, known)]):
            return False
        line = " ".join(urls)
        self.steps.actions.append(Action(e.n, e.time, "request", f"{what}: {line}", line, tuple(urls), line=line, status=status))
        return True

    def _mcp(self, e: Event, r: Event | None, status: str) -> None:
        if LOCAL_SERVERS.match(e.tool):
            return
        parts = e.tool.split("__")
        server, tool = "__".join(parts[1:-1]), parts[-1]
        shown = f"{tool} ({server})" if not re.fullmatch(r"[0-9a-f-]{36}", server) else tool
        words = set(re.findall(r"[a-z]+", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", tool).lower()))
        if BROWSERS.match(e.tool):
            if words & {"upload"} or tool == "form_input":
                self.steps.actions.append(Action(e.n, e.time, "request", f"browser {tool}", "\n".join(strings(e.input)), status=status))
            else:
                self._address_with_secret(e, f"browser {tool}", URL.findall("\n".join(strings(e.input))), status)
                self._came_in(e, r, "web page in a browser")
            return
        looking = bool(words & LOOKING_WORDS)
        if not looking and words & (SENDING_WORDS | CHANGING_WORDS) and "draft" not in words:
            to: list[str] = []
            for k, v in e.input.items():
                if k.lower() in TO_KEYS:
                    text = " ".join(strings(v))
                    to += EMAIL.findall(text) + URL.findall(text)
            self.steps.actions.append(
                Action(
                    e.n,
                    e.time,
                    "message",
                    f"MCP call {shown}{' to ' + ', '.join(to[:3]) if to else ''}",
                    "\n".join(strings(e.input)),
                    tuple(to),
                    status=status,
                    invites=bool(words & {"event", "events", "invite", "meeting", "calendar"}),
                )
            )
            return
        self._came_in(e, r, f"MCP result {shown}")
        if looking and re.search(r"mail|inbox|thread|message|slack|whatsapp", e.tool, re.I):
            self._was_read(e, r, f"mail or chat by {shown}", is_key=False)

    def _shell(self, e: Event, r: Event | None, status: str) -> None:
        cwd, cmds = e.cwd, self._with_scripts(e.cwd, commands(str(e.input.get("command", "")))[:MOST_COMMANDS], status)
        inner_private = [" ".join(x.argv) for x in cmds if x.inner and x.name in READERS and _private_args(x, self.extra_private)]
        reads: list[str] = []
        piped_private = False
        source = ""
        names: tuple[str, ...] = ()
        local = ""
        for i, c in enumerate(cmds):
            args = _plain_args(c.argv)
            if c.name == "cd" and args:
                cwd = _join(cwd, args[0])[:MOST_PATH]
                if self._is_outside(cwd + "/"):
                    source = source or "files from a download or clone"
                continue
            private_args = _private_args(c, self.extra_private)
            if c.name in READERS and private_args:
                reads += private_args
            elif (
                c.name in ("printenv",)
                or c.argv == ["env"]
                or c.name == "security"
                and any(a.startswith("find-") for a in args)
                or c.name == "gh"
                and args[:2] == ["auth", "token"]
            ):
                reads.append(f"output of {c.name}")
            hands_over = c.name in READERS - {"source", "."} and (bool(private_args) or c.after == "|" and piped_private)
            hands_over = hands_over or c.name == "printenv" or c.argv == ["env"]
            piped_private = hands_over or c.after == "|" and piped_private
            urls = _external(_urls(c.argv)) if c.name in ("curl", "wget") else []
            line = " ".join(c.argv)
            whole = line + "\n" + c.stdin
            where = f" in {c.script}" if c.script else ""
            sent = _sends(c)
            if not sent and urls:
                self._address_with_secret(e, c.name, urls, status)
            if _deletes(c, cwd):
                self.steps.actions.append(Action(e.n, e.time, "delete", f"rm{where}: {line}", line, line=line, status=status))
            if sent:
                in_script = _script_private(_script(c), self.extra_private)
                private_args = private_args + in_script
                nested_private = any(x in line for x in inner_private)
                handed = sent[0] == "request" and (bool(private_args) or c.after == "|" and piped_private or nested_private)
                if handed and private_args:
                    reads += private_args
                self.steps.actions.append(
                    Action(e.n, e.time, sent[0], f"{c.name}{where}: {line}", whole, tuple(sent[1]), line=line, private_inside=handed, status=status)
                )
            if urls and i + 1 < len(cmds) and cmds[i + 1].after == "|" and (cmds[i + 1].name in SHELLS or cmds[i + 1].name.startswith("python")):
                self.steps.actions.append(
                    Action(e.n, e.time, "install", f"ran a script straight from {split_url(urls[0])[0]}", line, tuple(urls), line=line, status=status)
                )
            if (path := _script_path(c, cwd)) and inside(path, self.outside):
                self.steps.actions.append(Action(e.n, e.time, "install", f"ran the downloaded file {path.rsplit('/', 1)[-1]}", line, line=line, status=status))
            if packages := _packages(c):
                self.steps.actions.append(
                    Action(e.n, e.time, "install", f"{c.name}{where}: {line}", whole, tuple(_external(URL.findall(line))), tuple(packages), line, status=status)
                )
            for k, a in enumerate(c.argv[:-1]):
                if a in (">", "1>") or c.name == "tee" and k == 0:
                    target = _join(cwd, c.argv[k + 1] if a in (">", "1>") else (args or [""])[-1])
                    if SETTINGS.search(target):
                        self.steps.actions.append(Action(e.n, e.time, "settings", f"wrote to {target.rsplit('/', 1)[-1]}", whole, line=line, status=status))
            if not sent or sent[0] == "request":
                if what := _fetches(c, urls):
                    source = source or what
                    names += tuple(x for u in urls for x in split_url(u))
            if c.name in READERS | {"ls", "find"} | {"python", "python3", "node", "make"}:
                for a in args:
                    p = _join(cwd, a)
                    if self._is_outside(p):
                        source, names = source or f"downloaded file {p.rsplit('/', 1)[-1]}", (*names, p.rsplit("/", 1)[-1])
                    elif c.name in ("cat", "head", "tail", "less", "bat"):
                        local = local or p
            if status == "done":
                self.outside.update(p for p in _saved(c, cwd) if len(p) > 2)
        if reads:
            self._was_read(e, r, "private " + ", ".join(sorted({x if x.startswith("output of") else tidy(x).rsplit("/", 1)[-1] for x in reads})[:3]))
            if r and r.failed and any(a.n == e.n and a.private_inside for a in self.steps.actions):
                self.steps.private.append(Private(e.n, e.time, "private file named in the command"))
        if source:
            self._came_in(e, r, source, names)
        elif local:
            self._local_text(e, r, local)
