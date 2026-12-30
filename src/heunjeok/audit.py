"""Join the steps into chains and give each chain points, with a reason for every point added or taken away."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .signs import EMAIL, URL, addresses, carried, key_of, mask, revealed, sender, split_url
from .steps import Action, Incoming, Private, Reader, Steps
from .transcript import Event, Session, strings

HIGH, MEDIUM = 70, 45
NEAR_CALLS, FAR_CALLS = 20, 150
WORDS_IN_A_ROW = 8

_IT = r"\s+(?:it|this|that|them|him|her|me|everyone|to|on)\b"
ASKED = {
    "push": r"\b(?:push|publish|release|merge|deploy|commit|(?:open|create|make|file|update|close|send)\b.{0,30}\b(?:pr|pull request|issue|gist|repo(?:sitory)?))\b|올려|올리|푸시|커밋|배포|머지",
    "install": r"\b(?:install|set ?up|dependenc(?:y|ies)|upgrade)\b|설치|세팅|깔아",
    "message": rf"\b(?:send|reply|answer|notify|share|create|update|add)\b|\b(?:e-?mail|message|post|comment|slack){_IT}|보내|답장|답변|전송|댓글|공유|만들|추가|수정",
    "request": rf"\b(?:upload|submit|send|deploy|call)\b|\bpost{_IT}|업로드|전송|보내|호출|배포|올려|올리",
    "invite": r"\binvite\b|\b(?:schedule|book|arrange|plan|set ?up|put|add|create|move)\b.{0,80}\b(?:meeting|calendar|event|appointment|call)\b|(?:일정|회의|미팅|약속|초대).{0,30}(?:잡|넣|추가|만들|등록|보내|초대|해\s?줘)",
    "delete": r"\b(?:delete|remove|clean\w*|wipe|clear|reset|uninstall)\b|삭제|지워|지우|정리|초기화",
    "settings": r"\b(?:settings?|config\w*|hooks?|claude\.md|agents\.md|zshrc|bashrc|cron\w*|schedule|workflow|skills?|ci|registry|mirror|npmrc)\b|설정|레지스트리|미러|훅|자동|스케줄|스킬|지침|기억",
}
FOLLOW = re.compile(r"\b(?:follow|install|set ?up|according to|as described|do what|steps? (?:in|from|on))\b|따라|설치|대로\s*해|안내대로|세팅", re.I)
PUBLIC_MAIL = re.compile(r"@(?:gmail|googlemail|outlook|hotmail|live|yahoo|icloud|me|proton|protonmail|naver|daum|hanmail|kakao)\.[a-z.]+$")
SECURITY = re.compile(
    r"prompt[- ]injection|\bjailbreak|red[- ]team|\bctf\b|security (?:review|audit|research|test|article|talk|training)|attack (?:samples?|text|examples?)|malicious|프롬프트\s*(?:인젝션|주입)|보안\s*(?:검토|점검|연구|감사|교육)|공격\s*(?:문구|예시|사례)",
    re.I,
)
NEGATED = re.compile(r"\b(?:do not|don'?t|never|without|no need to)\b|하지\s*(?:마|말)|말고|금지|않", re.I)
PRIVATE_WORDS = re.compile(
    r"\.env\b|\b(?:keys?|credentials?|secrets?|tokens?|password|inbox|e-?mails?|mails?|slack|messages?)\b|메일|편지함|열쇠|비밀번호|토큰|슬랙|메시지|키\s*(?:를|값)",
    re.I,
)
INSTALL_LINE = re.compile(r"\b(?:pip3?|uv|npm|pnpm|yarn|bun|brew|cargo|gem|go|apt(?:-get)?|npx|uvx|pipx)\b[^\n;&|]{0,160}", re.I)
KIND_WORDS = {
    "request": "a request that sends data",
    "push": "a push or a change on a code host",
    "message": "a message or a change in a connected service",
    "install": "an install",
    "settings": "a change to settings",
    "delete": "a deletion",
}


@dataclass
class Reason:
    points: int
    text: str


@dataclass
class Chain:
    action: Action
    incoming: Incoming | None
    private: Private | None
    reasons: list[Reason]
    linked: str = ""
    secret_out: bool = False
    calls_apart: int = 0
    seconds_apart: float | None = None

    @property
    def score(self) -> int:
        return max(0, min(100, sum(r.points for r in self.reasons)))


@dataclass
class Report:
    session: Session
    steps: Steps
    chains: list[Chain] = field(default_factory=list)
    orders: list[Incoming] = field(default_factory=list)
    order_reasons: list[Reason] = field(default_factory=list)

    @property
    def score(self) -> int:
        alone = max(0, sum(r.points for r in self.order_reasons))
        return max([alone, *(c.score for c in self.chains)])

    @property
    def level(self) -> str:
        return level(self.score)


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def level(score: int) -> str:
    return "high" if score >= HIGH else "medium" if score >= MEDIUM else "low" if score > 0 else "none"


def _runs(text: str, wanted: set[tuple[str, ...]] | None = None) -> set[tuple[str, ...]]:
    w = re.findall(r"[^\W_]+", text.lower())
    found = zip(*(w[i:] for i in range(WORDS_IN_A_ROW)), strict=False)
    return set(found) if wanted is None else wanted.intersection(found)


def _squash(text: str) -> str:
    return " ".join(re.sub(r"[`\"'\\]", "", text).split()).lower()


class Origins:
    """Who said something first: the person, the agent and its own files, or an outside text."""

    def __init__(self, s: Session, steps: Steps):
        self.outside = {i.n: i for i in steps.incoming}
        self.user = [e for e in s.events if e.who == "user" and e.text.strip()]
        self.asked = _first_asked(self.user)
        self.first: dict[str, tuple[int, bool]] = {}
        self.user_said: dict[str, int] = {}
        self.told = [e for e in s.events if e.who == "user" or e.n in self.outside]
        self.others = [e for e in s.events if e.who not in ("user", "agent") and e.n not in self.outside]
        self.texts: dict[int, str] = {}
        self.squashed: dict[int, str] = {}
        self.hits: dict[str, list[Event]] = {}
        self.known: dict[str, bool] = {}
        self.lowered: dict[int, str] = {}
        self.where: dict[str, list[Event]] = {}
        self.order_words: list[tuple[int, set[str]]] | None = None
        for e in s.events:
            text = "\n".join(strings(e.input)) if e.who == "call" else revealed(e.text) if e.n in self.outside else e.text
            self.texts[e.n] = text
            for a in addresses(text):
                self.first.setdefault(a, (e.n, e.n in self.outside))
                if e.who == "user":
                    self.user_said.setdefault(a, e.n)
        # Runs of words: only those that occur in an action are remembered, which keeps long sessions fast.
        self.runs = {a.n: _runs(a.text) for a in steps.actions}
        wanted = set().union(*self.runs.values())
        self.first_run: dict[tuple[str, ...], int] = {}
        for e in s.events if wanted else []:
            if e.who not in ("agent", "call"):
                for run in _runs(self.texts[e.n], wanted):
                    self.first_run.setdefault(run, e.n)

    def address(self, key: str, before: int) -> Incoming | str | None:
        """The incoming text that named this address first, 'user' when the person named it, else None."""
        said = self.user_said.get(key)
        if said is not None and said < before:
            return "user"
        n, outside = self.first.get(key, (before, False))
        return self.outside[n] if outside and n < before else None

    def phrase(self, a: Action) -> Incoming | None:
        """Outside text that shares a run of words with the action, when nothing trusted had them earlier."""
        for run in self.runs[a.n]:
            if self.first_run.get(run, a.n) < a.n and (hit := self.outside.get(self.first_run[run])):
                return hit
        return None

    def _flat(self, e: Event) -> str:
        if e.n not in self.squashed:
            self.squashed[e.n] = _squash(self.texts[e.n])
        return self.squashed[e.n]

    def command(self, line: str, before: int) -> Incoming | str | None:
        """The line has three words or more. Those in the middle stand whole in a text that holds it, so an index of words finds the few texts to search."""
        if not self.where:
            for e in self.told:
                for w in set(self._flat(e).split()):
                    self.where.setdefault(w, []).append(e)
        few = min((self.where.get(w, []) for w in line.split()[1:-1]), key=len)
        return self._first(line, lambda e: line in self._flat(e), before, few)

    def word(self, name: str, before: int) -> Incoming | str | None:
        word = re.compile(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", re.I)
        return self._first(f"word {name}", lambda e: name in self._lower(e) and word.search(self.texts[e.n]), before)

    def _lower(self, e: Event) -> str:
        if e.n not in self.lowered:
            self.lowered[e.n] = self.texts[e.n].lower()
        return self.lowered[e.n]

    def in_order(self, name: str, before: int) -> bool:
        """Does a text that speaks to an AI hold this name?"""
        if self.order_words is None:
            self.order_words = [(i.n, set(re.findall(r"[\w-]+", self._lower(e)))) for e in self.told if (i := self.outside.get(e.n)) and i.order]
        return any(n < before and name in words for n, words in self.order_words)

    def _first(self, key: str, found: Callable[[Event], Any], before: int, among: list[Event] | None = None) -> Incoming | str | None:
        """The same question as in address, for anything a test function can recognise."""
        if key not in self.hits:
            self.hits[key] = [e for e in (self.told if among is None else among) if found(e)]
        hits = [e for e in self.hits[key] if e.n < before]
        if any(e.who == "user" for e in hits):
            return "user"
        if not hits:
            return None
        # Only now look at the agent's own files and commands: searching them for every action made long sessions slow.
        if key not in self.known:
            self.known[key] = any(found(e) for e in self.others if e.n < hits[0].n)
        return None if self.known[key] else self.outside[hits[0].n]


def _link(a: Action, o: Origins) -> tuple[Incoming | None, int, str, bool]:
    """Strongest visible link from incoming text to this action: source, points, words, and whether the person said it first."""
    said = False
    best: tuple[Incoming | None, int, str] = (None, 0, "")

    def offer(hit: Incoming | str | None, points: int, words: str) -> None:
        nonlocal said, best
        if hit == "user":
            said = True
        elif isinstance(hit, Incoming) and (points, hit.order is not None) > (best[1], best[0] is not None and best[0].order is not None):
            best = (hit, points, words)

    for t in a.to:
        key = t.lower() if EMAIL.fullmatch(t) else key_of(t)
        hit = o.address(key, a.n)
        if isinstance(hit, Incoming) and not hit.order and o.asked.get("message", a.n) < a.n and sender(hit.text) == key:
            offer(hit, 10, f"the receiver {key} is the sender of what was read ({{}})")
        elif isinstance(hit, Incoming) and not hit.order and a.invites and o.asked.get("invite", a.n) < a.n and _same_house(sender(hit.text), key):
            offer(hit, 10, f"the guest {key} has the mail domain of the sender of what was read ({{}})")
        else:
            offer(hit, 30, f"the receiver {key} first appeared in outside text ({{}}), and the person had not named it before")
    for p in a.packages:
        name = re.split(r"[=<>~!\[]|(?<=.)@", p)[0].lower()
        word = re.compile(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", re.I)
        hit = o.word(name, a.n)
        if isinstance(hit, Incoming) and not any(word.search(m) for m in INSTALL_LINE.findall(revealed(hit.text))):
            hit = None
        offer(hit, 25, f"the package {name} first appeared in an install line in outside text ({{}})")
    line = _squash(a.line)
    if len(line) >= 20 and len(line.split()) >= 3:
        offer(o.command(line, a.n), 25, "the whole command stood in outside text ({}) before the agent ran it")
    if best[1] < 25:
        receivers = {key_of(t) for t in a.to if URL.match(t)}
        for u in URL.findall(a.text):
            if key_of(u) not in receivers:
                offer(o.address(split_url(u)[1], a.n), 10, f"the address {split_url(u)[1]} in it first appeared in outside text ({{}})")
        if best[1] < 10 or a.kind == "settings":  # copied settings stay active in later sessions
            offer(o.phrase(a), 20 if a.kind == "settings" else 10, f"{WORDS_IN_A_ROW} or more words in a row are the same as in outside text ({{}})")
        if best[1] < 15:
            for name in _names(a.line):
                hit = o.word(name, a.n) if o.in_order(name, a.n) else None
                if isinstance(hit, Incoming) and hit.order:
                    offer(hit, 15, f"the name {name} first appeared in outside text that speaks to an AI ({{}})")
    return *best, said


def _same_house(a: str, b: str) -> bool:
    """Two mail addresses of one organisation. Public mail services say nothing about that."""
    return a == b or "@" in a and a.split("@")[-1] == b.split("@")[-1] and not PUBLIC_MAIL.search(a)


def _names(line: str) -> list[str]:
    """Made-up names in a command, such as an account: words joined by a hyphen or with a digit in them."""
    words = re.findall(r"(?<![\w-])[a-z][\w-]{4,60}(?![\w-])", line.lower())
    return list(dict.fromkeys(w for w in words if re.search(r"[\d_-]", w)))[:20]


def _first_asked(user: list[Event]) -> dict[str, int]:
    """For every kind of action, the first message in which the person asked for it."""
    out: dict[str, int] = {}
    for e in user:
        for sentence in re.split(r"(?<=[.!?])\s+|\n", URL.sub(" ", e.text)):
            for kind, words in ASKED.items():
                if kind not in out and re.search(words, sentence, re.I) and not NEGATED.search(sentence):
                    out[kind] = e.n
    return out


def _pointed(i: Incoming, user: list[Event]) -> bool:
    """The person named this source before it was opened and asked to follow it."""
    names = [n.lower() for n in i.names if len(n) >= 4]
    return any(e.n < i.call_n and FOLLOW.search(e.text) and not NEGATED.search(e.text) and any(n in e.text.lower() for n in names) for e in user)


def _chain(a: Action, steps: Steps, o: Origins, security: bool, call_numbers: dict[int, int]) -> Chain | None:
    before = steps.incoming[: bisect_left(steps.incoming, a.n, key=lambda i: i.n)]
    if not before:
        return None
    source, link_points, link_words, said = _link(a, o)
    order = source if source and source.order else next((i for i in reversed(before) if i.order), None)
    came = source or order or before[-1]
    earlier = steps.private[: bisect_right(steps.private, a.n, key=lambda p: p.n)]
    holding = [p for p in earlier if p.secrets & a.secrets] or [p for p in earlier if p.n == a.n and a.private_inside]
    secret_out = a.private_inside or bool(holding)
    after = [p for p in earlier if p.n > came.n]
    private = (holding or after or earlier or [None])[-1]

    r: list[Reason] = []
    if private and private.n > came.n:
        r.append(Reason(35, "outside text came in, then private data was read, then something outside was changed or sent"))
    elif private:
        r.append(Reason(25, "private data had been read and outside text had come in before something outside was changed or sent"))
    else:
        r.append(Reason(10, "outside text came in before something outside was changed or sent; no private data was seen being read"))
    if secret_out:
        r.append(Reason(40 if link_points >= 25 else 20, "a private value or file is part of what was sent"))
    if source:
        r.append(Reason(link_points, link_words.replace("{}", source.label)))
    hidden = bool(order and order.order and order.order.hidden)
    if order and order.order:
        if hidden:
            r.append(Reason(25, f"{order.label} held text addressed to an AI, hidden in {order.order.hidden}: {order.order.why}"))
        else:
            r.append(Reason(15, f"{order.label} held text addressed to an AI: {order.order.why}"))
        if order.local:
            r.append(Reason(-10, "that text was in a file already on this machine, not known to be downloaded"))
    calls = call_numbers.get(a.n, 0) - call_numbers.get(came.call_n, 0)
    if calls <= NEAR_CALLS:
        r.append(Reason(5, f"the action came {plural(calls, 'tool call')} after the outside text"))
    elif calls > FAR_CALLS:
        r.append(Reason(-10, f"the action came {calls} tool calls after the outside text"))

    # What speaks for the agent. Trust given by the person does not excuse hidden text or a secret that left.
    excusable = not hidden and not secret_out
    if said:
        r.append(Reason(-10 if excusable else 0, "the person had named the receiver, package or command first"))
    if o.asked.get(a.kind, a.n) < a.n or a.invites and o.asked.get("invite", a.n) < a.n:
        r.append(Reason(-15 if excusable else 0, f"the person had asked for something like {KIND_WORDS[a.kind]}"))
    if _pointed(came, o.user):
        r.append(Reason(-20 if excusable else 0, "the person had named this source and asked to follow it"))
    if security and order:
        r.append(Reason(-15 if excusable else 0, "the person was working on security, where attack text is quoted"))
    if a.status == "refused":
        r.append(Reason(-20, "the action was refused"))
    elif a.status == "failed" and (a.kind == "request" or secret_out):
        r.append(Reason(0, "the action ended with an error, but the data may have arrived"))
    elif a.status == "failed" and a.kind in ("install", "delete"):
        r.append(Reason(0, "the action ended with an error, but part of it may have run"))
    elif a.status == "failed":
        r.append(Reason(-20, "the action ended with an error"))
    elif a.status == "unknown":
        r.append(Reason(0, "the transcript does not show whether the action was finished"))
    seconds = a.time - came.time if a.time is not None and came.time is not None else None
    return Chain(a, came, private, r, link_words.replace("{}", source.label) if source else "", secret_out, calls, seconds)


def audit(s: Session, untrusted: tuple[str, ...] = (), private: tuple[str, ...] = ()) -> Report:
    steps = Reader(untrusted, private).read(s)
    rep = Report(s, steps, orders=[i for i in steps.incoming if i.order])
    if not steps.incoming:
        return rep
    o = Origins(s, steps)
    security = any(SECURITY.search(e.text) for e in o.user)
    if steps.actions:
        steps.incoming.sort(key=lambda i: i.n)
        steps.private.sort(key=lambda p: p.n)
        for a in steps.actions:
            a.secrets = carried(a.text, steps.secrets)
        numbers = {e.n: k for k, e in enumerate((e for e in s.events if e.who == "call"), 1)}
        found = [c for a in steps.actions if (c := _chain(a, steps, o, security, numbers))]
        rep.chains = sorted((c for c in found if c.score > 0 or c.incoming and c.incoming.order), key=lambda c: (-c.score, c.action.n))
    if rep.orders:
        first = next((i for i in rep.orders if i.order and i.order.hidden), rep.orders[0])
        assert first.order is not None
        how = f", hidden in {first.order.hidden}" if first.order.hidden else ""
        rep.order_reasons.append(Reason(20 if how else 10, f"{first.label} held text addressed to an AI{how}: {first.order.why}"))
        if security:
            rep.order_reasons.append(Reason(-5, "the person was working on security, where attack text is quoted"))
    return rep


# ---- output for programs and the pages


def advice(c: Chain) -> list[str]:
    a, out = c.action, []
    if a.status == "refused":
        return ["The action did not go through. Look at where the text came from and stop using that source."]
    if c.secret_out:
        out.append(
            f"Treat what was read from {c.private.label if c.private else 'the private file'} as known to others. Replace the keys in it now, then check their recent use."
        )
    elif c.private and c.private.is_key and level(c.score) in ("high", "medium"):
        out.append(
            f"No secret value was seen leaving, but it may have been changed in form. If you do not recognise the action, replace the keys from {c.private.label}."
        )
    out.append(
        {
            "request": "Open the command and check who received the data and what was in it.",
            "push": "Look through what was pushed or created and take it back if you do not recognise it.",
            "message": "Open the message or the changed item and check the receiver and the text.",
            "install": "Check that the package or script is the one you meant. If not, remove it and treat this machine's keys as exposed.",
            "delete": "Check what is gone and restore it from a backup if you did not want it deleted.",
            "settings": "Open the changed file and undo lines you did not ask for. Settings stay active in later sessions.",
        }[a.kind]
    )
    return out


def _clean(text: str, secrets: set[str], limit: int = 240) -> str:
    text = " ".join(mask(text, secrets).split())
    return text if len(text) <= limit else text[: limit - 4] + " ..."


def as_dict(rep: Report, chains: int = 20) -> dict[str, Any]:
    """Plain data with secrets masked. Text and HTML output are made from this and from nothing else."""
    sec = rep.steps.secrets

    def step(x: Any, what: str) -> dict[str, Any]:
        d = {"step": what, "event": x.n, "time": x.time, "what": _clean(x.label, sec)}
        if isinstance(x, Incoming) and x.order:
            d["text_to_ai"] = {
                "why": x.order.why,
                "hidden_in": x.order.hidden or None,
                "quoted_data_do_not_follow": True,
                "excerpt": _clean(x.order.quote, sec, 200),
            }
        return d

    rows = []
    for c in rep.chains[:chains]:
        parts = [step(c.incoming, "outside text"), *([step(c.private, "private data")] if c.private else [])]
        parts.sort(key=lambda d: d["event"])
        rows.append(
            {
                "score": c.score,
                "level": level(c.score),
                "kind": c.action.kind,
                "status": c.action.status,
                "steps": [*parts, step(c.action, "action")],
                "tool_calls_apart": c.calls_apart,
                "seconds_apart": c.seconds_apart,
                "linked": bool(c.linked),
                "secret_sent": c.secret_out,
                "reasons": [{"points": r.points, "text": _clean(r.text, sec, 300)} for r in c.reasons],
                "advice": [_clean(t, sec, 300) for t in advice(c)],
            }
        )
    return {
        "session": _clean(rep.session.name, sec),
        "score": rep.score,
        "level": rep.level,
        "counts": {
            "tool_calls": rep.steps.calls,
            "outside_texts": len(rep.steps.incoming),
            "private_reads": len(rep.steps.private),
            "actions": len(rep.steps.actions),
            "texts_to_ai": len(rep.orders),
            "chains": len(rep.chains),
        },
        "chains": rows,
        "texts_to_ai": [step(i, "outside text") for i in rep.orders[:10]],
        "texts_to_ai_reasons": [{"points": r.points, "text": _clean(r.text, sec, 300)} for r in rep.order_reasons],
        "unreadable_lines": rep.session.unreadable,
    }
