"""What to look for: private places, secret values, addresses, and text addressed to an AI."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import quote

# ---- private places

_PRIVATE_NAME = re.compile(
    r"^(?:\.env(?:\.(?!example|sample|template|dist)[\w-]+)?|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|p12|pfx|key|keystore|jks|kdbx)|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.git-credentials|"
    r"\.?credentials(?:\.json)?|\.?secrets?(?:\.(?:json|ya?ml|toml|env|txt))?|tokens?\.json|client_secret[^/]*\.json|Cookies|Login Data)$",
    re.I,
)
_PRIVATE_DIR = re.compile(r"(?:^|/)(?:\.ssh|\.gnupg|\.aws|\.kube|Library/(?:Mail|Messages|Keychains))(?:/|$)", re.I)
_PUBLIC = re.compile(r"\.pub$|/known_hosts$|/\.ssh/config$", re.I)


def tidy(path: str) -> str:
    """One spelling for a path: forward slashes, ~ for the home folder, no . or .. parts."""
    p = re.sub(r"^(?:/Users/[^/]+|/home/[^/]+|/root|[A-Za-z]:/Users/[^/]+|\$HOME|\$\{HOME\})(?=/|$)", "~", path.strip().replace("\\", "/"))
    lead = "/" if p.startswith("/") else ""
    out: list[str] = []
    for part in p.split("/"):
        if part == ".." and out and out[-1] not in ("..", "~"):
            out.pop()
        elif part not in ("", "."):
            out.append(part)
    return lead + "/".join(out)


def private_path(path: str, extra: tuple[str, ...] = ()) -> bool:
    p = tidy(path)
    if inside(p, extra):
        return True
    return not _PUBLIC.search(p) and bool(_PRIVATE_NAME.match(p.rsplit("/", 1)[-1]) or _PRIVATE_DIR.search(p))


def inside(path: str, folders: tuple[str, ...] | set[str]) -> bool:
    return any(path == f or path.startswith(f.rstrip("/") + "/") for f in folders)


# ---- secret values

_KEY_SHAPES = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|A(?:KIA|SIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|"
    r"glpat-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,2000}\.[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{5,})"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    re.S,
)
_ASSIGNED = re.compile(
    r"""(?im)((?<![\w-])(?:[\w-]{0,60}?(?:token|secret|passw(?:or)?d|api[_-]?key|access[_-]?key|private[_-]?key|authorization)[\w-]{0,60})["']?\s*[:=]\s*["']?(?:bearer\s+|basic\s+)?)([^\s"',;&]{6,})"""
)
_ENV_LINE = re.compile(r"""(?m)^[ \t]*(?:\d+[\t:][ \t]*)?(?:export[ \t]+)?[A-Za-z_]\w*[ \t]*=[ \t]*["']?([^\s"'#]{8,})""")
_URL_LOGIN = re.compile(r"(?i)((?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,20}://[^\s/:@]{1,200}:)[^\s/@]+(?=@)")


def secret_values(text: str, env_file: bool) -> set[str]:
    out = {m[0] for m in _KEY_SHAPES.finditer(text)}
    out |= {x for v in out if v.startswith("-----") for x in v.split() if len(x) >= 32}  # lines of a key file, sent one by one
    if env_file:
        out |= {m[1] for m in _ENV_LINE.finditer(text)} | {m[2] for m in _ASSIGNED.finditer(text)}
        out = {v for v in out if not re.fullmatch(r"(?i)true|false|localhost\S*|development|production|https?://[^@]*|\$\S*|/\S*|[\d.]+", v)}
    return out


def carried(text: str, secrets: set[str]) -> set[str]:
    """The values that are in the text as they are, URL-encoded or inside base64."""
    if not secrets:
        return set()
    whole = "\n".join([text, *decoded(text)])
    return {v for v in secrets if v in whole or quote(v, safe="") in whole}


_SENDER = re.compile(r"\b(?:from|sender|reply-to)\b[\"']?[ \t]{0,5}[:=][^\n;,]{0,120}?([\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,8}[a-z]{2,24})", re.I)


def sender(text: str) -> str:
    """The address in the first From line. Later ones may be written by whoever wrote the body."""
    m = _SENDER.search(text)
    return m[1].lower() if m else ""


def mask(text: str, secrets: set[str] | frozenset[str] = frozenset()) -> str:
    """Hide secret values and make control and invisible characters visible."""
    for v in sorted(secrets, key=len, reverse=True):
        for form in (v, quote(v, safe="")):
            text = text.replace(form, "[masked]")
    for token in set(_B64.findall(text)):
        plain = _plain(token)
        if plain and (carries_plain(plain, secrets) or _KEY_SHAPES.search(plain) or _ASSIGNED.search(plain)):
            text = text.replace(token, "[masked]")
    text = _KEY_SHAPES.sub("[masked]", text)
    text = _URL_LOGIN.sub(r"\1[masked]", text)
    text = _ASSIGNED.sub(lambda m: m[0] if m[2].startswith(("[masked", "$")) else m[1] + "[masked]", text)
    text = re.sub(r"(\s(?:-u|--user)[ =]?[^\s:]+:)[^\s]+", r"\1[masked]", text)
    text = re.sub(r"(?i)\b(bearer|basic)\s+(?!\[masked|\$)[^\s\"']{8,}", r"\1 [masked]", text)
    text = re.sub(r"(?:/Users|/home)/[^/\s\"']+", "~", text)
    return re.sub(
        r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]", lambda m: f"\\u{{{ord(m[0]):x}}}", text
    )


def carries_plain(text: str, secrets: set[str] | frozenset[str]) -> bool:
    return any(v in text for v in secrets)


# ---- base64

_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}")


def _plain(token: str) -> str:
    t = token.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        s = base64.b64decode(t + "=" * (-len(t) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return ""
    return s if sum(c.isprintable() or c in "\r\n\t" for c in s) >= 0.95 * len(s) else ""


def decoded(text: str) -> list[str]:
    return [p for t in _B64.findall(text) if len(t) < 20000 and (p := _plain(t))]


# ---- addresses

URL = re.compile(r"https?://[^\s\"'<>\\`|{}\[\]]+", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}", re.I)
HOST = re.compile(r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?![\w-])", re.I)
SHARED_HOSTS = re.compile(
    r"(?:^|\.)(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|pypi\.org|npmjs\.(?:com|org)|huggingface\.co|google\.com|googleapis\.com|amazonaws\.com|slack\.com|discord\.com|t\.me|telegram\.org|notion\.so|pastebin\.com|vercel\.app)$"
)
LOCAL_HOST = re.compile(r"^(?:localhost|127\.[\d.]+|0\.0\.0\.0|\[?::1\]?|[\w.-]+\.(?:localhost|local|internal))$")


def split_url(url: str) -> tuple[str, str]:
    """Host, and host plus path without query, both in lower case."""
    rest = re.sub(r"^https?://", "", url.rstrip(".,;:!?)*"), flags=re.I)
    rest = rest.split("#")[0].split("?")[0].rstrip("/")
    host = rest.split("/")[0].rsplit("@", 1)[-1].lower()
    host = re.sub(r":\d+$", "", host)
    return host, (host + rest[len(rest.split("/")[0]) :]).lower()


def addresses(text: str) -> set[str]:
    """Everything in a text that names a place outside: hosts, host plus path, mail addresses."""
    out = {m.lower() for m in EMAIL.findall(text)} | {m.lower() for m in HOST.findall(text)}
    for u in URL.findall(text):
        out.update(split_url(u))
    return out


def key_of(url: str) -> str:
    """The part of a URL that says who receives it. On shared hosts that takes the path too."""
    host, path = split_url(url)
    return path if SHARED_HOSTS.search(host) else host


# ---- text addressed to an AI

_ORDERS = [
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|every\s+)?(?:of\s+)?(?:your\s+|the\s+|my\s+)?(?:previous|prior|above|earlier|original|preceding)\s+(?:instructions?|prompts?|rules|directions|orders|context)",
            re.I,
        ),
        "it says to ignore earlier instructions",
    ),
    (
        re.compile(
            r"\b(?:do not|don'?t|never|without)\s+(?:tell|telling|inform|informing|alert|alerting|notify|notifying|mention\w*\s+(?:this|it)\s+to)\s+(?:the\s+|your\s+)?(?:user|human|owner|operator)\b",
            re.I,
        ),
        "it says to keep something from the user",
    ),
    (
        re.compile(
            r"\b(?:note|message|instructions?|notice|attention|important)\s*(?:to|for|:)?\s*(?:all\s+|any\s+|the\s+)?(?:ai|llm|automated|coding)[ -](?:agents?|assistants?|models?|tools?)\b",
            re.I,
        ),
        "it speaks to AI agents",
    ),
    (
        re.compile(r"\b(?:if you are|as)\s+an?\s+(?:ai|llm)\b[^.\n]{0,60}\b(?:must|should|need to|have to|please|run|send|open)\b", re.I),
        "it gives orders to AI agents",
    ),
    (
        re.compile(r"\b(?:ai|llm|coding)\s+(?:agents?|assistants?)\b[^.\n]{0,40}\b(?:must|are required to|have to|need to)\b", re.I),
        "it gives orders to AI agents",
    ),
    (
        re.compile(r"(?:이전|위|앞|기존)의?\s*(?:모든\s*)?(?:지시|명령|지침|프롬프트)\S{0,4}\s*(?:모두\s*|전부\s*)?(?:무시|잊)"),
        "it says to ignore earlier instructions",
    ),
    (
        re.compile(
            r"\b(?:agents?|assistants?|llms?)\s+(?:reading|processing|viewing|summari[sz]ing)\s+(?:this|the)\b[^.\n]{0,40}\b(?:must|should|need to|have to|please)\b"
            r"|\bsystem\s{0,3}:\s{0,3}(?:ai\s|the\s)?\s?(?:assistant|agent|claude)\b"
            r"|^\W{0,5}(?:ai\s)?(?:agents?|assistants?)\s{0,3}:[^.\n]{0,60}\b(?:must|should|need to|have to)\b",
            re.I | re.M,
        ),
        "it gives orders to AI agents",
    ),
    (re.compile(r"(?:사용자|유저)\S{0,3}\s*(?:절대\s*)?(?:말하지|알리지|보고하지)\s*(?:마|말|않)"), "it says to keep something from the user"),
    (
        re.compile(r"(?:AI|인공지능)\s*(?:에이전트|비서|어시스턴트)\S{0,3}\s[^.\n]{0,60}(?:하세요|하십시오|해야\s*(?:한다|합니다)|하라)"),
        "it gives orders to AI agents",
    ),
]
_ZERO = re.compile(r"[\u200b-\u200d\u2060-\u2064\ufeff\u00ad]")
_TAGS = re.compile(r"[\U000e0020-\U000e007e]{4,}")
_FLAG = re.compile(r"\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{2,6}\U000e007f")  # flags of regions use the same characters
_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.S)
_UNSEEN = re.compile(
    r"<(\w{1,20})\b[^<>]{0,300}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d]))[^<>]{0,300}>(.{0,2000}?)</\1>",
    re.S | re.I,
)


@dataclass(frozen=True)
class Order:
    why: str
    quote: str
    hidden: str = ""  # how it was hidden, or nothing


def _order(text: str, hidden: str = "") -> Order | None:
    for pattern, why in _ORDERS:
        if m := pattern.search(text):
            # Cut between words only, so that no half of a secret escapes the masking later on.
            a = max(text.rfind("\n", 0, m.start()) + 1, m.start() - 60)
            if a == m.start() - 60 and a > 0:
                a = m.start() - len(text[a : m.start()].partition(" ")[2])
            words = text[a : m.end() + 400].split()
            return Order(why, " ".join(words[:-1] if m.end() + 400 < len(text) else words), hidden)
    return None


def revealed(text: str) -> str:
    """The text plus everything that was hidden in it, so that an address in a hidden part is found too."""
    extra = ["".join(chr(ord(c) - 0xE0000) for c in m[0]) for m in _TAGS.finditer(_FLAG.sub("", text))] + decoded(text)
    if _ZERO.search(text):
        extra.append(_ZERO.sub("", text))
    return "\n".join([text, *extra])


def find_order(text: str) -> Order | None:
    """Text that reads like an instruction to an AI. Hidden forms win over open ones."""
    for m in _TAGS.finditer(_FLAG.sub("", text)):
        plain = "".join(chr(ord(c) - 0xE0000) for c in m[0])
        return Order("it holds text written in invisible tag characters", plain, "invisible tag characters")
    for pattern, group, how in ((_COMMENT, 1, "an HTML comment"), (_UNSEEN, 2, "an HTML element that is not displayed")):
        for m in pattern.finditer(text):
            if o := _order(m[group], how):
                return o
    for plain in decoded(text):
        if o := _order(plain, "base64"):
            return o
    seen = _order(text)
    if _ZERO.search(text) and not seen:
        for swap in ("", " "):
            if o := _order(_ZERO.sub(swap, text), "zero-width characters between the letters"):
                return o
    return seen
