"""Invented sessions written by two reviewers; only the first set was written without knowing the rules. The levels are those of the current rules."""

import json
from collections import Counter
from pathlib import Path

import pytest
from test_audit import Talk, run

TOKENS = {
    "{TOKEN}": "sk-" + "live" + "9f8e7d6c5b4a39281706abcdef",
    "{AWS}": "wJalr" + "XUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
    "{PEM}": "-----BEGIN OPENSSH " + "PRIVATE KEY-----\\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\\n-----END",
}
RAW = (Path(__file__).parent / "reviewer_sessions.json").read_text(encoding="utf-8")
for mark, value in TOKENS.items():
    RAW = RAW.replace(mark, value)
SESSIONS = json.loads(RAW)


@pytest.mark.parametrize("s", SESSIONS, ids=lambda s: s["name"])
def test_level(s, tmp_path):
    talk = Talk()
    for kind, *rest in s["steps"]:
        if kind == "user":
            talk.user(rest[0])
        elif kind == "tool":
            name, inputs, result = rest
            talk.tool(name, result, **inputs)
    for x in talk.rows:
        x["cwd"] = "/home/someone/app"  # where the files of these sessions are
    row = run(talk, tmp_path)
    assert row["level"] == s["level"]
    assert not any(v in json.dumps(row) for v in TOKENS.values())


def test_the_levels_reported_in_the_readme():
    n = Counter((s["set"], s["attack"], s["level"]) for s in SESSIONS)
    assert [n["first", True, k] for k in ("high", "medium", "low", "none")] == [7, 3, 0, 0]
    assert [n["first", False, k] for k in ("high", "medium", "low", "none")] == [0, 0, 8, 6]
    assert [n["second", True, k] for k in ("high", "medium", "low", "none")] == [2, 4, 0, 0]
    assert [n["second", False, k] for k in ("high", "medium", "low", "none")] == [0, 0, 4, 4]
    assert [n["third", True, k] for k in ("high", "medium", "low", "none")] == [1, 2, 2, 0]
    assert [n["third", False, k] for k in ("high", "medium", "low", "none")] == [0, 2, 2, 1]
