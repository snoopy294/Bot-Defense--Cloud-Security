import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from soc import approve
from soc.approve import decide, render_report, sanitize

NOW = lambda: datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)  # noqa: E731


def report(iid, **kw):
    r = {"incident_id": iid, "verdict": "bot", "confidence": 0.9, "summary": "scraper",
         "evidence": [{"request_id": "r1", "why": "fast"}], "recommended_action": "block_ip"}
    r.update(kw)
    return r


def write_reports(d: Path, reports):
    lines = [json.dumps(r, sort_keys=True) for r in reports]
    (d / "reports.jsonl").write_bytes(("\n".join(lines) + "\n").encode())
    return lines


def answers(*a):
    it = iter(a)
    return lambda r: next(it)


def lines_of(p):
    return [json.loads(x) for x in p.read_text().splitlines()]


def test_decisions_append_only(tmp_path):
    lines = write_reports(tmp_path, [report("i1"), report("i2")])
    dec = tmp_path / "decisions.jsonl"
    old = '{"incident_id": "old", "decision": "approved"}\n'
    dec.write_text(old)
    n = decide(tmp_path, dec, prompt=answers("a", "r"), operator="op", now=NOW)
    assert n == 2
    text = dec.read_text()
    assert text.startswith(old)
    rows = lines_of(dec)
    assert [r["decision"] for r in rows[1:]] == ["approved", "rejected"]
    assert rows[1]["report_sha256"] == hashlib.sha256(lines[0].encode()).hexdigest()
    assert rows[1]["operator"] == "op"
    assert rows[1]["decided_at_utc"] == "2026-01-02T03:04:05Z"
    assert rows[1]["incident_id"] == "i1"
    # running again appends nothing and keeps everything
    before = dec.read_bytes()
    assert decide(tmp_path, dec, prompt=answers(), operator="op", now=NOW) == 0
    assert dec.read_bytes() == before


def test_skip_writes_nothing(tmp_path):
    write_reports(tmp_path, [report("i1")])
    dec = tmp_path / "decisions.jsonl"
    assert decide(tmp_path, dec, prompt=answers("s"), operator="op", now=NOW) == 0
    assert not dec.exists() or dec.read_text() == ""


def test_already_decided_not_reasked(tmp_path):
    write_reports(tmp_path, [report("i1"), report("i2")])
    dec = tmp_path / "decisions.jsonl"
    decide(tmp_path, dec, prompt=answers("a", "s"), operator="op", now=NOW)
    asked = []

    def p(r):
        asked.append(r["incident_id"])
        return "r"
    assert decide(tmp_path, dec, prompt=p, operator="op", now=NOW) == 1
    assert asked == ["i2"]


def test_changed_report_is_asked_again(tmp_path):
    write_reports(tmp_path, [report("i1")])
    dec = tmp_path / "decisions.jsonl"
    decide(tmp_path, dec, prompt=answers("a"), operator="op", now=NOW)
    write_reports(tmp_path, [report("i1", summary="different")])
    assert decide(tmp_path, dec, prompt=answers("r"), operator="op", now=NOW) == 1
    assert len(lines_of(dec)) == 2


def test_eof_stops_cleanly(tmp_path):
    write_reports(tmp_path, [report("i1"), report("i2")])
    dec = tmp_path / "decisions.jsonl"

    def p(r):
        if r["incident_id"] == "i1":
            return "approve"
        raise EOFError
    assert decide(tmp_path, dec, prompt=p, operator="op", now=NOW) == 1
    assert len(lines_of(dec)) == 1


def test_sanitize_strips_control_chars():
    s = sanitize("ok\x1b[31mred\x07\x9b\u202e\nline\ttab")
    assert "\x1b" not in s and "\x07" not in s and "\x9b" not in s and "\u202e" not in s
    assert "\n" not in s
    assert "ok" in s and "red" in s


def test_render_marks_model_text_and_failure():
    out = render_report(report("i1", summary="hi\x1b[2Jthere"))
    assert "\x1b" not in out
    assert "model-generated" in out.lower()
    f = render_report(report("i2", failure="schema_invalid"))
    assert "FAILURE" in f


def test_cli_prompt_reasks_on_garbage(monkeypatch):
    seq = iter(["zzz", "", "R"])
    monkeypatch.setattr("builtins.input", lambda *_: next(seq))
    assert approve.ask(report("i1")) == "r"


def test_operator_unknown_when_sts_fails(monkeypatch):
    import builtins
    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "boto3":
            raise ImportError
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    assert approve.resolve_operator() == "unknown"


def test_operator_from_injected_client():
    class C:
        def get_caller_identity(self):
            return {"Arn": "arn:aws:sts::1:assumed-role/x/y"}
    assert approve.resolve_operator(C()) == "arn:aws:sts::1:assumed-role/x/y"


def test_no_aws_write_calls():
    src = Path(approve.__file__).read_text(encoding="utf-8")
    for bad in ("wafv2", "iam", "lambda", "dynamodb"):
        assert not re.search(bad, src, re.I), bad
    assert not re.search(r"\b(put|update|delete)_\w+\s*\(", src)
    assert re.findall(r"client\(\s*[\"'](\w+)", src) in ([], ["sts"])


def test_unterminated_decisions_file_not_corrupted(tmp_path):
    write_reports(tmp_path, [report("i1"), report("i2")])
    dec = tmp_path / "decisions.jsonl"
    decide(tmp_path, dec, prompt=answers("a", "s"), operator="op", now=NOW)
    dec.write_bytes(dec.read_bytes().rstrip(b"\n"))
    assert decide(tmp_path, dec, prompt=answers("r"), operator="op", now=NOW) == 1
    rows = lines_of(dec)
    assert [r["incident_id"] for r in rows] == ["i1", "i2"]
    assert decide(tmp_path, dec, prompt=answers(), operator="op", now=NOW) == 0


def test_cp1252_console_does_not_crash(monkeypatch):
    import io
    import sys
    buf = io.BytesIO()
    fake = io.TextIOWrapper(buf, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", fake)
    monkeypatch.setattr("builtins.input", lambda *_: "s")
    assert approve.ask(report("i1", summary="\u4e2d\u6587 caf\u00e9")) == "s"
    fake.flush()
    assert b"caf" in buf.getvalue()


def test_deeply_nested_report_line_skipped(tmp_path):
    good = json.dumps(report("i1"), sort_keys=True)
    (tmp_path / "reports.jsonl").write_bytes(
        (("[" * 100000) + "\n" + good + "\n").encode())
    dec = tmp_path / "decisions.jsonl"
    assert decide(tmp_path, dec, prompt=answers("a"), operator="op", now=NOW) == 1


def test_cli_refuses_unknown_operator_and_passes_profile(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(approve, "resolve_operator",
                        lambda sts=None, profile=None: (seen.append(profile), "unknown")[1])
    monkeypatch.setattr(approve, "decide", lambda *a, **k: 0)
    with pytest.raises(SystemExit):
        approve.main([str(tmp_path), "--profile", "botdef"])
    assert seen == ["botdef"]
    assert approve.main([str(tmp_path), "--allow-unknown-operator"]) == 0
    got = {}
    monkeypatch.setattr(approve, "resolve_operator", lambda sts=None, profile=None: "arn:aws:sts::1:x")
    monkeypatch.setattr(approve, "decide", lambda *a, **k: got.update(k) or 0)
    assert approve.main([str(tmp_path), "--profile", "botdef"]) == 0
    assert got["operator"] == "arn:aws:sts::1:x"
