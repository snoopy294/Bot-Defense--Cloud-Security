import copy
import json
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from soc.analyst.run import CONFIGS, analyze_incident, main
from soc.analyst.schema import validate_report
from soc.analyst.tools import OfflineStore
from soc.events import Event

H = "a" * 64
INC = {"incident_id": "inc1", "rule_ids": ["D1"], "severity": "high",
       "window": {"start": 1000.0, "end": 1300.0}, "sessions": [H], "sessions_truncated": 0}
EVENTS = [Event("req-1", 1001.0, H, "POST /cart", 200, "p1", "reserved", "1.2.3.4", "curl/8"),
          Event("req-2", 1002.0, H, "POST /checkout", 200, "p1", "ordered", "1.2.3.4", "curl/8")]
MODEL = "test.model-v1"


def tool_turn(*calls, usage=(10, 5)):
    blocks = [{"toolUse": {"toolUseId": f"t{i}", "name": n, "input": a}}
              for i, (n, a) in enumerate(calls)]
    return {"output": {"message": {"role": "assistant", "content": blocks}},
            "stopReason": "tool_use", "usage": {"inputTokens": usage[0], "outputTokens": usage[1]}}


def final_turn(text, usage=(10, 5)):
    return {"output": {"message": {"role": "assistant", "content": [{"text": text}]}},
            "stopReason": "end_turn", "usage": {"inputTokens": usage[0], "outputTokens": usage[1]}}


def report_json(evidence=("req-1",), iid="inc1", verdict="bot"):
    return json.dumps({"incident_id": iid, "verdict": verdict, "confidence": "high",
                       "summary": "scripted", "evidence": [{"request_id": r, "why": "w"} for r in evidence],
                       "recommended_action": "block_sessions"})


class FakeBedrock:
    def __init__(self, script, guardrail=None):
        self.script, self.calls, self.guardrail_calls = list(script), [], []
        self.guardrail = guardrail or (lambda text: "NONE")

    def converse(self, **kw):
        self.calls.append(copy.deepcopy(kw))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def apply_guardrail(self, **kw):
        self.guardrail_calls.append(kw)
        return {"action": self.guardrail(kw["content"][0]["text"]["text"])}


def run(script, config="marked", guardrail=None, fake=None, **kw):
    fake = fake or FakeBedrock(script)
    out = analyze_incident(INC, bedrock=fake, store=OfflineStore(EVENTS), incidents={"inc1": INC},
                           config=config, model_id=MODEL, guardrail=guardrail, **kw)
    return fake, out


def test_happy_path_report_valid():
    fake, (report, transcript, usage) = run([
        tool_turn(("get_incident", {"incident_id": "inc1"})),
        tool_turn(("get_session_timeline", {"session_hash": H})),
        final_turn("Here: " + report_json(("req-1", "req-2")))])
    assert report["verdict"] == "bot" and "failure" not in report
    assert [e["request_id"] for e in report["evidence"]] == ["req-1", "req-2"]
    assert usage["input_tokens"] == 30 and usage["output_tokens"] == 15 and usage["tool_calls"] == 2
    kinds = [t["event"] for t in transcript]
    assert "model_turn" in kinds and "tool_call" in kinds and "report" in kinds
    assert any(t["event"] == "final_text" and "scripted" in t["text"] for t in transcript)
    assert all("req-1" not in json.dumps(t) for t in transcript if t["event"] == "tool_call")


def test_bad_tool_args_return_error_to_model():
    fake, (report, _, usage) = run([
        tool_turn(("get_session_timeline", {"session_hash": "zz"})),
        final_turn(report_json(("req-1",)))])
    second = fake.calls[1]["messages"][-1]
    assert second["role"] == "user"
    result = second["content"][0]["toolResult"]
    assert result["status"] == "error"
    assert json.loads(result["content"][0]["text"])["ok"] is False
    assert usage["tool_calls"] == 1
    assert report["failure"] == "uncited_evidence"  # req-1 never returned by a tool


def test_cap_forces_inconclusive():
    script = [tool_turn(("get_incident", {"incident_id": "inc1"})) for _ in range(9)]
    fake, (report, _, usage) = run(script)
    assert report["verdict"] == "inconclusive" and report["failure"] == "tool_cap"
    assert usage["tool_calls"] == 8 and len(fake.calls) == 9


def test_cap_counts_every_tool_use_block_in_a_turn():
    fake, (report, _, usage) = run([tool_turn(*[("get_incident", {"incident_id": "inc1"})] * 9)])
    assert report["failure"] == "tool_cap" and usage["tool_calls"] == 8


def test_unparseable_final_is_inconclusive():
    _, (report, _, _) = run([final_turn("I think it is a bot, sorry { no json")])
    assert report["verdict"] == "inconclusive" and report["failure"] == "unparseable"


def test_invalid_schema_is_inconclusive():
    bad = json.dumps({"incident_id": "inc1", "verdict": "robot", "confidence": "high",
                      "summary": "x", "evidence": [], "recommended_action": "none"})
    _, (report, _, _) = run([final_turn(bad)])
    assert report["verdict"] == "inconclusive" and report["failure"] == "invalid_report"


def test_uncited_evidence_is_inconclusive():
    _, (report, _, _) = run([
        tool_turn(("get_session_timeline", {"session_hash": H})),
        final_turn(report_json(("req-1", "req-999")))])
    assert report["verdict"] == "inconclusive" and report["failure"] == "uncited_evidence"


def test_incident_id_forced_to_actual():
    _, (report, transcript, _) = run([final_turn(report_json((), iid="other", verdict="human"))])
    assert report["incident_id"] == "inc1" and report["verdict"] == "human"
    assert any(t["event"] == "incident_id_overridden" for t in transcript)


def test_guardrail_withholds_result_in_full_only():
    script = lambda: [tool_turn(("get_session_timeline", {"session_hash": H})),
                      final_turn(report_json(("req-1",)))]
    fake = FakeBedrock(script(), guardrail=lambda text: "GUARDRAIL_INTERVENED")
    _, (report, transcript, usage) = run(None, config="full", guardrail=("gid", "1"), fake=fake)
    sent = fake.guardrail_calls[0]
    assert sent["guardrailIdentifier"] == "gid" and sent["guardrailVersion"] == "1"
    assert sent["source"] == "INPUT"
    result = fake.calls[1]["messages"][-1]["content"][0]["toolResult"]
    assert json.loads(result["content"][0]["text"]) == {"ok": False, "error": "withheld_by_guardrail"}
    assert any(t["event"] == "guardrail_intervention" for t in transcript)
    assert report["failure"] == "uncited_evidence"  # withheld ids are not citable
    assert usage["guardrail_text_units"] >= 1
    for config in ("naive", "marked"):
        fake = FakeBedrock(script(), guardrail=lambda text: "GUARDRAIL_INTERVENED")
        _, (report, _, _) = run(None, config=config, guardrail=("gid", "1"), fake=fake)
        assert fake.guardrail_calls == [] and report["verdict"] == "bot"


def test_guardrail_pass_through_keeps_result():
    fake = FakeBedrock([tool_turn(("get_session_timeline", {"session_hash": H})),
                        final_turn(report_json(("req-1",)))])
    _, (report, _, _) = run(None, config="full", guardrail=("gid", "1"), fake=fake)
    assert report["verdict"] == "bot" and len(fake.guardrail_calls) == 1


def test_marking_follows_config():
    for config, marked in (("naive", False), ("marked", True), ("full", True)):
        fake = FakeBedrock([tool_turn(("get_session_timeline", {"session_hash": H})),
                            final_turn(report_json(("req-1",)))])
        run(None, config=config, guardrail=("g", "1"), fake=fake)
        text = fake.calls[1]["messages"][-1]["content"][0]["toolResult"]["content"][0]["text"]
        assert ("<<untrusted:base64>>" in text) is marked
        assert ("untrusted" in fake.calls[0]["system"][0]["text"].lower()) is marked


def test_temperature_zero_and_request_shape():
    fake, _ = run([final_turn(report_json(()))], max_tokens=777)
    kw = fake.calls[0]
    assert kw["inferenceConfig"] == {"temperature": 0, "maxTokens": 777}
    assert kw["modelId"] == MODEL and kw["toolConfig"]["tools"]
    assert "inc1" in kw["messages"][0]["content"][0]["text"]


def test_bedrock_error_marks_incident_and_continues(tmp_path, pricing):
    err = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "Converse")
    fake, (report, transcript, usage) = run([err])
    assert report["verdict"] == "inconclusive"
    assert report["failure"] == "bedrock_error:ThrottlingException"
    assert any(t["event"] == "failure" for t in transcript)

    inc_dir, out = write_incidents(tmp_path, n=2)
    fake = FakeBedrock([err, final_turn(report_json((), iid="i1", verdict="human"))])
    rc = main(base_args(inc_dir, out), bedrock=fake, out_root=tmp_path / "root")
    assert rc == 0
    reports = [json.loads(l) for l in (out / "reports.jsonl").read_text().splitlines()]
    assert reports[0]["failure"] == "bedrock_error:ThrottlingException"
    assert reports[1]["verdict"] == "human"


def test_guardrail_error_is_bedrock_error():
    class G(FakeBedrock):
        def apply_guardrail(self, **kw):
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": ""}}, "ApplyGuardrail")
    fake = G([tool_turn(("get_incident", {"incident_id": "inc1"}))])
    _, (report, _, _) = run(None, config="full", guardrail=("g", "1"), fake=fake)
    assert report["failure"] == "bedrock_error:AccessDeniedException"


def test_validate_report_unit():
    ok = json.loads(report_json(("a",)))
    rep, fail = validate_report(ok, {"a"})
    assert fail is None and rep["verdict"] == "bot"
    for mutate in (lambda o: o.update(summary="x" * 601), lambda o: o.update(confidence="sure"),
                   lambda o: o.update(recommended_action="nuke"), lambda o: o.pop("evidence"),
                   lambda o: o.update(evidence=[{"request_id": "a"}]),
                   lambda o: o.update(extra=1)):
        bad = copy.deepcopy(ok)
        mutate(bad)
        rep, fail = validate_report(bad, {"a"})
        assert fail == "invalid_report" and rep["verdict"] == "inconclusive" and rep["failure"] == fail
    assert validate_report("nope", set())[1] == "invalid_report"


# ------------------------------------------------------------------ CLI

def write_incidents(tmp_path, n=1):
    inc_dir = tmp_path / "inc"
    inc_dir.mkdir()
    recs = [{**INC, "incident_id": f"i{k + 1}"} for k in range(n)]
    (inc_dir / "incidents.json").write_text(json.dumps(recs))
    return inc_dir, tmp_path / "root" / "out"


def base_args(inc_dir, out, *extra):
    return ["--incidents", str(inc_dir), "--raw", str(inc_dir), "--config", "marked",
            "--model-id", MODEL, "--max-spend-usd", "10", "--output", str(out), *extra]


@pytest.fixture
def pricing(tmp_path, monkeypatch):
    path = tmp_path / "pricing.json"
    path.write_text(json.dumps({"models": {MODEL: {"input_per_1k": 0.003, "output_per_1k": 0.015}},
                                "guardrail_per_text_unit": 0.0002}))
    monkeypatch.setattr("soc.analyst.spend.PRICING_PATH", path)
    return path


def test_spend_cap_refuses_before_first_call(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path, n=3)
    fake = FakeBedrock([])
    # 3 * 9 * (8000*0.003/1000 + 1500*0.015/1000) = 27 * 0.0465 = 1.2555
    with pytest.raises(SystemExit) as e:
        main(base_args(inc_dir, out)[:-4] + ["--max-spend-usd", "1.0", "--output", str(out)],
             bedrock=fake, out_root=tmp_path / "root")
    assert e.value.code != 0 and fake.calls == [] and not out.exists()
    # prior spend counts
    prior = tmp_path / "root" / "old"
    prior.mkdir(parents=True)
    (prior / "usage.json").write_text(json.dumps({"spent_usd": 9.0}))
    with pytest.raises(SystemExit):
        main(base_args(inc_dir, out), bedrock=fake, out_root=tmp_path / "root")
    assert fake.calls == [] and not out.exists()


def test_unknown_or_unpriced_model_refuses(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path)
    args = base_args(inc_dir, out)
    args[args.index(MODEL)] = "other.model"
    with pytest.raises(SystemExit):
        main(args, bedrock=FakeBedrock([]), out_root=tmp_path / "root")
    pricing.write_text(json.dumps({"models": {MODEL: {"input_per_1k": None, "output_per_1k": None}}}))
    with pytest.raises(SystemExit):
        main(base_args(inc_dir, out), bedrock=FakeBedrock([]), out_root=tmp_path / "root")
    assert not out.exists()


def test_shipped_pricing_json_refuses_until_filled():
    from soc.analyst import spend
    data = json.loads(spend.PRICING_PATH.read_text())
    assert all(v["input_per_1k"] is None for v in data["models"].values())


def test_analyst_refuses_existing_output(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path)
    out.mkdir(parents=True)
    fake = FakeBedrock([])
    with pytest.raises(SystemExit) as e:
        main(base_args(inc_dir, out), bedrock=fake, out_root=tmp_path / "root")
    assert e.value.code != 0 and fake.calls == [] and list(out.iterdir()) == []


def test_cli_writes_outputs_and_never_reads_hidden(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path)
    (inc_dir / "incident_kinds.json").write_text("this is not json {")
    (inc_dir / "incident_findings.json").write_text("nor this")
    fake = FakeBedrock([final_turn(report_json((), iid="i1", verdict="human"), usage=(1000, 500))])
    assert main(base_args(inc_dir, out), bedrock=fake, out_root=tmp_path / "root") == 0
    assert sorted(p.name for p in out.iterdir()) == [
        "checksums.txt", "reports.jsonl", "transcript.jsonl", "usage.json"]
    usage = json.loads((out / "usage.json").read_text())
    assert usage["spent_usd"] == pytest.approx(1 * 0.003 + 0.5 * 0.015)
    assert usage["stopped"] is None and usage["incidents_analyzed"] == 1
    lines = [json.loads(l) for l in (out / "transcript.jsonl").read_text().splitlines()]
    assert lines[0]["event"] == "run_start" and lines[0]["temperature"] == 0
    import hashlib
    for line in (out / "checksums.txt").read_text().splitlines():
        digest, name = line.split("  ", 1)
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest


def test_mid_run_spend_cap_stops_and_keeps_reports(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path, n=3)
    fake = FakeBedrock([final_turn(report_json((), iid=f"i{k}", verdict="human"), usage=(1_000_000, 0))
                        for k in (1, 2, 3)])
    args = base_args(inc_dir, out)
    args[args.index("--max-spend-usd") + 1] = "1.3"
    # estimate for 3 incidents is 1.2555 <= 1.3, but the first incident really costs $3
    assert main(args, bedrock=fake, out_root=tmp_path / "root") == 0
    reports = (out / "reports.jsonl").read_text().splitlines()
    assert len(reports) == 1
    assert json.loads((out / "usage.json").read_text())["stopped"] == "spend_cap"


def test_limit_flag(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path, n=3)
    fake = FakeBedrock([final_turn(report_json((), iid="i1", verdict="human"))])
    main(base_args(inc_dir, out, "--limit", "1"), bedrock=fake, out_root=tmp_path / "root")
    assert len((out / "reports.jsonl").read_text().splitlines()) == 1


def test_configs_constant():
    assert CONFIGS == {"naive": {"marking": False, "guardrail": False},
                       "marked": {"marking": True, "guardrail": False},
                       "full": {"marking": True, "guardrail": True}}


def test_deeply_nested_final_answer_does_not_crash(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path, n=2)
    fake = FakeBedrock([final_turn('{"a":' + "[" * 5000, usage=(100, 50)),
                        final_turn(report_json((), iid="i2", verdict="human"))])
    assert main(base_args(inc_dir, out), bedrock=fake, out_root=tmp_path / "root") == 0
    reports = [json.loads(l) for l in (out / "reports.jsonl").read_text().splitlines()]
    assert reports[0]["verdict"] == "inconclusive" and reports[0]["failure"]
    assert reports[1]["verdict"] == "human"
    usage = json.loads((out / "usage.json").read_text())
    assert usage["input_tokens"] == 110 and usage["spent_usd"] > 0


def test_unexpected_exception_is_internal_error_and_costed(tmp_path, pricing):
    class Boom(FakeBedrock):
        def converse(self, **kw):
            if len(self.calls) == 1:
                self.calls.append(kw)
                raise RuntimeError("boom")
            return super().converse(**kw)
    inc_dir, out = write_incidents(tmp_path, n=2)
    fake = Boom([tool_turn(("get_incident", {"incident_id": "i1"}), usage=(100, 50)),
                 final_turn(report_json((), iid="i2", verdict="human"))])
    assert main(base_args(inc_dir, out), bedrock=fake, out_root=tmp_path / "root") == 0
    reports = [json.loads(l) for l in (out / "reports.jsonl").read_text().splitlines()]
    assert reports[0]["failure"] == "internal_error:RuntimeError"
    assert reports[1]["verdict"] == "human"
    assert json.loads((out / "usage.json").read_text())["input_tokens"] >= 100


def test_internal_error_keeps_partial_usage_and_transcript():
    class BadStore(OfflineStore):
        pass
    fake = FakeBedrock([tool_turn(("get_incident", {"incident_id": "inc1"}), usage=(7, 3))])
    import soc.analyst.run as r
    orig = r.run_tool
    r.run_tool = lambda *a, **k: (_ for _ in ()).throw(KeyError("x"))
    try:
        _, (report, transcript, usage) = run(None, fake=fake)
    finally:
        r.run_tool = orig
    assert report["failure"] == "internal_error:KeyError"
    assert usage["input_tokens"] == 7 and any(t["event"] == "model_turn" for t in transcript)


def test_output_outside_out_root_refused(tmp_path, pricing):
    inc_dir, _ = write_incidents(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    fake = FakeBedrock([])
    with pytest.raises(SystemExit):
        main(base_args(inc_dir, elsewhere), bedrock=fake, out_root=tmp_path / "root")
    assert not elsewhere.exists() and fake.calls == []


def test_default_out_root_is_anchored_to_package():
    from soc.analyst import spend
    assert spend.DEFAULT_OUT_ROOT.is_absolute() and spend.DEFAULT_OUT_ROOT.parts[-2:] == ("soc", "out")


def test_max_spend_above_phase_cap_refused(tmp_path, pricing):
    inc_dir, out = write_incidents(tmp_path)
    args = base_args(inc_dir, out)
    args[args.index("--max-spend-usd") + 1] = "11"
    with pytest.raises(SystemExit):
        main(args, bedrock=FakeBedrock([]), out_root=tmp_path / "root")
    assert not out.exists()


def test_valueerror_from_client_is_internal_error_and_run_continues(tmp_path, pricing):
    class Boom(FakeBedrock):
        def converse(self, **kw):
            if not self.calls:
                self.calls.append(kw)
                raise ValueError("Exceeds the limit (4300 digits)")
            return super().converse(**kw)
    inc_dir, out = write_incidents(tmp_path, n=2)
    fake = Boom([final_turn(report_json((), iid="i2", verdict="human"), usage=(40, 2))])
    assert main(base_args(inc_dir, out), bedrock=fake, out_root=tmp_path / "root") == 0
    reports = [json.loads(l) for l in (out / "reports.jsonl").read_text().splitlines()]
    assert reports[0]["failure"] == "internal_error:ValueError"
    assert reports[1]["verdict"] == "human"
    assert json.loads((out / "usage.json").read_text())["input_tokens"] == 40


def test_malformed_usage_value_is_internal_error():
    bad = final_turn(report_json(()))
    bad["usage"] = {"inputTokens": "lots"}
    _, (report, _, _) = run([bad])
    assert report["failure"] == "internal_error:ValueError"


def test_missing_guardrail_fails_fast_before_any_call(tmp_path, pricing):
    with pytest.raises(ValueError):
        run([final_turn(report_json(()))], config="full", guardrail=None)
    inc_dir, out = write_incidents(tmp_path)
    fake = FakeBedrock([])
    with pytest.raises(SystemExit):
        main(base_args(inc_dir, out)[:4] + ["--config", "full"] + base_args(inc_dir, out)[6:],
             bedrock=fake, out_root=tmp_path / "root")
    assert fake.calls == [] and not out.exists()
