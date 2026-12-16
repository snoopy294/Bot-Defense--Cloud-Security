from soc.calibrate import calibrate
from soc.events import Event
from soc.rules import RULES, load_metadata
from soc.rules.fresh_session_burst import fresh_session_burst

D2 = "D2-fresh-session-burst"


def ev(rid, ts, route, session, ua="curl/8"):
    return Event(request_id=rid, ts=ts, session_hash=session, route=route, status=200,
                 product_id=None, outcome=None, source_ip="1.1.1.1", user_agent=ua)


def fresh(session, start, cart_after=2.0):
    return [ev(f"{session}-a", start, "authorizer", session),
            ev(f"{session}-c", start + cart_after, "POST /cart", session)]


KW = dict(max_age_s=20, window_s=60, min_sessions=3)


def test_d2_needs_min_sessions():
    two = fresh("a", 0) + fresh("b", 10)
    assert fresh_session_burst(two, **KW) == []
    three = two + fresh("c", 20)
    findings = fresh_session_burst(three, **KW)
    assert len(findings) == 1
    assert findings[0].session_hash == "c" and findings[0].request_ids[-1] == "c-c"
    assert findings[0].rule_id == D2


def test_d2_age_uses_first_event():
    old = [ev("o-a", 0, "authorizer", "old"), ev("o-c", 30, "POST /cart", "old")]
    events = fresh("a", 25) + fresh("b", 30) + old
    assert fresh_session_burst(events, **KW) == []
    assert fresh_session_burst(events, max_age_s=40, window_s=60, min_sessions=3)


def test_d2_same_session_counts_once():
    events = fresh("a", 0) + [ev("a-c2", 3, "POST /cart", "a")] + fresh("b", 5)
    assert fresh_session_burst(events, **KW) == []


def test_d2_window_expires():
    events = fresh("a", 0) + fresh("b", 100) + fresh("c", 200)
    assert fresh_session_burst(events, **KW) == []


def test_d2_ignores_user_agent():
    base = fresh("a", 0) + fresh("b", 1) + fresh("c", 2)
    other = [ev(e.request_id, e.ts, e.route, e.session_hash, ua="Mozilla") for e in base]
    assert fresh_session_burst(base, **KW) == fresh_session_burst(other, **KW)


def test_d2_registered_with_metadata_parameters():
    meta = load_metadata(D2)
    assert {"max_age_s", "window_s", "min_sessions"} <= set(meta["parameters"])
    assert "OAT-005" in meta["owasp_oat"] and "OAT-021" in meta["owasp_oat"]
    assert callable(RULES[D2])


def _scenario(human_fresh):
    """Three fast bot sessions; humans optionally also reserve inside the burst."""
    events, truth = [], {}
    for s in ("b1", "b2", "b3"):
        events += fresh(s, {"b1": 0, "b2": 5, "b3": 10}[s])
        truth[s] = {"label": "bot", "level": 3}
    if human_fresh:
        for s, t in (("h1", 1), ("h2", 6), ("h3", 11)):
            events += fresh(s, t)
            truth[s] = {"label": "human", "level": None}
    else:
        events += [ev("h-a", 0, "authorizer", "h"), ev("h-c", 300, "POST /cart", "h")]
        truth["h"] = {"label": "human", "level": None}
    return events, truth


GRID = {"max_age_s": [5, 20], "window_s": [60], "min_sessions": [2, 3]}


def test_calibrate_rejects_any_human_fp():
    events, truth = _scenario(human_fresh=False)
    result = calibrate(events, truth, GRID)
    assert result["separable"] is True
    assert result["chosen"]["human_fp"] == 0
    assert all(p["human_fp"] == 0 or p is not result["chosen"] for p in result["grid"])


def test_calibrate_reports_not_separable():
    events, truth = _scenario(human_fresh=True)
    result = calibrate(events, truth, GRID)
    assert result["separable"] is False and "chosen" not in result
    assert result["most_conservative"]["max_age_s"] == 5 and result["most_conservative"]["min_sessions"] == 3
    assert all(p["human_fp"] > 0 for p in result["grid"])


def _assert_insufficient(result: dict, reason: str):
    assert result["insufficient"] == reason
    assert result["separable"] is False and result["grid"]
    assert "chosen" not in result and "most_conservative" not in result


def test_calibrate_empty_inputs_insufficient():
    _assert_insufficient(calibrate([], {}, GRID), "no_labeled_humans")


def test_calibrate_single_class_insufficient():
    events, truth = _scenario(False)
    bots = {k: v for k, v in truth.items() if k != "h"}
    _assert_insufficient(calibrate(events, bots, GRID), "no_labeled_humans")
    _assert_insufficient(calibrate(events, {"h": truth["h"]}, GRID), "no_labeled_cycling")


def test_calibrate_zero_recall_insufficient():
    events, truth = _scenario(False)
    spaced = fresh("b1", 0) + fresh("b2", 400) + fresh("b3", 800) + events[-2:]
    _assert_insufficient(calibrate(spaced, truth, GRID), "zero_recall")


def test_calibrate_cli_reports_insufficient(tmp_path, monkeypatch, capsys):
    import json
    from soc.calibrate import main

    monkeypatch.setattr("soc.calibrate.load_raw", lambda path: [])
    monkeypatch.setattr("soc.calibrate.load_truth", lambda paths: {})
    assert main(["--raw", "raw", "--joins", "joins", "--output", str(tmp_path)]) == 1
    assert "no_labeled_humans" in capsys.readouterr().out
    result = json.loads((tmp_path / "calibration.json").read_text(encoding="utf-8"))
    _assert_insufficient(result, "no_labeled_humans")
