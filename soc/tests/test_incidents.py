import json

import pytest

from soc.events import Event
from soc.incidents import analyst_records, build_incidents, main
from soc.rules import Finding

D1 = "D1-cart-without-product-view"
D2 = "D2-fresh-session-burst"
SEV = {D1: "medium", D2: "low"}


def ev(rid, ts, session, route="POST /cart"):
    return Event(request_id=rid, ts=ts, session_hash=session, route=route, status=200,
                 product_id=None, outcome=None, source_ip="1.1.1.1", user_agent="ua")


def finding(rule, session, ts):
    return Finding(f"f-{rule}-{session}", rule, session, ts, (f"{session}-r",), SEV[rule])


def world(n_findings=4, n_humans=40):
    events, findings = [], []
    for i in range(n_findings):
        s = f"bot{i}"
        events.append(ev(f"{s}-r", 1000 + i * 700, s))
        findings.append(finding(D1, s, 1000 + i * 700))
    for i in range(n_humans):
        s = f"hum{i}"
        events.append(ev(f"{s}-r", 100 + i * 150, s))
    events.sort(key=lambda e: e.ts)
    return findings, events


def test_findings_grouped_per_window():
    findings = [finding(D1, "a", 1000), finding(D1, "b", 1200), finding(D1, "c", 1400),
                finding(D2, "d", 1100)]
    incs = build_incidents(findings, [], controls_per_rule_incident=0, seed=1)
    by_rule = {}
    for i in incs:
        by_rule.setdefault(i["rule_ids"][0], []).append(i)
    assert len(by_rule[D2]) == 1 and by_rule[D2][0]["sessions"] == ["d"]
    d1 = sorted(by_rule[D1], key=lambda i: i["window"]["start"])
    assert [i["sessions"] for i in d1] == [["a", "b"], ["c"]]
    assert d1[0]["window"] == {"start": 1000, "end": 1300}
    assert d1[0]["severity"] == "medium" and d1[0]["finding_ids"] == ["f-D1-cart-without-product-view-a",
                                                                       "f-D1-cart-without-product-view-b"]
    assert all(i["kind_hidden"] == "rule" for i in incs)


def test_session_cap_and_truncation_count():
    findings = [finding(D1, f"s{i:02d}", 1000 + i) for i in range(25)]
    (inc,) = build_incidents(findings, [], max_sessions=20, controls_per_rule_incident=0, seed=1)
    assert len(inc["sessions"]) == 20 and inc["sessions_truncated"] == 5


def test_controls_indistinguishable_fields():
    findings, events = world()
    incs = build_incidents(findings, events, controls_per_rule_incident=1.0, seed=3)
    kinds = [i["kind_hidden"] for i in incs]
    assert kinds.count("rule") == 4 and kinds.count("control") == 4
    records = analyst_records(incs)
    assert len(records) == 8
    assert all("kind_hidden" not in r and "finding_ids" not in r for r in records)
    assert len({tuple(sorted(r)) for r in records}) == 1
    for r in records:
        assert r["rule_ids"][0] in SEV and r["severity"] == SEV[r["rule_ids"][0]]
    ids = [r["incident_id"] for r in records]
    assert len(set(ids)) == 8 and all(len(i) == 12 for i in ids)
    # ordering must not separate controls from rule incidents
    kinds_in_order = [next(i["kind_hidden"] for i in incs if i["incident_id"] == r["incident_id"])
                      for r in records]
    assert kinds_in_order != sorted(kinds_in_order) and kinds_in_order != sorted(kinds_in_order, reverse=True)


def test_control_lists_only_reserving_sessions():
    findings, events = world()
    events.append(ev("v-1", 150, "viewer", "GET /products"))
    incs = build_incidents(findings, events, controls_per_rule_incident=1.0, seed=3)
    for i in incs:
        assert "viewer" not in i["sessions"]
        assert len(i["sessions"]) <= 20


def test_deterministic_with_seed():
    findings, events = world()
    a = build_incidents(findings, events, seed=7)
    assert a == build_incidents(findings, events, seed=7)
    assert a != build_incidents(findings, events, seed=8)


def test_cli_writes_files_and_refuses_nonempty(tmp_path, monkeypatch):
    import soc.incidents as mod
    findings, events = world()
    monkeypatch.setattr(mod, "load_raw", lambda p: events)
    monkeypatch.setattr(mod, "RULES", {D1: lambda evs: findings})
    out = tmp_path / "out"
    assert main(["--raw", "x", "--output", str(out), "--seed", "1"]) == 0
    records = json.loads((out / "incidents.json").read_text())
    kinds = json.loads((out / "incident_kinds.json").read_text())
    assert set(kinds) == {r["incident_id"] for r in records}
    assert set(kinds.values()) == {"rule", "control"}
    assert "kind_hidden" not in (out / "incidents.json").read_text()
    with pytest.raises(SystemExit):
        main(["--raw", "x", "--output", str(out), "--seed", "1"])


def test_controls_anchor_at_event_times_not_fixed_grid():
    findings, events = world()
    incs = build_incidents(findings, events, controls_per_rule_incident=1.0, seed=3)
    cart_ts = {e.ts for e in events}
    for i in incs:
        if i["kind_hidden"] == "control":
            assert i["window"]["start"] in cart_ts
            assert i["window"]["end"] - i["window"]["start"] == 300


def test_mixed_included_and_human_preferred_and_no_duplicates():
    findings, events = world(n_findings=6, n_humans=60)
    incs = build_incidents(findings, events, controls_per_rule_incident=1.5, seed=5)
    controls = [i for i in incs if i["kind_hidden"] == "control"]
    assert len(controls) == 9
    mixed = [c for c in controls if c["finding_ids"]]
    assert 0 < len(mixed) < len(controls) - len(mixed)
    ids = [i["incident_id"] for i in incs]
    assert len(set(ids)) == len(ids)
    sigs = {(i["rule_ids"][0], i["window"]["start"], tuple(i["sessions"])) for i in incs}
    assert len(sigs) == len(incs)
    starts = sorted(c["window"]["start"] for c in controls)
    assert all(b - a >= 300 for a, b in zip(starts, starts[1:]))


def test_fewer_eligible_windows_than_requested_returns_fewer():
    findings = [finding(D1, "a", 1000)]
    events = [ev("a-r", 1000, "a"), ev("h-r", 1100, "h")]
    incs = build_incidents(findings, events, controls_per_rule_incident=5, seed=1)
    controls = [i for i in incs if i["kind_hidden"] == "control"]
    assert 0 < len(controls) < 5


def test_time_window_keeps_overlapping_incidents_and_anchors_controls_inside():
    findings, events = world(n_findings=6, n_humans=60)  # findings at 1000, 1700, ..., 4500
    full = build_incidents(findings, events, controls_per_rule_incident=1.0, seed=3)
    assert full == build_incidents(findings, events, controls_per_rule_incident=1.0, seed=3,
                                   start=None, end=None)
    start, end = 1650.0, 3200.0
    incs = build_incidents(findings, events, controls_per_rule_incident=1.0, seed=3,
                           start=start, end=end)
    rules = [i for i in incs if i["kind_hidden"] == "rule"]
    controls = [i for i in incs if i["kind_hidden"] == "control"]
    # 300 s buckets from the first finding: [1600,1900), [2200,2500), [3100,3400) overlap;
    # [1000,1300) and [3700,4000) and later do not
    assert sorted(i["window"]["start"] for i in rules) == [1600, 2200, 3100]
    assert all(i["window"]["start"] <= end and i["window"]["end"] > start for i in rules)
    expected = [i for i in full if i["kind_hidden"] == "rule"
                and i["window"]["start"] <= end and i["window"]["end"] > start]
    assert rules == expected
    assert 0 < len(controls) <= len(rules)
    assert all(start <= c["window"]["start"] <= end for c in controls)


def test_time_window_validation_and_cli(tmp_path, monkeypatch):
    import soc.incidents as mod
    findings, events = world(n_findings=6, n_humans=60)
    for kw in ({"start": 1.0}, {"end": 2.0}, {"start": 5.0, "end": 5.0},
               {"start": float("nan"), "end": 9.0}):
        with pytest.raises(ValueError):
            build_incidents(findings, events, seed=1, **kw)
    monkeypatch.setattr(mod, "load_raw", lambda p: events)
    monkeypatch.setattr(mod, "RULES", {D1: lambda evs: findings})
    for bad in (["--start", "10"], ["--start", "10", "--end", "5"]):
        with pytest.raises(SystemExit):
            main(["--raw", "x", "--output", str(tmp_path / "bad"), "--seed", "1", *bad])
    out = tmp_path / "out"
    assert main(["--raw", "x", "--output", str(out), "--seed", "1", "--start", "1650",
                 "--end", "3200", "--controls-per-rule-incident", "1.0"]) == 0
    records = json.loads((out / "incidents.json").read_text())
    kinds = json.loads((out / "incident_kinds.json").read_text())
    assert sorted(r["window"]["start"] for r in records if kinds[r["incident_id"]] == "rule") == [1600, 2200, 3100]


def test_incidents_module_reads_no_labels():
    from pathlib import Path
    src = Path(mod_file()).read_text(encoding="utf-8")
    for word in ("labels.jsonl", "load_truth", "joined.jsonl", "payload_id"):
        assert word not in src


def mod_file():
    import soc.incidents
    return soc.incidents.__file__
