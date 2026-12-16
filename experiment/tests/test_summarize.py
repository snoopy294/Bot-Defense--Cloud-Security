import hashlib
import json

import pytest

from experiment.summarize import (calibrate, defense_denied, denial_kind, load_join, main, render_markdown,
                                  summarize, wilson)


def _row(actor, route, t, status, *, label="human", strategy="browse-shop", level=None, run="run-0",
         error=None, waf_action="ALLOW", count_rules=None):
    return {"run_id": run, "actor_id": actor, "route": route, "timestamp_seconds": float(t),
            "status": status, "error": error, "label": label, "strategy": strategy, "level": level,
            "waf_action": waf_action, "waf_count_rules": count_rules or []}


def _bot(actor, route, t, status, level=0, **kw):
    return _row(actor, route, t, status, label="bot", strategy=f"scalp-L{level}", level=level, **kw)


def test_wilson_known_value():
    low, high = wilson(5, 10)
    assert round(low, 3) == 0.237 and round(high, 3) == 0.763
    assert wilson(0, 0) is None
    low, high = wilson(0, 10)
    assert low == 0.0 and 0 < high < 0.35


def test_false_positive_only_counts_defense_denials():
    assert not defense_denied(_row("h", "/cart", 1, 409, error="sold_out"))
    assert defense_denied(_row("h", "/cart", 1, 429, error="session_too_new"))
    assert defense_denied(_row("h", "/cart", 1, 429, error="reservation_limit"))
    assert defense_denied(_row("h", "/cart", 1, 403, waf_action="BLOCK"))
    joined = [_row("h1", "/products", 0, 200), _row("h1", "/cart", 3, 409, error="sold_out"),
              _row("h2", "/products", 0, 200), _row("h2", "/cart", 3, 429, error="session_too_new")]
    humans = summarize(joined)["by_label"]["human"]
    assert humans["actors"] == 2
    assert humans["actors_denied"] == 1
    assert humans["false_positive_rate"]["value"] == 0.5


def test_edge_403_counts_as_denied_without_a_waf_match():
    # The app never answers 403, and a WAF BLOCK is CloudFront's default 403. If the WAF log
    # row was not delivered before the join, waf_action is None but the block still happened.
    assert defense_denied(_row("h", "/cart", 1, 403, waf_action=None))
    assert not defense_denied(_row("h", "/cart", 1, 0, waf_action=None, error="client_timeout"))
    joined = [_row("h1", "/products", 0, 200), _row("h1", "/cart", 3, 403, waf_action=None)]
    assert summarize(joined)["by_label"]["human"]["false_positive_rate"]["value"] == 1.0


def test_bot_success_and_orders():
    joined = [_bot("b1", "/products", 0, 200), _bot("b1", "/cart", 1, 201), _bot("b1", "/checkout", 2, 200),
              _bot("b1", "/cart", 3, 201), _bot("b1", "/checkout", 4, 200),
              _bot("b2", "/products", 0, 200), _bot("b2", "/cart", 1, 429, error="reservation_limit")]
    summary = summarize(joined)
    bots = summary["by_strategy"]["scalp-L0"]
    assert bots["actors"] == 2
    assert bots["reservations"] == 2
    assert bots["orders"] == 2
    assert bots["actors_with_order"] == 1
    assert bots["checkout_success_rate"]["value"] == 0.5
    assert bots["checkout_success_rate"]["ci"] == pytest.approx(wilson(1, 2))
    assert bots["actors_denied"] == 1
    assert bots["false_positive_rate"] is None
    assert summary["by_label"]["bot"]["actors"] == 2


def test_would_block_from_count_rules():
    joined = [_bot("b1", "/cart", 1, 201, count_rules=["session-rate-limit"]),
              _bot("b1", "/cart", 2, 201, count_rules=["session-rate-limit", "ip-rate-backstop"]),
              _bot("b2", "/cart", 1, 201, count_rules=["session-rate-limit"]),
              _bot("b3", "/cart", 1, 201)]
    bots = summarize(joined)["by_strategy"]["scalp-L0"]
    assert bots["would_block"] == {"session-rate-limit": 2, "ip-rate-backstop": 1}


def test_calibrate_recommendations_and_separable_flag():
    joined = [_row("h1", "/products", 0, 200), _row("h1", "/products/x", 2, 200), _row("h1", "/cart", 9, 201),
              _row("h2", "/products", 100, 200), _row("h2", "/cart", 107, 201)]
    # Level-0 bot: 20 requests in 10 s; level-3 bot (cookie cycling) is excluded from bot stats.
    joined += [_bot("b1", "/cart", t * 0.5, 201) for t in range(20)]
    joined += [_bot("b3", "/cart", t, 201, level=3) for t in range(3)]
    result = calibrate(joined, window_seconds=60)
    assert result["human"]["min_time_to_first_cart"] == 7.0
    assert result["human"]["max_requests_per_window"] == 3
    assert result["bot"]["min_of_max_requests_per_window"] == 20
    assert result["recommended"]["min_session_age_seconds"] == 3
    assert result["recommended"]["session_rate_limit"] == 10
    assert result["recommended"]["separable"] is True
    slow = [r for r in joined if r["actor_id"] != "b1"] + [_bot("b1", "/cart", t * 30, 201) for t in range(5)]
    assert calibrate(slow)["recommended"]["separable"] is False


def _summary_for(condition_rows):
    return {condition: summarize(rows) for condition, rows in condition_rows.items()}


def test_markdown_table_has_both_conditions():
    rows = [_row("h1", "/products", 0, 200), _row("h1", "/cart", 5, 201), _row("h1", "/checkout", 6, 200),
            _bot("b1", "/products", 0, 200), _bot("b1", "/cart", 1, 201), _bot("b1", "/checkout", 2, 200)]
    blocked = [_row("h1", "/products", 0, 200), _row("h1", "/cart", 5, 201), _row("h1", "/checkout", 6, 200),
               _bot("b1", "/products", 0, 200), _bot("b1", "/cart", 1, 403, waf_action="BLOCK")]
    report = {"conditions": _summary_for({"baseline": rows, "enforced": blocked}),
              "calibration": calibrate(rows)}
    text = render_markdown(report)
    bot_lines = [line for line in text.splitlines() if line.startswith("| scalp-L0 |")]
    assert any("| baseline |" in line for line in bot_lines)
    assert any("| enforced |" in line for line in bot_lines)
    assert "Calibration" in text


def _write_join(directory, condition, rows):
    directory.mkdir()
    body = "".join(json.dumps(r) + "\n" for r in rows).encode()
    (directory / "joined.jsonl").write_bytes(body)
    (directory / "join_manifest.json").write_text(json.dumps(
        {"condition": condition, "sha256": {"joined.jsonl": hashlib.sha256(body).hexdigest()}}))


def test_cli_writes_summary_and_checks_checksums(tmp_path):
    rows = [_row("h1", "/products", 0, 200), _row("h1", "/cart", 5, 201),
            _bot("b1", "/products", 0, 200), _bot("b1", "/cart", 1, 201)]
    _write_join(tmp_path / "base", "baseline", rows)
    _write_join(tmp_path / "enf", "enforced", rows)
    out = tmp_path / "report"
    assert main(["--input", str(tmp_path / "base"), str(tmp_path / "enf"), "--output", str(out)]) == 0
    summary = json.loads((out / "summary.json").read_text())
    assert set(summary["conditions"]) == {"baseline", "enforced"}
    assert "| scalp-L0 |" in (out / "summary.md").read_text()
    (tmp_path / "base" / "joined.jsonl").write_bytes(b"{}\n")
    with pytest.raises(ValueError, match="checksum"):
        load_join(tmp_path / "base")


def test_cli_rejects_duplicate_experiment_joins(tmp_path):
    rows = [_row("h1", "/products", 0, 200), _bot("b1", "/products", 0, 200)]
    for name in ("join-a", "join-a-rejoin"):
        _write_join(tmp_path / name, "baseline", rows)
        manifest = json.loads((tmp_path / name / "join_manifest.json").read_text())
        manifest["experiment_id"] = "exp-1"
        (tmp_path / name / "join_manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(SystemExit):
        main(["--input", str(tmp_path / "join-a"), str(tmp_path / "join-a-rejoin"), "--output", str(tmp_path / "out")])


def test_calibrate_flags_min_age_that_cookie_cycling_bots_pass():
    joined = [_row("h1", "/products", 0, 200), _row("h1", "/products/x", 1, 200), _row("h1", "/cart", 2.2, 201)]
    # Level-3 bot: fresh session (GET /products) then cart 1.5 s later on each attempt.
    joined += [_bot("b3", "/products", 0, 200, level=3), _bot("b3", "/products/x", 1, 200, level=3),
               _bot("b3", "/cart", 2, 201, level=3), _bot("b3", "/products", 10, 200, level=3),
               _bot("b3", "/cart", 11.5, 201, level=3)]
    result = calibrate(joined)
    assert result["bot"]["max_time_from_fresh_session_to_cart"] == 2.0
    assert result["recommended"]["min_session_age_seconds"] == 1
    assert result["recommended"]["age_separable"] is False
    report = {"conditions": {"baseline": summarize(joined)}, "calibration": result}
    assert "minimum session age does not separate" in render_markdown(report)


def test_calibrate_flags_zero_min_age():
    joined = [_row("h1", "/products", 0, 200), _row("h1", "/cart", 1.6, 201)]
    result = calibrate(joined)
    assert result["recommended"]["min_session_age_seconds"] == 0
    assert result["recommended"]["age_separable"] is False
    report = {"conditions": {"baseline": summarize(joined)}, "calibration": result}
    assert "would turn the minimum session age off" in render_markdown(report)


def test_markdown_rounds_calibration_seconds():
    joined = [_row("h1", "/products", 0, 200), _row("h1", "/cart", 2.2, 201)]
    result = calibrate(joined)
    result["human"]["min_time_to_first_cart"] = 3.9059999999999775
    result["bot"]["max_time_from_fresh_session_to_cart"] = 37.31200000000001
    text = render_markdown({"conditions": {"baseline": summarize(joined)}, "calibration": result})
    assert "first cart 3.906 s" in text
    assert "POST /cart 37.312 s" in text
    result["bot"]["max_time_from_fresh_session_to_cart"] = None
    assert "POST /cart None s" not in render_markdown({"conditions": {"baseline": summarize(joined)}, "calibration": result})

def test_apigw_403_with_waf_allow_is_not_a_denial():
    # The Lambda authorizer (missing origin header, invalid session cookie) makes API Gateway
    # answer 403 behind a WAF ALLOW. That is not a defense in either condition.
    row = {**_row("h", "/cart", 1, 403), "apigw_status": 403}
    assert denial_kind(row) is None
    assert not defense_denied(row)


def test_unmatched_edge_403_is_inferred():
    row = {**_row("h", "/cart", 1, 403, waf_action=None), "apigw_status": None}
    assert denial_kind(row) == "edge_inferred"
    assert denial_kind(_row("h", "/cart", 1, 403, waf_action="BLOCK")) == "waf"
    assert denial_kind(_row("h", "/cart", 1, 429, error="reservation_limit")) == "app"


def test_denials_by_kind_counts_actors():
    joined = [_row("h1", "/cart", 1, 403, waf_action="BLOCK"), _row("h1", "/cart", 2, 403, waf_action="BLOCK"),
              _row("h2", "/cart", 1, 429, error="session_too_new")]
    humans = summarize(joined)["by_label"]["human"]
    assert humans["denials_by_kind"] == {"waf": 1, "app": 1}


def test_checkout_replay_is_one_order():
    joined = [_bot("b", "/checkout", 1, 200), {**_bot("b", "/checkout", 2, 200), "app_outcome": "ordered_retry"}]
    bots = summarize(joined)["by_label"]["bot"]
    assert bots["orders"] == 1
    assert bots["actors_with_order"] == 1


def test_replays_and_unknown_outcomes_reported_separately():
    rows = [dict(_row("h", "/cart", 1, 201), app_outcome="reserved"),
            dict(_row("h", "/cart", 2, 201), app_outcome="reserved_retry"),
            _row("h", "/cart", 3, 201), _row("h", "/checkout", 4, 200),
            _row("h", "/products", 5, 200), _row("h", "/cart", 6, 409)]
    stats = summarize(rows)["by_label"]["human"]
    assert stats["reservations"] == 2
    assert stats["reservation_replays"] == 1
    assert stats["unknown_outcomes"] == 2
