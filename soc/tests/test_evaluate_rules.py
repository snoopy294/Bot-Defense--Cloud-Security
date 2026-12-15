import hashlib
import json

import pytest

from soc import evaluate
from soc.events import Event
from soc.rules import Finding

D1 = "D1-cart-without-product-view"


def cart(session, rid=None):
    return Event(request_id=rid or f"{session}-c", ts=1.0, session_hash=session, route="POST /cart",
                 status=200, product_id=None, outcome=None, source_ip=None, user_agent=None)


def finding(session):
    return Finding(f"f-{session}", D1, session, 1.0, (f"{session}-c",), "medium")


def truth_for(bots, humans):
    t = {s: {"label": "bot", "level": 3} for s in bots}
    t.update({s: {"label": "human", "level": None} for s in humans})
    return t


def test_recall_and_fpr_counts():
    bots, humans = ["b1", "b2", "b3"], ["h1", "h2", "h3", "h4"]
    events = [cart(s) for s in bots + humans]
    result = evaluate.score_rules([finding("b1"), finding("b2")], events, truth_for(bots, humans))[D1]
    assert (result["recall_cycling"]["successes"], result["recall_cycling"]["n"]) == (2, 3)
    assert (result["human_fpr"]["successes"], result["human_fpr"]["n"]) == (0, 4)
    assert result["recall_cycling"]["ci95"] is not None
    assert result["by_level"]["3"] == {"flagged": 2, "total": 3}
    assert result["by_level"]["0"] == {"flagged": 0, "total": 0}


def test_unlabeled_sessions_reported_not_scored():
    events = [cart("b1"), cart("ghost")]
    result = evaluate.score_rules([finding("ghost")], events, truth_for(["b1"], []))[D1]
    assert result["unlabeled_findings"] == 1
    assert result["recall_cycling"]["n"] == 1 and result["recall_cycling"]["successes"] == 0


def test_low_level_bots_excluded_from_cycling_recall():
    truth = {"b0": {"label": "bot", "level": 0}, "b4": {"label": "bot", "level": 4}}
    result = evaluate.score_rules([finding("b0")], [cart("b0"), cart("b4")], truth)[D1]
    assert result["recall_cycling"]["n"] == 1
    assert result["by_level"]["0"] == {"flagged": 1, "total": 1}


def write_join(directory, rows, session_label=None):
    directory.mkdir(parents=True)
    raw = "".join(json.dumps(r) + "\n" for r in rows).encode()
    (directory / "joined.jsonl").write_bytes(raw)
    (directory / "join_manifest.json").write_text(
        json.dumps({"sha256": {"joined.jsonl": hashlib.sha256(raw).hexdigest()}}))
    return directory


def test_load_truth_maps_sessions_and_skips_null(tmp_path):
    d = write_join(tmp_path / "j", [
        {"server_session": "a" * 64, "label": "bot", "level": 3},
        {"server_session": "a" * 64, "label": "bot", "level": 3},
        {"server_session": None, "label": "human", "level": None}])
    assert evaluate.load_truth([d]) == {"a" * 64: {"label": "bot", "level": 3, "payload_id": None}}


def test_conflicting_truth_raises(tmp_path):
    d1 = write_join(tmp_path / "j1", [{"server_session": "a" * 64, "label": "bot", "level": 3}])
    d2 = write_join(tmp_path / "j2", [{"server_session": "a" * 64, "label": "human", "level": None}])
    with pytest.raises(ValueError):
        evaluate.load_truth([d1, d2])


def test_cli_refuses_existing_output(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "x").write_text("1")
    with pytest.raises(SystemExit):
        evaluate.main(["rules", "--raw", str(tmp_path), "--joins", str(tmp_path), "--output", str(out)])


def test_cli_writes_outputs(tmp_path):
    d = write_join(tmp_path / "j", [{"server_session": "a" * 64, "label": "bot", "level": 3}])
    raw = tmp_path / "raw"
    (raw / "app").mkdir(parents=True)
    (raw / "app" / "a.jsonl").write_text(json.dumps(
        {"ts": 1.0, "request_id": "r1", "session_id": "a" * 64, "route": "GET /products",
         "status": 200, "product_id": None, "outcome": "ok"}) + "\n")
    out = tmp_path / "out"
    assert evaluate.main(["rules", "--raw", str(raw), "--joins", str(d), "--output", str(out)]) == 0
    assert D1 in json.loads((out / "rules.json").read_text())["rules"]
    assert D1 in (out / "rules.md").read_text()
