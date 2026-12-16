from soc.events import Event
from soc.rules import RULES, REQUIRED_METADATA_KEYS, load_metadata

D1 = "D1-cart-without-product-view"


def ev(rid, ts, route, session="s1", ua="curl/8"):
    return Event(request_id=rid, ts=ts, session_hash=session, route=route, status=200,
                 product_id=None, outcome=None, source_ip="1.1.1.1", user_agent=ua)


def run(events):
    return RULES[D1](events)


def test_d1_fires_on_catalog_then_cart():
    findings = run([ev("r1", 1, "GET /products"), ev("r2", 2, "POST /cart")])
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == D1 and f.severity == "medium" and f.session_hash == "s1"
    assert f.ts == 2 and f.request_ids == ("r1", "r2")


def test_d1_silent_when_detail_viewed():
    assert run([ev("r1", 1, "GET /products"), ev("r2", 2, "GET /products/{id}"),
                ev("r3", 3, "POST /cart")]) == []


def test_d1_detail_after_cart_does_not_count():
    assert len(run([ev("r1", 1, "POST /cart"), ev("r2", 2, "GET /products/{id}")])) == 1


def test_d1_one_finding_per_cart():
    findings = run([ev("r1", 1, "GET /products"), ev("r2", 2, "POST /cart"),
                    ev("r3", 3, "POST /cart")])
    assert len(findings) == 2
    assert len({f.finding_id for f in findings}) == 2


def test_d1_sessions_are_independent():
    events = [ev("r1", 1, "GET /products/{id}", "a"), ev("r2", 2, "POST /cart", "a"),
              ev("r3", 3, "POST /cart", "b")]
    assert [f.session_hash for f in run(events)] == ["b"]


def test_d1_ignores_user_agent():
    base = [ev("r1", 1, "GET /products"), ev("r2", 2, "POST /cart")]
    other = [ev(e.request_id, e.ts, e.route, ua="Mozilla/5.0") for e in base]
    assert run(base) == run(other)


def test_metadata_complete():
    assert D1 in RULES
    for rule_id in RULES:
        meta = load_metadata(rule_id)
        assert REQUIRED_METADATA_KEYS <= set(meta)
        assert meta["id"] == rule_id
        assert "OAT-005" in meta["owasp_oat"]
        assert meta["status"] in ("stable", "experimental")
