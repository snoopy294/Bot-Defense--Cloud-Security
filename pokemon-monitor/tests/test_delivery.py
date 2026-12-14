"""Delivery failures and price transitions must not silently suppress alerts."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import requests
import state
from monitor import run_cycle
from notify import Notifier
from pricefilter import PriceFilter
from retailers.base import StockResult


class Adapter:
    paused = False

    def __init__(self, price="$49.99"):
        self.result = StockResult(retailer="test", product_id="123", name="ETB",
                                  in_stock=True, price=price, url="https://example.com",
                                  availability_type="online")

    def check(self):
        return [self.result]


def test_partial_delivery_retries_only_failed_channel_after_restart(tmp_path, monkeypatch):
    notifier = Notifier({"ntfy": {"enabled": True, "topic": "test"},
                         "discord": {"enabled": True, "webhook_url": "unused"}}, requests.Session())
    calls = []
    monkeypatch.setattr(notifier, "_ntfy", lambda *args: calls.append("ntfy"))

    def fail(*args):
        calls.append("discord-fail")
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(notifier, "_discord", fail)
    adapter = Adapter()
    st = {"seen": {}, "alerted": {}, "deliveries": {}}
    run_cycle([adapter], notifier, **st)
    assert st["alerted"] == {}
    assert st["deliveries"][adapter.result.key] == ["ntfy"]
    path = str(tmp_path / "state.json")
    state.save(path, st)
    st = state.load(path)
    monkeypatch.setattr(notifier, "_discord", lambda *args: calls.append("discord-ok"))
    run_cycle([adapter], notifier, **st)
    run_cycle([adapter], notifier, **st)
    assert calls == ["ntfy", "discord-fail", "discord-ok"]
    assert adapter.result.key in st["alerted"]
    assert st["deliveries"] == {}


def test_price_becomes_affordable_without_stock_transition(monkeypatch):
    notifier = Notifier({"ntfy": {"enabled": True, "topic": "test"}}, requests.Session())
    calls = []
    monkeypatch.setattr(notifier, "_ntfy", lambda *args: calls.append("sent"))
    adapter = Adapter("$129.99")
    seen, alerted = {}, {}
    price_filter = PriceFilter(enabled=True, max_over_msrp=1.25, msrp_map={"123": 49.99})
    run_cycle([adapter], notifier, seen, alerted, price_filter=price_filter)
    assert not calls
    adapter.result = Adapter("$49.99").result
    run_cycle([adapter], notifier, seen, alerted, price_filter=price_filter)
    run_cycle([adapter], notifier, seen, alerted, price_filter=price_filter)
    assert calls == ["sent"]


def test_misconfigured_email_is_not_success():
    notifier = Notifier({"email": {"enabled": True}}, requests.Session())
    assert notifier.send(Adapter().result) == {"email": False}


class _FailingSession:
    """Every post fails the way requests does: the error text carries the full URL."""

    def post(self, url, **kwargs):
        resp = requests.Response()
        resp.status_code = 404
        raise requests.HTTPError(f"404 Client Error: Not Found for url: {url}", response=resp)


def test_failed_send_logs_no_url(caplog):
    # Discord webhook URLs and ntfy topics are capabilities: whoever reads the log can post.
    notifier = Notifier({"ntfy": {"enabled": True, "topic": "canary-topic-xyz"},
                         "discord": {"enabled": True,
                                     "webhook_url": "https://discord.example/api/webhooks/123/CANARY-TOKEN"}},
                        _FailingSession())
    with caplog.at_level("DEBUG"):
        notifier.send(Adapter().result)
        notifier.heartbeat(1)
    assert "CANARY-TOKEN" not in caplog.text
    assert "canary-topic-xyz" not in caplog.text
    assert "HTTPError status=404" in caplog.text
