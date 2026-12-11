import io
import json
import tempfile
import unittest
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from adversary.generate import NoRedirect, generate, validate_target


class FakeResponse:
    def __init__(self, status, body, headers):
        self.status, self._raw, self.headers = status, json.dumps(body).encode(), headers

    def read(self, _limit=None):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Stands in for urllib openers: a tiny drop app with optional per-route errors."""

    def __init__(self, errors=None, headers=None):
        self.errors = errors or {}
        self.headers = headers or {"x-amz-cf-id": "cf-abc", "apigw-requestid": "apigw-1"}

    def open(self, req, timeout=None):
        route = req.full_url.split("lab.example", 1)[1]
        if route in self.errors:
            status, body = self.errors[route]
            raise HTTPError(req.full_url, status, "error", dict(self.headers), io.BytesIO(json.dumps(body).encode()))
        if route == "/cart":
            return FakeResponse(201, {"reservation_id": "r-1"}, dict(self.headers))
        if route == "/checkout":
            return FakeResponse(200, {"order_id": "o-1"}, dict(self.headers))
        if route == "/products":
            return FakeResponse(200, [{"product_id": "drop-etb"}], dict(self.headers))
        return FakeResponse(200, {"product_id": "drop-etb"}, dict(self.headers))


def _live(output, opener=None, **kwargs):
    opener = opener or FakeOpener()
    calls = []

    def fake_build_opener(*handlers):
        calls.append(handlers)
        return opener

    with patch("adversary.generate.build_opener", side_effect=fake_build_opener), \
            patch("adversary.generate.time.sleep"):
        manifest = generate(output, target="https://lab.example", allow_host="lab.example",
                            acknowledged=True, **kwargs)
    return manifest, calls


def _rows(directory, name):
    return [json.loads(line) for line in (directory / name).read_text().splitlines()]


class GeneratorTests(unittest.TestCase):
    def test_fixture_repeats_exactly_without_network(self):
        with tempfile.TemporaryDirectory() as temp, patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("network")):
            a, b = Path(temp) / "a", Path(temp) / "b"
            generate(a, fixture=True, seed=7)
            generate(b, fixture=True, seed=7)
            for name in ("manifest.json", "labels.jsonl", "requests.jsonl"):
                self.assertEqual((a / name).read_bytes(), (b / name).read_bytes())
            requests = [json.loads(line) for line in (a / "requests.jsonl").read_text().splitlines()]
            self.assertTrue(requests)
            self.assertTrue(all("label" not in r and "scenario" not in r and "cookie" not in r for r in requests))

    def test_request_budget(self):
        with tempfile.TemporaryDirectory() as temp:
            manifest = generate(Path(temp), fixture=True, max_requests=3)
            self.assertEqual(manifest["request_count"], 3)
            self.assertEqual(manifest["stop_reason"], "request_limit")

    def test_live_target_must_be_explicit_exact_https_origin(self):
        self.assertEqual(validate_target("https://lab.example/", "lab.example", True), "https://lab.example")
        for url, host, ack in [
            ("https://lab.example", "lab.example", False),
            ("https://other.example", "lab.example", True),
            ("http://lab.example", "lab.example", True),
            ("https://user:secret@lab.example", "lab.example", True),
            ("https://lab.example/path", "lab.example", True),
            ("https://lab.example?token=secret", "lab.example", True),
            ("https://lab.example:444", "lab.example", True),
        ]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_target(url, host, ack)
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example"))

    def test_bounds_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                generate(Path(temp), fixture=True, rate=100)
            generate(Path(temp), fixture=True)
            with self.assertRaises(ValueError):
                generate(Path(temp), fixture=True)

    def test_bot_level_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                generate(Path(temp) / "a", fixture=True, bot_level=5)
            with self.assertRaises(ValueError):
                generate(Path(temp) / "b", fixture=True, reservation_attempts=0)
            with self.assertRaises(ValueError):
                generate(Path(temp) / "c", fixture=True, reservation_attempts=21)

    def test_level0_bot_attempts_multiple_reservations(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            generate(out, fixture=True, bot_level=0, reservation_attempts=3)
            labels = {(l["run_id"], l["actor_id"]): l for l in _rows(out, "labels.jsonl")}
            carts = defaultdict(int)
            for row in _rows(out, "requests.jsonl"):
                if row["route"] == "/cart":
                    carts[(row["run_id"], row["actor_id"])] += 1
            bots = [key for key, label in labels.items() if label["label"] == "bot"]
            self.assertTrue(bots)
            self.assertTrue(all(carts[key] == 3 for key in bots))
            self.assertTrue(all(labels[key]["strategy"] == "scalp-L0" and labels[key]["level"] == 0
                                and labels[key]["scenario"] == "scalp-L0" for key in bots))
            humans = [label for label in labels.values() if label["label"] == "human"]
            self.assertTrue(all(h["strategy"] == "browse-shop" and h["level"] is None for h in humans))

    def test_level4_pauses_are_slow(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            generate(out, fixture=True, bot_level=4, reservation_attempts=2)
            kinds = {l["actor_id"]: l["label"] for l in _rows(out, "labels.jsonl")}
            per_actor = defaultdict(list)
            for row in _rows(out, "requests.jsonl"):
                per_actor[row["actor_id"]].append(row["timestamp_seconds"])
            gaps = [b - a for actor, times in per_actor.items() if kinds[actor] == "bot"
                    for a, b in zip(times, times[1:])]
            self.assertTrue(gaps)
            self.assertTrue(all(gap >= 5.0 for gap in gaps), min(gaps))

    def test_cookie_cycling_uses_fresh_jar_per_attempt(self):
        with tempfile.TemporaryDirectory() as temp:
            _, calls = _live(Path(temp), runs=2, sessions=2, bot_level=3, reservation_attempts=3)
            # 1 module opener + one per actor (runs*sessions) + one per extra bot attempt.
            self.assertEqual(len(calls), 1 + 2 * 2 + 2 * (3 - 1))

    def test_records_cloudfront_request_id_and_error(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            opener = FakeOpener(errors={"/cart": (429, {"error": "reservation_limit"})})
            _live(out, opener, runs=2, sessions=2, bot_level=0, reservation_attempts=2)
            rows = _rows(out, "requests.jsonl")
            self.assertTrue(all(r["cf_request_id"] == "cf-abc" for r in rows))
            carts = [r for r in rows if r["route"] == "/cart"]
            self.assertTrue(carts)
            self.assertTrue(all(r["status"] == 429 and r["error"] == "reservation_limit" for r in carts))
            self.assertTrue(all(r["error"] is None for r in rows if r["route"] == "/products"))

    def test_records_client_side_failures(self):
        class FailingOpener(FakeOpener):
            def open(self, req, timeout=None):
                route = req.full_url.split("lab.example", 1)[1]
                if route == "/cart":
                    raise URLError(TimeoutError("timed out"))
                if route == "/checkout":
                    raise URLError(ConnectionResetError("reset"))
                return super().open(req, timeout)

        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            _live(out, FailingOpener(), runs=2, sessions=2, bot_level=0, reservation_attempts=1)
            rows = _rows(out, "requests.jsonl")
            carts = [r for r in rows if r["route"] == "/cart"]
            self.assertTrue(carts)
            self.assertTrue(all(r["status"] == 0 and r["error"] == "client_timeout" for r in carts))
            self.assertTrue(all(r["error"] is None for r in rows if r["route"] == "/products"))
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)

            class ResetOpener(FakeOpener):
                def open(self, req, timeout=None):
                    raise ConnectionResetError("reset")

            _live(out, ResetOpener(), runs=2, sessions=2, bot_level=0, reservation_attempts=1)
            rows = _rows(out, "requests.jsonl")
            self.assertTrue(rows)
            self.assertTrue(all(r["status"] == 0 and r["error"] == "client_network_error" for r in rows))

    def test_truncated_body_is_recorded_not_fatal(self):
        # A dropped connection mid-body raises http.client.IncompleteRead, which is not an
        # OSError. It must not escape send() and lose the whole run's output.
        from http.client import IncompleteRead

        class Truncated(io.BytesIO):
            def read(self, *_):
                raise IncompleteRead(b"{")

        class TruncatingOpener(FakeOpener):
            """Truncates the body of one route: as a 403 HTTPError or as a 2xx response."""

            def __init__(self, route, as_error):
                super().__init__()
                self.route, self.as_error = route, as_error

            def open(self, req, timeout=None):
                route = req.full_url.split("lab.example", 1)[1]
                if route == self.route and self.as_error:
                    raise HTTPError(req.full_url, 403, "Forbidden", dict(self.headers), Truncated())
                response = super().open(req, timeout)
                if route == self.route:
                    response.read = Truncated().read
                return response

        for route, as_error, status in (("/cart", True, 403), ("/checkout", False, 200)):
            with self.subTest(route=route), tempfile.TemporaryDirectory() as temp:
                out = Path(temp)
                _live(out, TruncatingOpener(route, as_error), runs=2, sessions=2, bot_level=0,
                      reservation_attempts=1)
                self.assertTrue((out / "manifest.json").exists())
                rows = [r for r in _rows(out, "requests.jsonl") if r["route"] == route]
                self.assertTrue(rows)
                self.assertTrue(all(r["status"] == status and r["error"] == "client_truncated_body"
                                    and r["cf_request_id"] == "cf-abc" for r in rows), rows)

        class BadStatusOpener(FakeOpener):
            def open(self, req, timeout=None):
                from http.client import BadStatusLine
                raise BadStatusLine("garbage")

        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            _live(out, BadStatusOpener(), runs=2, sessions=2, bot_level=0, reservation_attempts=1)
            rows = _rows(out, "requests.jsonl")
            self.assertTrue(rows)
            self.assertTrue(all(r["status"] == 0 and r["error"] == "client_network_error" for r in rows))

    def test_manifest_v2_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            manifest, _ = _live(Path(temp) / "live", runs=2, sessions=2, bot_level=2, reservation_attempts=2)
            self.assertEqual(manifest["schema_version"], 2)
            self.assertEqual(manifest["bot_level"], 2)
            self.assertEqual(manifest["reservation_attempts"], 2)
            started = datetime.fromisoformat(manifest["started_at"])
            finished = datetime.fromisoformat(manifest["finished_at"])
            self.assertEqual(started.utcoffset(), timezone.utc.utcoffset(None))
            self.assertLessEqual(started, finished)
            fixture = generate(Path(temp) / "fixture", fixture=True)
            self.assertIsNone(fixture["started_at"])
            self.assertIsNone(fixture["finished_at"])

    def test_bot_stops_attempts_on_sold_out(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            opener = FakeOpener(errors={"/cart": (409, {"error": "sold_out"})})
            _live(out, opener, runs=2, sessions=2, bot_level=0, reservation_attempts=5)
            kinds = {l["actor_id"]: l["label"] for l in _rows(out, "labels.jsonl")}
            bot_carts = [r for r in _rows(out, "requests.jsonl") if r["route"] == "/cart" and kinds[r["actor_id"]] == "bot"]
            self.assertEqual(len(bot_carts), 2)  # one per run, then stop


if __name__ == "__main__":
    unittest.main()
