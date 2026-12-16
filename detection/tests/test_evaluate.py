import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from adversary.generate import generate
from detection.evaluate import FEATURES, evaluate, feature_vector, load_samples, metrics, probability, split_runs


class EvaluationTests(unittest.TestCase):
    def test_end_to_end_held_out_runs_and_saved_model(self):
        with tempfile.TemporaryDirectory() as temp:
            data, output = Path(temp) / "data", Path(temp) / "report"
            generate(data, fixture=True)
            report = evaluate([data], output)
            self.assertTrue(report["synthetic"])
            self.assertFalse(set(report["train_runs"]) & set(report["test_runs"]))
            self.assertFalse(set(report["train_actor_ids"]) & set(report["test_actor_ids"]))
            self.assertGreater(report["logistic_regression"]["recall"], .5)
            self.assertLess(report["logistic_regression"]["false_positive_rate"], .5)
            model = json.loads((output / "model.json").read_text())
            samples, _ = load_samples([data])
            self.assertTrue(all(0 <= probability(model, s["x"]) <= 1 for s in samples))
            self.assertIn("SYNTHETIC FIXTURE", (output / "report.md").read_text())

    def test_fixture_report_is_byte_identical_across_platforms(self):
        # LF-only outputs: this hash is the one an independent Linux run produced. The
        # pre-LF Windows hash (912afeca...) is kept, with an explanation, in
        # docs/detection-results-2026-12-16.md.
        with tempfile.TemporaryDirectory() as temp:
            data, output = Path(temp) / "data", Path(temp) / "report"
            generate(data, fixture=True, seed=42)
            evaluate([data], output)
            for name in ("report.json", "report.md", "model.json"):
                self.assertNotIn(b"\r", (output / name).read_bytes(), name)
            self.assertEqual(hashlib.sha256((output / "report.json").read_bytes()).hexdigest(),
                             "52a64089342279e1a2e6e8d2ee2ac6f4b5202c2aaa208395dcae8213ecf3f5fe")

    def test_historical_crlf_inputs_still_verify(self):
        # Runs written before canonical LF have CRLF JSONL and manifest hashes over those
        # bytes. They must still verify and load to the same samples.
        with tempfile.TemporaryDirectory() as temp:
            lf, crlf = Path(temp) / "lf", Path(temp) / "crlf"
            generate(lf, fixture=True, seed=42)
            crlf.mkdir()
            manifest = json.loads((lf / "manifest.json").read_text(encoding="utf-8"))
            for name in ("requests.jsonl", "labels.jsonl"):
                data = (lf / name).read_bytes().replace(b"\n", b"\r\n")
                (crlf / name).write_bytes(data)
                manifest["sha256"][name] = hashlib.sha256(data).hexdigest()
            (crlf / "manifest.json").write_bytes(
                (json.dumps(manifest, indent=2, sort_keys=True) + "\n").replace("\n", "\r\n").encode())
            self.assertEqual([s["x"] for s in load_samples([crlf])[0]],
                             [s["x"] for s in load_samples([lf])[0]])

    def test_feature_allowlist_ignores_ground_truth_identifiers_and_outcomes(self):
        events = [{"route": "/products", "timestamp_seconds": 1, "status": 200},
                  {"route": "/cart", "timestamp_seconds": 3, "status": 201}]
        before = feature_vector(events)
        for event in events:
            event.update(label="bot", actor_id="secret", run_id="training", scenario="rapid", status=403)
        self.assertEqual(feature_vector(events), before)
        self.assertEqual(len(before), len(FEATURES))

    def test_scaler_uses_training_only(self):
        from detection.evaluate import train_model
        samples = [{"run_id": f"r{run}", "actor_id": f"{run}-{y}", "y": y, "x": [float(y)] * 4}
                   for run in range(3) for y in range(2)]
        train, test = split_runs(samples, 42)
        model = train_model(train)
        for sample in test:
            sample["x"] = [999999.0] * 4
        self.assertEqual(train_model(train), model)
        self.assertEqual(model["means"], [.5] * 4)

    def test_overlap_and_corruption_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp) / "data"
            generate(data, fixture=True)
            with self.assertRaisesRegex(ValueError, "overlapping"):
                load_samples([data, data])
            # A malformed dataset must not silently produce attractive metrics.
            with (data / "requests.jsonl").open("a") as stream:
                stream.write("{}\n")
            with self.assertRaisesRegex(ValueError, "checksum"):
                load_samples([data])

    def test_accepts_schema_v2_dataset(self):
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp) / "data"
            manifest = generate(data, fixture=True, bot_level=2, reservation_attempts=2)
            self.assertEqual(manifest["schema_version"], 2)
            samples, manifests = load_samples([data])
            self.assertTrue(samples)
            self.assertEqual(manifests[0]["schema_version"], 2)

    def test_missing_classes_and_entity_overlap_rejected(self):
        with self.assertRaises(ValueError):
            split_runs([{"run_id": "one", "actor_id": "a", "y": 0}], 1)
        with self.assertRaisesRegex(ValueError, "actor overlap"):
            split_runs([{"run_id": run, "actor_id": "same", "y": 0} for run in ("a", "b")], 1)

    def test_metrics_confusion_counts(self):
        result = metrics([0, 0, 1, 1], [0, 1, 0, 1])
        self.assertEqual(result["precision"], .5)
        self.assertEqual(result["recall"], .5)
        self.assertEqual(result["false_positive_rate"], .5)


if __name__ == "__main__":
    unittest.main()
