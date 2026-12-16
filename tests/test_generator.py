import copy
import csv
import json
import tempfile
import unittest
from pathlib import Path

from generator.core import (
    DEFAULT_CONFIG,
    ConfigError,
    generate,
    load_config,
    validate_config,
    write_outputs,
)


class GeneratorTests(unittest.TestCase):
    def small_config(self):
        config = copy.deepcopy(DEFAULT_CONFIG)
        config["normal_events"] = 1000
        config["max_attack_share"] = 0.10
        for scenario in config["scenarios"].values():
            scenario["count"] = 1
        return config

    def test_default_config_is_valid(self):
        config_path = Path(__file__).resolve().parents[1] / "config.json"
        config = load_config(config_path)
        start, end = validate_config(config)
        self.assertLess(start, end)

    def test_same_seed_produces_same_events_and_labels(self):
        config = self.small_config()
        events_a, labels_a, report_a = generate(config)
        events_b, labels_b, report_b = generate(config)
        self.assertEqual(events_a, events_b)
        self.assertEqual(labels_a, labels_b)
        self.assertEqual(report_a, report_b)

    def test_output_files_are_written_and_linked(self):
        config = self.small_config()
        events, labels, report = generate(config)
        with tempfile.TemporaryDirectory() as temp_dir:
            paths = write_outputs(events, labels, report, temp_dir)
            self.assertTrue(all(Path(path).is_file() for path in paths.values()))
            with open(paths["events"], newline="", encoding="utf-8") as stream:
                saved_events = list(csv.DictReader(stream))
            with open(paths["labels"], newline="", encoding="utf-8") as stream:
                saved_labels = list(csv.DictReader(stream))
            with open(paths["report"], encoding="utf-8") as stream:
                saved_report = json.load(stream)
            self.assertEqual(len(saved_events), len(saved_labels))
            self.assertEqual(
                {row["event_id"] for row in saved_events},
                {row["event_id"] for row in saved_labels},
            )
            self.assertEqual(saved_report["total_events"], len(saved_events))

    def test_invalid_config_is_rejected_before_generation(self):
        config = self.small_config()
        config["start_time"] = "not-a-date"
        with self.assertRaises(ConfigError):
            validate_config(config)


if __name__ == "__main__":
    unittest.main()
