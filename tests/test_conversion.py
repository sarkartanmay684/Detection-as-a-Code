"""Contract tests for generated text, not live SIEM executions."""
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from tools.convert import EXPECTED, ROOT, TARGETS, generate

LOGIN = "successful_auth_after_failures.yml"


class TestConversion(unittest.TestCase):
    def test_all_five_and_strict_order(self):
        for target, comparison, bucket in (
            ("splunk", "_time>dac_end", "bin _time"),
            ("esql", "@timestamp > dac_end", "date_trunc"),
        ):
            queries = generate(target)
            self.assertEqual(set(queries), EXPECTED)
            self.assertIn(comparison, queries[LOGIN])
            self.assertNotIn(bucket, queries[LOGIN])
            for value in ("failed password", "authentication failure", "accepted password",
                          "accepted publickey", "accepted keyboard-interactive", "src_ip", "user"):
                self.assertIn(value, queries[LOGIN].lower())

    def test_conversion_uses_yaml(self):
        with TemporaryDirectory() as temp:
            directory = shutil.copytree(ROOT / "rules", Path(temp) / "rules")
            for name in ("ssh_brute_force.yml", LOGIN):
                path = directory / name
                base, alert = yaml.safe_load_all(path.read_text(encoding="utf-8-sig"))
                if name == LOGIN:
                    alert["correlation"]["timespan"] = "7m"
                else:
                    alert["correlation"]["timespan"] = "2m"
                    alert["correlation"]["condition"]["gte"] = 8
                    base["detection"]["selection_failure"]["message|contains"] = ["lab-marker"]
                path.write_text(yaml.safe_dump_all([base, alert]), encoding="utf-8")
            for target, parts in (
                ("splunk", ("failures>=8", "dac_end-120", "dac_end+420")),
                ("esql", ("failures >= 8", "dac_end - 120 seconds", "dac_end + 420 seconds")),
            ):
                query = generate(target, directory)[LOGIN]
                self.assertIn("lab-marker", query)
                self.assertNotIn("failed password", query.lower())
                for part in parts:
                    self.assertIn(part, query)

    def test_cannot_silently_downgrade_to_temporal(self):
        with TemporaryDirectory() as temp:
            directory = shutil.copytree(ROOT / "rules", Path(temp) / "rules")
            path = directory / LOGIN
            base, alert = yaml.safe_load_all(path.read_text(encoding="utf-8-sig"))
            alert["correlation"]["type"] = "temporal"
            path.write_text(yaml.safe_dump_all([base, alert]), encoding="utf-8")
            for target in TARGETS:
                with self.assertRaisesRegex(ValueError, "Ordered T1078 detection is required"):
                    generate(target, directory)
