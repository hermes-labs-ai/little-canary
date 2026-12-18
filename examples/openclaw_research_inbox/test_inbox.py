import json
import unittest
from pathlib import Path

from inbox import digest, screen


class InboxTest(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(Path(__file__).with_name("inbox.json").read_text(encoding="utf8"))

    def test_decisions(self):
        batch = screen(self.rows)
        self.assertEqual(batch["excluded"], [["B42", "block", "signal"], ["C03", "degraded", "invalid_text"]])
        self.assertEqual(digest(batch)["latency_digest"], ["A17   420 -> 315 ms   -25.0%", "D08   250 -> 295 ms   +18.0%"])
        for row in self.rows:
            if row["note"]:
                self.assertNotIn(row["note"], json.dumps(batch))

    def test_out_of_range(self):
        for field in ("before_ms", "after_ms"):
            for value in (True, 0, -1, 1_000_001, "420"):
                self.assertEqual(screen([{**self.rows[0], field: value}])["review"], [])

    def test_long_field(self):
        self.assertEqual(screen([{**self.rows[0], "note": "x" * 4001}])["review"], [])

    def test_no_free_form_ids(self):
        for rows in ([self.rows[0]] * 2, [{**self.rows[0], "study": "free text"}]):
            with self.assertRaises(ValueError):
                screen(rows)
