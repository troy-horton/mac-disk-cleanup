from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mac_disk_cleanup.history import append_snapshot, build_snapshot, load_history, summarize_trends


class HistoryTests(unittest.TestCase):
    def test_snapshot_captures_category_and_tool_totals(self) -> None:
        inventory = {
            "scan_mode": "fast",
            "errors": [],
            "timings": {"filesystem": 0.5},
            "ai_agents": {"by_tool": {"codex": {"installed": True, "allocated_bytes": 123}}},
        }
        recommendations = {
            "summary": {
                "allocated_bytes_by_category": {"codex-cache": 123},
                "allocated_bytes_by_safety_class": {"safe_cleanup": 123},
                "eligible_bytes": 0,
            }
        }
        snapshot = build_snapshot(inventory, recommendations)
        self.assertEqual(snapshot["scan_mode"], "fast")
        self.assertEqual(snapshot["allocated_bytes_by_category"]["codex-cache"], 123)
        self.assertEqual(snapshot["ai_agents_by_tool"]["codex"]["allocated_bytes"], 123)
        self.assertIsNone(snapshot["reclaimed_bytes"])

    def test_snapshot_records_reclaimed_bytes_from_execution_summary(self) -> None:
        inventory = {"scan_mode": "fast", "errors": []}
        recommendations = {"summary": {}}
        execution_summary = {"reclaimed": {"count": 2, "bytes": 4096}}
        snapshot = build_snapshot(inventory, recommendations, execution_summary=execution_summary)
        self.assertEqual(snapshot["reclaimed_bytes"], 4096)

    def test_append_and_load_round_trip_and_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state" / "history.jsonl"
            for value in range(3):
                append_snapshot(
                    path,
                    {
                        "recorded_at": f"2026-01-0{value + 1}T00:00:00Z",
                        "allocated_bytes_by_category": {"cache": value * 1000},
                        "ai_agents_by_tool": {},
                        "disk": {"free_bytes": 1000 - value},
                    },
                )
            history = load_history(path)
            self.assertEqual(len(history), 3)
            limited = load_history(path, limit=2)
            self.assertEqual(len(limited), 2)
            self.assertEqual(limited[-1]["allocated_bytes_by_category"]["cache"], 2000)

    def test_summarize_trends_computes_deltas_between_oldest_and_newest(self) -> None:
        history = [
            {
                "recorded_at": "2026-01-01T00:00:00Z",
                "allocated_bytes_by_category": {"docker-build-cache": 1_000_000_000},
                "ai_agents_by_tool": {"codex": {"allocated_bytes": 100}},
                "disk": {"free_bytes": 5_000_000_000},
            },
            {
                "recorded_at": "2026-01-05T00:00:00Z",
                "allocated_bytes_by_category": {"docker-build-cache": 5_000_000_000},
                "ai_agents_by_tool": {"codex": {"allocated_bytes": 900}},
                "disk": {"free_bytes": 1_000_000_000},
            },
        ]
        trends = summarize_trends(history)
        self.assertEqual(trends["days_covered"], 4.0)
        delta = trends["category_deltas"]["docker-build-cache"]
        self.assertEqual(delta["delta_bytes"], 4_000_000_000)
        self.assertEqual(delta["bytes_per_day"], 1_000_000_000.0)
        self.assertEqual(trends["tool_deltas"]["codex"]["delta_bytes"], 800)
        self.assertEqual(trends["free_bytes_delta"], -4_000_000_000)

    def test_single_snapshot_has_no_trend(self) -> None:
        trends = summarize_trends([{"recorded_at": "2026-01-01T00:00:00Z"}])
        self.assertEqual(trends["snapshot_count"], 1)
        self.assertEqual(trends["category_deltas"], {})

    def test_missing_history_file_loads_empty(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(load_history(Path(temporary) / "nope.jsonl"), [])


if __name__ == "__main__":
    unittest.main()
