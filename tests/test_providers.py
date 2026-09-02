from __future__ import annotations

import unittest

from mac_disk_cleanup.providers import run_provider, run_providers


class ProvidersTests(unittest.TestCase):
    def test_successful_provider_is_timed_and_captures_extra_fields(self) -> None:
        outcome = run_provider("demo", lambda: {"available": True, "items": [{"id": "a"}], "errors": [], "note": "x"})
        self.assertEqual(outcome.name, "demo")
        self.assertTrue(outcome.available)
        self.assertEqual(outcome.items, [{"id": "a"}])
        self.assertGreaterEqual(outcome.elapsed_seconds, 0)
        self.assertEqual(outcome.extra["note"], "x")

    def test_raising_provider_is_isolated_as_an_unavailable_outcome(self) -> None:
        def _boom():
            raise RuntimeError("kaboom")

        outcome = run_provider("demo", _boom)
        self.assertFalse(outcome.available)
        self.assertEqual(outcome.items, [])
        self.assertEqual(len(outcome.errors), 1)
        self.assertIn("kaboom", outcome.errors[0]["error"])

    def test_one_failing_job_does_not_prevent_others_from_completing(self) -> None:
        jobs = {
            "ok": lambda: {"available": True, "items": [{"id": "ok-item"}], "errors": []},
            "broken": lambda: (_ for _ in ()).throw(RuntimeError("nope")),
        }
        outcomes = run_providers(jobs, max_workers=2)
        self.assertTrue(outcomes["ok"].available)
        self.assertEqual(outcomes["ok"].items, [{"id": "ok-item"}])
        self.assertFalse(outcomes["broken"].available)

    def test_empty_jobs_returns_empty(self) -> None:
        self.assertEqual(run_providers({}), {})


if __name__ == "__main__":
    unittest.main()
