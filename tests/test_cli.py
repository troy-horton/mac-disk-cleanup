from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from mac_disk_cleanup.cli import main

from .helpers import policy_data, write_policy


class CliTests(unittest.TestCase):
    def test_synthetic_audit_and_recommend_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            (source / "large.log").write_bytes(b"x" * 4096)
            policy_path = base / "policy.yaml"
            write_policy(policy_path, policy_data(str(source)))
            output = base / "reports"
            stdout = StringIO()
            with redirect_stdout(stdout):
                audit_status = main(
                    [
                        "audit",
                        "--policy",
                        str(policy_path),
                        "--no-include-docker",
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(audit_status, 0)
            self.assertTrue((output / "inventory.json").exists())
            before = (source / "large.log").read_bytes()
            with redirect_stdout(StringIO()):
                recommend_status = main(
                    [
                        "recommend",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(output / "inventory.json"),
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(recommend_status, 0)
            self.assertEqual((source / "large.log").read_bytes(), before)
            recommendations = json.loads((output / "recommendations.json").read_text())
            self.assertEqual(recommendations["summary"]["eligible_count"], 0)

    def test_execute_can_approve_entire_manifest_by_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            target = source / "cache.bin"
            target.write_bytes(b"cache")
            trash = base / "trash"
            trash.mkdir()
            repo = base / "repo"
            repo.mkdir()
            policy_path = base / "policy.yaml"
            write_policy(
                policy_path,
                policy_data(
                    str(source),
                    rules=[
                        {
                            "id": "cleanup-exact",
                            "decision": "cleanup",
                            "selectors": {"paths": [str(target)]},
                        }
                    ],
                ),
            )
            reports = base / "reports"
            manifest_path = base / "manifest.json"
            execution_path = base / "execution.json"
            with redirect_stdout(StringIO()):
                self.assertEqual(
                    main(
                        [
                            "audit",
                            "--policy",
                            str(policy_path),
                            "--no-include-docker",
                            "--output",
                            str(reports),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "recommend",
                            "--policy",
                            str(policy_path),
                            "--inventory",
                            str(reports / "inventory.json"),
                            "--output",
                            str(reports),
                        ]
                    ),
                    0,
                )
            recommendations = json.loads((reports / "recommendations.json").read_text())
            candidate_id = recommendations["recommendations"][0]["id"]
            with redirect_stdout(StringIO()):
                self.assertEqual(
                    main(
                        [
                            "plan",
                            "--policy",
                            str(policy_path),
                            "--inventory",
                            str(reports / "inventory.json"),
                            "--recommendations",
                            str(reports / "recommendations.json"),
                            "--select",
                            candidate_id,
                            "--output",
                            str(manifest_path),
                        ]
                    ),
                    0,
                )
            manifest = json.loads(manifest_path.read_text())
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                status = main(
                    [
                        "execute",
                        "--policy",
                        str(policy_path),
                        "--manifest",
                        str(manifest_path),
                        "--approve-manifest",
                        manifest["manifest_id"],
                        "--repo-root",
                        str(repo),
                        "--trash-dir",
                        str(trash),
                        "--output",
                        str(execution_path),
                    ]
                )
            self.assertEqual(status, 0)
            execution = json.loads(execution_path.read_text())
            self.assertEqual(execution["approved_ids"], [candidate_id])
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertFalse(target.exists())

    def test_partial_approval_still_requires_manifest_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy_path = base / "policy.yaml"
            manifest_path = base / "manifest.json"
            write_policy(policy_path, policy_data(str(base)))
            manifest_path.write_text("{}\n", encoding="utf-8")
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                status = main(
                    [
                        "execute",
                        "--policy",
                        str(policy_path),
                        "--manifest",
                        str(manifest_path),
                        "--approve",
                        "candidate-1",
                        "--output",
                        str(base / "unused.json"),
                    ]
                )
            self.assertEqual(status, 2)


if __name__ == "__main__":
    unittest.main()
