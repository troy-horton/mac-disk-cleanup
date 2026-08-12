from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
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


if __name__ == "__main__":
    unittest.main()
