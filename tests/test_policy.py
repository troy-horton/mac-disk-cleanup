from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mac_disk_cleanup.errors import PolicyError
from mac_disk_cleanup.policy import is_hard_protected_path, load_policy

from .helpers import policy_data, write_policy


class PolicyTests(unittest.TestCase):
    def test_protect_overrides_cleanup_across_merged_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "cache.bin"
            base = policy_data(
                str(root),
                rules=[
                    {
                        "id": "cleanup-cache",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            overlay = policy_data(
                str(root),
                rules=[
                    {
                        "id": "keep-cache",
                        "decision": "protect",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            overlay.pop("defaults")
            overlay.pop("scan")
            overlay.pop("docker")
            base_path = root / "base.yaml"
            overlay_path = root / "local.yaml"
            write_policy(base_path, base)
            write_policy(overlay_path, overlay)
            policy = load_policy([base_path, overlay_path])
            decision, rules = policy.evaluate(
                {
                    "path": str(target),
                    "category": "cache",
                    "kind": "file",
                    "allocated_size": 100,
                }
            )
            self.assertEqual(decision, "protect")
            self.assertEqual(rules, ["keep-cache"])

    def test_unknown_selector_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = policy_data(str(root))
            data["rules"] = [
                {"id": "unsafe", "decision": "cleanup", "selectors": {"shell": "rm"}}
            ]
            path = root / "policy.yaml"
            write_policy(path, data)
            with self.assertRaises(PolicyError):
                load_policy([path])

    def test_hard_protected_descendants_are_blocked(self) -> None:
        self.assertTrue(is_hard_protected_path("/System/Library/example"))
        self.assertTrue(is_hard_protected_path("/private/var/db/example"))
        self.assertFalse(is_hard_protected_path("/Users/example/Downloads/file.dmg"))


if __name__ == "__main__":
    unittest.main()
