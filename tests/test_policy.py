from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mac_disk_cleanup.errors import PolicyError
from mac_disk_cleanup.policy import Policy, is_hard_protected_path, load_policy, validate_policy_data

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

    def test_scan_digest_is_unaffected_by_rule_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = policy_data(str(root))
            without_rules = Policy(dict(base), ("a",))
            with_rules = Policy(
                {**base, "rules": [{"id": "x", "decision": "review", "selectors": {"categories": ["cache"]}}]},
                ("b",),
            )
            self.assertEqual(without_rules.scan_digest, with_rules.scan_digest)
            self.assertNotEqual(without_rules.digest, with_rules.digest)

    def test_scan_digest_changes_when_scan_settings_change(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = policy_data(str(root))
            changed = dict(base)
            changed["scan"] = {**base["scan"], "min_file_bytes": base["scan"]["min_file_bytes"] + 1}
            self.assertNotEqual(Policy(base, ("a",)).scan_digest, Policy(changed, ("b",)).scan_digest)

    def test_scan_digest_changes_when_docker_protection_settings_change(self) -> None:
        # Docker item protection is decided once at collection time inside
        # docker.py (protected_compose_projects/protected_resource_ids),
        # not re-evaluated from rules at recommend time the way filesystem
        # items are -- so a change here must invalidate the inventory the
        # same way a scan.* change does, or a stale audit's Docker
        # protection would silently keep applying.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = policy_data(str(root))
            changed = dict(base)
            changed["docker"] = {**base["docker"], "protected_compose_projects": ["important-stack"]}
            self.assertNotEqual(Policy(base, ("a",)).scan_digest, Policy(changed, ("b",)).scan_digest)

    def test_new_fast_scan_selectors_validate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = policy_data(str(root))
            data["scan"]["project_roots"] = [str(root)]
            data["scan"]["fast_extra_roots"] = [str(root)]
            data["scan"]["fast_min_bytes"] = 1024
            data["scan"]["fast_walk_max_depth"] = 4
            validate_policy_data(data)  # must not raise

    def test_invalid_fast_scan_selector_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = policy_data(str(root))
            data["scan"]["project_roots"] = "not-a-list"
            with self.assertRaises(PolicyError):
                validate_policy_data(data)


if __name__ == "__main__":
    unittest.main()
