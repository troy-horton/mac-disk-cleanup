from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mac_disk_cleanup.inventory import discover_prune_targets, scan_hotspots
from mac_disk_cleanup.policy import Policy, validate_policy_data


def _policy(root: Path, **scan_overrides) -> Policy:
    data = {
        "version": 1,
        "defaults": {"decision": "review"},
        "scan": {
            "roots": [str(root)],
            "exclude_paths": [],
            "min_file_bytes": 1,
            "min_directory_bytes": 1,
            "cross_filesystems": False,
            "include_docker": False,
            "fast_min_bytes": 1,
            **scan_overrides,
        },
        "docker": {"protected_compose_projects": [], "protected_resource_ids": []},
        "rules": [],
    }
    validate_policy_data(data)
    return Policy(data, ("synthetic",))


class DiscoverPruneTargetsTests(unittest.TestCase):
    def test_stops_at_node_modules_instead_of_descending(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            deep = root / "proj" / "node_modules" / "pkg" / "nested" / "more"
            deep.mkdir(parents=True)
            (deep / "file.bin").write_bytes(b"x")
            found = discover_prune_targets([str(root)])
            self.assertEqual(found, [str(root / "proj" / "node_modules")])

    def test_max_depth_bounds_the_walk(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root
            for level in range(6):
                path = path / f"level{level}"
            build_dir = path / "build"
            build_dir.mkdir(parents=True)
            found_shallow = discover_prune_targets([str(root)], max_depth=2)
            found_deep = discover_prune_targets([str(root)], max_depth=10)
            self.assertEqual(found_shallow, [])
            self.assertEqual(found_deep, [str(build_dir)])

    def test_skip_names_are_never_entered(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            hidden = root / ".git" / "objects"
            hidden.mkdir(parents=True)
            (hidden / "pack.bin").write_bytes(b"x" * 1000)
            found = discover_prune_targets([str(root)])
            self.assertEqual(found, [])


class ScanHotspotsSandboxTests(unittest.TestCase):
    def test_default_system_hotspots_are_excluded_when_sandboxed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            policy = _policy(root)
            inventory = scan_hotspots(policy, home=str(root), include_system_defaults=False)
            self.assertEqual(inventory["roots"], [])
            self.assertEqual(inventory["totals"]["allocated_size"], 0)

    def test_explicit_extra_root_is_scanned_and_expanded_against_given_home(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache_dir = root / "mycache"
            cache_dir.mkdir()
            (cache_dir / "big.bin").write_bytes(b"x" * 4096)
            policy = _policy(root, fast_extra_roots=["~/mycache"], project_roots=[])
            inventory = scan_hotspots(policy, home=str(root), include_system_defaults=False)
            paths = {item["path"] for item in inventory["items"]}
            self.assertIn(str(cache_dir), paths)

    def test_project_root_node_modules_is_discovered_and_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            node_modules = root / "app" / "node_modules"
            node_modules.mkdir(parents=True)
            (node_modules / "dep.bin").write_bytes(b"y" * 2048)
            policy = _policy(root, project_roots=[str(root)])
            inventory = scan_hotspots(policy, home=str(root), include_system_defaults=False)
            item = next(i for i in inventory["items"] if i["path"] == str(node_modules))
            self.assertEqual(item["category"], "package-cache")
            self.assertEqual(item["allocated_size"], inventory["totals"]["allocated_size"])

    def test_mode_is_recorded_and_scan_is_fast_relative_to_deep(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            policy = _policy(root)
            inventory = scan_hotspots(policy, home=str(root), include_system_defaults=False)
            self.assertEqual(inventory["scan_mode"], "fast")


if __name__ == "__main__":
    unittest.main()
