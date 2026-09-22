from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from mac_disk_cleanup.inventory import scan_filesystem
from mac_disk_cleanup.recommend import build_recommendations

from .helpers import make_policy


class InventoryTests(unittest.TestCase):
    def test_scan_is_metadata_only_and_does_not_follow_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = root / "Downloads" / "large.dmg"
            data.parent.mkdir()
            data.write_bytes(b"x" * 8192)
            (root / "link").symlink_to(data)
            policy = make_policy(str(root))
            inventory = scan_filesystem(policy)
            paths = {item.get("path") for item in inventory["items"]}
            self.assertIn(str(data), paths)
            self.assertNotIn(str(root / "link"), paths)
            file_item = next(item for item in inventory["items"] if item.get("path") == str(data))
            self.assertEqual(file_item["category"], "installer")
            self.assertNotIn("content", file_item)

    def test_cleanup_rule_makes_only_matching_item_eligible(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cleanup = root / "cache.bin"
            keep = root / "keep.bin"
            cleanup.write_bytes(b"a" * 4096)
            keep.write_bytes(b"b" * 4096)
            rules = [
                {
                    "id": "cleanup-one",
                    "decision": "cleanup",
                    "selectors": {"paths": [str(cleanup)]},
                },
                {
                    "id": "protect-one",
                    "decision": "protect",
                    "selectors": {"paths": [str(keep)]},
                },
            ]
            policy = make_policy(str(root), rules=rules)
            recommendations = build_recommendations(scan_filesystem(policy), policy)
            by_path = {
                item.get("path"): item
                for item in recommendations["recommendations"]
                if item.get("path")
            }
            self.assertTrue(by_path[str(cleanup)]["eligible"])
            self.assertFalse(by_path[str(keep)]["eligible"])
            self.assertEqual(by_path[str(keep)]["decision"], "protect")

    def test_scan_does_not_modify_source_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "unchanged.bin"
            target.write_bytes(b"unchanged")
            before = (target.read_bytes(), os.lstat(target).st_mtime_ns)
            scan_filesystem(make_policy(str(root)))
            after = (target.read_bytes(), os.lstat(target).st_mtime_ns)
            self.assertEqual(before, after)

    def test_directory_with_excluded_child_is_hard_protected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            excluded = root / "keep" / "secret.bin"
            excluded.parent.mkdir()
            excluded.write_bytes(b"secret")
            visible = root / "visible.bin"
            visible.write_bytes(b"visible")
            policy = make_policy(str(root))
            policy.data["scan"]["exclude_paths"] = [str(excluded.parent / "**")]
            inventory = scan_filesystem(policy)
            root_item = next(item for item in inventory["items"] if item.get("path") == str(root))
            self.assertFalse(root_item["complete"])
            self.assertTrue(root_item["hard_protected"])

    def test_android_system_image_package_gets_scoped_native_action(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = (
                root
                / "sdk"
                / "system-images"
                / "android-37.0"
                / "google_apis_playstore_ps16k"
                / "arm64-v8a"
            )
            package.mkdir(parents=True)
            (package / "system.img").write_bytes(b"image")
            policy = make_policy(
                str(root),
                rules=[
                    {
                        "id": "cleanup-exact-package",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(package)]},
                    }
                ],
            )
            recommendations = build_recommendations(scan_filesystem(policy), policy)
            candidate = next(
                item
                for item in recommendations["recommendations"]
                if item.get("path") == str(package)
            )
            self.assertEqual(candidate["category"], "android-system-image")
            self.assertEqual(candidate["risk"], "medium")
            self.assertEqual(candidate["action"]["type"], "android_uninstall_sdk_package")
            self.assertEqual(
                candidate["action"]["package_id"],
                "system-images;android-37.0;google_apis_playstore_ps16k;arm64-v8a",
            )

    def test_android_avd_snapshot_is_separate_from_avd(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            avd = root / ".android" / "avd" / "tablet.avd"
            snapshot = avd / "snapshots" / "default_boot"
            snapshot.mkdir(parents=True)
            (snapshot / "ram.img").write_bytes(b"snapshot")
            policy = make_policy(str(root))
            inventory = scan_filesystem(policy)
            by_path = {item.get("path"): item for item in inventory["items"]}
            self.assertEqual(by_path[str(snapshot)]["category"], "android-avd-snapshot")
            self.assertEqual(by_path[str(avd)]["category"], "android-avd")

    def test_android_avd_gets_exact_native_delete_action(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            avd = root / ".android" / "avd" / "Retired_Tablet.avd"
            avd.mkdir(parents=True)
            (avd / "userdata-qemu.img").write_bytes(b"userdata")
            policy = make_policy(
                str(root),
                rules=[
                    {
                        "id": "cleanup-exact-avd",
                        "decision": "cleanup",
                        "selectors": {
                            "paths": [str(avd)],
                            "categories": ["android-avd"],
                        },
                    }
                ],
            )
            recommendations = build_recommendations(scan_filesystem(policy), policy)
            candidate = next(
                item
                for item in recommendations["recommendations"]
                if item.get("path") == str(avd)
            )
            self.assertEqual(candidate["category"], "android-avd")
            self.assertEqual(candidate["risk"], "high")
            self.assertEqual(candidate["safety_class"], "destructive")
            self.assertEqual(candidate["action"]["type"], "android_delete_avd")
            self.assertEqual(candidate["action"]["avd_name"], "Retired_Tablet")


if __name__ == "__main__":
    unittest.main()
