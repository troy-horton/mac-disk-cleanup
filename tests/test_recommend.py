from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mac_disk_cleanup.inventory import scan_filesystem
from mac_disk_cleanup.recommend import build_recommendations
from mac_disk_cleanup.util import digest

from .helpers import make_policy


class NestedByteTotalsTests(unittest.TestCase):
    def test_category_totals_do_not_double_count_a_nested_subdirectory(self) -> None:
        # A cache root and a sized subfolder inside it are both reported as
        # separate candidates; the category total must count the root's
        # bytes once, not the root plus the subfolder on top of it.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache_root = root / "cache_root"
            sub = cache_root / "sub"
            sub.mkdir(parents=True)
            (sub / "big.bin").write_bytes(b"x" * 8192)
            (cache_root / "loose.bin").write_bytes(b"y" * 4096)
            policy = make_policy(str(root))
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            by_path = {item["path"]: item for item in recommendations["recommendations"]}
            cache_root_item = by_path[str(cache_root)]
            sub_item = by_path[str(sub)]
            # Sanity: the parent's size already includes the child's.
            self.assertGreaterEqual(cache_root_item["allocated_size"], sub_item["allocated_size"])

            category = cache_root_item["category"]
            self.assertEqual(sub_item["category"], category)
            total = recommendations["summary"]["allocated_bytes_by_category"][category]
            self.assertEqual(total, cache_root_item["allocated_size"])
            self.assertLess(total, cache_root_item["allocated_size"] + sub_item["allocated_size"])

    def test_a_hard_protected_scan_root_does_not_swallow_every_other_candidate(self) -> None:
        # A deep scan reports the scan root itself as one more directory
        # candidate. If the root is hard-protected (e.g. scanning "/" in
        # real usage), it must not disqualify everything nested inside it
        # from ever counting toward a byte total -- that would zero out
        # every summary field for the entire scan.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "old.zip"
            archive.write_bytes(b"z" * 4096)
            policy = make_policy(
                str(root), rules=[{"id": "cleanup-archive", "decision": "cleanup", "selectors": {"paths": [str(archive)]}}]
            )
            inventory = scan_filesystem(policy)
            # Force the scan root itself to read as hard-protected, as a
            # real "/" root would be via HARD_PROTECTED_ROOTS.
            for item in inventory["items"]:
                if item["path"] == str(root):
                    item["hard_protected"] = True
            inventory["inventory_digest"] = digest(
                {key: value for key, value in inventory.items() if key != "inventory_digest"}
            )
            recommendations = build_recommendations(inventory, policy)
            by_path = {item["path"]: item for item in recommendations["recommendations"]}
            self.assertTrue(by_path[str(archive)]["eligible"])
            self.assertEqual(recommendations["summary"]["eligible_bytes"], 4096)
            self.assertEqual(
                recommendations["summary"]["allocated_bytes_by_category"].get("archive"), 4096
            )

    def test_eligible_bytes_not_reduced_by_a_non_eligible_ancestor(self) -> None:
        # An intermediate directory that is merely "review" (not itself
        # cleanup-eligible) must not prevent an eligible file inside it
        # from contributing its own bytes to eligible_bytes/relocatable
        # totals -- only an eligible ancestor should do that.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            container = root / "container"
            archive = container / "old.zip"
            container.mkdir()
            archive.write_bytes(b"z" * 8192)
            # Pad so `container` itself clears the size threshold and is
            # reported as its own ("large-directory") candidate too.
            (container / "filler.bin").write_bytes(b"f" * 8192)
            policy = make_policy(
                str(root), rules=[{"id": "cleanup-archive", "decision": "cleanup", "selectors": {"paths": [str(archive)]}}]
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            by_path = {item["path"]: item for item in recommendations["recommendations"]}
            self.assertFalse(by_path[str(container)]["eligible"])
            self.assertTrue(by_path[str(archive)]["eligible"])
            self.assertGreaterEqual(recommendations["summary"]["eligible_bytes"], 8192)
            self.assertGreaterEqual(recommendations["summary"]["relocatable_bytes"], 8192)


if __name__ == "__main__":
    unittest.main()
