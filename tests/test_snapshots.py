from __future__ import annotations

import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from mac_disk_cleanup.execution import execute_manifest, verify_execution
from mac_disk_cleanup.manifest import create_manifest
from mac_disk_cleanup.recommend import build_recommendations
from mac_disk_cleanup.snapshots import collect_apfs_snapshots, normalize_apfs_snapshots
from mac_disk_cleanup.util import digest

from .helpers import make_policy


class SnapshotTests(unittest.TestCase):
    def test_only_purgeable_time_machine_snapshot_is_not_hard_protected(self) -> None:
        records = [
            {
                "SnapshotUUID": "PURGEABLE-UUID",
                "SnapshotName": "com.apple.TimeMachine.2026-08-12-151701.local",
                "SnapshotXID": 100,
                "Purgeable": True,
            },
            {
                "SnapshotUUID": "UPDATE-UUID",
                "SnapshotName": "com.apple.os.update-example",
                "SnapshotXID": 101,
                "Purgeable": False,
            },
        ]
        by_id = {
            item["resource_id"]: item
            for item in normalize_apfs_snapshots(records, "/System/Volumes/Data")
        }
        self.assertFalse(by_id["PURGEABLE-UUID"]["hard_protected"])
        self.assertEqual(by_id["PURGEABLE-UUID"]["category"], "time-machine-snapshot")
        self.assertTrue(by_id["UPDATE-UUID"]["hard_protected"])

    def test_exact_snapshot_is_revalidated_deleted_and_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            volume = "/System/Volumes/Data"
            record = {
                "SnapshotUUID": "EXACT-UUID",
                "SnapshotName": "com.apple.TimeMachine.2026-08-12-151701.local",
                "SnapshotXID": 100,
                "Purgeable": True,
            }
            policy = make_policy(
                temporary,
                rules=[
                    {
                        "id": "cleanup-exact-snapshot",
                        "decision": "cleanup",
                        "selectors": {"resource_ids": ["EXACT-UUID"]},
                    }
                ],
            )
            source = normalize_apfs_snapshots([record], volume)[0]
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": False, "items": [], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            candidate = recommendations["recommendations"][0]
            self.assertEqual(candidate["action"]["type"], "delete_apfs_snapshot")
            manifest = create_manifest(
                inventory, recommendations, policy, {source["id"]}, ttl_seconds=600
            )
            present = True
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                nonlocal present
                commands.append(command)
                if command == ["diskutil", "apfs", "listSnapshots", "-plist", volume]:
                    output = plistlib.dumps({"Snapshots": [record] if present else []}).decode()
                    return subprocess.CompletedProcess(command, 0, output, "")
                if command == [
                    "tmutil",
                    "deletelocalsnapshots",
                    "2026-08-12-151701",
                ]:
                    present = False
                    return subprocess.CompletedProcess(command, 0, "deleted\n", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {source["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(Path(temporary) / "repo"),
                home=str(Path(temporary) / "home"),
                trash_dir=temporary,
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertEqual(len(commands), 3)
            verification = verify_execution(manifest, execution)
            self.assertTrue(verification["outcomes"][0]["verified"])

    def test_snapshot_plist_collection_fails_closed_on_invalid_output(self) -> None:
        def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(command, 0, "not a plist", "")

        result = collect_apfs_snapshots(runner=runner)
        self.assertFalse(result["available"])
        self.assertEqual(len(result["errors"]), 1)


if __name__ == "__main__":
    unittest.main()
