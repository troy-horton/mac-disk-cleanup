from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mac_disk_cleanup.errors import ManifestError
from mac_disk_cleanup.execution import execute_manifest
from mac_disk_cleanup.inventory import scan_filesystem
from mac_disk_cleanup.manifest import create_manifest
from mac_disk_cleanup.recommend import build_recommendations

from .helpers import make_policy


def _build_manifest_for_move(source_root: Path, destination_root: Path, *, repo_root: Path, home: Path):
    policy = make_policy(
        str(source_root),
        rules=[
            {
                "id": "cleanup-archives",
                "decision": "cleanup",
                "selectors": {"categories": ["archive"]},
            }
        ],
    )
    inventory = scan_filesystem(policy)
    recommendations = build_recommendations(inventory, policy)
    candidate = next(item for item in recommendations["recommendations"] if item["category"] == "archive")
    manifest = create_manifest(
        inventory,
        recommendations,
        policy,
        {candidate["id"]},
        ttl_seconds=600,
        move_destination_root=str(destination_root),
        repo_root=str(repo_root),
        home=str(home),
    )
    return policy, manifest, candidate


class RelocatableClassificationTests(unittest.TestCase):
    def test_relocatable_requires_eligible_and_relocatable_category(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "old.zip"
            archive.write_bytes(b"z" * 4096)
            cache = root / "cache.bin"
            cache.write_bytes(b"c" * 4096)
            policy = make_policy(
                str(root),
                rules=[
                    {"id": "cleanup-archive", "decision": "cleanup", "selectors": {"paths": [str(archive)]}},
                    {"id": "cleanup-cache-review", "decision": "review", "selectors": {"paths": [str(cache)]}},
                ],
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            by_path = {item["path"]: item for item in recommendations["recommendations"]}
            self.assertTrue(by_path[str(archive)]["relocatable"])
            self.assertFalse(by_path[str(cache)]["relocatable"])
            self.assertGreaterEqual(recommendations["summary"]["relocatable_bytes"], 4096)

    def test_docker_and_cache_categories_are_never_relocatable(self) -> None:
        from mac_disk_cleanup.recommend import RELOCATABLE_CATEGORIES

        for category in ("docker-image", "docker-build-cache", "cache", "package-cache", "build-output"):
            self.assertNotIn(category, RELOCATABLE_CATEGORIES)


class CreateManifestMoveTests(unittest.TestCase):
    def test_non_relocatable_candidate_is_rejected_for_a_move_plan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / "cache.bin"
            cache.write_bytes(b"c" * 4096)
            destination = root / "external"
            destination.mkdir()
            policy = make_policy(
                str(root), rules=[{"id": "cleanup-cache", "decision": "cleanup", "selectors": {"paths": [str(cache)]}}]
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            candidate = recommendations["recommendations"][0]
            self.assertFalse(candidate["relocatable"])  # "large-file" fallback category, not relocatable
            with self.assertRaises(ManifestError):
                create_manifest(
                    inventory,
                    recommendations,
                    policy,
                    {candidate["id"]},
                    move_destination_root=str(destination),
                    repo_root=str(root / "repo"),
                    home=str(root / "home"),
                )

    def test_move_destination_must_already_exist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "old.zip"
            archive.write_bytes(b"z" * 4096)
            policy = make_policy(
                str(root), rules=[{"id": "cleanup-archive", "decision": "cleanup", "selectors": {"paths": [str(archive)]}}]
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            candidate = recommendations["recommendations"][0]
            with self.assertRaises(ManifestError):
                create_manifest(
                    inventory,
                    recommendations,
                    policy,
                    {candidate["id"]},
                    move_destination_root=str(root / "does-not-exist"),
                    repo_root=str(root / "repo"),
                    home=str(root / "home"),
                )

    def test_move_action_shape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "old.zip"
            archive.write_bytes(b"z" * 4096)
            destination = root / "external"
            destination.mkdir()
            _, manifest, candidate = _build_manifest_for_move(
                root, destination, repo_root=root / "repo", home=root / "home"
            )
            action = manifest["items"][0]["action"]
            self.assertEqual(action["type"], "move_to_external_volume")
            self.assertEqual(action["target"], str(archive))
            self.assertTrue(action["destination"].startswith(str(destination)))
            self.assertTrue(action["reversible"])


class MoveExecutionTests(unittest.TestCase):
    def test_file_is_moved_verified_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_root = root / "source"
            source_root.mkdir()
            archive = source_root / "old.zip"
            payload = os.urandom(1024 * 64)
            archive.write_bytes(payload)
            destination = root / "external"
            destination.mkdir()
            repo_root = root / "repo"
            home = root / "home"
            policy, manifest, candidate = _build_manifest_for_move(
                source_root, destination, repo_root=repo_root, home=home
            )
            execution = execute_manifest(
                manifest,
                policy,
                {candidate["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo_root),
                home=str(home),
                trash_dir=str(root),
            )
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertFalse(archive.exists())
            destination_path = Path(execution["results"][0]["detail"]["destination"])
            self.assertTrue(destination_path.exists())
            self.assertEqual(destination_path.read_bytes(), payload)

            # Repeating execution against the same manifest is a no-op.
            execution2 = execute_manifest(
                manifest,
                policy,
                {candidate["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo_root),
                home=str(home),
                trash_dir=str(root),
            )
            self.assertEqual(execution2["results"][0]["status"], "skipped")
            self.assertEqual(execution2["results"][0]["error_kind"], "already_clean")
            self.assertTrue(destination_path.exists())  # the relocated copy is untouched

    def test_directory_is_moved_verified_and_source_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_root = root / "source"
            source_root.mkdir()
            archive_dir = source_root / "old_project_archive"
            (archive_dir / "nested").mkdir(parents=True)
            (archive_dir / "top.bin").write_bytes(os.urandom(2048))
            (archive_dir / "nested" / "inner.bin").write_bytes(os.urandom(4096))
            destination = root / "external"
            destination.mkdir()
            repo_root = root / "repo"
            home = root / "home"
            # categorize_path only recognizes archive-like extensions, so
            # name the directory like an archive to exercise the "archive"
            # category with a real directory (not just a single file).
            archive_dir_renamed = source_root / "backup.zip"
            os.rename(archive_dir, archive_dir_renamed)
            policy = make_policy(
                str(source_root),
                rules=[
                    {
                        "id": "cleanup-archive-dir",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(archive_dir_renamed)]},
                    }
                ],
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            candidate = next(
                item for item in recommendations["recommendations"] if item["path"] == str(archive_dir_renamed)
            )
            self.assertEqual(candidate["category"], "archive")
            self.assertTrue(candidate["relocatable"])
            manifest = create_manifest(
                inventory,
                recommendations,
                policy,
                {candidate["id"]},
                ttl_seconds=600,
                move_destination_root=str(destination),
                repo_root=str(repo_root),
                home=str(home),
            )
            execution = execute_manifest(
                manifest,
                policy,
                {candidate["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo_root),
                home=str(home),
                trash_dir=str(root),
            )
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertFalse(archive_dir_renamed.exists())
            destination_path = Path(execution["results"][0]["detail"]["destination"])
            self.assertTrue((destination_path / "top.bin").exists())
            self.assertTrue((destination_path / "nested" / "inner.bin").exists())

    def test_refuses_to_move_a_directory_containing_a_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_root = root / "source"
            source_root.mkdir()
            archive_dir = source_root / "backup.zip"
            archive_dir.mkdir()
            # A real file with actual allocated bytes, so the directory
            # clears min_directory_bytes (APFS directories/symlinks alone
            # often report zero st_blocks and would otherwise be filtered
            # out of the scan entirely, which is unrelated to what this
            # test is checking).
            (archive_dir / "real.bin").write_bytes(os.urandom(8192))
            real_file = root / "elsewhere.bin"
            real_file.write_bytes(b"x" * 100)
            (archive_dir / "link.bin").symlink_to(real_file)
            destination = root / "external"
            destination.mkdir()
            repo_root = root / "repo"
            home = root / "home"
            policy = make_policy(
                str(source_root),
                rules=[{"id": "cleanup", "decision": "cleanup", "selectors": {"paths": [str(archive_dir)]}}],
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            candidate = recommendations["recommendations"][0]
            manifest = create_manifest(
                inventory,
                recommendations,
                policy,
                {candidate["id"]},
                ttl_seconds=600,
                move_destination_root=str(destination),
                repo_root=str(repo_root),
                home=str(home),
            )
            execution = execute_manifest(
                manifest,
                policy,
                {candidate["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo_root),
                home=str(home),
                trash_dir=str(root),
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("symlink", execution["results"][0]["error"])
            self.assertTrue(archive_dir.exists())  # refused before touching the source

    def test_tampered_prior_partial_destination_is_detected_not_trusted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_root = root / "source"
            source_root.mkdir()
            archive = source_root / "old.zip"
            archive.write_bytes(b"real content")
            destination = root / "external"
            destination.mkdir()
            repo_root = root / "repo"
            home = root / "home"
            policy, manifest, candidate = _build_manifest_for_move(
                source_root, destination, repo_root=repo_root, home=home
            )
            # Simulate a stale/corrupt copy already sitting at the exact
            # final destination name from some earlier, untracked attempt.
            action = manifest["items"][0]["action"]
            Path(action["destination"]).parent.mkdir(parents=True, exist_ok=True)
            Path(action["destination"]).write_bytes(b"wrong content")

            execution = execute_manifest(
                manifest,
                policy,
                {candidate["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo_root),
                home=str(home),
                trash_dir=str(root),
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("does not match source", execution["results"][0]["error"])
            self.assertTrue(archive.exists())  # source is never deleted on a failed verification

    def test_fails_closed_when_destination_has_insufficient_free_space(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_root = root / "source"
            source_root.mkdir()
            archive = source_root / "old.zip"
            archive.write_bytes(b"z" * 4096)
            destination = root / "external"
            destination.mkdir()
            repo_root = root / "repo"
            home = root / "home"
            policy, manifest, candidate = _build_manifest_for_move(
                source_root, destination, repo_root=repo_root, home=home
            )
            with patch(
                "mac_disk_cleanup.execution.shutil.disk_usage",
                return_value=type("Usage", (), {"total": 0, "used": 0, "free": 10})(),
            ):
                execution = execute_manifest(
                    manifest,
                    policy,
                    {candidate["id"]},
                    confirm_manifest_id=manifest["manifest_id"],
                    repo_root=str(repo_root),
                    home=str(home),
                    trash_dir=str(root),
                )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("not enough free space", execution["results"][0]["error"])
            self.assertTrue(archive.exists())


if __name__ == "__main__":
    unittest.main()
