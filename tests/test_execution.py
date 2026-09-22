from __future__ import annotations

import tempfile
import unittest
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mac_disk_cleanup.execution import execute_manifest, summarize_execution, verify_execution
from mac_disk_cleanup.docker import normalize_buildkit_inventory
from mac_disk_cleanup.inventory import scan_filesystem
from mac_disk_cleanup.manifest import create_manifest, validate_manifest
from mac_disk_cleanup.recommend import build_recommendations
from mac_disk_cleanup.util import digest

from .helpers import make_policy


def _build_file_manifest(target: Path, policy, candidate_path: str):
    inventory = scan_filesystem(policy)
    recommendations = build_recommendations(inventory, policy)
    candidate = next(
        item for item in recommendations["recommendations"] if item.get("path") == candidate_path
    )
    manifest = create_manifest(inventory, recommendations, policy, {candidate["id"]}, ttl_seconds=600)
    return manifest, candidate["id"]


class ExecutionTests(unittest.TestCase):
    def test_exact_approved_file_moves_to_quarantine_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source_root = base / "source"
            source_root.mkdir()
            trash = base / "trash"
            trash.mkdir()
            repo = base / "repo"
            repo.mkdir()
            target = source_root / "cache.bin"
            target.write_bytes(b"x" * 4096)
            policy = make_policy(
                str(source_root),
                rules=[
                    {
                        "id": "cleanup-exact",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            manifest, candidate_id = _build_file_manifest(target, policy, str(target))
            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo),
                home=str(base / "home"),
                trash_dir=str(trash),
            )
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertFalse(target.exists())
            destination = Path(execution["results"][0]["detail"]["destination"])
            self.assertTrue(destination.exists())
            verification = verify_execution(manifest, execution)
            self.assertTrue(verification["outcomes"][0]["verified"])

    def test_target_drift_fails_without_moving_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            trash = base / "trash"
            trash.mkdir()
            repo = base / "repo"
            repo.mkdir()
            target = source / "cache.bin"
            target.write_bytes(b"before")
            policy = make_policy(
                str(source),
                rules=[
                    {
                        "id": "cleanup",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            manifest, candidate_id = _build_file_manifest(target, policy, str(target))
            target.write_bytes(b"changed after manifest")
            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo),
                home=str(base / "home"),
                trash_dir=str(trash),
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertTrue(target.exists())
            self.assertEqual(list(trash.iterdir()), [])

    def test_target_failure_does_not_stop_independent_item(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            trash = base / "trash"
            trash.mkdir()
            repo = base / "repo"
            repo.mkdir()
            targets = [source / "first.bin", source / "second.bin"]
            for target in targets:
                target.write_bytes(b"planned")
            policy = make_policy(
                str(source),
                rules=[
                    {
                        "id": "cleanup-files",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target) for target in targets]},
                    }
                ],
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            candidates = {
                item["id"]: Path(item["path"])
                for item in recommendations["recommendations"]
                if item.get("path") in {str(target) for target in targets}
            }
            manifest = create_manifest(
                inventory, recommendations, policy, set(candidates), ttl_seconds=600
            )
            failed_id = sorted(candidates)[0]
            completed_id = sorted(candidates)[1]
            candidates[failed_id].write_bytes(b"changed after planning")

            execution = execute_manifest(
                manifest,
                policy,
                set(candidates),
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo),
                home=str(base / "home"),
                trash_dir=str(trash),
            )

            results = {result["candidate_id"]: result for result in execution["results"]}
            self.assertEqual(results[failed_id]["status"], "failed")
            self.assertEqual(results[completed_id]["status"], "completed")
            self.assertTrue(candidates[failed_id].exists())
            self.assertFalse(candidates[completed_id].exists())
            self.assertEqual(len(execution["results"]), 2)

    def test_directory_descendant_drift_fails_without_moving_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            target = source / "build"
            target.mkdir()
            child = target / "artifact.bin"
            child.write_bytes(b"before")
            trash = base / "trash"
            trash.mkdir()
            repo = base / "repo"
            repo.mkdir()
            policy = make_policy(
                str(source),
                rules=[
                    {
                        "id": "cleanup-directory",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            manifest, candidate_id = _build_file_manifest(target, policy, str(target))
            child.write_bytes(b"changed-and-larger")
            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo),
                home=str(base / "home"),
                trash_dir=str(trash),
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("directory contents changed", execution["results"][0]["error"])
            self.assertTrue(target.exists())

    def test_governance_repo_descendant_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo = base / "repo"
            repo.mkdir()
            trash = base / "trash"
            trash.mkdir()
            target = repo / "important.bin"
            target.write_bytes(b"important")
            policy = make_policy(
                str(repo),
                rules=[
                    {
                        "id": "bad-cleanup",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            manifest, candidate_id = _build_file_manifest(target, policy, str(target))
            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo),
                home=str(base / "home"),
                trash_dir=str(trash),
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("governance repository", execution["results"][0]["error"])
            self.assertTrue(target.exists())

    def test_manifest_tampering_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "cache.bin"
            target.write_bytes(b"x")
            policy = make_policy(
                str(root),
                rules=[
                    {
                        "id": "cleanup",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            manifest, _ = _build_file_manifest(target, policy, str(target))
            manifest["items"][0]["action"]["target"] = "/tmp/different"
            with self.assertRaises(Exception):
                validate_manifest(manifest, policy)

    def test_recommendation_tampering_is_detected_before_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "cache.bin"
            target.write_bytes(b"x")
            policy = make_policy(
                str(root),
                rules=[
                    {
                        "id": "cleanup",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            candidate = next(
                item for item in recommendations["recommendations"] if item.get("path") == str(target)
            )
            candidate["action"]["target"] = "/tmp/different"
            with self.assertRaises(Exception):
                create_manifest(inventory, recommendations, policy, {candidate["id"]})

    def test_current_running_container_vetoes_stale_docker_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-container",
                        "decision": "cleanup",
                        "selectors": {"kinds": ["docker-container"]},
                    }
                ],
            )
            source = {
                "id": "docker-candidate",
                "resource_type": "docker",
                "resource_id": "container-1",
                "docker_kind": "container",
                "kind": "docker-container",
                "category": "docker-container",
                "allocated_size": 100,
                "logical_size": 100,
                "running": False,
                "hard_protected": False,
            }
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": True, "items": [source], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            manifest = create_manifest(
                inventory, recommendations, policy, {"docker-candidate"}, ttl_seconds=600
            )
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                if command == ["docker", "ps", "-aq", "--no-trunc"]:
                    return subprocess.CompletedProcess(command, 0, "container-1\n", "")
                if command == ["docker", "container", "inspect", "--size", "container-1"]:
                    value = [
                        {
                            "Id": "container-1",
                            "Image": "image-1",
                            "Config": {"Labels": {}},
                            "State": {"Running": True},
                            "Mounts": [],
                            "NetworkSettings": {"Networks": {}},
                        }
                    ]
                    return subprocess.CompletedProcess(command, 0, json.dumps(value), "")
                if command in (
                    ["docker", "image", "ls", "-aq", "--no-trunc"],
                    ["docker", "volume", "ls", "-q"],
                    ["docker", "network", "ls", "-q", "--no-trunc"],
                ):
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {"docker-candidate"},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("blocks cleanup", execution["results"][0]["error"])
            self.assertFalse(any(command[:3] == ["docker", "container", "rm"] for command in commands))

    def test_stopped_container_reference_vetoes_unlabeled_volume_removal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                cleanup_unreferenced_unlabeled_volumes=True,
                rules=[
                    {
                        "id": "cleanup-unreferenced-volume",
                        "decision": "cleanup",
                        "selectors": {"categories": ["docker-volume"]},
                    }
                ],
            )
            source = {
                "id": "docker-volume-candidate",
                "resource_type": "docker",
                "resource_id": "orphan-volume",
                "docker_kind": "volume",
                "kind": "docker-volume",
                "category": "docker-volume",
                "allocated_size": 100,
                "logical_size": 100,
                "hard_protected": False,
                "docker_container_references": [],
                "docker_container_reference_ids": [],
            }
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": True, "items": [source], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            manifest = create_manifest(
                inventory,
                recommendations,
                policy,
                {"docker-volume-candidate"},
                ttl_seconds=600,
            )
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                if command == ["docker", "ps", "-aq", "--no-trunc"]:
                    return subprocess.CompletedProcess(command, 0, "stopped-1\n", "")
                if command == [
                    "docker",
                    "container",
                    "inspect",
                    "--size",
                    "stopped-1",
                ]:
                    value = [
                        {
                            "Id": "stopped-1",
                            "Name": "/stopped",
                            "Image": "image-1",
                            "Config": {"Labels": {}},
                            "State": {"Running": False},
                            "Mounts": [
                                {"Type": "volume", "Name": "orphan-volume"},
                            ],
                            "NetworkSettings": {"Networks": {}},
                        }
                    ]
                    return subprocess.CompletedProcess(
                        command, 0, json.dumps(value), ""
                    )
                if command == ["docker", "volume", "ls", "-q"]:
                    return subprocess.CompletedProcess(command, 0, "orphan-volume\n", "")
                if command == ["docker", "volume", "inspect", "orphan-volume"]:
                    value = [{"Name": "orphan-volume", "Labels": {}}]
                    return subprocess.CompletedProcess(
                        command, 0, json.dumps(value), ""
                    )
                if command in (
                    ["docker", "image", "ls", "-aq", "--no-trunc"],
                    ["docker", "network", "ls", "-q", "--no-trunc"],
                ):
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {"docker-volume-candidate"},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("blocks cleanup", execution["results"][0]["error"])
            self.assertFalse(
                any(command[:3] == ["docker", "volume", "rm"] for command in commands)
            )

    def test_stopped_container_reference_vetoes_image_removal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-unreferenced-image",
                        "decision": "cleanup",
                        "selectors": {"categories": ["docker-image"]},
                    }
                ],
            )
            source = {
                "id": "docker-image-candidate",
                "resource_type": "docker",
                "resource_id": "image-stopped",
                "docker_kind": "image",
                "kind": "docker-image",
                "category": "docker-image",
                "allocated_size": 100,
                "logical_size": 100,
                "hard_protected": False,
                "docker_container_references": [],
                "docker_container_reference_ids": [],
            }
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": True, "items": [source], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            manifest = create_manifest(
                inventory,
                recommendations,
                policy,
                {"docker-image-candidate"},
                ttl_seconds=600,
            )
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                if command == ["docker", "ps", "-aq", "--no-trunc"]:
                    return subprocess.CompletedProcess(command, 0, "stopped-1\n", "")
                if command == [
                    "docker",
                    "container",
                    "inspect",
                    "--size",
                    "stopped-1",
                ]:
                    value = [
                        {
                            "Id": "stopped-1",
                            "Name": "/stopped",
                            "Image": "image-stopped",
                            "Config": {"Labels": {}},
                            "State": {"Running": False},
                            "Mounts": [],
                            "NetworkSettings": {"Networks": {}},
                        }
                    ]
                    return subprocess.CompletedProcess(command, 0, json.dumps(value), "")
                if command == ["docker", "image", "ls", "-aq", "--no-trunc"]:
                    return subprocess.CompletedProcess(command, 0, "image-stopped\n", "")
                if command == ["docker", "image", "inspect", "image-stopped"]:
                    value = [{"Id": "image-stopped", "RepoTags": ["kept:latest"], "Size": 100}]
                    return subprocess.CompletedProcess(command, 0, json.dumps(value), "")
                if command in (
                    ["docker", "volume", "ls", "-q"],
                    ["docker", "network", "ls", "-q", "--no-trunc"],
                ):
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {"docker-image-candidate"},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("blocks cleanup", execution["results"][0]["error"])
            self.assertFalse(any(command[:3] == ["docker", "image", "rm"] for command in commands))

    def test_overlapping_filesystem_candidates_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent = root / "build"
            parent.mkdir()
            child = parent / "artifact.bin"
            child.write_bytes(b"artifact")
            policy = make_policy(
                str(root),
                rules=[
                    {
                        "id": "cleanup-build-tree",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(parent), str(child)]},
                    }
                ],
            )
            inventory = scan_filesystem(policy)
            recommendations = build_recommendations(inventory, policy)
            selected = {
                item["id"]
                for item in recommendations["recommendations"]
                if item.get("path") in {str(parent), str(child)}
            }
            with self.assertRaises(Exception):
                create_manifest(inventory, recommendations, policy, selected)

    def test_exact_buildkit_cache_record_is_revalidated_and_pruned(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-buildkit",
                        "decision": "cleanup",
                        "selectors": {"categories": ["docker-build-cache"]},
                    }
                ],
            )
            record = {
                "ID": "cache-record-1",
                "Description": "large private build layer",
                "CreatedAt": "2026-08-01T00:00:00Z",
                "LastUsedAt": "2026-08-10T00:00:00Z",
                "Mutable": False,
                "Reclaimable": True,
                "Shared": False,
                "Size": "1GB",
                "Type": "regular",
                "UsageCount": 1,
            }
            source = normalize_buildkit_inventory([record], "desktop-linux", policy)[0]
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": True, "items": [source], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            manifest = create_manifest(
                inventory, recommendations, policy, {source["id"]}, ttl_seconds=600
            )
            commands: list[list[str]] = []
            du_calls = 0

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                nonlocal du_calls
                commands.append(command)
                if command == [
                    "docker",
                    "buildx",
                    "du",
                    "--builder",
                    "desktop-linux",
                    "--format",
                    "json",
                ]:
                    du_calls += 1
                    output = json.dumps(record) + "\n" if du_calls == 1 else ""
                    return subprocess.CompletedProcess(command, 0, output, "")
                if command == [
                    "docker",
                    "buildx",
                    "prune",
                    "--builder",
                    "desktop-linux",
                    "--filter",
                    "id=cache-record-1",
                    "--force",
                ]:
                    return subprocess.CompletedProcess(command, 0, "1GB reclaimed\n", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {source["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "completed")
            prune_commands = [
                command for command in commands if command[:3] == ["docker", "buildx", "prune"]
            ]
            self.assertEqual(
                prune_commands,
                [[
                    "docker",
                    "buildx",
                    "prune",
                    "--builder",
                    "desktop-linux",
                    "--filter",
                    "id=cache-record-1",
                    "--force",
                ]],
            )

    def test_changed_buildkit_cache_record_is_not_pruned(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-buildkit",
                        "decision": "cleanup",
                        "selectors": {"categories": ["docker-build-cache"]},
                    }
                ],
            )
            original = {
                "ID": "cache-record-1",
                "Mutable": False,
                "Reclaimable": True,
                "Shared": False,
                "Size": "1GB",
                "Type": "regular",
                "UsageCount": 1,
            }
            source = normalize_buildkit_inventory([original], "desktop-linux", policy)[0]
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": True, "items": [source], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            manifest = create_manifest(
                inventory, recommendations, policy, {source["id"]}, ttl_seconds=600
            )
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                changed = dict(original, Size="2GB")
                return subprocess.CompletedProcess(command, 0, json.dumps(changed) + "\n", "")

            execution = execute_manifest(
                manifest,
                policy,
                {source["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("changed since planning", execution["results"][0]["error"])
            self.assertFalse(
                any(command[:3] == ["docker", "buildx", "prune"] for command in commands)
            )

    def test_buildkit_dependency_block_does_not_stop_independent_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-buildkit",
                        "decision": "cleanup",
                        "selectors": {"categories": ["docker-build-cache"]},
                    }
                ],
            )
            records = [
                {
                    "ID": "parent-cache",
                    "Parents": [],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "1GB",
                    "Type": "regular",
                },
                {
                    "ID": "child-cache",
                    "Parents": ["parent-cache"],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "100MB",
                    "Type": "regular",
                },
                {
                    "ID": "independent-cache",
                    "Parents": [],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "50MB",
                    "Type": "regular",
                },
            ]
            items = normalize_buildkit_inventory(records, "desktop-linux", policy)
            parent = next(item for item in items if item["resource_id"] == "parent-cache")
            independent = next(
                item for item in items if item["resource_id"] == "independent-cache"
            )
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": items,
                "docker": {"available": True, "items": items, "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            selected = {parent["id"], independent["id"]}
            manifest = create_manifest(
                inventory, recommendations, policy, selected, ttl_seconds=600
            )
            remaining = {record["ID"]: record for record in records}
            prune_order: list[str] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                if command[:3] == ["docker", "buildx", "du"]:
                    output = "\n".join(json.dumps(record) for record in remaining.values())
                    return subprocess.CompletedProcess(command, 0, output, "")
                if command[:3] == ["docker", "buildx", "prune"]:
                    resource_id = command[command.index("--filter") + 1].removeprefix("id=")
                    prune_order.append(resource_id)
                    remaining.pop(resource_id)
                    return subprocess.CompletedProcess(command, 0, "removed\n", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                selected,
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            results = {result["candidate_id"]: result for result in execution["results"]}
            self.assertEqual(results[parent["id"]]["status"], "failed")
            self.assertIn("omits dependent records", results[parent["id"]]["error"])
            self.assertEqual(results[independent["id"]]["status"], "completed")
            self.assertEqual(prune_order, ["independent-cache"])

    def test_buildkit_dependencies_are_pruned_child_first(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-buildkit",
                        "decision": "cleanup",
                        "selectors": {"categories": ["docker-build-cache"]},
                    }
                ],
            )
            records = [
                {
                    "ID": "parent-cache",
                    "Parents": [],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "1GB",
                    "Type": "regular",
                },
                {
                    "ID": "child-cache",
                    "Parents": ["parent-cache"],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "100MB",
                    "Type": "regular",
                },
            ]
            items = normalize_buildkit_inventory(records, "desktop-linux", policy)
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": items,
                "docker": {"available": True, "items": items, "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            selected = {item["id"] for item in items}
            manifest = create_manifest(
                inventory, recommendations, policy, selected, ttl_seconds=600
            )
            remaining = {record["ID"]: record for record in records}
            prune_order: list[str] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                if command[:3] == ["docker", "buildx", "du"]:
                    output = "\n".join(json.dumps(record) for record in remaining.values())
                    return subprocess.CompletedProcess(command, 0, output, "")
                if command[:3] == ["docker", "buildx", "prune"]:
                    resource_id = command[command.index("--filter") + 1].removeprefix("id=")
                    prune_order.append(resource_id)
                    remaining.pop(resource_id)
                    return subprocess.CompletedProcess(command, 0, "removed\n", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                selected,
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertTrue(all(result["status"] == "completed" for result in execution["results"]))
            self.assertEqual(prune_order, ["child-cache", "parent-cache"])

    def test_buildkit_child_failure_blocks_parent_but_not_independent_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-buildkit",
                        "decision": "cleanup",
                        "selectors": {"categories": ["docker-build-cache"]},
                    }
                ],
            )
            records = [
                {
                    "ID": "parent-cache",
                    "Parents": [],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "1GB",
                    "Type": "regular",
                },
                {
                    "ID": "child-cache",
                    "Parents": ["parent-cache"],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "100MB",
                    "Type": "regular",
                },
                {
                    "ID": "independent-cache",
                    "Parents": [],
                    "Mutable": False,
                    "Reclaimable": True,
                    "Shared": False,
                    "Size": "50MB",
                    "Type": "regular",
                },
            ]
            items = normalize_buildkit_inventory(records, "desktop-linux", policy)
            item_by_resource = {item["resource_id"]: item for item in items}
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": items,
                "docker": {"available": True, "items": items, "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            selected = {item["id"] for item in items}
            manifest = create_manifest(
                inventory, recommendations, policy, selected, ttl_seconds=600
            )
            remaining = {record["ID"]: record for record in records}
            prune_order: list[str] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                if command[:3] == ["docker", "buildx", "du"]:
                    output = "\n".join(json.dumps(record) for record in remaining.values())
                    return subprocess.CompletedProcess(command, 0, output, "")
                if command[:3] == ["docker", "buildx", "prune"]:
                    resource_id = command[command.index("--filter") + 1].removeprefix("id=")
                    prune_order.append(resource_id)
                    if resource_id == "child-cache":
                        return subprocess.CompletedProcess(command, 1, "", "synthetic failure")
                    remaining.pop(resource_id)
                    return subprocess.CompletedProcess(command, 0, "removed\n", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                selected,
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            results = {result["candidate_id"]: result for result in execution["results"]}
            child_id = item_by_resource["child-cache"]["id"]
            parent_id = item_by_resource["parent-cache"]["id"]
            independent_id = item_by_resource["independent-cache"]["id"]
            self.assertEqual(results[child_id]["status"], "failed")
            self.assertEqual(results[parent_id]["status"], "failed")
            self.assertIn("dependent BuildKit cache items failed", results[parent_id]["error"])
            self.assertEqual(results[independent_id]["status"], "completed")
            self.assertEqual(set(prune_order), {"child-cache", "independent-cache"})

    def test_simulator_cache_uses_scoped_simctl_action(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            target = "/Library/Developer/CoreSimulator/Caches"
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-simulator-cache",
                        "decision": "cleanup",
                        "selectors": {"paths": [target]},
                    }
                ],
            )
            source = {
                "id": "simulator-cache",
                "resource_type": "filesystem",
                "resource_id": "1:2",
                "path": target,
                "kind": "directory",
                "category": "ios-simulator",
                "allocated_size": 1000,
                "logical_size": 1000,
                "device": 1,
                "inode": 2,
                "lstat_size": 96,
                "mtime_ns": 1,
                "entry_count": 10,
                "complete": True,
                "hard_protected": False,
            }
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
            self.assertEqual(candidate["action"]["type"], "simctl_remove_dyld_caches")
            manifest = create_manifest(
                inventory, recommendations, policy, {source["id"]}, ttl_seconds=600
            )
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                expected = [
                    "xcrun",
                    "simctl",
                    "runtime",
                    "dyld_shared_cache",
                    "remove",
                    "--all",
                ]
                if command == expected:
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            with (
                patch(
                    "mac_disk_cleanup.execution._validate_filesystem_item",
                    return_value=(target, SimpleNamespace(st_dev=1)),
                ),
                patch(
                    "mac_disk_cleanup.execution._directory_snapshot",
                    return_value=(100, 100, 2),
                ),
            ):
                execution = execute_manifest(
                    manifest,
                    policy,
                    {source["id"]},
                    confirm_manifest_id=manifest["manifest_id"],
                    repo_root=str(base / "repo"),
                    home=str(base / "home"),
                    trash_dir=str(base),
                    allow_irreversible=True,
                    runner=runner,
                )
            self.assertEqual(execution["results"][0]["status"], "completed")
            verification = verify_execution(manifest, execution)
            self.assertTrue(verification["outcomes"][0]["verified"])
            self.assertEqual(
                verification["outcomes"][0]["reason"],
                "Simulator cache allocation decreased",
            )
            self.assertEqual(
                commands,
                [[
                    "xcrun",
                    "simctl",
                    "runtime",
                    "dyld_shared_cache",
                    "remove",
                    "--all",
                ]],
            )

    def test_simulator_device_erase_uses_exact_udid_and_verifies_shrink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            udid = "42A46DEA-2DEE-4429-A469-931CBA235416"
            target = f"/Users/troyhorton/Library/Developer/CoreSimulator/Devices/{udid}"
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-old-simulator",
                        "decision": "cleanup",
                        "selectors": {"paths": [target]},
                    }
                ],
            )
            source = {
                "id": "old-simulator",
                "resource_type": "filesystem",
                "resource_id": "1:2",
                "path": target,
                "kind": "directory",
                "category": "ios-simulator-device",
                "allocated_size": 4_000_000_000,
                "logical_size": 4_000_000_000,
                "device": 1,
                "inode": 2,
                "lstat_size": 96,
                "mtime_ns": 1,
                "entry_count": 10,
                "complete": True,
                "hard_protected": False,
            }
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
            self.assertEqual(candidate["action"]["type"], "simctl_erase_device")
            self.assertEqual(candidate["action"]["device_udid"], udid)
            manifest = create_manifest(
                inventory, recommendations, policy, {source["id"]}, ttl_seconds=600
            )
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                if command == ["xcrun", "simctl", "erase", udid]:
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            with (
                patch(
                    "mac_disk_cleanup.execution._validate_filesystem_item",
                    return_value=(target, SimpleNamespace(st_dev=1)),
                ),
                patch(
                    "mac_disk_cleanup.execution._directory_snapshot",
                    return_value=(1_000_000, 1_000_000, 2),
                ),
            ):
                execution = execute_manifest(
                    manifest,
                    policy,
                    {source["id"]},
                    confirm_manifest_id=manifest["manifest_id"],
                    repo_root=str(base / "repo"),
                    home=str(base / "home"),
                    trash_dir=str(base),
                    allow_irreversible=True,
                    runner=runner,
                )
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertEqual(commands, [["xcrun", "simctl", "erase", udid]])
            verification = verify_execution(manifest, execution)
            self.assertTrue(verification["outcomes"][0]["verified"])
            self.assertEqual(
                verification["outcomes"][0]["reason"], "Simulator device data allocation decreased"
            )

    def test_simulator_device_erase_requires_irreversible_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            udid = "42A46DEA-2DEE-4429-A469-931CBA235416"
            target = f"/Users/troyhorton/Library/Developer/CoreSimulator/Devices/{udid}"
            policy = make_policy(
                str(base),
                rules=[{"id": "cleanup", "decision": "cleanup", "selectors": {"paths": [target]}}],
            )
            source = {
                "id": "old-simulator",
                "resource_type": "filesystem",
                "resource_id": "1:2",
                "path": target,
                "kind": "directory",
                "category": "ios-simulator-device",
                "allocated_size": 100,
                "logical_size": 100,
                "device": 1,
                "inode": 2,
                "lstat_size": 96,
                "mtime_ns": 1,
                "entry_count": 10,
                "complete": True,
                "hard_protected": False,
            }
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": False, "items": [], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            manifest = create_manifest(
                inventory, recommendations, policy, {source["id"]}, ttl_seconds=600
            )
            execution = execute_manifest(
                manifest,
                policy,
                {source["id"]},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("irreversible", execution["results"][0]["error"])

    def test_android_system_image_uses_exact_sdkmanager_package(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            sdk_root = base / "sdk"
            sdkmanager = sdk_root / "cmdline-tools" / "latest" / "bin" / "sdkmanager"
            sdkmanager.parent.mkdir(parents=True)
            sdkmanager.write_text("synthetic tool", encoding="utf-8")
            sdkmanager.chmod(0o755)
            package = (
                sdk_root
                / "system-images"
                / "android-32"
                / "google_apis"
                / "arm64-v8a"
            )
            package.mkdir(parents=True)
            (package / "system.img").write_bytes(b"image")
            retired = base / "retired-package"
            policy = make_policy(
                str(package),
                rules=[
                    {
                        "id": "cleanup-system-image",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(package)]},
                    }
                ],
            )
            manifest, candidate_id = _build_file_manifest(package, policy, str(package))
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                expected = [
                    str(sdkmanager),
                    f"--sdk_root={sdk_root}",
                    "--uninstall",
                    "system-images;android-32;google_apis;arm64-v8a",
                ]
                if command == expected:
                    package.rename(retired)
                    return subprocess.CompletedProcess(command, 0, "removed\n", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertEqual(len(commands), 1)
            verification = verify_execution(manifest, execution)
            self.assertTrue(verification["outcomes"][0]["verified"])
            self.assertEqual(
                verification["outcomes"][0]["reason"], "Android SDK package is absent"
            )

    def test_android_system_image_requires_irreversible_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            package = (
                base
                / "sdk"
                / "system-images"
                / "android-32"
                / "google_apis"
                / "arm64-v8a"
            )
            package.mkdir(parents=True)
            (package / "system.img").write_bytes(b"image")
            policy = make_policy(
                str(package),
                rules=[
                    {
                        "id": "cleanup-system-image",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(package)]},
                    }
                ],
            )
            manifest, candidate_id = _build_file_manifest(package, policy, str(package))
            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
            )
            self.assertEqual(execution["results"][0]["status"], "failed")
            self.assertIn("irreversible", execution["results"][0]["error"])
            self.assertTrue(package.exists())

    def test_android_avd_uses_exact_native_name_and_verifies_removal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            home = base / "home"
            avd = home / ".android" / "avd" / "Retired_Tablet.avd"
            avd.mkdir(parents=True)
            (avd / "userdata-qemu.img").write_bytes(b"userdata")
            ini = avd.parent / "Retired_Tablet.ini"
            ini.write_text("path=Retired_Tablet.avd\n", encoding="utf-8")
            avdmanager = (
                home
                / "Library"
                / "Android"
                / "sdk"
                / "cmdline-tools"
                / "latest"
                / "bin"
                / "avdmanager"
            )
            avdmanager.parent.mkdir(parents=True)
            avdmanager.write_text("synthetic tool", encoding="utf-8")
            avdmanager.chmod(0o755)
            retired = base / "retired-avd"
            policy = make_policy(
                str(home),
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
            manifest, candidate_id = _build_file_manifest(avd, policy, str(avd))
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                expected = [
                    str(avdmanager),
                    "delete",
                    "avd",
                    "-n",
                    "Retired_Tablet",
                ]
                if command == expected:
                    avd.rename(retired)
                    ini.unlink()
                    return subprocess.CompletedProcess(command, 0, "deleted\n", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(home),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertEqual(commands, [[str(avdmanager), "delete", "avd", "-n", "Retired_Tablet"]])
            verification = verify_execution(manifest, execution)
            self.assertTrue(verification["outcomes"][0]["verified"])
            self.assertEqual(verification["outcomes"][0]["reason"], "Android AVD is absent")

    def test_already_missing_filesystem_target_is_idempotent_skip(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source_root = base / "source"
            source_root.mkdir()
            trash = base / "trash"
            trash.mkdir()
            repo = base / "repo"
            repo.mkdir()
            target = source_root / "cache.bin"
            target.write_bytes(b"x" * 4096)
            policy = make_policy(
                str(source_root),
                rules=[
                    {
                        "id": "cleanup-exact",
                        "decision": "cleanup",
                        "selectors": {"paths": [str(target)]},
                    }
                ],
            )
            manifest, candidate_id = _build_file_manifest(target, policy, str(target))
            # Something else (a prior run, the user) already removed it.
            target.unlink()
            execution = execute_manifest(
                manifest,
                policy,
                {candidate_id},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(repo),
                home=str(base / "home"),
                trash_dir=str(trash),
            )
            self.assertEqual(execution["results"][0]["status"], "skipped")
            self.assertEqual(execution["results"][0]["error_kind"], "already_clean")
            verification = verify_execution(manifest, execution)
            self.assertTrue(verification["outcomes"][0]["verified"])
            summary = summarize_execution(manifest, execution)
            self.assertEqual(summary["skipped_already_clean"]["count"], 1)
            self.assertEqual(summary["skipped_already_clean"]["bytes"], 4096)
            self.assertEqual(summary["reclaimed"]["count"], 0)
            self.assertEqual(summary["failed"]["count"], 0)

    def test_already_removed_docker_resource_is_idempotent_skip(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy = make_policy(
                str(base),
                rules=[
                    {
                        "id": "cleanup-container",
                        "decision": "cleanup",
                        "selectors": {"kinds": ["docker-container"]},
                    }
                ],
            )
            source = {
                "id": "docker-candidate",
                "resource_type": "docker",
                "resource_id": "container-1",
                "docker_kind": "container",
                "kind": "docker-container",
                "category": "docker-container",
                "allocated_size": 100,
                "logical_size": 100,
                "running": False,
                "hard_protected": False,
            }
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "scan_digest": policy.scan_digest,
                "items": [source],
                "docker": {"available": True, "items": [source], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            manifest = create_manifest(
                inventory, recommendations, policy, {"docker-candidate"}, ttl_seconds=600
            )

            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(command)
                # Every "docker ... ls" listing is empty: the container (and
                # everything else) is already gone by execution time.
                if command[:2] in (
                    ["docker", "ps"],
                    ["docker", "image"],
                    ["docker", "volume"],
                    ["docker", "network"],
                ):
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 1, "", "unexpected command")

            execution = execute_manifest(
                manifest,
                policy,
                {"docker-candidate"},
                confirm_manifest_id=manifest["manifest_id"],
                repo_root=str(base / "repo"),
                home=str(base / "home"),
                trash_dir=str(base),
                allow_irreversible=True,
                runner=runner,
            )
            self.assertEqual(execution["results"][0]["status"], "skipped")
            self.assertEqual(execution["results"][0]["error_kind"], "already_clean")
            self.assertFalse(any(command[:3] == ["docker", "container", "rm"] for command in commands))


if __name__ == "__main__":
    unittest.main()
