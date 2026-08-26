from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any, Callable

from .android import system_image_package
from .errors import ManifestError, SafetyError
from .docker import collect_buildkit, collect_docker, normalize_buildkit_inventory
from .manifest import validate_manifest, validate_manifest_digest
from .policy import Policy, is_hard_protected_path, normalized_path, path_is_within
from .snapshots import collect_apfs_snapshots, time_machine_snapshot_date
from .util import digest, isoformat, stable_id, utc_now

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]


def _kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


def _allocated_size(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    return int(blocks * 512) if blocks is not None else int(st.st_size)


def _directory_snapshot(path: str, root_device: int) -> tuple[int, int, int]:
    visited: set[tuple[int, int]] = set()

    def walk(current_path: str) -> tuple[int, int, int]:
        try:
            current = os.lstat(current_path)
        except OSError as error:
            raise SafetyError(f"cannot revalidate directory member {current_path}: {error}") from error
        current_kind = _kind(current.st_mode)
        if current.st_dev != root_device:
            raise SafetyError(f"directory now crosses a mount boundary: {current_path}")
        logical = int(current.st_size)
        allocated = _allocated_size(current)
        count = 1
        if current_kind != "directory":
            return logical, allocated, count
        identity = (int(current.st_dev), int(current.st_ino))
        if identity in visited:
            raise SafetyError(f"directory loop detected during revalidation: {current_path}")
        visited.add(identity)
        try:
            with os.scandir(current_path) as entries:
                for entry in entries:
                    child_logical, child_allocated, child_count = walk(entry.path)
                    logical += child_logical
                    allocated += child_allocated
                    count += child_count
        except OSError as error:
            raise SafetyError(f"cannot fully revalidate directory {current_path}: {error}") from error
        return logical, allocated, count

    return walk(path)


def _validate_filesystem_item(
    manifest_item: dict[str, Any], policy: Policy, *, repo_root: str, home: str
) -> tuple[str, os.stat_result]:
    action = manifest_item["action"]
    target = action.get("target")
    if not isinstance(target, str) or not os.path.isabs(target):
        raise SafetyError("filesystem target must be an absolute path")
    target = normalized_path(target)
    real_target = normalized_path(os.path.realpath(target))
    real_home = normalized_path(os.path.realpath(home))
    real_repo = normalized_path(os.path.realpath(repo_root))
    if is_hard_protected_path(target, home=home, repo=repo_root) or is_hard_protected_path(
        real_target, home=real_home, repo=real_repo
    ):
        raise SafetyError(f"refusing protected target: {target}")
    if path_is_within(target, repo_root) or path_is_within(real_target, real_repo):
        raise SafetyError(f"refusing governance repository target: {target}")
    preconditions = manifest_item.get("preconditions", {})
    if preconditions.get("path") != target:
        raise SafetyError("manifest target and precondition path differ")
    try:
        current = os.lstat(target)
    except OSError as error:
        raise SafetyError(f"cannot revalidate target {target}: {error}") from error
    current_kind = _kind(current.st_mode)
    expected = {
        "kind": current_kind,
        "device": int(current.st_dev),
        "inode": int(current.st_ino),
        "lstat_size": int(current.st_size),
        "mtime_ns": int(current.st_mtime_ns),
    }
    for field, actual in expected.items():
        if preconditions.get(field) != actual:
            raise SafetyError(f"target changed since planning ({field}): {target}")
    if current_kind not in {"file", "directory"}:
        raise SafetyError(f"refusing unsupported target type {current_kind}: {target}")
    if os.path.ismount(target):
        raise SafetyError(f"refusing mount point: {target}")
    if current_kind == "directory":
        if preconditions.get("complete") is not True:
            raise SafetyError(f"directory inventory was incomplete: {target}")
        logical_size, allocated_size, entry_count = _directory_snapshot(target, int(current.st_dev))
        aggregate = {
            "logical_size": logical_size,
            "allocated_size": allocated_size,
            "entry_count": entry_count,
        }
        for field, actual in aggregate.items():
            if preconditions.get(field) != actual:
                raise SafetyError(f"directory contents changed since planning ({field}): {target}")
    source_item = dict(manifest_item.get("source_item") or {})
    source_item.update(expected)
    source_item["path"] = target
    decision, _ = policy.evaluate(source_item)
    if decision != "cleanup":
        raise SafetyError(f"current policy does not allow cleanup: {target}")
    return target, current


def _move_to_trash(target: str, st: os.stat_result, trash_dir: str, candidate_id: str) -> str:
    trash = Path(normalized_path(trash_dir))
    if not trash.is_dir() or trash.is_symlink():
        raise SafetyError(f"Trash/quarantine directory must already exist and not be a symlink: {trash}")
    trash_stat = os.stat(trash)
    if trash_stat.st_dev != st.st_dev:
        raise SafetyError("Trash/quarantine directory must be on the same filesystem as the target")
    if path_is_within(str(trash), target) or path_is_within(target, str(trash)):
        raise SafetyError("Trash/quarantine directory and target must not overlap")
    destination = trash / f"{candidate_id}--{Path(target).name}"
    if destination.exists() or destination.is_symlink():
        raise SafetyError(f"Trash/quarantine destination already exists: {destination}")
    os.rename(target, destination)
    return str(destination)


def _default_runner(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=False, capture_output=True, text=True, timeout=120)


def _execute_docker(
    manifest_item: dict[str, Any], policy: Policy, runner: Runner, *, allow_irreversible: bool
) -> dict[str, Any]:
    if not allow_irreversible:
        raise SafetyError("Docker removal is irreversible; pass --allow-irreversible after reviewing the warning")
    action = manifest_item["action"]
    action_type = action.get("type")
    resource_id = action.get("target")
    mapping = {
        "docker_remove_container": ("container", ["docker", "container", "rm"]),
        "docker_remove_image": ("image", ["docker", "image", "rm"]),
        "docker_remove_volume": ("volume", ["docker", "volume", "rm"]),
        "docker_remove_network": ("network", ["docker", "network", "rm"]),
    }
    if action_type not in mapping or not isinstance(resource_id, str) or not resource_id:
        raise SafetyError("unsupported Docker manifest action")
    kind, remove_command = mapping[action_type]
    if resource_id in policy.protected_resource_ids:
        raise SafetyError(f"Docker resource is currently protected: {resource_id}")
    preconditions = manifest_item.get("preconditions") or {}
    source_item = manifest_item.get("source_item") or {}
    if (
        preconditions.get("resource_id") != resource_id
        or preconditions.get("docker_kind") != kind
        or source_item.get("resource_id") != resource_id
        or source_item.get("docker_kind") != kind
    ):
        raise SafetyError("Docker action does not match manifest source evidence")
    current_inventory = collect_docker(policy, runner)
    if not current_inventory.get("available"):
        raise SafetyError("cannot establish current Docker ownership safely")
    current_matches = [
        item
        for item in current_inventory.get("items", [])
        if item.get("resource_type") == "docker"
        and item.get("resource_id") == resource_id
        and item.get("docker_kind") == kind
    ]
    if len(current_matches) != 1:
        raise SafetyError("Docker target is missing or ambiguous in current inventory")
    current_item = current_matches[0]
    current_decision, _ = policy.evaluate(current_item)
    if current_item.get("hard_protected") or current_decision != "cleanup":
        raise SafetyError("current Docker ownership or policy blocks cleanup")
    inspect_command = ["docker", kind, "inspect"]
    if kind == "container":
        inspect_command.append("--size")
    inspected = runner([*inspect_command, resource_id])
    if inspected.returncode != 0:
        raise SafetyError(f"cannot revalidate Docker resource {resource_id}: {inspected.stderr.strip()}")
    try:
        values = json.loads(inspected.stdout)
    except json.JSONDecodeError as error:
        raise SafetyError("Docker inspect returned invalid JSON") from error
    if not isinstance(values, list) or len(values) != 1:
        raise SafetyError("Docker target identity is ambiguous")
    inspected_id = values[0].get("Name") if kind == "volume" else values[0].get("Id")
    if inspected_id != resource_id:
        raise SafetyError("Docker inspect identity does not match the manifest")
    if kind == "container" and bool((values[0].get("State") or {}).get("Running")):
        raise SafetyError("refusing to remove a running container")
    removed = runner([*remove_command, resource_id])
    if removed.returncode != 0:
        raise SafetyError(f"Docker removal failed: {removed.stderr.strip()}")
    return {"resource_id": resource_id, "docker_kind": kind, "stdout": removed.stdout.strip()}


def _execute_buildkit_cache(
    manifest_item: dict[str, Any], policy: Policy, runner: Runner, *, allow_irreversible: bool
) -> dict[str, Any]:
    if not allow_irreversible:
        raise SafetyError(
            "BuildKit cache removal is irreversible; pass --allow-irreversible "
            "after reviewing the warning"
        )
    action = manifest_item["action"]
    resource_id = action.get("target")
    preconditions = manifest_item.get("preconditions") or {}
    source_item = manifest_item.get("source_item") or {}
    builder = preconditions.get("buildkit_builder")
    if (
        action.get("type") != "docker_prune_build_cache"
        or not isinstance(resource_id, str)
        or not resource_id
        or not isinstance(builder, str)
        or not builder
        or preconditions.get("resource_id") != resource_id
        or preconditions.get("docker_kind") != "build-cache"
        or source_item.get("resource_id") != resource_id
        or source_item.get("docker_kind") != "build-cache"
        or source_item.get("buildkit_builder") != builder
    ):
        raise SafetyError("BuildKit action does not match manifest source evidence")
    if resource_id in policy.protected_resource_ids:
        raise SafetyError(f"BuildKit cache record is currently protected: {resource_id}")

    _, records, error = collect_buildkit(runner, builder=builder)
    if error:
        raise SafetyError(f"cannot establish current BuildKit cache state: {error}")
    current_matches = [
        item
        for item in normalize_buildkit_inventory(records, builder, policy)
        if item.get("resource_id") == resource_id
    ]
    if len(current_matches) != 1:
        raise SafetyError("BuildKit cache record is missing or ambiguous")
    current_item = current_matches[0]
    expected = {
        "buildkit_builder": current_item.get("buildkit_builder"),
        "buildkit_type": current_item.get("buildkit_type"),
        "buildkit_mutable": bool(current_item.get("buildkit_mutable")),
        "buildkit_reclaimable": bool(current_item.get("buildkit_reclaimable")),
        "buildkit_shared": bool(current_item.get("buildkit_shared")),
        "buildkit_size": int(current_item.get("buildkit_size", 0)),
    }
    for field, actual in expected.items():
        if preconditions.get(field) != actual:
            raise SafetyError(f"BuildKit cache record changed since planning ({field})")
    current_decision, _ = policy.evaluate(current_item)
    if current_item.get("hard_protected") or current_decision != "cleanup":
        raise SafetyError("current BuildKit state or policy blocks cleanup")

    removed = runner(
        [
            "docker",
            "buildx",
            "prune",
            "--builder",
            builder,
            "--filter",
            f"id={resource_id}",
            "--force",
        ]
    )
    if removed.returncode != 0:
        raise SafetyError(f"BuildKit cache removal failed: {removed.stderr.strip()}")

    _, remaining, recheck_error = collect_buildkit(runner, builder=builder)
    if recheck_error:
        raise SafetyError(f"cannot verify BuildKit cache removal: {recheck_error}")
    if any(str(record.get("ID") or "") == resource_id for record in remaining):
        raise SafetyError("BuildKit reported success but the exact cache record remains")
    return {
        "resource_id": resource_id,
        "docker_kind": "build-cache",
        "buildkit_builder": builder,
        "stdout": removed.stdout.strip(),
    }


def _execute_simulator_cache(
    manifest_item: dict[str, Any],
    policy: Policy,
    runner: Runner,
    *,
    repo_root: str,
    home: str,
    allow_irreversible: bool,
) -> dict[str, Any]:
    if not allow_irreversible:
        raise SafetyError(
            "Simulator cache removal is irreversible; pass --allow-irreversible "
            "after reviewing the warning"
        )
    action = manifest_item["action"]
    target = action.get("target")
    if (
        action.get("type") != "simctl_remove_dyld_caches"
        or target != "/Library/Developer/CoreSimulator/Caches"
    ):
        raise SafetyError("unsupported Simulator cache action")
    validated_target, st = _validate_filesystem_item(
        manifest_item, policy, repo_root=repo_root, home=home
    )
    before_size = int((manifest_item.get("preconditions") or {}).get("allocated_size", 0))
    removed = runner(
        ["xcrun", "simctl", "runtime", "dyld_shared_cache", "remove", "--all"]
    )
    if removed.returncode != 0:
        raise SafetyError(f"Simulator cache removal failed: {removed.stderr.strip()}")
    try:
        _, after_size, _ = _directory_snapshot(validated_target, int(st.st_dev))
    except SafetyError:
        if os.path.lexists(validated_target):
            raise
        after_size = 0
    if before_size > 0 and after_size >= before_size:
        raise SafetyError("Simulator reported success but cache allocation did not decrease")
    return {
        "cache_path": validated_target,
        "before_allocated_size": before_size,
        "after_allocated_size": after_size,
        "stdout": removed.stdout.strip(),
    }


def _execute_android_sdk_package(
    manifest_item: dict[str, Any],
    policy: Policy,
    runner: Runner,
    *,
    repo_root: str,
    home: str,
    allow_irreversible: bool,
) -> dict[str, Any]:
    if not allow_irreversible:
        raise SafetyError(
            "Android SDK package removal is irreversible; pass --allow-irreversible "
            "after reviewing the warning"
        )
    action = manifest_item["action"]
    target = action.get("target")
    if action.get("type") != "android_uninstall_sdk_package" or not isinstance(target, str):
        raise SafetyError("unsupported Android SDK action")
    package = system_image_package(target)
    if package is None:
        raise SafetyError("Android SDK target is not an exact system-image package")
    sdk_root, package_id = package
    if action.get("sdk_root") != sdk_root or action.get("package_id") != package_id:
        raise SafetyError("Android SDK action does not match the target package identity")

    validated_target, _ = _validate_filesystem_item(
        manifest_item, policy, repo_root=repo_root, home=home
    )
    sdkmanager = os.path.join(sdk_root, "cmdline-tools", "latest", "bin", "sdkmanager")
    if not os.path.isfile(sdkmanager) or not os.access(sdkmanager, os.X_OK):
        raise SafetyError(f"Android sdkmanager is unavailable or not executable: {sdkmanager}")
    removed = runner(
        [sdkmanager, f"--sdk_root={sdk_root}", "--uninstall", package_id]
    )
    if removed.returncode != 0:
        raise SafetyError(f"Android SDK package removal failed: {removed.stderr.strip()}")
    if os.path.lexists(validated_target):
        raise SafetyError("Android sdkmanager reported success but the exact package remains")
    return {
        "package_id": package_id,
        "sdk_root": sdk_root,
        "original_path": validated_target,
        "removed": True,
        "stdout": removed.stdout.strip(),
    }


def _execute_apfs_snapshot(
    manifest_item: dict[str, Any],
    policy: Policy,
    runner: Runner,
    *,
    allow_irreversible: bool,
) -> dict[str, Any]:
    if not allow_irreversible:
        raise SafetyError(
            "APFS snapshot deletion is irreversible; pass --allow-irreversible "
            "after reviewing the warning"
        )
    action = manifest_item["action"]
    snapshot_uuid = action.get("target")
    volume = action.get("volume")
    snapshot_date = action.get("snapshot_date")
    preconditions = manifest_item.get("preconditions") or {}
    source_item = manifest_item.get("source_item") or {}
    if (
        action.get("type") != "delete_apfs_snapshot"
        or not isinstance(snapshot_uuid, str)
        or not snapshot_uuid
        or not isinstance(volume, str)
        or not volume
        or not isinstance(snapshot_date, str)
        or not snapshot_date
        or preconditions.get("snapshot_uuid") != snapshot_uuid
        or preconditions.get("snapshot_volume") != volume
        or preconditions.get("snapshot_date") != snapshot_date
        or source_item.get("resource_id") != snapshot_uuid
    ):
        raise SafetyError("APFS snapshot action does not match manifest source evidence")

    current = collect_apfs_snapshots(volume=volume, runner=runner)
    if not current.get("available") or current.get("errors"):
        raise SafetyError("cannot establish current APFS snapshot state safely")
    matches = [
        item
        for item in current.get("items", [])
        if item.get("snapshot_uuid") == snapshot_uuid
    ]
    if len(matches) != 1:
        raise SafetyError("APFS snapshot is missing or ambiguous")
    current_item = matches[0]
    expected = {
        "snapshot_volume": current_item.get("snapshot_volume"),
        "snapshot_uuid": current_item.get("snapshot_uuid"),
        "snapshot_name": current_item.get("snapshot_name"),
        "snapshot_date": current_item.get("snapshot_date"),
        "snapshot_xid": current_item.get("snapshot_xid"),
        "snapshot_purgeable": bool(current_item.get("snapshot_purgeable")),
    }
    for field, actual in expected.items():
        if preconditions.get(field) != actual:
            raise SafetyError(f"APFS snapshot changed since planning ({field})")
    decision, _ = policy.evaluate(current_item)
    if current_item.get("hard_protected") or decision != "cleanup":
        raise SafetyError("current APFS snapshot state or policy blocks deletion")
    if time_machine_snapshot_date(str(current_item.get("snapshot_name") or "")) != snapshot_date:
        raise SafetyError("Time Machine snapshot date does not match its exact name")

    removed = runner(["tmutil", "deletelocalsnapshots", snapshot_date])
    if removed.returncode != 0:
        raise SafetyError(f"APFS snapshot deletion failed: {removed.stderr.strip()}")
    recheck = collect_apfs_snapshots(volume=volume, runner=runner)
    if not recheck.get("available") or recheck.get("errors"):
        raise SafetyError("cannot verify APFS snapshot deletion")
    if any(
        item.get("snapshot_uuid") == snapshot_uuid
        for item in recheck.get("items", [])
    ):
        raise SafetyError("diskutil reported success but the exact APFS snapshot remains")
    return {
        "snapshot_deleted": True,
        "snapshot_uuid": snapshot_uuid,
        "snapshot_name": current_item.get("snapshot_name"),
        "snapshot_date": snapshot_date,
        "snapshot_volume": volume,
        "stdout": removed.stdout.strip(),
    }


def _ordered_approved_ids(
    manifest_items: dict[str, dict[str, Any]], approved_ids: set[str]
) -> tuple[list[str], dict[str, str], dict[str, set[str]]]:
    buildkit_items = {
        candidate_id: manifest_items[candidate_id]
        for candidate_id in approved_ids
        if manifest_items[candidate_id].get("action", {}).get("type")
        == "docker_prune_build_cache"
    }
    resource_candidates = {
        str(item.get("source_item", {}).get("resource_id") or ""): candidate_id
        for candidate_id, item in buildkit_items.items()
    }
    selected_resources = set(resource_candidates)
    children_by_candidate: dict[str, set[str]] = {}
    blocked: dict[str, str] = {}
    for candidate_id, item in buildkit_items.items():
        children = {
            str(child)
            for child in (item.get("preconditions", {}).get("buildkit_children") or [])
        }
        children_by_candidate[candidate_id] = {
            resource_candidates[child]
            for child in children
            if child in resource_candidates
        }
        missing = children - selected_resources
        if missing:
            blocked[candidate_id] = (
                "approved BuildKit cache set omits dependent records: "
                f"{', '.join(sorted(missing))}"
            )

    while True:
        blocked_resources = {
            str(buildkit_items[candidate_id].get("source_item", {}).get("resource_id") or "")
            for candidate_id in blocked
        }
        newly_blocked: dict[str, str] = {}
        for candidate_id, item in buildkit_items.items():
            if candidate_id in blocked:
                continue
            children = {
                str(child)
                for child in (item.get("preconditions", {}).get("buildkit_children") or [])
            }
            unavailable = children & blocked_resources
            if unavailable:
                newly_blocked[candidate_id] = (
                    "dependent BuildKit cache records are blocked: "
                    f"{', '.join(sorted(unavailable))}"
                )
        if not newly_blocked:
            break
        blocked.update(newly_blocked)

    remaining = {
        candidate_id: item
        for candidate_id, item in buildkit_items.items()
        if candidate_id not in blocked
    }
    buildkit_order: list[str] = []
    while remaining:
        remaining_resources = {
            str(item.get("source_item", {}).get("resource_id") or "")
            for item in remaining.values()
        }
        referenced_parents = {
            str(parent)
            for item in remaining.values()
            for parent in (item.get("source_item", {}).get("buildkit_parents") or [])
            if str(parent) in remaining_resources
        }
        ready = sorted(
            candidate_id
            for candidate_id, item in remaining.items()
            if str(item.get("source_item", {}).get("resource_id") or "")
            not in referenced_parents
        )
        if not ready:
            for candidate_id in remaining:
                blocked[candidate_id] = "BuildKit cache dependency graph contains a cycle"
            break
        buildkit_order.extend(ready)
        for candidate_id in ready:
            del remaining[candidate_id]

    other_ids = sorted(approved_ids - buildkit_items.keys())
    return (
        [*buildkit_order, *sorted(blocked), *other_ids],
        blocked,
        children_by_candidate,
    )


def execute_manifest(
    manifest: dict[str, Any],
    policy: Policy,
    approved_ids: set[str],
    *,
    confirm_manifest_id: str,
    repo_root: str,
    home: str,
    trash_dir: str,
    allow_irreversible: bool = False,
    runner: Runner | None = None,
) -> dict[str, Any]:
    validate_manifest(manifest, policy)
    if confirm_manifest_id != manifest["manifest_id"]:
        raise ManifestError("--confirm-manifest-id must exactly match the manifest")
    manifest_items = {item["candidate_id"]: item for item in manifest["items"]}
    if not approved_ids:
        raise ManifestError("approve at least one candidate ID")
    unknown = approved_ids - manifest_items.keys()
    if unknown:
        raise ManifestError(f"approved IDs are not in the manifest: {', '.join(sorted(unknown))}")

    results: list[dict[str, Any]] = []
    result_status: dict[str, str] = {}
    run = runner or _default_runner
    ordered_ids, blocked, children_by_candidate = _ordered_approved_ids(
        manifest_items, approved_ids
    )
    for candidate_id in ordered_ids:
        item = manifest_items[candidate_id]
        started = isoformat(utc_now())
        try:
            if candidate_id in blocked:
                raise SafetyError(blocked[candidate_id])
            failed_children = sorted(
                child_id
                for child_id in children_by_candidate.get(candidate_id, set())
                if result_status.get(child_id) == "failed"
            )
            if failed_children:
                raise SafetyError(
                    "dependent BuildKit cache items failed: "
                    f"{', '.join(failed_children)}"
                )
            if item["action"]["type"] == "trash_path":
                target, st = _validate_filesystem_item(item, policy, repo_root=repo_root, home=home)
                destination = _move_to_trash(target, st, trash_dir, candidate_id)
                detail = {"original_path": target, "destination": destination}
            elif str(item["action"]["type"]).startswith("docker_remove_"):
                detail = _execute_docker(item, policy, run, allow_irreversible=allow_irreversible)
            elif item["action"]["type"] == "docker_prune_build_cache":
                detail = _execute_buildkit_cache(
                    item, policy, run, allow_irreversible=allow_irreversible
                )
            elif item["action"]["type"] == "simctl_remove_dyld_caches":
                detail = _execute_simulator_cache(
                    item,
                    policy,
                    run,
                    repo_root=repo_root,
                    home=home,
                    allow_irreversible=allow_irreversible,
                )
            elif item["action"]["type"] == "android_uninstall_sdk_package":
                detail = _execute_android_sdk_package(
                    item,
                    policy,
                    run,
                    repo_root=repo_root,
                    home=home,
                    allow_irreversible=allow_irreversible,
                )
            elif item["action"]["type"] == "delete_apfs_snapshot":
                detail = _execute_apfs_snapshot(
                    item,
                    policy,
                    run,
                    allow_irreversible=allow_irreversible,
                )
            else:
                raise SafetyError(f"unsupported action: {item['action']['type']}")
            results.append(
                {
                    "candidate_id": candidate_id,
                    "status": "completed",
                    "started_at": started,
                    "finished_at": isoformat(utc_now()),
                    "detail": detail,
                }
            )
            result_status[candidate_id] = "completed"
        except Exception as error:
            results.append(
                {
                    "candidate_id": candidate_id,
                    "status": "failed",
                    "started_at": started,
                    "finished_at": isoformat(utc_now()),
                    "error": str(error),
                }
            )
            result_status[candidate_id] = "failed"
    record: dict[str, Any] = {
        "schema_version": 1,
        "execution_id": stable_id("execution", manifest["manifest_id"], isoformat(utc_now())),
        "manifest_id": manifest["manifest_id"],
        "policy_digest": policy.digest,
        "created_at": isoformat(utc_now()),
        "approved_ids": sorted(approved_ids),
        "results": results,
    }
    record["execution_digest"] = digest(
        {key: value for key, value in record.items() if key != "execution_digest"}
    )
    return record


def verify_execution(manifest: dict[str, Any], execution: dict[str, Any]) -> dict[str, Any]:
    validate_manifest_digest(manifest)
    if execution.get("manifest_id") != manifest.get("manifest_id"):
        raise ManifestError("execution record does not belong to this manifest")
    claimed_execution_digest = execution.get("execution_digest")
    actual_execution_digest = digest(
        {key: value for key, value in execution.items() if key != "execution_digest"}
    )
    if claimed_execution_digest != actual_execution_digest:
        raise ManifestError("execution record content digest is invalid")
    outcomes: list[dict[str, Any]] = []
    item_by_id = {item["candidate_id"]: item for item in manifest.get("items", [])}
    verified_bytes = 0
    for result in execution.get("results", []):
        candidate_id = result.get("candidate_id")
        item = item_by_id.get(candidate_id, {})
        if result.get("status") != "completed":
            outcomes.append({"candidate_id": candidate_id, "verified": False, "reason": "execution failed"})
            continue
        detail = result.get("detail") or {}
        if detail.get("snapshot_deleted") is True:
            verified = True
            reason = "exact APFS snapshot deletion was revalidated"
        elif detail.get("removed") is True and "original_path" in detail:
            verified = not os.path.lexists(detail["original_path"])
            reason = (
                "Android SDK package is absent"
                if verified
                else "Android SDK package path still exists"
            )
        elif "original_path" in detail:
            original_absent = not os.path.lexists(detail["original_path"])
            destination_present = os.path.lexists(detail.get("destination", ""))
            verified = original_absent and destination_present
            reason = "moved to Trash/quarantine" if verified else "path state does not match record"
        elif "cache_path" in detail:
            before_size = int(detail.get("before_allocated_size", 0))
            after_size = int(detail.get("after_allocated_size", before_size))
            verified = before_size > after_size
            reason = (
                "Simulator cache allocation decreased"
                if verified
                else "Simulator cache allocation did not decrease"
            )
        else:
            verified = True
            reason = "Docker command reported success; run a new audit for current state"
        if verified:
            verified_bytes += int(item.get("allocated_size", 0))
        outcomes.append({"candidate_id": candidate_id, "verified": verified, "reason": reason})
    verification: dict[str, Any] = {
        "schema_version": 1,
        "manifest_id": manifest.get("manifest_id"),
        "execution_id": execution.get("execution_id"),
        "created_at": isoformat(utc_now()),
        "verified_estimated_bytes": verified_bytes,
        "outcomes": outcomes,
    }
    verification["verification_digest"] = digest(
        {key: value for key, value in verification.items() if key != "verification_digest"}
    )
    return verification
