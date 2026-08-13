from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .categorize import categorize_path
from .errors import InventoryError
from .policy import Policy, normalized_path, path_is_within
from .util import digest, isoformat, stable_id, utc_now


@dataclass
class ScanState:
    policy: Policy
    min_file_bytes: int
    min_directory_bytes: int
    cross_filesystems: bool
    exclude_patterns: tuple[str, ...]
    items: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    visited_directories: set[tuple[int, int]] = field(default_factory=set)


def _allocated_size(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    return int(blocks * 512) if blocks is not None else int(st.st_size)


def _kind(st: os.stat_result) -> str:
    mode = st.st_mode
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISBLK(mode):
        return "block-device"
    if stat.S_ISCHR(mode):
        return "character-device"
    return "other"


def _excluded(path: str, patterns: tuple[str, ...]) -> bool:
    normalized = normalized_path(path)
    return any(fnmatch.fnmatchcase(normalized, normalized_path(pattern)) for pattern in patterns)


def _base_item(path: str, st: os.stat_result, kind: str, allocated_size: int) -> dict[str, Any]:
    normalized = normalized_path(path)
    return {
        "id": stable_id("fs", normalized, st.st_dev, st.st_ino, kind),
        "resource_type": "filesystem",
        "resource_id": f"{st.st_dev}:{st.st_ino}",
        "path": normalized,
        "kind": kind,
        "category": categorize_path(normalized, kind),
        "logical_size": int(st.st_size),
        "allocated_size": int(allocated_size),
        "lstat_size": int(st.st_size),
        "mtime": float(st.st_mtime),
        "mtime_ns": int(st.st_mtime_ns),
        "device": int(st.st_dev),
        "inode": int(st.st_ino),
        "uid": int(st.st_uid),
        "gid": int(st.st_gid),
        "mode": int(stat.S_IMODE(st.st_mode)),
        "hard_protected": False,
    }


def _scan_path(path: str, state: ScanState, root_device: int) -> tuple[int, int, int, bool]:
    if _excluded(path, state.exclude_patterns):
        return 0, 0, 0, False
    try:
        st = os.lstat(path)
    except OSError as error:
        state.errors.append({"path": path, "operation": "lstat", "error": str(error)})
        return 0, 0, 0, False

    kind = _kind(st)
    own_allocated = _allocated_size(st)
    if kind != "directory":
        if kind == "file" and own_allocated >= state.min_file_bytes:
            state.items.append(_base_item(path, st, kind, own_allocated))
        return int(st.st_size), own_allocated, 1, True

    identity = (int(st.st_dev), int(st.st_ino))
    if identity in state.visited_directories:
        state.errors.append({"path": path, "operation": "traverse", "error": "directory loop"})
        return int(st.st_size), own_allocated, 1, False
    state.visited_directories.add(identity)

    if not state.cross_filesystems and st.st_dev != root_device:
        state.errors.append({"path": path, "operation": "traverse", "error": "mount boundary skipped"})
        return int(st.st_size), own_allocated, 1, False

    logical_total = int(st.st_size)
    allocated_total = own_allocated
    entry_count = 1
    complete = True
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                logical, allocated, count, child_complete = _scan_path(
                    entry.path, state, root_device
                )
                logical_total += logical
                allocated_total += allocated
                entry_count += count
                complete = complete and child_complete
    except OSError as error:
        state.errors.append({"path": path, "operation": "scandir", "error": str(error)})
        complete = False

    if allocated_total >= state.min_directory_bytes:
        item = _base_item(path, st, kind, allocated_total)
        item["logical_size"] = logical_total
        item["entry_count"] = entry_count
        item["complete"] = complete
        if not complete:
            item["hard_protected"] = True
            item["protected_by"] = ["incomplete-directory-inventory"]
        state.items.append(item)
    return logical_total, allocated_total, entry_count, complete


def scan_filesystem(policy: Policy, roots: list[str] | None = None) -> dict[str, Any]:
    scan = policy.scan
    selected_roots = roots or list(scan.get("roots", []))
    if not selected_roots:
        raise InventoryError("no scan roots configured")
    normalized_roots = [normalized_path(root) for root in selected_roots]
    state = ScanState(
        policy=policy,
        min_file_bytes=int(scan.get("min_file_bytes", 1024**3)),
        min_directory_bytes=int(scan.get("min_directory_bytes", 1024**3)),
        cross_filesystems=bool(scan.get("cross_filesystems", False)),
        exclude_patterns=tuple(scan.get("exclude_paths", [])),
    )
    totals = {"logical_size": 0, "allocated_size": 0, "entry_count": 0}
    for root in normalized_roots:
        try:
            root_stat = os.lstat(root)
        except OSError as error:
            state.errors.append({"path": root, "operation": "root", "error": str(error)})
            continue
        logical, allocated, count, _ = _scan_path(root, state, int(root_stat.st_dev))
        totals["logical_size"] += logical
        totals["allocated_size"] += allocated
        totals["entry_count"] += count
    state.items.sort(key=lambda item: (-int(item["allocated_size"]), item["id"]))
    result: dict[str, Any] = {
        "schema_version": 1,
        "created_at": isoformat(utc_now()),
        "policy_digest": policy.digest,
        "roots": normalized_roots,
        "scan_settings": {
            "min_file_bytes": state.min_file_bytes,
            "min_directory_bytes": state.min_directory_bytes,
            "cross_filesystems": state.cross_filesystems,
            "metadata_only": True,
        },
        "totals": totals,
        "items": state.items,
        "errors": state.errors,
        "docker": {"available": False, "items": [], "errors": []},
    }
    result["inventory_digest"] = digest({key: value for key, value in result.items() if key != "inventory_digest"})
    return result


def inventory_with_docker(inventory: dict[str, Any], docker: dict[str, Any]) -> dict[str, Any]:
    result = dict(inventory)
    result["docker"] = docker
    docker_items = docker.get("items", [])
    protected_paths = [
        item["path"]
        for item in docker_items
        if item.get("hard_protected") and isinstance(item.get("path"), str)
    ]
    filesystem_items: list[dict[str, Any]] = []
    for original in inventory.get("items", []):
        item = dict(original)
        path = item.get("path")
        if isinstance(path, str) and any(
            path_is_within(path, protected) or path_is_within(protected, path)
            for protected in protected_paths
        ):
            item["hard_protected"] = True
            item["protected_by"] = [
                *item.get("protected_by", []),
                "protected-docker-path-overlap",
            ]
        filesystem_items.append(item)
    result["items"] = [*filesystem_items, *docker_items]
    result["items"].sort(key=lambda item: (-int(item.get("allocated_size", 0)), item["id"]))
    result["inventory_digest"] = digest({key: value for key, value in result.items() if key != "inventory_digest"})
    return result


def inventory_with_snapshots(
    inventory: dict[str, Any], snapshots: dict[str, Any]
) -> dict[str, Any]:
    result = dict(inventory)
    result["snapshots"] = snapshots
    result["items"] = [*inventory.get("items", []), *snapshots.get("items", [])]
    result["items"].sort(key=lambda item: (-int(item.get("allocated_size", 0)), item["id"]))
    result["inventory_digest"] = digest(
        {key: value for key, value in result.items() if key != "inventory_digest"}
    )
    return result
