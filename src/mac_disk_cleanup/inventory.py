from __future__ import annotations

import fnmatch
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import InventoryError
from .fsutil import allocated_size, base_item, kind_of
from .policy import Policy, normalized_path, path_is_within
from .util import digest, isoformat, utc_now

DEFAULT_FAST_MIN_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_HOTSPOT_MAX_WORKERS = 8
DEFAULT_FAST_WALK_MAX_DEPTH = 8

# Known high-value locations checked directly rather than discovered by
# walking the whole disk. Each is scanned only if it exists.
DEFAULT_LIBRARY_HOTSPOTS: tuple[str, ...] = (
    "~/Library/Caches",
    "~/Library/Logs",
    "~/Library/Developer/Xcode/DerivedData",
    "~/Library/Developer/Xcode/Archives",
    "/Library/Developer/CoreSimulator/Caches",
    "~/Downloads",
    "~/.Trash",
    "~/.android/avd",
)

# Package-manager and language-toolchain stores. These are almost always
# fully regenerable, so they are worth checking even when small.
DEFAULT_PACKAGE_CACHE_HOTSPOTS: tuple[str, ...] = (
    "~/.npm",
    "~/.cache",
    "~/.gradle/caches",
    "~/.m2/repository",
    "~/.nuget/packages",
    "~/.pnpm-store",
    "~/.cargo/registry",
    "~/.yarn/cache",
)

# Directory names that mark a rebuildable/regenerable subtree. When the
# bounded project walk finds one of these it stops descending into it and
# reports it as a single hotspot instead of visiting every file inside.
DEFAULT_PRUNE_DIR_NAMES: frozenset[str] = frozenset(
    {"node_modules", "build", "dist", "target", ".gradle", "Pods", ".next", ".venv", "venv"}
)

# Directory names the bounded project walk never descends into: either they
# are covered by an explicit hotspot above, or descending into them (e.g.
# .git object storage) is expensive and not informative for cleanup.
DEFAULT_SKIP_WALK_NAMES: frozenset[str] = frozenset(
    {
        "Library",
        ".Trash",
        ".git",
        ".codex",
        ".claude",
        ".vscode",
        ".cache",
        ".npm",
        ".gradle",
        ".m2",
        ".nuget",
        ".pnpm-store",
        ".cargo",
        ".yarn",
        ".android",
        "node_modules",
    }
)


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


def _normalized_patterns(patterns: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    # Patterns are static for an entire scan, but _excluded() below runs
    # once per file/directory visited (hundreds of thousands of times on a
    # real hotspot). Normalizing each pattern here once, instead of on
    # every comparison, avoids millions of redundant path-normalization
    # calls and is a measurable fraction of total scan time.
    return tuple(normalized_path(pattern) for pattern in patterns)


def _excluded(path: str, normalized_patterns: tuple[str, ...]) -> bool:
    if not normalized_patterns:
        return False
    normalized = normalized_path(path)
    return any(fnmatch.fnmatchcase(normalized, pattern) for pattern in normalized_patterns)


def _scan_path(
    path: str, state: ScanState, root_device: int, *, entry: os.DirEntry | None = None
) -> tuple[int, int, int, bool]:
    if _excluded(path, state.exclude_patterns):
        return 0, 0, 0, False
    try:
        # entry.stat() reuses the open directory handle scandir() already
        # holds, which is measurably cheaper on macOS than re-resolving the
        # full path with a fresh os.lstat() call -- this matters at the
        # scale of hundreds of thousands of files in a hotspot subtree.
        st = entry.stat(follow_symlinks=False) if entry is not None else os.lstat(path)
    except OSError as error:
        state.errors.append({"path": path, "operation": "lstat", "error": str(error)})
        return 0, 0, 0, False

    kind = kind_of(st)
    own_allocated = allocated_size(st)
    if kind != "directory":
        if kind == "file" and own_allocated >= state.min_file_bytes:
            state.items.append(base_item(path, st, kind, own_allocated))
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
            for child_entry in entries:
                logical, allocated, count, child_complete = _scan_path(
                    child_entry.path, state, root_device, entry=child_entry
                )
                logical_total += logical
                allocated_total += allocated
                entry_count += count
                complete = complete and child_complete
    except OSError as error:
        state.errors.append({"path": path, "operation": "scandir", "error": str(error)})
        complete = False

    if allocated_total >= state.min_directory_bytes:
        item = base_item(path, st, kind, allocated_total)
        item["logical_size"] = logical_total
        item["entry_count"] = entry_count
        item["complete"] = complete
        if not complete:
            item["hard_protected"] = True
            item["protected_by"] = ["incomplete-directory-inventory"]
        state.items.append(item)
    return logical_total, allocated_total, entry_count, complete


def _empty_totals() -> dict[str, int]:
    return {"logical_size": 0, "allocated_size": 0, "entry_count": 0}


def _finalize_inventory(
    *,
    mode: str,
    roots: list[str],
    scan_settings: dict[str, Any],
    totals: dict[str, int],
    items: list[dict[str, Any]],
    errors: list[dict[str, str]],
    policy: Policy,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    items = sorted(items, key=lambda item: (-int(item["allocated_size"]), item["id"]))
    result: dict[str, Any] = {
        "schema_version": 1,
        "created_at": isoformat(utc_now()),
        "policy_digest": policy.digest,
        "scan_digest": policy.scan_digest,
        "scan_mode": mode,
        "roots": roots,
        "scan_settings": scan_settings,
        "totals": totals,
        "items": items,
        "errors": errors,
        "docker": {"available": False, "items": [], "errors": []},
        **(extra or {}),
    }
    result["inventory_digest"] = digest({key: value for key, value in result.items() if key != "inventory_digest"})
    return result


def scan_filesystem(policy: Policy, roots: list[str] | None = None) -> dict[str, Any]:
    """Deep scan: recursively inspect every entry under the configured roots.

    This is the exhaustive, whole-disk-capable scan. It is thorough but can
    take a very long time on a real developer machine with millions of
    files; prefer scan_hotspots for routine use.
    """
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
        exclude_patterns=_normalized_patterns(scan.get("exclude_paths", [])),
    )
    totals = _empty_totals()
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
    return _finalize_inventory(
        mode="deep",
        roots=normalized_roots,
        scan_settings={
            "min_file_bytes": state.min_file_bytes,
            "min_directory_bytes": state.min_directory_bytes,
            "cross_filesystems": state.cross_filesystems,
            "metadata_only": True,
        },
        totals=totals,
        items=state.items,
        errors=state.errors,
        policy=policy,
    )


def discover_prune_targets(
    roots: list[str],
    *,
    prune_names: frozenset[str] = DEFAULT_PRUNE_DIR_NAMES,
    skip_names: frozenset[str] = DEFAULT_SKIP_WALK_NAMES,
    max_depth: int = DEFAULT_FAST_WALK_MAX_DEPTH,
) -> list[str]:
    """Find rebuildable-artifact directories without walking the whole disk.

    Uses a plain directory-name walk (cheap: scandir only, no per-file
    stat calls) bounded by depth, and stops descending the moment it finds
    a directory that marks a regenerable subtree (node_modules, build,
    dist, ...). It never enters those subtrees, so cost is proportional to
    the number of projects, not the number of files inside them.
    """
    found: list[str] = []
    for raw_root in roots:
        root = normalized_path(raw_root)
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        root_depth = root.rstrip(os.sep).count(os.sep)
        for current_dir, dirnames, _filenames in os.walk(root, topdown=True, followlinks=False):
            depth = current_dir.rstrip(os.sep).count(os.sep) - root_depth
            if depth >= max_depth:
                dirnames[:] = []
                continue
            kept: list[str] = []
            for name in dirnames:
                if name in prune_names:
                    found.append(os.path.join(current_dir, name))
                    continue
                if name in skip_names or name.startswith("."):
                    continue
                kept.append(name)
            dirnames[:] = kept
    return found


def _expand_home(paths: tuple[str, ...] | list[str], home: str) -> list[str]:
    """Expand a leading '~' against an explicit home, never the process env.

    This keeps scan_hotspots fully sandboxable: passing a temporary
    directory as `home` guarantees the real machine's home directory is
    never touched, which is required for tests.
    """
    return [home + path[1:] if path.startswith("~") else path for path in paths]


def _resolve_existing(paths: tuple[str, ...] | list[str]) -> list[str]:
    resolved: list[str] = []
    for raw in paths:
        try:
            path = normalized_path(raw)
        except Exception:  # noqa: BLE001 - a malformed selector should not abort the scan
            continue
        if os.path.exists(path) or os.path.islink(path):
            resolved.append(path)
    return resolved


def _dedupe_roots(roots: list[str]) -> list[str]:
    ordered = sorted(set(roots), key=len)
    kept: list[str] = []
    for candidate in ordered:
        if any(
            candidate == existing or candidate.startswith(existing.rstrip("/") + "/")
            for existing in kept
        ):
            continue
        kept.append(candidate)
    return kept


def _scan_one_root(
    root: str,
    *,
    policy: Policy,
    min_file_bytes: int,
    min_directory_bytes: int,
    cross_filesystems: bool,
    exclude_patterns: tuple[str, ...],
) -> ScanState:
    state = ScanState(
        policy=policy,
        min_file_bytes=min_file_bytes,
        min_directory_bytes=min_directory_bytes,
        cross_filesystems=cross_filesystems,
        exclude_patterns=exclude_patterns,
    )
    try:
        root_stat = os.lstat(root)
    except OSError as error:
        state.errors.append({"path": root, "operation": "root", "error": str(error)})
        return state
    logical, allocated, count, _ = _scan_path(root, state, int(root_stat.st_dev))
    state.items_totals = (logical, allocated, count)  # type: ignore[attr-defined]
    return state


def scan_hotspots(
    policy: Policy,
    *,
    home: str | None = None,
    include_system_defaults: bool = True,
    max_workers: int = DEFAULT_HOTSPOT_MAX_WORKERS,
) -> dict[str, Any]:
    """Fast scan: check known high-value locations concurrently instead of
    walking the entire filesystem.

    This is the default analysis mode. It combines a fixed list of
    known-valuable directories (caches, DerivedData, package-manager
    stores, Downloads, Trash) with a bounded, pruned discovery walk that
    finds project-level rebuildable artifacts (node_modules, build output)
    without visiting every file on disk. Each discovered root is then
    aggregated concurrently with a small bounded thread pool.

    Set include_system_defaults=False (with an explicit `home` and/or
    scan.project_roots/fast_extra_roots) to scan only caller-specified
    roots -- this is what tests use to guarantee the real machine's home
    directory is never touched.
    """
    scan = policy.scan
    resolved_home = home or str(Path.home())
    exclude_patterns = _normalized_patterns(scan.get("exclude_paths", []))
    cross_filesystems = bool(scan.get("cross_filesystems", False))
    min_file_bytes = int(scan.get("fast_min_bytes", DEFAULT_FAST_MIN_BYTES))
    min_directory_bytes = min_file_bytes

    configured_hotspots = scan.get("fast_extra_roots", [])
    if include_system_defaults:
        library_hotspots = _resolve_existing(_expand_home(DEFAULT_LIBRARY_HOTSPOTS, resolved_home))
        package_hotspots = _resolve_existing(_expand_home(DEFAULT_PACKAGE_CACHE_HOTSPOTS, resolved_home))
    else:
        library_hotspots = []
        package_hotspots = []
    extra_hotspots = _resolve_existing(_expand_home(configured_hotspots, resolved_home))

    project_roots = scan.get("project_roots")
    if project_roots is None:
        project_roots = [resolved_home] if include_system_defaults else []
    project_roots = _resolve_existing(_expand_home(project_roots, resolved_home))
    max_depth = int(scan.get("fast_walk_max_depth", DEFAULT_FAST_WALK_MAX_DEPTH))
    discovered = discover_prune_targets(project_roots, max_depth=max_depth)

    all_roots = _dedupe_roots([*library_hotspots, *package_hotspots, *extra_hotspots, *discovered])

    totals = _empty_totals()
    items: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    if all_roots:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(all_roots))) as executor:
            futures = [
                executor.submit(
                    _scan_one_root,
                    root,
                    policy=policy,
                    min_file_bytes=min_file_bytes,
                    min_directory_bytes=min_directory_bytes,
                    cross_filesystems=cross_filesystems,
                    exclude_patterns=exclude_patterns,
                )
                for root in all_roots
            ]
            for future in futures:
                state = future.result()
                items.extend(state.items)
                errors.extend(state.errors)
                logical, allocated, count = getattr(state, "items_totals", (0, 0, 0))
                totals["logical_size"] += logical
                totals["allocated_size"] += allocated
                totals["entry_count"] += count

    return _finalize_inventory(
        mode="fast",
        roots=all_roots,
        scan_settings={
            "min_file_bytes": min_file_bytes,
            "min_directory_bytes": min_directory_bytes,
            "cross_filesystems": cross_filesystems,
            "metadata_only": True,
            "hotspot_count": len(all_roots),
            "discovered_prune_targets": len(discovered),
            "project_roots": project_roots,
            "fast_walk_max_depth": max_depth,
        },
        totals=totals,
        items=items,
        errors=errors,
        policy=policy,
    )


def _merge_provider_items(
    inventory: dict[str, Any], key: str, provider_result: dict[str, Any]
) -> dict[str, Any]:
    result = dict(inventory)
    result[key] = provider_result
    provider_items = provider_result.get("items", [])
    protected_paths = [
        item["path"]
        for item in provider_items
        if item.get("hard_protected") and isinstance(item.get("path"), str)
    ]
    if protected_paths:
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
                    f"protected-{key}-path-overlap",
                ]
            filesystem_items.append(item)
        result["items"] = filesystem_items
    result["items"] = [*result["items"], *provider_items]
    result["items"].sort(key=lambda item: (-int(item.get("allocated_size", 0)), item["id"]))
    result["inventory_digest"] = digest({key: value for key, value in result.items() if key != "inventory_digest"})
    return result


def inventory_with_docker(inventory: dict[str, Any], docker: dict[str, Any]) -> dict[str, Any]:
    return _merge_provider_items(inventory, "docker", docker)


def inventory_with_snapshots(
    inventory: dict[str, Any], snapshots: dict[str, Any]
) -> dict[str, Any]:
    return _merge_provider_items(inventory, "snapshots", snapshots)


def inventory_with_ai_agents(inventory: dict[str, Any], ai_agents: dict[str, Any]) -> dict[str, Any]:
    return _merge_provider_items(inventory, "ai_agents", ai_agents)
