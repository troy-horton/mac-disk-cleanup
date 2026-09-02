from __future__ import annotations

import os
import stat
from typing import Any

from .categorize import categorize_path
from .policy import normalized_path
from .util import stable_id


def allocated_size(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    return int(blocks * 512) if blocks is not None else int(st.st_size)


def kind_of(st: os.stat_result) -> str:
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


def base_item(
    path: str,
    st: os.stat_result,
    kind: str,
    allocated: int,
    *,
    category: str | None = None,
) -> dict[str, Any]:
    normalized = normalized_path(path)
    return {
        "id": stable_id("fs", normalized, st.st_dev, st.st_ino, kind),
        "resource_type": "filesystem",
        "resource_id": f"{st.st_dev}:{st.st_ino}",
        "path": normalized,
        "kind": kind,
        "category": category or categorize_path(normalized, kind),
        "logical_size": int(st.st_size),
        "allocated_size": int(allocated),
        "lstat_size": int(st.st_size),
        "mtime": float(st.st_mtime),
        "mtime_ns": int(st.st_mtime_ns),
        "device": int(st.st_dev),
        "inode": int(st.st_ino),
        "uid": int(st.st_uid),
        "gid": int(st.st_gid),
        "mode": int(stat.S_IMODE(st.st_mode)),
        "hard_protected": False,
        "protected_by": [],
    }


def stat_item(
    path: str,
    *,
    category: str,
    hard_protected: bool = False,
    protected_by: list[str] | None = None,
    age_evidence: str = "mtime",
) -> dict[str, Any] | None:
    """Build a normalized filesystem item for one exact, already-known path.

    Returns None if the path cannot be stat'd (missing, permission denied, or
    a race with something else removing it) so callers can skip it safely.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return None
    kind = kind_of(st)
    item = base_item(path, st, kind, allocated_size(st), category=category)
    item["hard_protected"] = hard_protected
    item["protected_by"] = list(protected_by or [])
    item["age_evidence"] = age_evidence
    return item


def aggregate_directory(
    path: str,
    *,
    root_device: int | None = None,
    cross_filesystems: bool = False,
) -> tuple[int, int, int, bool] | None:
    """Recursively sum logical/allocated bytes and entry count under path.

    Metadata-only (lstat/scandir); never opens file contents. Returns
    (logical, allocated, entry_count, complete) or None if the root itself
    cannot be stat'd. Does not follow symlinks and does not cross mount
    boundaries unless cross_filesystems is set.
    """
    try:
        root_st = os.lstat(path)
    except OSError:
        return None
    device = root_device if root_device is not None else int(root_st.st_dev)
    visited: set[tuple[int, int]] = set()

    def walk(current_path: str, st: os.stat_result) -> tuple[int, int, int, bool]:
        kind = kind_of(st)
        own_allocated = allocated_size(st)
        if kind != "directory":
            return int(st.st_size), own_allocated, 1, True
        identity = (int(st.st_dev), int(st.st_ino))
        if identity in visited:
            return int(st.st_size), own_allocated, 1, False
        visited.add(identity)
        if not cross_filesystems and int(st.st_dev) != device:
            return int(st.st_size), own_allocated, 1, False
        logical_total = int(st.st_size)
        allocated_total = own_allocated
        count = 1
        complete = True
        try:
            with os.scandir(current_path) as entries:
                for entry in entries:
                    try:
                        child_st = entry.stat(follow_symlinks=False)
                    except OSError:
                        complete = False
                        continue
                    child_logical, child_allocated, child_count, child_complete = walk(
                        entry.path, child_st
                    )
                    logical_total += child_logical
                    allocated_total += child_allocated
                    count += child_count
                    complete = complete and child_complete
        except OSError:
            complete = False
        return logical_total, allocated_total, count, complete

    return walk(path, root_st)


def directory_item(
    path: str,
    *,
    category: str,
    hard_protected: bool = False,
    protected_by: list[str] | None = None,
    age_evidence: str = "mtime",
    cross_filesystems: bool = False,
) -> dict[str, Any] | None:
    """Build one aggregated item for an entire directory subtree.

    Used for hotspot locations where per-file detail is not useful (a cache
    or package-manager store is reported as one candidate, not thousands of
    individual files).
    """
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if kind_of(st) != "directory":
        return stat_item(
            path,
            category=category,
            hard_protected=hard_protected,
            protected_by=protected_by,
            age_evidence=age_evidence,
        )
    aggregate = aggregate_directory(path, cross_filesystems=cross_filesystems)
    if aggregate is None:
        return None
    logical, allocated, count, complete = aggregate
    item = base_item(path, st, "directory", allocated, category=category)
    item["logical_size"] = logical
    item["entry_count"] = count
    item["complete"] = complete
    item["hard_protected"] = hard_protected or not complete
    reasons = list(protected_by or [])
    if not complete:
        reasons.append("incomplete-directory-inventory")
    item["protected_by"] = reasons
    item["age_evidence"] = age_evidence
    return item
