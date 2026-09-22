from __future__ import annotations

import os
import re
from pathlib import Path


_API = re.compile(r"android-[0-9]+(?:\.[0-9]+)?")
_PACKAGE_SEGMENT = re.compile(r"[A-Za-z0-9_.-]+")
_AVD_NAME = re.compile(r"[A-Za-z0-9_.-]+")


def system_image_package(path: str) -> tuple[str, str] | None:
    """Return (SDK root, package ID) for an exact system-image package path."""
    normalized = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    parts = Path(normalized).parts
    matches = [index for index, part in enumerate(parts) if part == "system-images"]
    if len(matches) != 1:
        return None
    index = matches[0]
    package_parts = parts[index + 1 :]
    if len(package_parts) != 3 or not _API.fullmatch(package_parts[0]):
        return None
    if any(not _PACKAGE_SEGMENT.fullmatch(part) for part in package_parts[1:]):
        return None
    sdk_root = str(Path(*parts[:index]))
    return sdk_root, ";".join(("system-images", *package_parts))


def is_avd_snapshot_path(path: str) -> bool:
    normalized = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    parts = Path(normalized).parts
    return any(
        part.endswith(".avd") and index + 1 < len(parts) and parts[index + 1] == "snapshots"
        for index, part in enumerate(parts)
    )


def avd_name(path: str) -> str | None:
    """Return the exact AVD name for ~/.android/avd/<name>.avd roots only."""
    normalized = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    parts = Path(normalized).parts
    matches = [
        index
        for index, part in enumerate(parts)
        if part == ".android" and index + 1 < len(parts) and parts[index + 1] == "avd"
    ]
    if len(matches) != 1:
        return None
    index = matches[0]
    if len(parts) != index + 3:
        return None
    directory = parts[-1]
    if not directory.endswith(".avd"):
        return None
    name = directory[: -len(".avd")]
    return name if name and _AVD_NAME.fullmatch(name) else None
