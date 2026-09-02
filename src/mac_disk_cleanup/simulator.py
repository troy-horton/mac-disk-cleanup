from __future__ import annotations

import os
import re
from pathlib import Path

_DEVICE_UDID = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)


def simulator_device_udid(path: str) -> str | None:
    """Return the UDID for an exact CoreSimulator device directory path.

    Only matches a direct child of .../CoreSimulator/Devices/ whose name is
    a UDID -- not the Devices directory itself, and not anything nested
    inside one device's own directory.
    """
    normalized = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    parts = Path(normalized).parts
    matches = [
        index
        for index, part in enumerate(parts)
        if part == "Devices" and index > 0 and parts[index - 1] == "CoreSimulator"
    ]
    if len(matches) != 1:
        return None
    remainder = parts[matches[0] + 1 :]
    if len(remainder) != 1 or not _DEVICE_UDID.fullmatch(remainder[0]):
        return None
    return remainder[0]
