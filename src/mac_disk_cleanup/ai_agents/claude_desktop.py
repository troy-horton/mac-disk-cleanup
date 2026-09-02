from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..fsutil import directory_item

# The Claude desktop app is a standard Electron/Chromium app. Its cache
# directories are safely regenerable. Its remaining state (cookies, local
# storage, IndexedDB, session storage, partitions) is where an active login
# session and any locally cached conversation state would live, stored in
# Chromium's internal formats (LevelDB, SQLite-backed Cookies db, etc.)
# rather than as one file per conversation. There is no documented, safe
# way to delete only old entries from those stores, so they are reported
# for visibility only and never made cleanup eligible.

_CACHE_DIRS = {
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Crashpad",
    "Shared Dictionary",
}


def collect_claude_desktop(policy: Any, *, home: str | None = None) -> dict[str, Any]:
    resolved_home = home or str(Path.home())
    app_home = os.path.join(resolved_home, "Library", "Application Support", "Claude")
    if not os.path.isdir(app_home):
        return {"available": False, "items": [], "errors": [], "storage_root": app_home}

    items: list[dict[str, Any]] = []
    try:
        entries = list(os.scandir(app_home))
    except OSError as error:
        return {
            "available": False,
            "items": [],
            "errors": [{"path": app_home, "operation": "scandir", "error": str(error)}],
            "storage_root": app_home,
        }

    for entry in entries:
        name = entry.name
        path = entry.path
        if name in _CACHE_DIRS:
            item = directory_item(path, category="claude-desktop-cache")
        else:
            item = directory_item(
                path,
                category="claude-desktop-app-state",
                hard_protected=True,
                protected_by=["desktop-app-session-and-state-not-splittable-by-age"],
            )
        if item is not None:
            items.append(item)

    return {"available": True, "items": items, "errors": [], "storage_root": app_home}
