from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..fsutil import directory_item, stat_item

# Files observed under a real ~/.codex directory. Chat/thread history,
# telemetry logs, and mutable app state are stored as separate SQLite
# databases (each with -wal/-shm sidecars); credentials, config, and user
# instructions are separate plain files. This mapping is deliberately
# conservative: anything not explicitly classified as safe cache/temp data
# is treated as protected or review-only rather than guessed at.

_PROTECT_FILES = {
    "auth.json": "codex-credentials",
    "config.toml": "codex-config",
    "AGENTS.md": "codex-user-instructions",
    "installation_id": "codex-config",
    ".sandbox_migration": "codex-config",
    ".personality_migration": "codex-config",
}
_PROTECT_DIRS = {"memories": "codex-user-memory"}

# Chat/thread history, logs, and app state each live in their own SQLite
# database (plus -wal/-shm sidecars). A single database file mixes many
# conversations/records together, so there is no safe way to delete "only
# the old rows" without a schema-aware migration this tool does not have.
# These are reported for visibility and ranking, but never made cleanup
# eligible.
_UNSPLITTABLE_DB_PREFIXES = {
    "thread_history": "codex-chat-history-db",
    "logs_": "codex-logs-db",
    "state_": "codex-app-state-db",
    "queue_": "codex-app-state-db",
    "goals_": "codex-app-state-db",
    "memories_": "codex-user-memory",
}

_CACHE_DIRS = {"cache", ".tmp"}
_CACHE_FILES = {"models_cache.json"}


def _classify_db(name: str) -> str | None:
    for prefix, category in _UNSPLITTABLE_DB_PREFIXES.items():
        if name.startswith(prefix):
            return category
    return None


def collect_codex(policy: Any, *, home: str | None = None) -> dict[str, Any]:
    """Discover and classify Codex CLI state under its home directory.

    Honors CODEX_HOME the same way the Codex CLI does, falling back to
    ~/.codex. Returns {"available": False, ...} when the directory does not
    exist, i.e. Codex is not installed/used on this machine.
    """
    resolved_home = home or str(Path.home())
    codex_home = os.environ.get("CODEX_HOME") or os.path.join(resolved_home, ".codex")
    errors: list[dict[str, str]] = []
    if not os.path.isdir(codex_home):
        return {"available": False, "items": [], "errors": [], "storage_root": codex_home}

    items: list[dict[str, Any]] = []
    try:
        entries = list(os.scandir(codex_home))
    except OSError as error:
        return {
            "available": False,
            "items": [],
            "errors": [{"path": codex_home, "operation": "scandir", "error": str(error)}],
            "storage_root": codex_home,
        }

    for entry in entries:
        name = entry.name
        path = entry.path
        if entry.is_dir(follow_symlinks=False):
            if name in _PROTECT_DIRS:
                item = directory_item(
                    path,
                    category=_PROTECT_DIRS[name],
                    hard_protected=True,
                    protected_by=["codex-user-memory"],
                )
            elif name in _CACHE_DIRS:
                item = directory_item(path, category="codex-cache")
            elif name == "attachments":
                # Individual attachment files, so age-based retention can
                # target exact files instead of the whole directory.
                for root, _dirs, files in os.walk(path, followlinks=False):
                    for filename in files:
                        attachment_item = stat_item(
                            os.path.join(root, filename), category="codex-chat-attachments"
                        )
                        if attachment_item is not None:
                            items.append(attachment_item)
                continue
            elif name in {"ipc"}:
                item = directory_item(
                    path,
                    category="codex-app-state",
                    hard_protected=True,
                    protected_by=["codex-runtime-socket-directory"],
                )
            else:
                item = directory_item(path, category="codex-app-state", hard_protected=True, protected_by=["unclassified-codex-directory"])
        else:
            if name in _PROTECT_FILES:
                item = stat_item(path, category=_PROTECT_FILES[name])
                if item is not None:
                    item["hard_protected"] = True
                    item["protected_by"] = [_PROTECT_FILES[name]]
            elif name in _CACHE_FILES:
                item = stat_item(path, category="codex-cache")
            else:
                db_category = _classify_db(name)
                if db_category is not None:
                    item = stat_item(path, category=db_category)
                    if item is not None:
                        item["hard_protected"] = True
                        item["protected_by"] = ["single-file-mixed-history-and-state"]
                else:
                    item = stat_item(
                        path, category="codex-app-state", hard_protected=True, protected_by=["unclassified-codex-file"]
                    )
        if item is not None:
            items.append(item)

    return {"available": True, "items": items, "errors": errors, "storage_root": codex_home}
