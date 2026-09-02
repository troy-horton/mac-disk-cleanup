from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..fsutil import directory_item, stat_item

# ~/.claude stores one JSONL transcript per conversation under
# projects/<project-hash>/<session-id>.jsonl (including nested subagent
# transcripts), so chat history is cleanly separable by file mtime -- this
# is the primary target for the requested 30-day retention policy.

_PROTECT_FILES = {
    "CLAUDE.md": "claude-user-instructions",
    "settings.json": "claude-config",
    "policy-limits.json": "claude-config",
    "remote-settings.json": "claude-config",
    ".last-cleanup": "claude-tool-state",
}
_PROTECT_DIRS = {"ide": "claude-runtime-state"}

# Directories whose exact contents/format are not documented here. Treated
# as review-only rather than guessed at.
_REVIEW_DIRS = {"backups", "plans", "sessions"}

# Per-session transient artifacts. Individually dated, safe to age out, but
# never hard-protected since old entries are expected to be cleaned.
_TRANSIENT_DIRS = {"session-env", "shell-snapshots"}


def _walk_files(root: str, category: str, items: list[dict[str, Any]]) -> None:
    for current_dir, _dirs, files in os.walk(root, followlinks=False):
        for filename in files:
            item = stat_item(os.path.join(current_dir, filename), category=category)
            if item is not None:
                items.append(item)


def collect_claude_code(policy: Any, *, home: str | None = None) -> dict[str, Any]:
    """Discover and classify Claude Code CLI state under its home directory.

    Honors CLAUDE_CONFIG_DIR, falling back to ~/.claude. Returns
    {"available": False, ...} when the directory does not exist.
    """
    resolved_home = home or str(Path.home())
    claude_home = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(resolved_home, ".claude")
    if not os.path.isdir(claude_home):
        return {"available": False, "items": [], "errors": [], "storage_root": claude_home}

    items: list[dict[str, Any]] = []
    try:
        entries = list(os.scandir(claude_home))
    except OSError as error:
        return {
            "available": False,
            "items": [],
            "errors": [{"path": claude_home, "operation": "scandir", "error": str(error)}],
            "storage_root": claude_home,
        }

    for entry in entries:
        name = entry.name
        path = entry.path
        if entry.is_dir(follow_symlinks=False):
            if name == "projects":
                _walk_files(path, "claude-chat-history", items)
            elif name == "file-history":
                _walk_files(path, "claude-edit-history", items)
            elif name in _TRANSIENT_DIRS:
                _walk_files(path, "claude-transient-session-state", items)
            elif name in _PROTECT_DIRS:
                item = directory_item(
                    path,
                    category=_PROTECT_DIRS[name],
                    hard_protected=True,
                    protected_by=[_PROTECT_DIRS[name]],
                )
                if item is not None:
                    items.append(item)
            elif name in _REVIEW_DIRS:
                item = directory_item(
                    path,
                    category="claude-app-state",
                    hard_protected=True,
                    protected_by=["unclassified-claude-directory"],
                )
                if item is not None:
                    items.append(item)
            else:
                item = directory_item(
                    path,
                    category="claude-app-state",
                    hard_protected=True,
                    protected_by=["unclassified-claude-directory"],
                )
                if item is not None:
                    items.append(item)
        else:
            if name in _PROTECT_FILES:
                item = stat_item(path, category=_PROTECT_FILES[name])
                if item is not None:
                    item["hard_protected"] = True
                    item["protected_by"] = [_PROTECT_FILES[name]]
            else:
                item = stat_item(
                    path, category="claude-app-state", hard_protected=True, protected_by=["unclassified-claude-file"]
                )
            if item is not None:
                items.append(item)

    return {"available": True, "items": items, "errors": [], "storage_root": claude_home}
