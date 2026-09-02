from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from ..fsutil import directory_item, stat_item

# VS Code's built-in Chat feature (used by GitHub Copilot Chat and other
# chat participants) stores one JSON/JSONL file per session under each
# workspace's storage directory, plus a global "empty window" location.
# These are cleanly separable by file mtime. Copilot Chat's own extension
# storage additionally keeps a legacy session-store.db (a single SQLite
# file mixing many sessions) and various caches; only the parts documented
# below are classified with confidence.

_ELECTRON_CACHE_DIRS = {
    "Cache",
    "Code Cache",
    "CachedData",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    # VS Code-specific and further Electron/Chromium caches. All of these
    # are regenerable: downloaded-extension-package cache, crash dumps,
    # and per-webview renderer storage/cache directories used by extension
    # panels/custom editors, not by VS Code's own core state (that lives in
    # User/globalStorage's state.vscdb and settings.json, handled
    # separately below).
    "CachedExtensionVSIXs",
    "Crashpad",
    "WebStorage",
    "Partitions",
    "blob_storage",
    "Local Storage",
    "Session Storage",
    "Shared Dictionary",
    "Service Worker",
    "shared_proto_db",
    "CachedProfilesData",
    "CachedConfigurations",
    "VideoDecodeStats",
}

# Never touch: VS Code's hot-exit mechanism stores unsaved buffer contents
# here so they can be recovered after a crash or force-quit. Deleting it
# could permanently lose actual unsaved user work, unlike everything else
# in this file.
_PROTECTED_TOP_LEVEL_DIRS = {"Backups"}

_COPILOT_CACHE_NAMES = {
    "commandEmbeddings.json",
    "toolEmbeddings.json",
    "toolEmbeddings.bin",
    "settingEmbeddings.json",
    "debug-logs",
}
_COPILOT_DB_PREFIXES = ("session-store.db",)


def _folder_uri_to_path(uri: str) -> str | None:
    try:
        parsed = urlparse(uri)
    except ValueError:
        return None
    if parsed.scheme != "file" or not parsed.path:
        return None
    return unquote(parsed.path)


def _workspace_target_missing(workspace_json_path: str) -> bool:
    try:
        with open(workspace_json_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    for key in ("folder", "configuration"):
        uri = data.get(key)
        if isinstance(uri, str) and uri:
            path = _folder_uri_to_path(uri)
            if path is None:
                return False
            return not os.path.exists(path)
    return False


def _walk_files(root: str, category: str, items: list[dict[str, Any]]) -> None:
    for current_dir, _dirs, files in os.walk(root, followlinks=False):
        for filename in files:
            item = stat_item(os.path.join(current_dir, filename), category=category)
            if item is not None:
                items.append(item)


def _collect_workspace_storage(app_home: str, items: list[dict[str, Any]]) -> None:
    root = os.path.join(app_home, "User", "workspaceStorage")
    if not os.path.isdir(root):
        return
    try:
        hashes = list(os.scandir(root))
    except OSError:
        return
    for entry in hashes:
        if not entry.is_dir(follow_symlinks=False):
            continue
        workspace_json = os.path.join(entry.path, "workspace.json")
        if os.path.isfile(workspace_json) and _workspace_target_missing(workspace_json):
            item = directory_item(entry.path, category="vscode-orphaned-workspace-storage")
            if item is not None:
                item["protected_by"] = ["workspace-folder-no-longer-exists"]
                items.append(item)
            continue
        chat_sessions = os.path.join(entry.path, "chatSessions")
        if os.path.isdir(chat_sessions):
            _walk_files(chat_sessions, "vscode-chat-history", items)
        try:
            children = list(os.scandir(entry.path))
        except OSError:
            continue
        for child in children:
            if child.name == "chatSessions":
                continue
            if child.is_dir(follow_symlinks=False):
                item = directory_item(
                    child.path,
                    category="vscode-workspace-state",
                    hard_protected=True,
                    protected_by=["unclassified-workspace-state"],
                )
            else:
                item = stat_item(
                    child.path,
                    category="vscode-workspace-state",
                    hard_protected=True,
                    protected_by=["unclassified-workspace-state"],
                )
            if item is not None:
                items.append(item)


def _collect_global_storage(app_home: str, items: list[dict[str, Any]]) -> None:
    root = os.path.join(app_home, "User", "globalStorage")
    if not os.path.isdir(root):
        return
    try:
        entries = list(os.scandir(root))
    except OSError:
        return
    for entry in entries:
        if entry.name == "emptyWindowChatSessions":
            _walk_files(entry.path, "vscode-chat-history", items)
            continue
        if entry.name == "github.copilot-chat":
            _collect_copilot_chat(entry.path, items)
            continue
        item = (
            directory_item(
                entry.path,
                category="vscode-global-extension-state",
                hard_protected=True,
                protected_by=["unclassified-extension-storage"],
            )
            if entry.is_dir(follow_symlinks=False)
            else stat_item(
                entry.path,
                category="vscode-global-extension-state",
                hard_protected=True,
                protected_by=["unclassified-extension-storage"],
            )
        )
        if item is not None:
            items.append(item)


def _collect_copilot_chat(root: str, items: list[dict[str, Any]]) -> None:
    try:
        entries = list(os.scandir(root))
    except OSError:
        return
    for entry in entries:
        name = entry.name
        if name == "copilot.cli.oldGlobalSessions.json":
            item = stat_item(entry.path, category="copilot-chat-history")
        elif name == "memory-tool":
            item = directory_item(
                entry.path, category="copilot-user-memory", hard_protected=True, protected_by=["copilot-user-memory"]
            )
        elif name in _COPILOT_CACHE_NAMES:
            item = (
                directory_item(entry.path, category="copilot-cache")
                if entry.is_dir(follow_symlinks=False)
                else stat_item(entry.path, category="copilot-cache")
            )
        elif name.startswith(_COPILOT_DB_PREFIXES):
            item = stat_item(entry.path, category="copilot-chat-app-state-db")
            if item is not None:
                item["hard_protected"] = True
                item["protected_by"] = ["single-file-mixed-history-and-state"]
        else:
            item = (
                directory_item(
                    entry.path,
                    category="copilot-extension-bundled-data",
                    hard_protected=True,
                    protected_by=["unclassified-copilot-extension-data"],
                )
                if entry.is_dir(follow_symlinks=False)
                else stat_item(
                    entry.path,
                    category="copilot-extension-bundled-data",
                    hard_protected=True,
                    protected_by=["unclassified-copilot-extension-data"],
                )
            )
        if item is not None:
            items.append(item)


def collect_vscode(policy: Any, *, home: str | None = None, app_dir_name: str = "Code") -> dict[str, Any]:
    """Discover and classify VS Code (and its Copilot Chat extension) state.

    Covers the core app's caches/logs/local file history and the shared
    Chat feature's per-session storage, which is what actually backs
    GitHub Copilot Chat history. Set app_dir_name="Code - Insiders" to
    cover the Insiders build instead of stable VS Code.
    """
    resolved_home = home or str(Path.home())
    app_home = os.path.join(resolved_home, "Library", "Application Support", app_dir_name)
    if not os.path.isdir(app_home):
        return {"available": False, "items": [], "errors": [], "storage_root": app_home}

    items: list[dict[str, Any]] = []

    try:
        top_entries = list(os.scandir(app_home))
    except OSError as error:
        return {
            "available": False,
            "items": [],
            "errors": [{"path": app_home, "operation": "scandir", "error": str(error)}],
            "storage_root": app_home,
        }

    for entry in top_entries:
        if entry.name in _PROTECTED_TOP_LEVEL_DIRS and entry.is_dir(follow_symlinks=False):
            item = directory_item(
                entry.path,
                category="vscode-app-state",
                hard_protected=True,
                protected_by=["vscode-unsaved-file-backups"],
            )
            if item is not None:
                items.append(item)
        elif entry.name in _ELECTRON_CACHE_DIRS and entry.is_dir(follow_symlinks=False):
            item = directory_item(entry.path, category="vscode-cache")
            if item is not None:
                items.append(item)
        elif entry.name == "logs" and entry.is_dir(follow_symlinks=False):
            _walk_files(entry.path, "vscode-logs", items)
        elif entry.name == "User" and entry.is_dir(follow_symlinks=False):
            history = os.path.join(entry.path, "History")
            if os.path.isdir(history):
                try:
                    tracked_files = list(os.scandir(history))
                except OSError:
                    tracked_files = []
                for tracked in tracked_files:
                    if tracked.is_dir(follow_symlinks=False):
                        history_item = directory_item(tracked.path, category="vscode-local-file-history")
                        if history_item is not None:
                            items.append(history_item)
        else:
            # Give an unrecognized top-level file/directory visibility (so
            # it shows up in reports/category totals) without guessing at
            # whether it is safe -- same fail-closed treatment as an
            # unclassified Codex/Claude Code file or directory.
            item = (
                directory_item(
                    entry.path,
                    category="vscode-app-state",
                    hard_protected=True,
                    protected_by=["unclassified-vscode-directory"],
                )
                if entry.is_dir(follow_symlinks=False)
                else stat_item(
                    entry.path,
                    category="vscode-app-state",
                    hard_protected=True,
                    protected_by=["unclassified-vscode-file"],
                )
            )
            if item is not None:
                items.append(item)

    _collect_workspace_storage(app_home, items)
    _collect_global_storage(app_home, items)

    return {"available": True, "items": items, "errors": [], "storage_root": app_home}
