from __future__ import annotations

# Which categories belong to each tool, grouped by subsection label. Shared
# between the recommendations report (report.py) and broad "select by tool"
# manifest planning (manifest.py). Retention here means a policy rule can
# select these categories with min_age_days to implement "keep the most
# recent N days."
#
# Keys are canonical, lowercase-hyphenated tool names -- what a user passes
# to `plan --select-tool`. TOOL_DISPLAY_NAMES gives the human-readable form
# used in reports.
TOOL_CATEGORIES: dict[str, dict[str, tuple[str, ...]]] = {
    "codex": {
        "Chat/session history": ("codex-chat-attachments", "codex-chat-history-db"),
        "Logs/cache": ("codex-cache", "codex-logs-db"),
        "App state (not cleanup-eligible)": (
            "codex-app-state",
            "codex-app-state-db",
            "codex-user-memory",
            "codex-config",
            "codex-credentials",
            "codex-user-instructions",
        ),
    },
    "copilot": {
        "Chat/session history": ("copilot-chat-history", "copilot-chat-app-state-db"),
        "Logs/cache": ("copilot-cache",),
        "App state (not cleanup-eligible)": ("copilot-user-memory", "copilot-extension-bundled-data"),
    },
    "claude-code": {
        "Chat/session history": ("claude-chat-history",),
        "Edit history": ("claude-edit-history",),
        "Transient session state": ("claude-transient-session-state",),
        "App state (not cleanup-eligible)": (
            "claude-app-state",
            "claude-config",
            "claude-user-instructions",
            "claude-runtime-state",
            "claude-tool-state",
        ),
    },
    "claude-desktop": {
        "Cache": ("claude-desktop-cache",),
        "App state (not cleanup-eligible)": ("claude-desktop-app-state",),
    },
    "vscode": {
        "Chat/session history": ("vscode-chat-history",),
        "Local file history": ("vscode-local-file-history",),
        "Cache/logs": ("vscode-cache", "vscode-logs"),
        "Orphaned workspace storage": ("vscode-orphaned-workspace-storage",),
        "Workspace/extension state (not cleanup-eligible)": (
            "vscode-workspace-state",
            "vscode-global-extension-state",
        ),
    },
    "docker": {
        "Build cache": ("docker-build-cache",),
        "Images": ("docker-image",),
        "Containers": ("docker-container",),
        "Volumes (may hold persistent data)": ("docker-volume",),
        "Networks": ("docker-network",),
        "Bind mounts (protected, never removed)": ("docker-bind-mount",),
        "Desktop VM disk (informational only)": ("docker-desktop-vm",),
    },
}

TOOL_DISPLAY_NAMES: dict[str, str] = {
    "codex": "Codex",
    "copilot": "Copilot",
    "claude-code": "Claude Code",
    "claude-desktop": "Claude Desktop",
    "vscode": "VS Code",
    "docker": "Docker",
}


def tool_category_set(tool: str) -> frozenset[str]:
    """All categories belonging to one tool, regardless of subsection."""
    groups = TOOL_CATEGORIES.get(tool.strip().lower())
    if groups is None:
        return frozenset()
    return frozenset(category for categories in groups.values() for category in categories)
