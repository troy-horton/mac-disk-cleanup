from __future__ import annotations

from typing import Any

from ..policy import Policy
from ..providers import run_providers
from .claude_code import collect_claude_code
from .claude_desktop import collect_claude_desktop
from .codex import collect_codex
from .vscode import collect_vscode

__all__ = [
    "collect_ai_agents",
    "collect_claude_code",
    "collect_claude_desktop",
    "collect_codex",
    "collect_vscode",
]


def collect_ai_agents(policy: Policy, *, home: str | None = None) -> dict[str, Any]:
    """Discover, classify, and size storage for installed AI coding tools.

    Each tool is collected independently (isolated and timed): a failure or
    an uninstalled tool never prevents the others from being reported. Only
    tools actually detected on this machine contribute items.
    """
    jobs = {
        "codex": lambda: collect_codex(policy, home=home),
        "claude_code": lambda: collect_claude_code(policy, home=home),
        "claude_desktop": lambda: collect_claude_desktop(policy, home=home),
        "vscode": lambda: collect_vscode(policy, home=home),
    }
    outcomes = run_providers(jobs, max_workers=len(jobs))

    items: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    by_tool: dict[str, Any] = {}
    for name, outcome in outcomes.items():
        items.extend(outcome.items)
        errors.extend(outcome.errors)
        by_tool[name] = {
            "available": outcome.available,
            "installed": outcome.available,
            "item_count": len(outcome.items),
            "allocated_bytes": sum(int(item.get("allocated_size", 0)) for item in outcome.items),
            "elapsed_seconds": round(outcome.elapsed_seconds, 3),
            "storage_root": outcome.extra.get("storage_root"),
            "error_count": len(outcome.errors),
        }

    return {
        "available": any(outcome.available for outcome in outcomes.values()),
        "items": items,
        "errors": errors,
        "by_tool": by_tool,
    }
