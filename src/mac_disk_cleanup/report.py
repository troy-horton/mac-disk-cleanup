from __future__ import annotations

from typing import Any

from .tool_categories import TOOL_CATEGORIES, TOOL_DISPLAY_NAMES
from .util import human_bytes


def _tool_summary_section(recommendations: dict[str, Any]) -> list[str]:
    candidates = recommendations.get("recommendations", [])
    lines = ["## By tool", ""]
    any_data = False
    for tool_key, groups in TOOL_CATEGORIES.items():
        tool = TOOL_DISPLAY_NAMES[tool_key]
        tool_lines: list[str] = []
        tool_total = 0
        for label, categories in groups.items():
            matching = [item for item in candidates if item.get("category") in categories]
            if not matching:
                continue
            total = sum(int(item.get("allocated_size", 0)) for item in matching)
            eligible = sum(int(item.get("allocated_size", 0)) for item in matching if item.get("eligible"))
            tool_total += total
            detail = f"- {label}: {human_bytes(total)}"
            if eligible:
                detail += f" (recommended cleanup: {human_bytes(eligible)})"
            tool_lines.append(detail)
        if tool_lines:
            any_data = True
            lines.append(f"### {tool}")
            lines.append("")
            lines.append(f"- Total observed: {human_bytes(tool_total)}")
            lines.extend(tool_lines)
            lines.append("")
    if not any_data:
        lines.append("(No Docker or AI coding-assistant storage was included in this scan.)")
        lines.append("")
    return lines


def _relocation_section(recommendations: dict[str, Any]) -> list[str]:
    candidates = [item for item in recommendations.get("recommendations", []) if item.get("relocatable")]
    if not candidates:
        return []
    total = sum(int(item.get("allocated_size", 0)) for item in candidates)
    by_category: dict[str, int] = {}
    for item in candidates:
        category = str(item.get("category") or "unknown")
        by_category[category] = by_category.get(category, 0) + int(item.get("allocated_size", 0))
    lines = [
        "## Move to external storage",
        "",
        "These are safe to relocate instead of deleting -- rarely accessed, not required "
        "for any tool/runtime to function, and not latency-sensitive (Docker, package/build "
        "caches, and similar are never offered here). Use "
        "`plan --move-to <existing-directory-on-the-external-drive> --select-category ...` "
        "(or `--select-tool`/`--select-safety-class`/`--select-all-eligible`) to relocate "
        "them instead of `plan`'s default delete-to-Trash action.",
        "",
        f"- Total relocatable: {human_bytes(total)} across {len(candidates)} item(s)",
        "",
        "| Category | Allocated |",
        "| --- | ---: |",
    ]
    for category, size in sorted(by_category.items(), key=lambda pair: -pair[1]):
        lines.append(f"| {category} | {human_bytes(size)} |")
    lines.append("")
    return lines


def _category_totals_section(recommendations: dict[str, Any]) -> list[str]:
    totals = recommendations.get("summary", {}).get("allocated_bytes_by_category", {})
    if not totals:
        return []
    lines = ["## Category totals", "", "| Category | Allocated |", "| --- | ---: |"]
    for category, size in sorted(totals.items(), key=lambda pair: -pair[1]):
        lines.append(f"| {category} | {human_bytes(int(size))} |")
    lines.append("")
    return lines


def inventory_markdown(inventory: dict[str, Any]) -> str:
    totals = inventory.get("totals", {})
    docker = inventory.get("docker", {})
    snapshots = inventory.get("snapshots", {})
    lines = [
        "# Mac disk inventory",
        "",
        f"Created: `{inventory.get('created_at', 'unknown')}`",
        "",
        "This report is metadata-only. No cleanup was performed.",
        "",
        "## Coverage",
        "",
        f"- Roots: {', '.join(f'`{root}`' for root in inventory.get('roots', []))}",
        f"- Entries observed: {totals.get('entry_count', 0)}",
        f"- Allocated bytes observed: {human_bytes(int(totals.get('allocated_size', 0)))}",
        f"- Reportable items: {len(inventory.get('items', []))}",
        f"- Docker available: {bool(docker.get('available'))}",
        f"- Time Machine snapshots available: {bool(snapshots.get('available'))}",
        f"- Permission/coverage notes: {len(inventory.get('errors', [])) + len(docker.get('errors', [])) + len(snapshots.get('errors', []))}",
        "",
        "## Largest reportable items",
        "",
        "| ID | Category | Size | Target |",
        "| --- | --- | ---: | --- |",
    ]
    for item in inventory.get("items", [])[:100]:
        target = item.get("path") or item.get("name") or item.get("resource_id")
        lines.append(
            f"| `{item['id']}` | {item.get('category', 'unknown')} | "
            f"{human_bytes(int(item.get('allocated_size', 0)))} | `{target}` |"
        )
    errors = [
        *inventory.get("errors", []),
        *docker.get("errors", []),
        *snapshots.get("errors", []),
    ]
    if errors:
        lines.extend(["", "## Coverage gaps", ""])
        for error in errors[:200]:
            target = error.get("path") or error.get("operation") or "unknown"
            lines.append(f"- `{target}`: {error.get('error', 'unknown error')}")
    return "\n".join(lines) + "\n"


def recommendations_markdown(recommendations: dict[str, Any]) -> str:
    summary = recommendations.get("summary", {})
    lines = [
        "# Mac disk cleanup recommendations",
        "",
        f"Created: `{recommendations.get('created_at', 'unknown')}`",
        "",
        "Recommendations are not authorization to clean anything.",
        "",
        "## Summary",
        "",
        f"- Eligible items: {summary.get('eligible_count', 0)}",
        f"- Estimated eligible space: {human_bytes(int(summary.get('eligible_bytes', 0)))}",
        f"- Review-only items: {summary.get('review_count', 0)}",
        f"- Protected items: {summary.get('protected_count', 0)}",
        f"- Relocatable items (safe to move to external storage instead of deleting): "
        f"{summary.get('relocatable_count', 0)} ({human_bytes(int(summary.get('relocatable_bytes', 0)))})",
        "",
        *_tool_summary_section(recommendations),
        *_relocation_section(recommendations),
        *_category_totals_section(recommendations),
        "## Candidates",
        "",
        "| ID | Decision | Risk | Confidence | Size | Category | Target |",
        "| --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for item in recommendations.get("recommendations", [])[:200]:
        target = item.get("path") or item.get("name") or item.get("resource_id")
        lines.append(
            f"| `{item['id']}` | {item['decision']} | {item['risk']} | "
            f"{item['confidence']} | {human_bytes(item['allocated_size'])} | "
            f"{item.get('category', 'unknown')} | `{target}` |"
        )
    return "\n".join(lines) + "\n"


def manifest_markdown(manifest: dict[str, Any]) -> str:
    lines = [
        "# Cleanup approval manifest",
        "",
        f"Manifest ID: `{manifest['manifest_id']}`",
        "",
        f"Created: `{manifest['created_at']}`  ",
        f"Expires: `{manifest['expires_at']}`",
        "",
        "This manifest has not been executed. Approve exact candidate IDs in an interactive run.",
        "",
        "| Candidate ID | Action | Reversible | Size | Target |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for item in manifest.get("items", []):
        action = item["action"]
        lines.append(
            f"| `{item['candidate_id']}` | `{action['type']}` | {action['reversible']} | "
            f"{human_bytes(item['allocated_size'])} | `{action['target']}` |"
        )
    return "\n".join(lines) + "\n"
