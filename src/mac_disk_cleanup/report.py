from __future__ import annotations

from typing import Any

from .util import human_bytes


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
        "",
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
