from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path
from typing import Any

from .errors import ManifestError
from .policy import Policy, is_hard_protected_path, normalized_path, path_is_within
from .tool_categories import TOOL_CATEGORIES, tool_category_set
from .util import digest, isoformat, parse_time, utc_now

RELOCATED_STAGING_DIRNAME = ".mac-disk-cleanup-relocating"
RELOCATED_DIRNAME = "mac-disk-cleanup-relocated"

VALID_SAFETY_CLASSES = {
    "never_delete",
    "safe_cleanup",
    "rebuild_cost",
    "confirm",
    "destructive",
    "unknown",
}


def resolve_candidate_ids(
    recommendations: dict[str, Any],
    *,
    ids: set[str] | None = None,
    categories: set[str] | None = None,
    tools: set[str] | None = None,
    safety_classes: set[str] | None = None,
    all_eligible: bool = False,
) -> set[str]:
    """Expand broad selectors into a concrete set of candidate IDs.

    `categories`, `tools`, `safety_classes`, and `all_eligible` only ever
    match candidates the current policy has already marked
    `eligible: true` -- they select among what cleanup is already allowed,
    they do not grant new eligibility. `ids` is passed through as-is
    (create_manifest independently re-verifies every ID against current
    policy, so an explicit non-eligible ID still fails closed there, with a
    specific error, exactly as before).

    Unknown tool names fail closed with a clear error rather than silently
    matching nothing, so a typo in `--select-tool` cannot silently produce
    an empty-but-successful selection.

    A broad selector can match both a directory and something nested
    inside it (e.g. `~/Library/Caches` and `~/Library/Caches/CocoaPods`
    are independently eligible, sized candidates) -- create_manifest
    refuses to put overlapping filesystem candidates in the same manifest,
    since their bytes overlap. Rather than erroring out, the
    broad-selector matches are narrowed to the deepest/most-specific
    candidate in each nested chain: this is what makes cleaning a large,
    constantly-mutating tree like `~/Library/Caches` behave like BuildKit
    cache pruning -- many small independent candidates instead of one
    giant one, so a drift in one unrelated app's cache subfolder can never
    block everything else nested under the same nested parent. Explicit
    `ids` are not narrowed this way: an explicit parent+child selection is
    the caller's stated intent and still fails closed in create_manifest.
    """
    unknown_tools = {tool for tool in (tools or set()) if tool.strip().lower() not in TOOL_CATEGORIES}
    if unknown_tools:
        raise ManifestError(
            f"unknown --select-tool value(s): {', '.join(sorted(unknown_tools))}; "
            f"known tools: {', '.join(sorted(TOOL_CATEGORIES))}"
        )
    unknown_classes = {cls for cls in (safety_classes or set()) if cls not in VALID_SAFETY_CLASSES}
    if unknown_classes:
        raise ManifestError(
            f"unknown --select-safety-class value(s): {', '.join(sorted(unknown_classes))}; "
            f"known values: {', '.join(sorted(VALID_SAFETY_CLASSES))}"
        )

    explicit_ids = set(ids or [])
    if not (categories or tools or safety_classes or all_eligible):
        return explicit_ids

    tool_categories: set[str] = set()
    for tool in tools or set():
        tool_categories |= tool_category_set(tool)

    broad_matches: list[dict[str, Any]] = []
    for candidate in recommendations.get("recommendations", []):
        if not candidate.get("eligible"):
            continue
        if (
            all_eligible
            or candidate.get("category") in (categories or ())
            or candidate.get("category") in tool_categories
            or candidate.get("safety_class") in (safety_classes or ())
        ):
            broad_matches.append(candidate)

    return explicit_ids | _prefer_deepest_candidates(broad_matches)


def _prefer_deepest_candidates(candidates: list[dict[str, Any]]) -> set[str]:
    """From a set of candidates, drop any filesystem candidate whose path
    is a strict ancestor of another candidate's path in the same set.

    Non-filesystem candidates (Docker resources, etc.) never nest by path
    and are always kept as-is.
    """
    paths = {
        str(c["path"])
        for c in candidates
        if c.get("resource_type") == "filesystem" and c.get("path")
    }
    kept: set[str] = set()
    for candidate in candidates:
        if candidate.get("resource_type") != "filesystem" or not candidate.get("path"):
            kept.add(candidate["id"])
            continue
        path = str(candidate["path"])
        has_descendant = any(
            other != path and other.startswith(path.rstrip("/") + "/") for other in paths
        )
        if not has_descendant:
            kept.add(candidate["id"])
    return kept


def validate_artifact_digest(artifact: dict[str, Any], field: str) -> None:
    claimed = artifact.get(field)
    if not isinstance(claimed, str):
        raise ManifestError(f"artifact is missing {field}")
    actual = digest({key: value for key, value in artifact.items() if key != field})
    if claimed != actual:
        raise ManifestError(f"artifact content does not match {field}")


def validate_manifest_digest(manifest: dict[str, Any]) -> None:
    manifest_id = manifest.get("manifest_id")
    if not isinstance(manifest_id, str) or not manifest_id.startswith("manifest-"):
        raise ManifestError("invalid manifest ID")
    body = {key: value for key, value in manifest.items() if key != "manifest_id"}
    expected = f"manifest-{digest(body)[:20]}"
    if manifest_id != expected:
        raise ManifestError("manifest content digest is invalid")


def _preconditions(source: dict[str, Any]) -> dict[str, Any]:
    if source.get("resource_type") == "filesystem":
        return {
            "resource_type": "filesystem",
            "path": source.get("path"),
            "kind": source.get("kind"),
            "device": source.get("device"),
            "inode": source.get("inode"),
            "lstat_size": source.get("lstat_size"),
            "mtime_ns": source.get("mtime_ns"),
            "logical_size": source.get("logical_size"),
            "allocated_size": source.get("allocated_size"),
            "entry_count": source.get("entry_count"),
            "complete": source.get("complete", True),
        }
    preconditions = {
        "resource_type": source.get("resource_type"),
        "resource_id": source.get("resource_id"),
        "docker_kind": source.get("docker_kind"),
        "running": bool(source.get("running")),
        "hard_protected": bool(source.get("hard_protected")),
    }
    if source.get("resource_type") == "apfs-snapshot":
        preconditions.update(
            {
                "snapshot_volume": source.get("snapshot_volume"),
                "snapshot_uuid": source.get("snapshot_uuid"),
                "snapshot_name": source.get("snapshot_name"),
                "snapshot_date": source.get("snapshot_date"),
                "snapshot_xid": source.get("snapshot_xid"),
                "snapshot_purgeable": bool(source.get("snapshot_purgeable")),
            }
        )
    if source.get("docker_kind") == "build-cache":
        preconditions.update(
            {
                "buildkit_builder": source.get("buildkit_builder"),
                "buildkit_type": source.get("buildkit_type"),
                "buildkit_mutable": bool(source.get("buildkit_mutable")),
                "buildkit_reclaimable": bool(source.get("buildkit_reclaimable")),
                "buildkit_shared": bool(source.get("buildkit_shared")),
                "buildkit_size": int(source.get("buildkit_size", 0)),
                "buildkit_children": list(source.get("buildkit_children") or []),
            }
        )
    if source.get("docker_kind") in {"image", "volume"}:
        preconditions["docker_container_reference_ids"] = list(
            source.get("docker_container_reference_ids") or []
        )
    return preconditions


def _validate_move_destination_root(destination_root: str, *, repo_root: str, home: str) -> str:
    resolved = normalized_path(destination_root)
    if not os.path.isdir(resolved) or os.path.islink(resolved):
        raise ManifestError(f"move destination must already exist and not be a symlink: {resolved}")
    if is_hard_protected_path(resolved, home=home, repo=repo_root):
        raise ManifestError(f"refusing a protected move destination: {resolved}")
    return resolved


def _move_action(source: dict[str, Any], destination_root: str, candidate_id: str) -> dict[str, Any]:
    path = str(source.get("path"))
    category = str(source.get("category") or "misc")
    name = os.path.basename(path.rstrip("/")) or "item"
    destination = os.path.join(destination_root, RELOCATED_DIRNAME, category, f"{candidate_id}--{name}")
    return {
        "type": "move_to_external_volume",
        "target": path,
        "destination_root": destination_root,
        "destination": destination,
        # The data is relocated, not destroyed -- it can be moved back.
        "reversible": True,
    }


def create_manifest(
    inventory: dict[str, Any],
    recommendations: dict[str, Any],
    policy: Policy,
    selected_ids: set[str],
    *,
    ttl_seconds: int = 900,
    move_destination_root: str | None = None,
    repo_root: str | None = None,
    home: str | None = None,
) -> dict[str, Any]:
    if ttl_seconds < 60 or ttl_seconds > 86400:
        raise ManifestError("manifest TTL must be between 60 seconds and 24 hours")
    if not selected_ids:
        raise ManifestError("select at least one candidate ID")
    validate_artifact_digest(inventory, "inventory_digest")
    validate_artifact_digest(recommendations, "recommendations_digest")
    if inventory.get("scan_digest") != policy.scan_digest:
        raise ManifestError(
            "inventory scan/docker-protection settings do not match current policy; run "
            "audit again (a protect/review/cleanup rule-only change does not require this)"
        )
    if recommendations.get("policy_digest") != policy.digest:
        raise ManifestError(
            "recommendations do not reflect current policy; run recommend again "
            "(this does not require a new audit)"
        )
    if recommendations.get("inventory_digest") != inventory.get("inventory_digest"):
        raise ManifestError("recommendations do not belong to this inventory")

    resolved_move_root: str | None = None
    if move_destination_root is not None:
        resolved_move_root = _validate_move_destination_root(
            move_destination_root,
            repo_root=repo_root or os.getcwd(),
            home=home or str(Path.home()),
        )

    candidates = {item["id"]: item for item in recommendations.get("recommendations", [])}
    missing = selected_ids - candidates.keys()
    if missing:
        raise ManifestError(f"unknown candidate IDs: {', '.join(sorted(missing))}")
    items: list[dict[str, Any]] = []
    for candidate_id in sorted(selected_ids):
        candidate = candidates[candidate_id]
        if not candidate.get("eligible") or not candidate.get("action"):
            raise ManifestError(f"candidate is not cleanup-eligible: {candidate_id}")
        source = candidate.get("source_item")
        if not isinstance(source, dict):
            raise ManifestError(f"candidate lacks source evidence: {candidate_id}")
        expected_target = (
            source.get("path")
            if source.get("resource_type") == "filesystem"
            else source.get("resource_id")
        )
        if candidate["action"].get("target") != expected_target:
            raise ManifestError(f"candidate action target does not match source evidence: {candidate_id}")
        current_decision, _ = policy.evaluate(source)
        if current_decision != "cleanup":
            raise ManifestError(f"candidate is no longer cleanup-eligible: {candidate_id}")
        if resolved_move_root is not None:
            if not candidate.get("relocatable"):
                raise ManifestError(f"candidate is not relocatable: {candidate_id}")
            action = _move_action(source, resolved_move_root, candidate_id)
        else:
            action = candidate["action"]
        items.append(
            {
                "candidate_id": candidate_id,
                "category": candidate.get("category"),
                "allocated_size": int(candidate.get("allocated_size", 0)),
                "risk": candidate.get("risk"),
                "action": action,
                "preconditions": _preconditions(source),
                "source_item": source,
            }
        )

    filesystem_targets = [
        (item["candidate_id"], item["action"]["target"])
        for item in items
        if item.get("source_item", {}).get("resource_type") == "filesystem"
    ]
    for index, (left_id, left_path) in enumerate(filesystem_targets):
        for right_id, right_path in filesystem_targets[index + 1 :]:
            if path_is_within(left_path, right_path) or path_is_within(right_path, left_path):
                raise ManifestError(
                    f"overlapping filesystem candidates cannot share a manifest: "
                    f"{left_id}, {right_id}"
                )

    created_at = utc_now()
    body: dict[str, Any] = {
        "schema_version": 1,
        "created_at": isoformat(created_at),
        "expires_at": isoformat(created_at + timedelta(seconds=ttl_seconds)),
        "policy_digest": policy.digest,
        "inventory_digest": inventory.get("inventory_digest"),
        "recommendations_digest": recommendations.get("recommendations_digest"),
        "items": items,
    }
    body["manifest_id"] = f"manifest-{digest(body)[:20]}"
    return body


def validate_manifest(manifest: dict[str, Any], policy: Policy) -> None:
    if manifest.get("schema_version") != 1:
        raise ManifestError("unsupported manifest schema")
    validate_manifest_digest(manifest)
    if manifest.get("policy_digest") != policy.digest:
        raise ManifestError("policy changed after the manifest was created")
    try:
        expires_at = parse_time(str(manifest["expires_at"]))
    except (KeyError, ValueError) as error:
        raise ManifestError("manifest has an invalid expiry time") from error
    if utc_now() >= expires_at:
        raise ManifestError("manifest has expired")
    items = manifest.get("items")
    if not isinstance(items, list) or not items:
        raise ManifestError("manifest contains no actions")
    identifiers = [item.get("candidate_id") for item in items if isinstance(item, dict)]
    if len(identifiers) != len(items) or len(set(identifiers)) != len(identifiers):
        raise ManifestError("manifest candidate IDs are missing or duplicated")
