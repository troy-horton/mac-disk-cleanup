from __future__ import annotations

from datetime import timedelta
from typing import Any

from .errors import ManifestError
from .policy import Policy, path_is_within
from .util import digest, isoformat, parse_time, utc_now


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
    return preconditions


def create_manifest(
    inventory: dict[str, Any],
    recommendations: dict[str, Any],
    policy: Policy,
    selected_ids: set[str],
    *,
    ttl_seconds: int = 900,
) -> dict[str, Any]:
    if ttl_seconds < 60 or ttl_seconds > 86400:
        raise ManifestError("manifest TTL must be between 60 seconds and 24 hours")
    if not selected_ids:
        raise ManifestError("select at least one candidate ID")
    validate_artifact_digest(inventory, "inventory_digest")
    validate_artifact_digest(recommendations, "recommendations_digest")
    if inventory.get("policy_digest") != policy.digest:
        raise ManifestError("inventory policy digest does not match current policy")
    if recommendations.get("policy_digest") != policy.digest:
        raise ManifestError("recommendations policy digest does not match current policy")
    if recommendations.get("inventory_digest") != inventory.get("inventory_digest"):
        raise ManifestError("recommendations do not belong to this inventory")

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
        items.append(
            {
                "candidate_id": candidate_id,
                "category": candidate.get("category"),
                "allocated_size": int(candidate.get("allocated_size", 0)),
                "risk": candidate.get("risk"),
                "action": candidate["action"],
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
