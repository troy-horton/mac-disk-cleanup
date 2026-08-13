from __future__ import annotations

from typing import Any

from .android import system_image_package
from .policy import Policy
from .util import digest, isoformat, utc_now

LOW_RISK_CATEGORIES = {
    "cache",
    "log",
    "package-cache",
    "build-output",
    "xcode-derived-data",
    "trash",
    "docker-build-cache",
    "android-avd-snapshot",
}
MEDIUM_RISK_CATEGORIES = {
    "downloads",
    "archive",
    "installer",
    "xcode-archive",
    "ios-simulator",
    "docker-container",
    "docker-image",
    "docker-network",
    "android-system-image",
    "time-machine-snapshot",
}


def _risk(category: str, item: dict[str, Any]) -> str:
    if item.get("hard_protected"):
        return "blocked"
    if category in LOW_RISK_CATEGORIES:
        return "low"
    if category in MEDIUM_RISK_CATEGORIES:
        return "medium"
    return "high"


def _action(item: dict[str, Any], decision: str) -> dict[str, Any] | None:
    if decision != "cleanup":
        return None
    if item.get("resource_type") == "filesystem":
        package = system_image_package(str(item.get("path") or ""))
        if item.get("category") == "android-system-image" and package is not None:
            sdk_root, package_id = package
            return {
                "type": "android_uninstall_sdk_package",
                "target": item.get("path"),
                "sdk_root": sdk_root,
                "package_id": package_id,
                "reversible": False,
            }
        if item.get("path") == "/Library/Developer/CoreSimulator/Caches":
            return {
                "type": "simctl_remove_dyld_caches",
                "target": item.get("path"),
                "reversible": False,
            }
        return {"type": "trash_path", "target": item.get("path"), "reversible": True}
    if item.get("resource_type") == "docker":
        kind = item.get("docker_kind")
        if kind == "build-cache":
            return {
                "type": "docker_prune_build_cache",
                "target": item.get("resource_id"),
                "reversible": False,
            }
        if kind in {"container", "image", "volume", "network"}:
            return {
                "type": f"docker_remove_{kind}",
                "target": item.get("resource_id"),
                "reversible": False,
            }
    if item.get("resource_type") == "apfs-snapshot":
        if item.get("category") == "time-machine-snapshot":
            return {
                "type": "delete_apfs_snapshot",
                "target": item.get("resource_id"),
                "volume": item.get("snapshot_volume"),
                "snapshot_date": item.get("snapshot_date"),
                "reversible": False,
            }
    return None


def _explanation(item: dict[str, Any], decision: str) -> tuple[str, str]:
    category = item.get("category", "unknown")
    if decision == "protect":
        return "Protected by policy or a hard safety rule.", "Cleanup is blocked."
    if category == "docker-build-cache":
        return (
            "This is an exact reclaimable BuildKit cache record.",
            "Later image builds may run more slowly.",
        )
    if category == "android-system-image":
        return (
            "This is one exact Android SDK system-image package.",
            "AVDs requiring this API image will not boot until it is reinstalled.",
        )
    if category == "android-avd-snapshot":
        return (
            "This is Android emulator quick-boot state, not the AVD definition or userdata.",
            "The next emulator start will cold boot and recreate quick-boot state.",
        )
    if category == "time-machine-snapshot":
        return (
            "This is one exact purgeable Time Machine APFS snapshot.",
            "Deleting it permanently removes that local backup point; reclaimed bytes are APFS-managed.",
        )
    if category in LOW_RISK_CATEGORIES:
        return "This appears rebuildable, temporary, or already discarded.", "It may be recreated or logs may be lost."
    if category.startswith("docker-"):
        return "This is an exact Docker resource with captured ownership metadata.", "Dependent stacks or data may stop working."
    if category in {"downloads", "archive", "installer"}:
        return "This is user-controlled downloaded or packaged data.", "It may be the only retained copy."
    return "This item consumes substantial allocated space.", "Purpose and restore path are not known."


def build_recommendations(inventory: dict[str, Any], policy: Policy) -> dict[str, Any]:
    recommendations: list[dict[str, Any]] = []
    now = utc_now()
    for item in inventory.get("items", []):
        decision, matched_rules = policy.evaluate(item, now_timestamp=now.timestamp())
        why, impact = _explanation(item, decision)
        action = _action(item, decision)
        risk = _risk(str(item.get("category", "unknown")), item)
        confidence = "high" if item.get("category") not in {"large-file", "large-directory"} else "low"
        if item.get("age_evidence") == "creation-time-not-last-use":
            confidence = "medium"
        recommendation = {
            "id": item["id"],
            "resource_type": item.get("resource_type"),
            "resource_id": item.get("resource_id"),
            "path": item.get("path"),
            "name": item.get("name"),
            "kind": item.get("kind"),
            "category": item.get("category"),
            "allocated_size": int(item.get("allocated_size", 0)),
            "logical_size": int(item.get("logical_size", 0)),
            "mtime": item.get("mtime"),
            "age_evidence": item.get("age_evidence"),
            "decision": decision,
            "matched_rules": matched_rules,
            "risk": risk,
            "confidence": confidence,
            "why": why,
            "impact": impact,
            "action": action,
            "eligible": action is not None and risk != "blocked",
            "source_item": item,
        }
        recommendations.append(recommendation)
    recommendations.sort(
        key=lambda candidate: (
            candidate["decision"] != "cleanup",
            candidate["risk"] not in {"low", "medium"},
            -candidate["allocated_size"],
            candidate["id"],
        )
    )
    result: dict[str, Any] = {
        "schema_version": 1,
        "created_at": isoformat(now),
        "inventory_digest": inventory.get("inventory_digest"),
        "policy_digest": policy.digest,
        "recommendations": recommendations,
        "summary": {
            "candidate_count": len(recommendations),
            "eligible_count": sum(bool(item["eligible"]) for item in recommendations),
            "eligible_bytes": sum(item["allocated_size"] for item in recommendations if item["eligible"]),
            "protected_count": sum(item["decision"] == "protect" for item in recommendations),
            "review_count": sum(item["decision"] == "review" for item in recommendations),
        },
    }
    result["recommendations_digest"] = digest(
        {key: value for key, value in result.items() if key != "recommendations_digest"}
    )
    return result
