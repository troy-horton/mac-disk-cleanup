from __future__ import annotations

import os
from typing import Any, Callable

from .android import avd_name, system_image_package
from .policy import Policy
from .simulator import simulator_device_udid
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
    # AI coding-agent caches/logs: regenerable, no history is lost.
    "codex-cache",
    "claude-desktop-cache",
    "vscode-cache",
    "vscode-logs",
    "copilot-cache",
    # The referenced project folder is gone, so nothing reopens this state.
    "vscode-orphaned-workspace-storage",
}
MEDIUM_RISK_CATEGORIES = {
    "downloads",
    "archive",
    "installer",
    "xcode-archive",
    "ios-simulator",
    "ios-simulator-device",
    "docker-container",
    "docker-image",
    "docker-network",
    "android-system-image",
    "time-machine-snapshot",
    # AI coding-agent chat/session history: individually dated files, safe
    # to age out under a retention policy, but real history is lost.
    "codex-chat-attachments",
    "claude-chat-history",
    "claude-edit-history",
    "claude-transient-session-state",
    "vscode-chat-history",
    "copilot-chat-history",
    "vscode-local-file-history",
}

# Deletable but explicitly not reversible via Trash, and not merely a
# rebuild/re-download cost -- e.g. destroys the only local copy of
# something. Used for the safety_class field below; does not change the
# existing risk tiers so it cannot change any existing item's `risk` value.
DESTRUCTIVE_CATEGORIES = {
    "android-avd",
    "docker-volume",
    "time-machine-snapshot",
    "android-system-image",
}

# AI coding-agent categories where history and required application state
# share one file/database, so no safe per-item deletion is possible. These
# are always hard_protected at the item level (see ai_agents/*), listed
# here only so reports can explain the limitation instead of just saying
# "protected".
UNSPLITTABLE_STATE_CATEGORIES = {
    "codex-chat-history-db",
    "codex-logs-db",
    "codex-app-state-db",
    "copilot-chat-app-state-db",
}

# Categories worth offering "move to external storage" as an alternative to
# deletion: user-meaningful data that is rarely accessed once created, is
# not required for any tool/runtime to function correctly, and where
# access latency does not matter. Deliberately conservative and explicit --
# never the size-only "large-file"/"large-directory" catch-alls (could be
# an active project or something latency-sensitive), and never anything
# regenerable (a cache/build artifact should be deleted, not relocated),
# Docker-related (needs to stay on fast local storage), or a category that
# is already hard_protected/unsplittable. A candidate is only ever offered
# as a move alternative when it is already cleanup-eligible under current
# policy -- relocation is a different action for the same governance
# decision, not a looser one.
RELOCATABLE_CATEGORIES = {
    "archive",
    "installer",
    "xcode-archive",
    "downloads",
    # AI coding-agent chat/edit history: moving instead of deleting keeps
    # the history intact (just off the primary disk) for anyone who would
    # rather archive it than lose it permanently.
    "codex-chat-attachments",
    "claude-chat-history",
    "claude-edit-history",
    "vscode-chat-history",
    "vscode-local-file-history",
    "copilot-chat-history",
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
        name = avd_name(str(item.get("path") or ""))
        if item.get("category") == "android-avd" and name is not None:
            return {
                "type": "android_delete_avd",
                "target": item.get("path"),
                "avd_name": name,
                "reversible": False,
            }
        if item.get("path") == "/Library/Developer/CoreSimulator/Caches":
            return {
                "type": "simctl_remove_dyld_caches",
                "target": item.get("path"),
                "reversible": False,
            }
        device_udid = simulator_device_udid(str(item.get("path") or ""))
        if item.get("category") == "ios-simulator-device" and device_udid is not None:
            return {
                "type": "simctl_erase_device",
                "target": item.get("path"),
                "device_udid": device_udid,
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
    if category == "android-avd":
        return (
            "This is one exact Android Virtual Device, removable by its registered AVD name.",
            "The emulator definition, apps, userdata, and snapshots for this AVD are permanently lost.",
        )
    if category == "ios-simulator-device":
        return (
            "This is one exact CoreSimulator device's accumulated app/test data, erased via "
            "`xcrun simctl erase` rather than deleted as a plain directory -- the device stays "
            "registered and reusable, only its data is wiped.",
            "Any app data installed on that specific simulator is lost; the next boot recreates "
            "default state. The device itself is not removed and does not need reinstalling.",
        )
    if category == "time-machine-snapshot":
        return (
            "This is one exact purgeable Time Machine APFS snapshot.",
            "Deleting it permanently removes that local backup point; reclaimed bytes are APFS-managed.",
        )
    if category in UNSPLITTABLE_STATE_CATEGORIES:
        return (
            "Chat/session history and required application state share one database file; "
            "there is no safe way to delete only the old parts.",
            "The whole file is kept; report it for visibility instead of guessing at a split.",
        )
    if category in {"codex-chat-attachments", "claude-chat-history", "vscode-chat-history", "copilot-chat-history"}:
        return (
            "This is one dated AI coding-assistant chat/session file, safe to age out under a "
            "retention policy (e.g. keep the most recent 30 days).",
            "That conversation's history will no longer be available in the tool's history view.",
        )
    if category == "claude-edit-history" or category == "vscode-local-file-history":
        return (
            "This is per-file local edit-history/backup state for one tracked file.",
            "Local undo/history for that file beyond this point will no longer be available.",
        )
    if category == "claude-transient-session-state":
        return (
            "This is per-session transient state (shell snapshot or session environment).",
            "If the originating session is still active, removing it could disrupt that session; "
            "closed-session entries are safe.",
        )
    if category == "vscode-orphaned-workspace-storage":
        return (
            "This VS Code workspace's project folder no longer exists on disk.",
            "Reopening that path in VS Code will simply recreate empty workspace state.",
        )
    if category in LOW_RISK_CATEGORIES:
        return "This appears rebuildable, temporary, or already discarded.", "It may be recreated or logs may be lost."
    if category.startswith("docker-"):
        return "This is an exact Docker resource with captured ownership metadata.", "Dependent stacks or data may stop working."
    if category in {"downloads", "archive", "installer"}:
        return "This is user-controlled downloaded or packaged data.", "It may be the only retained copy."
    return "This item consumes substantial allocated space.", "Purpose and restore path are not known."


def _safety_class(item: dict[str, Any], decision: str, risk: str, action: dict[str, Any] | None) -> str:
    """A coarser, user-facing classification layered on top of decision/risk.

    One of: never_delete, safe_cleanup, rebuild_cost, confirm, destructive,
    unknown. This does not change decision/risk/eligibility -- it only
    makes the practical consequence obvious in reports.
    """
    category = str(item.get("category") or "")
    if item.get("hard_protected") or decision == "protect":
        return "never_delete"
    if decision != "cleanup" or action is None:
        return "unknown" if risk == "high" else "confirm"
    if category in DESTRUCTIVE_CATEGORIES:
        return "destructive"
    if not action.get("reversible", False):
        return "rebuild_cost"
    if risk == "low":
        return "safe_cleanup"
    return "confirm"


def _nested_filesystem_paths(
    recommendations: list[dict[str, Any]], *, relevant: Callable[[dict[str, Any]], bool]
) -> set[str]:
    """Paths of filesystem candidates nested inside another *relevant*
    filesystem candidate's path.

    The scanner reports a directory and each of its own qualifying
    subdirectories as separate candidates (e.g. a cache root and several
    sized subfolders inside it), which is correct for browsing/selecting,
    but a parent's allocated_size already includes every descendant's
    bytes. Summing every candidate's bytes for a byte-total summary field
    would double- (or many-times-) count the same physical bytes.

    `relevant` scopes which candidates can act as a disqualifying parent
    (and which children are even worth checking): summing only
    already-eligible candidates must not be broken by a non-eligible
    ancestor (e.g. a directory that merely contains an eligible one), and a
    hard-protected ancestor -- notably a whole scan root like `/`, which
    every other candidate is technically "nested" inside -- must never
    swallow every other candidate into "nested, don't count".

    Excluding a candidate here does not affect the recommendation list
    itself; every candidate, nested or not, is still individually listed
    and selectable.
    """
    paths = {
        str(item["path"])
        for item in recommendations
        if item.get("resource_type") == "filesystem" and item.get("path") and relevant(item)
    }
    nested: set[str] = set()
    for path in paths:
        current = os.path.dirname(path.rstrip(os.sep) or path)
        while current and current != os.path.dirname(current):
            if current in paths:
                nested.add(path)
                break
            current = os.path.dirname(current)
    return nested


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
        eligible = action is not None and risk != "blocked"
        relocatable = (
            eligible
            and item.get("resource_type") == "filesystem"
            and not item.get("hard_protected")
            and str(item.get("category")) in RELOCATABLE_CATEGORIES
        )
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
            "safety_class": _safety_class(item, decision, risk, action),
            "confidence": confidence,
            "why": why,
            "impact": impact,
            "action": action,
            "eligible": eligible,
            "relocatable": relocatable,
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
    # Byte-total summary fields must count each physical byte at most once.
    # A directory candidate and a qualifying subdirectory inside it are
    # both real, independently selectable candidates (kept in
    # `recommendations` as-is), but the parent's allocated_size already
    # includes the child's, so each summed total below excludes a
    # candidate nested inside another candidate that is *also* relevant to
    # that particular sum (see _nested_filesystem_paths).
    eligible_nested = _nested_filesystem_paths(recommendations, relevant=lambda c: bool(c["eligible"]))
    relocatable_nested = _nested_filesystem_paths(recommendations, relevant=lambda c: bool(c["relocatable"]))
    category_nested = _nested_filesystem_paths(
        recommendations, relevant=lambda c: not c.get("source_item", {}).get("hard_protected")
    )

    def _not_nested(candidate: dict[str, Any], nested_paths: set[str]) -> bool:
        if candidate.get("resource_type") != "filesystem":
            return True
        return candidate.get("path") not in nested_paths

    by_category: dict[str, int] = {}
    by_safety_class: dict[str, int] = {}
    for candidate in recommendations:
        if not _not_nested(candidate, category_nested):
            continue
        category = str(candidate.get("category") or "unknown")
        by_category[category] = by_category.get(category, 0) + candidate["allocated_size"]
        safety_class = str(candidate.get("safety_class") or "unknown")
        by_safety_class[safety_class] = by_safety_class.get(safety_class, 0) + candidate["allocated_size"]

    result: dict[str, Any] = {
        "schema_version": 1,
        "created_at": isoformat(now),
        "inventory_digest": inventory.get("inventory_digest"),
        "policy_digest": policy.digest,
        "recommendations": recommendations,
        "summary": {
            "candidate_count": len(recommendations),
            "eligible_count": sum(bool(item["eligible"]) for item in recommendations),
            "eligible_bytes": sum(
                item["allocated_size"]
                for item in recommendations
                if item["eligible"] and _not_nested(item, eligible_nested)
            ),
            "relocatable_count": sum(bool(item["relocatable"]) for item in recommendations),
            "relocatable_bytes": sum(
                item["allocated_size"]
                for item in recommendations
                if item["relocatable"] and _not_nested(item, relocatable_nested)
            ),
            "protected_count": sum(item["decision"] == "protect" for item in recommendations),
            "review_count": sum(item["decision"] == "review" for item in recommendations),
            "allocated_bytes_by_category": by_category,
            "allocated_bytes_by_safety_class": by_safety_class,
        },
    }
    result["recommendations_digest"] = digest(
        {key: value for key, value in result.items() if key != "recommendations_digest"}
    )
    return result
