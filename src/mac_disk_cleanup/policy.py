from __future__ import annotations

import fnmatch
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .errors import PolicyError
from .util import digest, utc_now

DECISIONS = {"protect", "review", "cleanup"}
DECISION_PRIORITY = {"cleanup": 0, "review": 1, "protect": 2}

# These are user-meaningful VS Code records, not ordinary disposable cache
# entries. Keep this minimum in code so a permissive or accidentally broad
# cleanup rule cannot bypass the retention window. Policy may require a longer
# age, but never a shorter one.
HARD_MIN_AGE_DAYS_BY_CATEGORY = {
    "vscode-logs": 30,
    "vscode-chat-history": 30,
    "copilot-chat-history": 30,
}

HARD_PROTECTED_ROOTS = (
    "/",
    "/System",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/dev",
    "/private/var/db",
    "/private/var/vm",
)

ALLOWED_SELECTOR_KEYS = {
    "paths",
    "categories",
    "kinds",
    "docker_projects",
    "docker_resource_ids",
    "resource_ids",
    "min_size_bytes",
    "min_age_days",
}


def normalized_path(value: str) -> str:
    if not value:
        raise PolicyError("path selectors must not be empty")
    return os.path.normpath(os.path.abspath(os.path.expanduser(value)))


def path_is_within(path: str, root: str) -> bool:
    path = normalized_path(path)
    root = normalized_path(root)
    try:
        return os.path.commonpath((path, root)) == root
    except ValueError:
        return False


def is_hard_protected_path(path: str, *, home: str | None = None, repo: str | None = None) -> bool:
    normalized = normalized_path(path)
    for item in HARD_PROTECTED_ROOTS:
        protected = normalized_path(item)
        if normalized == protected or (protected != "/" and path_is_within(normalized, protected)):
            return True
    if home and normalized == normalized_path(home):
        return True
    if repo and normalized == normalized_path(repo):
        return True
    return False


def _load_document(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        value = json.loads(text)
    except json.JSONDecodeError as json_error:
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError as import_error:
            raise PolicyError(
                f"{path}: use JSON-compatible YAML or install the optional 'yaml' extra"
            ) from json_error
        try:
            value = yaml.safe_load(text)
        except Exception as yaml_error:
            raise PolicyError(f"{path}: invalid YAML: {yaml_error}") from yaml_error
    if not isinstance(value, dict):
        raise PolicyError(f"{path}: policy must be a mapping")
    return value


def _merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in overlay.items():
        if key == "rules":
            result[key] = [*(result.get(key) or []), *(value or [])]
        elif isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def _string_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise PolicyError(f"{field} must be a list of non-empty strings")
    return value


def validate_policy_data(data: dict[str, Any]) -> None:
    if data.get("version") != 1:
        raise PolicyError("policy version must be 1")
    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        raise PolicyError("defaults must be a mapping")
    if defaults.get("decision", "review") not in DECISIONS:
        raise PolicyError("defaults.decision must be protect, review, or cleanup")
    scan = data.get("scan", {})
    if not isinstance(scan, dict):
        raise PolicyError("scan must be a mapping")
    _string_list(scan.get("roots", []), "scan.roots")
    _string_list(scan.get("exclude_paths", []), "scan.exclude_paths")
    for field in ("min_file_bytes", "min_directory_bytes", "fast_min_bytes", "fast_walk_max_depth"):
        if field in scan and (not isinstance(scan[field], int) or scan[field] < 0):
            raise PolicyError(f"scan.{field} must be a non-negative integer")
    for field in ("project_roots", "fast_extra_roots"):
        if field in scan:
            _string_list(scan.get(field, []), f"scan.{field}")
    rules = data.get("rules", [])
    if not isinstance(rules, list):
        raise PolicyError("rules must be a list")
    seen: set[str] = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise PolicyError(f"rules[{index}] must be a mapping")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            raise PolicyError(f"rules[{index}].id must be a non-empty string")
        if rule_id in seen:
            raise PolicyError(f"duplicate rule id: {rule_id}")
        seen.add(rule_id)
        if rule.get("decision") not in DECISIONS:
            raise PolicyError(f"rule {rule_id}: invalid decision")
        selectors = rule.get("selectors")
        if not isinstance(selectors, dict) or not selectors:
            raise PolicyError(f"rule {rule_id}: selectors must be a non-empty mapping")
        unknown = set(selectors) - ALLOWED_SELECTOR_KEYS
        if unknown:
            raise PolicyError(f"rule {rule_id}: unknown selectors: {', '.join(sorted(unknown))}")
        for field in (
            "paths",
            "categories",
            "kinds",
            "docker_projects",
            "docker_resource_ids",
            "resource_ids",
        ):
            if field in selectors:
                _string_list(selectors[field], f"rule {rule_id}.{field}")
        for field in ("min_size_bytes", "min_age_days"):
            if field in selectors and (
                not isinstance(selectors[field], (int, float)) or selectors[field] < 0
            ):
                raise PolicyError(f"rule {rule_id}.{field} must be non-negative")
    docker = data.get("docker", {})
    if not isinstance(docker, dict):
        raise PolicyError("docker must be a mapping")
    _string_list(docker.get("protected_compose_projects", []), "docker.protected_compose_projects")
    _string_list(docker.get("protected_resource_ids", []), "docker.protected_resource_ids")
    if "cleanup_unreferenced_unlabeled_volumes" in docker and not isinstance(
        docker["cleanup_unreferenced_unlabeled_volumes"], bool
    ):
        raise PolicyError(
            "docker.cleanup_unreferenced_unlabeled_volumes must be true or false"
        )


@dataclass(frozen=True)
class Policy:
    data: dict[str, Any]
    sources: tuple[str, ...]

    @property
    def digest(self) -> str:
        return digest(self.data)

    @property
    def scan_digest(self) -> str:
        """Digest of only the settings that affect what an audit collects
        and what gets baked into the inventory as already-decided
        (`hard_protected`), as opposed to settings only `rules` evaluation
        at recommend time depends on.

        Used to decide whether an existing inventory is still usable
        without a new `audit`. Changing a protect/cleanup/review *rule*
        does not change this, since rules are evaluated fresh against the
        inventory on every `recommend` call. `scan.*` (roots, excludes,
        size thresholds, which sources are included, fast-scan settings)
        does, since it changes what gets visited at all. `docker.*` also
        does, even though every Docker resource is always collected
        regardless of policy: `protected_compose_projects`/
        `protected_resource_ids` decide each Docker item's `hard_protected`
        flag once, at collection time inside docker.py, not by re-running
        rule evaluation later the way filesystem items' decisions are --
        so a Docker protection change needs a fresh `audit` the same way a
        `scan.*` change does.
        """
        return digest({"scan": self.scan, "docker": self.data.get("docker", {})})

    @property
    def scan(self) -> dict[str, Any]:
        return self.data.get("scan", {})

    @property
    def protected_compose_projects(self) -> set[str]:
        return set(self.data.get("docker", {}).get("protected_compose_projects", []))

    @property
    def protected_resource_ids(self) -> set[str]:
        return set(self.data.get("docker", {}).get("protected_resource_ids", []))

    @property
    def cleanup_unreferenced_unlabeled_volumes(self) -> bool:
        return bool(
            self.data.get("docker", {}).get(
                "cleanup_unreferenced_unlabeled_volumes", False
            )
        )

    def evaluate(self, item: dict[str, Any], *, now_timestamp: float | None = None) -> tuple[str, list[str]]:
        if item.get("hard_protected") or item.get("id") in self.protected_resource_ids:
            return "protect", ["hard-protection"]
        path = item.get("path")
        if isinstance(path, str) and is_hard_protected_path(path):
            return "protect", ["hard-protected-path"]
        minimum_age_days = HARD_MIN_AGE_DAYS_BY_CATEGORY.get(str(item.get("category") or ""))
        if minimum_age_days is not None:
            mtime = item.get("mtime")
            if not isinstance(mtime, (int, float)):
                return "protect", [f"hard-minimum-age-{minimum_age_days}d-missing-mtime"]
            now_value = now_timestamp if now_timestamp is not None else utc_now().timestamp()
            age_days = max(0.0, (now_value - mtime) / 86400)
            if age_days < minimum_age_days:
                return "protect", [f"hard-minimum-age-{minimum_age_days}d"]
        matches: list[tuple[str, str]] = []
        for rule in self.data.get("rules", []):
            if _rule_matches(rule["selectors"], item, now_timestamp=now_timestamp):
                matches.append((rule["decision"], rule["id"]))
        if not matches:
            return self.data.get("defaults", {}).get("decision", "review"), []
        decision = max((decision for decision, _ in matches), key=DECISION_PRIORITY.__getitem__)
        return decision, [rule_id for matched_decision, rule_id in matches if matched_decision == decision]


def _rule_matches(
    selectors: dict[str, Any], item: dict[str, Any], *, now_timestamp: float | None = None
) -> bool:
    if "paths" in selectors:
        path = item.get("path")
        if not isinstance(path, str):
            return False
        normalized = normalized_path(path)
        if not any(fnmatch.fnmatchcase(normalized, normalized_path(pattern)) for pattern in selectors["paths"]):
            return False
    list_fields = {
        "categories": "category",
        "kinds": "kind",
        "docker_projects": "docker_project",
        "docker_resource_ids": "resource_id",
        "resource_ids": "resource_id",
    }
    for selector, item_field in list_fields.items():
        if selector in selectors and item.get(item_field) not in selectors[selector]:
            return False
    size = int(item.get("allocated_size", 0) or 0)
    if "min_size_bytes" in selectors and size < selectors["min_size_bytes"]:
        return False
    if "min_age_days" in selectors:
        mtime = item.get("mtime")
        if not isinstance(mtime, (int, float)):
            return False
        now_value = now_timestamp if now_timestamp is not None else utc_now().timestamp()
        age_days = max(0.0, (now_value - mtime) / 86400)
        if age_days < selectors["min_age_days"]:
            return False
    return True


def load_policy(paths: Iterable[str | os.PathLike[str]]) -> Policy:
    merged: dict[str, Any] = {}
    sources: list[str] = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            raise PolicyError(f"policy does not exist: {path}")
        merged = _merge(merged, _load_document(path))
        sources.append(str(path.resolve()))
    if not sources:
        raise PolicyError("at least one policy file is required")
    validate_policy_data(merged)
    return Policy(merged, tuple(sources))
