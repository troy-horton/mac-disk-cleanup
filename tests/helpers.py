from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mac_disk_cleanup.policy import Policy, validate_policy_data


def policy_data(
    root: str,
    *,
    rules: list[dict[str, Any]] | None = None,
    protected_projects: list[str] | None = None,
    cleanup_unreferenced_unlabeled_volumes: bool = False,
) -> dict[str, Any]:
    return {
        "version": 1,
        "defaults": {"decision": "review"},
        "scan": {
            "roots": [root],
            "exclude_paths": [],
            "min_file_bytes": 1,
            "min_directory_bytes": 1,
            "cross_filesystems": False,
            "include_docker": False,
        },
        "docker": {
            "protected_compose_projects": protected_projects or [],
            "protected_resource_ids": [],
            "cleanup_unreferenced_unlabeled_volumes": (
                cleanup_unreferenced_unlabeled_volumes
            ),
        },
        "rules": rules or [],
    }


def make_policy(
    root: str,
    *,
    rules: list[dict[str, Any]] | None = None,
    protected_projects: list[str] | None = None,
    cleanup_unreferenced_unlabeled_volumes: bool = False,
) -> Policy:
    data = policy_data(
        root,
        rules=rules,
        protected_projects=protected_projects,
        cleanup_unreferenced_unlabeled_volumes=(
            cleanup_unreferenced_unlabeled_volumes
        ),
    )
    validate_policy_data(data)
    return Policy(data, ("synthetic-policy",))


def write_policy(path: Path, data: dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
