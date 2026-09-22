from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .fsutil import directory_item
from .policy import Policy
from .util import stable_id

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]

COMPOSE_PROJECT = "com.docker.compose.project"
COMPOSE_WORKING_DIR = "com.docker.compose.project.working_dir"
COMPOSE_CONFIG_FILES = "com.docker.compose.project.config_files"


def _created_timestamp(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.strip().removesuffix(" UTC").replace("Z", "+00:00")
    if "." in normalized:
        head, tail = normalized.split(".", 1)
        offset_index = max(tail.find("+"), tail.find("-"))
        if offset_index >= 0:
            fraction, offset = tail[:offset_index], tail[offset_index:]
        else:
            fraction, offset = tail, ""
        normalized = f"{head}.{fraction[:6]}{offset}"
    try:
        return datetime.fromisoformat(normalized).timestamp()
    except ValueError:
        return None


def _default_runner(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=False, capture_output=True, text=True, timeout=120)


def _run_json(runner: Runner, command: list[str]) -> tuple[list[dict[str, Any]], str | None]:
    result = runner(command)
    if result.returncode != 0:
        return [], result.stderr.strip() or f"command failed ({result.returncode})"
    try:
        value = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as error:
        return [], f"invalid Docker JSON: {error}"
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        return [], "unexpected Docker JSON structure"
    return value, None


def _run_ndjson(runner: Runner, command: list[str]) -> tuple[list[dict[str, Any]], str | None]:
    result = runner(command)
    if result.returncode != 0:
        return [], result.stderr.strip() or f"command failed ({result.returncode})"
    values: list[dict[str, Any]] = []
    for line_number, line in enumerate(result.stdout.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            return [], f"invalid newline-delimited Docker JSON on line {line_number}: {error}"
        if not isinstance(value, dict):
            return [], f"unexpected Docker JSON value on line {line_number}"
        values.append(value)
    return values, None


_DOCKER_SIZE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*([kmgtpe]?i?b)?\*?$", re.IGNORECASE)
_DOCKER_SIZE_MULTIPLIERS = {
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "pb": 1000**5,
    "eb": 1000**6,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
    "pib": 1024**5,
    "eib": 1024**6,
}


def _docker_size_bytes(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return max(0, value)
    if not isinstance(value, str):
        return 0
    stripped = value.strip()
    if stripped.isdigit():
        return int(stripped)
    match = _DOCKER_SIZE.fullmatch(stripped)
    if not match:
        return 0
    amount = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    return max(0, int(amount * _DOCKER_SIZE_MULTIPLIERS[unit]))


def _current_buildx_builder(runner: Runner) -> tuple[str | None, str | None]:
    builders, error = _run_ndjson(runner, ["docker", "buildx", "ls", "--format", "json"])
    if error:
        return None, error
    current = [str(item.get("Name") or "") for item in builders if item.get("Current") is True]
    current = [name for name in current if name]
    if len(current) != 1:
        return None, "could not identify exactly one current Buildx builder"
    return current[0], None


def collect_buildkit(
    runner: Runner, *, builder: str | None = None
) -> tuple[str | None, list[dict[str, Any]], str | None]:
    selected = builder
    if selected is None:
        selected, error = _current_buildx_builder(runner)
        if error:
            return None, [], error
    assert selected is not None
    records, error = _run_ndjson(
        runner,
        ["docker", "buildx", "du", "--builder", selected, "--format", "json"],
    )
    return selected, records, error


def normalize_buildkit_inventory(
    records: list[dict[str, Any]], builder: str, policy: Policy
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    protected_ids = set(policy.protected_resource_ids)
    children_by_parent: dict[str, list[str]] = {}
    for record in records:
        child_id = str(record.get("ID") or "")
        if not child_id:
            continue
        for parent_id in record.get("Parents") or []:
            children_by_parent.setdefault(str(parent_id), []).append(child_id)
    for record in records:
        resource_id = str(record.get("ID") or "")
        if not resource_id:
            continue
        reclaimable = record.get("Reclaimable") is True
        shared = record.get("Shared") is True
        size = _docker_size_bytes(record.get("Size"))
        explicitly_protected = resource_id in protected_ids
        # BuildKit reports image-owned layers as shared. They may be labelled
        # reclaimable metadata, but exact cache pruning cannot release their
        # bytes and may leave the record in place while an image references it.
        hard_protected = not reclaimable or shared or explicitly_protected
        reasons: list[str] = []
        if not reclaimable:
            reasons.append("buildkit-not-reclaimable")
        if shared:
            reasons.append("buildkit-shared-with-image")
        if explicitly_protected:
            reasons.append("protected-resource-id")
        last_used = _created_timestamp(record.get("LastUsedAt"))
        created = _created_timestamp(record.get("CreatedAt"))
        items.append(
            {
                "id": stable_id("docker-build-cache", builder, resource_id),
                "resource_type": "docker",
                "resource_id": resource_id,
                "docker_kind": "build-cache",
                "kind": "docker-build-cache",
                "category": "docker-build-cache",
                "name": str(record.get("Description") or resource_id),
                # Shared records release metadata, not image-owned layer bytes.
                "allocated_size": size if reclaimable and not shared else 0,
                "logical_size": size,
                "mtime": last_used if last_used is not None else created,
                "age_evidence": (
                    "buildkit-last-used-at"
                    if last_used is not None
                    else "creation-time-not-last-use"
                ),
                "hard_protected": hard_protected,
                "protected_by": reasons,
                "buildkit_builder": builder,
                "buildkit_type": str(record.get("Type") or ""),
                "buildkit_mutable": record.get("Mutable") is True,
                "buildkit_reclaimable": reclaimable,
                "buildkit_shared": shared,
                "buildkit_size": size,
                "buildkit_created_at": record.get("CreatedAt"),
                "buildkit_last_used_at": record.get("LastUsedAt"),
                "buildkit_parents": record.get("Parents") or [],
                "buildkit_children": sorted(children_by_parent.get(resource_id, [])),
                "buildkit_usage_count": int(record.get("UsageCount") or 0),
            }
        )
    return items


def _list_ids(runner: Runner, command: list[str]) -> tuple[list[str], str | None]:
    result = runner(command)
    if result.returncode != 0:
        return [], result.stderr.strip() or f"command failed ({result.returncode})"
    identifiers = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return list(dict.fromkeys(identifiers)), None


def _inspect_in_batches(
    runner: Runner, kind: str, identifiers: list[str], errors: list[dict[str, str]]
) -> list[dict[str, Any]]:
    inspected: list[dict[str, Any]] = []
    for offset in range(0, len(identifiers), 100):
        batch = identifiers[offset : offset + 100]
        command = ["docker", kind, "inspect"]
        if kind == "container":
            command.append("--size")
        values, error = _run_json(runner, [*command, *batch])
        if error:
            errors.append({"operation": f"docker {kind} inspect", "error": error})
        else:
            inspected.extend(values)
    return inspected


def _labels(raw: dict[str, Any]) -> dict[str, str]:
    config = raw.get("Config") if isinstance(raw.get("Config"), dict) else {}
    labels = raw.get("Labels") or config.get("Labels") or {}
    return labels if isinstance(labels, dict) else {}


def _compose_fields(labels: dict[str, str]) -> dict[str, Any]:
    return {
        "docker_project": labels.get(COMPOSE_PROJECT),
        "compose_working_dir": labels.get(COMPOSE_WORKING_DIR),
        "compose_config_files": labels.get(COMPOSE_CONFIG_FILES),
    }


def normalize_docker_inventory(raw: dict[str, Any], policy: Policy) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    containers = raw.get("containers", [])
    images = raw.get("images", [])
    volumes = raw.get("volumes", [])
    networks = raw.get("networks", [])

    protected_projects = policy.protected_compose_projects
    protected_ids = set(policy.protected_resource_ids)
    protected_image_ids: set[str] = set()
    protected_network_ids: set[str] = set()
    protected_network_names: set[str] = set()
    protected_bind_paths: set[str] = set()
    image_references: dict[str, list[dict[str, Any]]] = {}
    volume_references: dict[str, list[dict[str, Any]]] = {}

    container_metadata: list[tuple[dict[str, Any], dict[str, str], bool]] = []
    for container in containers:
        labels = _labels(container)
        state = container.get("State") if isinstance(container.get("State"), dict) else {}
        running = bool(state.get("Running"))
        project = labels.get(COMPOSE_PROJECT)
        container_id = str(container.get("Id") or container.get("ID") or "")
        container_name = str(container.get("Name") or "").lstrip("/")
        protected = running or project in protected_projects or container_id in protected_ids
        container_metadata.append((container, labels, protected))
        image_id = str(container.get("Image") or "")
        if image_id:
            image_references.setdefault(image_id, []).append(
                {
                    "container_id": container_id,
                    "container_name": container_name,
                    "running": running,
                    "docker_project": project,
                }
            )
        for mount in container.get("Mounts") or []:
            if not isinstance(mount, dict):
                continue
            if mount.get("Type") == "volume" and mount.get("Name"):
                volume_references.setdefault(str(mount["Name"]), []).append(
                    {
                        "container_id": container_id,
                        "container_name": container_name,
                        "running": running,
                        "docker_project": project,
                    }
                )
        if protected:
            working_dir = labels.get(COMPOSE_WORKING_DIR)
            if working_dir:
                protected_bind_paths.add(working_dir)
            config_files = labels.get(COMPOSE_CONFIG_FILES)
            if config_files:
                protected_bind_paths.update(
                    path.strip() for path in config_files.split(",") if path.strip()
                )
            image_id = str(container.get("Image") or "")
            if image_id:
                protected_image_ids.add(image_id)
            for mount in container.get("Mounts") or []:
                if not isinstance(mount, dict):
                    continue
                if mount.get("Type") == "bind" and mount.get("Source"):
                    protected_bind_paths.add(str(mount["Source"]))
            settings = container.get("NetworkSettings") or {}
            attached = settings.get("Networks") if isinstance(settings, dict) else {}
            for network_name, metadata in (attached or {}).items():
                protected_network_names.add(network_name)
                if isinstance(metadata, dict) and metadata.get("NetworkID"):
                    protected_network_ids.add(str(metadata["NetworkID"]))

    for container, labels, protected in container_metadata:
        resource_id = str(container.get("Id") or container.get("ID") or "")
        names = container.get("Name") or ""
        item = {
            "id": stable_id("docker-container", resource_id),
            "resource_type": "docker",
            "resource_id": resource_id,
            "docker_kind": "container",
            "kind": "docker-container",
            "category": "docker-container",
            "name": str(names).lstrip("/"),
            "allocated_size": int(container.get("SizeRw") or 0),
            "logical_size": int(container.get("SizeRw") or 0),
            "mtime": _created_timestamp(container.get("Created")),
            "age_evidence": "creation-time-not-last-use",
            "running": bool((container.get("State") or {}).get("Running")),
            "labels": labels,
            "hard_protected": protected,
            "protected_by": ["running-or-protected-compose-project"] if protected else [],
            **_compose_fields(labels),
        }
        items.append(item)

    for image in images:
        resource_id = str(image.get("Id") or image.get("ID") or "")
        labels = _labels(image)
        project = labels.get(COMPOSE_PROJECT)
        references = sorted(
            image_references.get(resource_id, []),
            key=lambda reference: (
                str(reference.get("container_id") or ""),
                str(reference.get("container_name") or ""),
            ),
        )
        # Protect images referenced by any running or stopped container.
        # Independently protect images labeled with a protected Compose
        # project: a project can build an image that no container currently
        # references and that image is still part of the protected stack.
        protected = (
            bool(references)
            or resource_id in protected_image_ids
            or resource_id in protected_ids
            or (project is not None and project in protected_projects)
        )
        tags = image.get("RepoTags") or []
        # A dangling image (docker image ls -f dangling=true) has no repo
        # tag at all -- it is unreachable by name and, once no container
        # references it, exists only to be pruned.
        dangling = not tags or list(tags) == ["<none>:<none>"]
        reasons = []
        if references:
            reasons.append("container-reference")
        if any(reference.get("running") for reference in references):
            reasons.append("running-container-reference")
        if any(not reference.get("running") for reference in references):
            reasons.append("stopped-container-reference")
        if resource_id in protected_image_ids:
            reasons.append("protected-container")
        if project is not None and project in protected_projects:
            reasons.append("protected-compose-project")
        items.append(
            {
                "id": stable_id("docker-image", resource_id),
                "resource_type": "docker",
                "resource_id": resource_id,
                "docker_kind": "image",
                "kind": "docker-image",
                "category": "docker-image",
                "name": ", ".join(tags) if isinstance(tags, list) else str(tags),
                "allocated_size": int(image.get("Size") or 0),
                "logical_size": int(image.get("VirtualSize") or image.get("Size") or 0),
                "mtime": _created_timestamp(image.get("Created")),
                "age_evidence": "creation-time-not-last-use",
                "labels": labels,
                "hard_protected": protected,
                "protected_by": reasons,
                "docker_dangling": dangling,
                "docker_container_references": references,
                "docker_container_reference_ids": [
                    str(reference.get("container_id") or "") for reference in references
                ],
                **_compose_fields(labels),
            }
        )

    for volume in volumes:
        resource_id = str(volume.get("Name") or "")
        labels = _labels(volume)
        project = labels.get(COMPOSE_PROJECT)
        usage = volume.get("UsageData") if isinstance(volume.get("UsageData"), dict) else {}
        references = sorted(
            volume_references.get(resource_id, []),
            key=lambda reference: (
                str(reference.get("container_id") or ""),
                str(reference.get("container_name") or ""),
            ),
        )
        referenced = bool(references)
        protect_unlabeled = (
            not project and not policy.cleanup_unreferenced_unlabeled_volumes
        )
        protected = (
            referenced
            or resource_id in protected_ids
            or project in protected_projects
            or protect_unlabeled
        )
        reasons = []
        if referenced:
            reasons.append("container-reference")
        if any(reference.get("running") for reference in references):
            reasons.append("running-container-reference")
        if any(not reference.get("running") for reference in references):
            reasons.append("stopped-container-reference")
        if resource_id in protected_ids:
            reasons.append("protected-resource-id")
        if project in protected_projects:
            reasons.append("protected-compose-project")
        if protect_unlabeled:
            reasons.append("unlabeled-volume-default")
        items.append(
            {
                "id": stable_id("docker-volume", resource_id),
                "resource_type": "docker",
                "resource_id": resource_id,
                "docker_kind": "volume",
                "kind": "docker-volume",
                "category": "docker-volume",
                "name": resource_id,
                "path": volume.get("Mountpoint"),
                "allocated_size": int(usage.get("Size") or 0),
                "logical_size": int(usage.get("Size") or 0),
                "mtime": _created_timestamp(volume.get("CreatedAt")),
                "age_evidence": "creation-time-not-last-use",
                "labels": labels,
                "hard_protected": protected,
                "protected_by": reasons,
                "docker_container_references": references,
                "docker_container_reference_ids": [
                    str(reference.get("container_id") or "") for reference in references
                ],
                **_compose_fields(labels),
            }
        )

    for network in networks:
        resource_id = str(network.get("Id") or network.get("ID") or "")
        name = str(network.get("Name") or "")
        labels = _labels(network)
        project = labels.get(COMPOSE_PROJECT)
        protected = (
            resource_id in protected_network_ids
            or name in protected_network_names
            or resource_id in protected_ids
            or project in protected_projects
            or name in {"bridge", "host", "none"}
        )
        items.append(
            {
                "id": stable_id("docker-network", resource_id),
                "resource_type": "docker",
                "resource_id": resource_id,
                "docker_kind": "network",
                "kind": "docker-network",
                "category": "docker-network",
                "name": name,
                "allocated_size": 0,
                "logical_size": 0,
                "mtime": _created_timestamp(network.get("Created")),
                "age_evidence": "creation-time-not-last-use",
                "labels": labels,
                "hard_protected": protected,
                "protected_by": ["protected-container-or-system-network"] if protected else [],
                **_compose_fields(labels),
            }
        )

    for path in sorted(protected_bind_paths):
        items.append(
            {
                "id": stable_id("docker-bind", path),
                "resource_type": "docker-bind",
                "resource_id": path,
                "path": path,
                "kind": "directory",
                "category": "docker-bind-mount",
                "allocated_size": 0,
                "logical_size": 0,
                "hard_protected": True,
                "protected_by": ["protected-container-bind-mount"],
            }
        )

    builder = raw.get("buildkit_builder")
    build_cache = raw.get("build_cache")
    if isinstance(builder, str) and isinstance(build_cache, list):
        items.extend(normalize_buildkit_inventory(build_cache, builder, policy))

    items.sort(key=lambda item: (-int(item.get("allocated_size", 0)), item["id"]))
    return {"available": True, "items": items, "errors": []}


def collect_docker_desktop_vm(*, home: str | None = None) -> dict[str, Any] | None:
    """Report the size of Docker Desktop's own VM/disk storage, if present.

    On macOS, Docker Desktop runs containers inside a Linux VM backed by a
    single disk-image file under ~/Library/Containers/com.docker.docker.
    That file's size reflects Docker's own logical usage (images, volumes,
    build cache) and shrinks only through Docker's own reclamation/
    compaction, not by deleting arbitrary bytes from it directly. It is
    reported as one informational, hard-protected item so its size is
    visible without offering an unsafe direct-deletion path.
    """
    resolved_home = home or str(Path.home())
    vm_root = os.path.join(resolved_home, "Library", "Containers", "com.docker.docker")
    return directory_item(
        vm_root,
        category="docker-desktop-vm",
        hard_protected=True,
        protected_by=["docker-desktop-vm-disk-shrinks-only-via-docker-reclamation"],
    )


def collect_docker(policy: Policy, runner: Runner | None = None, *, home: str | None = None) -> dict[str, Any]:
    if runner is None and shutil.which("docker") is None:
        return {"available": False, "items": [], "errors": [{"operation": "docker", "error": "not installed"}]}
    run = runner or _default_runner
    errors: list[dict[str, str]] = []
    commands = {
        "containers": (["docker", "ps", "-aq", "--no-trunc"], "container"),
        "images": (["docker", "image", "ls", "-aq", "--no-trunc"], "image"),
        "volumes": (["docker", "volume", "ls", "-q"], "volume"),
        "networks": (["docker", "network", "ls", "-q", "--no-trunc"], "network"),
    }
    raw: dict[str, Any] = {}
    for key, (list_command, inspect_kind) in commands.items():
        identifiers, error = _list_ids(run, list_command)
        if error:
            errors.append({"operation": " ".join(list_command), "error": error})
            raw[key] = []
            continue
        raw[key] = _inspect_in_batches(run, inspect_kind, identifiers, errors)
    builder, build_cache, buildkit_error = collect_buildkit(run)
    if buildkit_error:
        errors.append({"operation": "docker buildx du", "error": buildkit_error})
    elif builder is not None:
        raw["buildkit_builder"] = builder
        raw["build_cache"] = build_cache
    normalized = normalize_docker_inventory(raw, policy)
    vm_item = collect_docker_desktop_vm(home=home)
    if vm_item is not None:
        normalized["items"] = [*normalized["items"], vm_item]
    normalized["errors"] = errors
    normalized["available"] = not any(error["operation"] == "docker ps -aq --no-trunc" for error in errors)
    return normalized
