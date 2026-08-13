from __future__ import annotations

import plistlib
import re
import subprocess
from collections.abc import Callable
from typing import Any

from .util import stable_id

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]

_TIME_MACHINE_NAME = re.compile(
    r"^com\.apple\.TimeMachine\.(\d{4}-\d{2}-\d{2}-\d{6})\.local$"
)


def time_machine_snapshot_date(name: str) -> str | None:
    match = _TIME_MACHINE_NAME.fullmatch(name)
    return match.group(1) if match else None


def _default_runner(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=False, capture_output=True, timeout=120)


def normalize_apfs_snapshots(
    records: list[dict[str, Any]], volume: str
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for record in records:
        snapshot_uuid = str(record.get("SnapshotUUID") or "")
        snapshot_name = str(record.get("SnapshotName") or "")
        snapshot_xid = record.get("SnapshotXID")
        if not snapshot_uuid or not snapshot_name or not isinstance(snapshot_xid, int):
            continue
        snapshot_date = time_machine_snapshot_date(snapshot_name)
        is_time_machine = snapshot_date is not None
        items.append(
            {
                "id": stable_id("apfs-snapshot", volume, snapshot_uuid),
                "resource_type": "apfs-snapshot",
                "resource_id": snapshot_uuid,
                "kind": "apfs-snapshot",
                "category": (
                    "time-machine-snapshot" if is_time_machine else "apfs-snapshot"
                ),
                "name": snapshot_name,
                "allocated_size": 0,
                "logical_size": 0,
                "hard_protected": not (is_time_machine and record.get("Purgeable") is True),
                "protected_by": (
                    []
                    if is_time_machine and record.get("Purgeable") is True
                    else ["snapshot-not-purgeable-time-machine"]
                ),
                "snapshot_volume": volume,
                "snapshot_uuid": snapshot_uuid,
                "snapshot_name": snapshot_name,
                "snapshot_date": snapshot_date,
                "snapshot_xid": snapshot_xid,
                "snapshot_purgeable": record.get("Purgeable") is True,
            }
        )
    return items


def collect_apfs_snapshots(
    *,
    volume: str = "/System/Volumes/Data",
    runner: Runner | None = None,
) -> dict[str, Any]:
    run = runner or _default_runner
    result = run(["diskutil", "apfs", "listSnapshots", "-plist", volume])
    if result.returncode != 0:
        error = result.stderr.decode(errors="replace") if isinstance(result.stderr, bytes) else result.stderr
        return {
            "available": False,
            "items": [],
            "errors": [{"operation": "diskutil apfs listSnapshots", "error": str(error).strip()}],
        }
    raw = result.stdout.encode() if isinstance(result.stdout, str) else result.stdout
    try:
        value = plistlib.loads(raw)
    except (plistlib.InvalidFileException, ValueError, TypeError) as error:
        return {
            "available": False,
            "items": [],
            "errors": [{"operation": "diskutil apfs listSnapshots", "error": str(error)}],
        }
    records = value.get("Snapshots") if isinstance(value, dict) else None
    if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
        return {
            "available": False,
            "items": [],
            "errors": [
                {
                    "operation": "diskutil apfs listSnapshots",
                    "error": "unexpected snapshot plist structure",
                }
            ],
        }
    return {
        "available": True,
        "volume": volume,
        "items": normalize_apfs_snapshots(records, volume),
        "errors": [],
    }
