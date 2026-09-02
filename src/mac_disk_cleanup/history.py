from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .util import isoformat, utc_now

DEFAULT_HISTORY_PATH = "state/history.jsonl"


def _disk_usage(path: str) -> dict[str, int]:
    try:
        usage = shutil.disk_usage(path if os.path.exists(path) else "/")
    except OSError:
        return {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0}
    return {"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free}


def build_snapshot(
    inventory: dict[str, Any],
    recommendations: dict[str, Any],
    *,
    execution_summary: dict[str, Any] | None = None,
    disk_path: str = "/",
) -> dict[str, Any]:
    """Build one lightweight historical record from an audit/recommend run.

    Deliberately small: just enough per-category and per-tool totals to see
    what is growing between runs, not a general monitoring system. Pass
    execution.summarize_execution(manifest, execution) as
    execution_summary when this snapshot follows a cleanup run.
    """
    summary = recommendations.get("summary", {})
    reclaimed_bytes = None
    if execution_summary is not None:
        reclaimed_bytes = int(execution_summary.get("reclaimed", {}).get("bytes", 0))
    return {
        "recorded_at": isoformat(utc_now()),
        "scan_mode": inventory.get("scan_mode"),
        "disk": _disk_usage(disk_path),
        "allocated_bytes_by_category": summary.get("allocated_bytes_by_category", {}),
        "allocated_bytes_by_safety_class": summary.get("allocated_bytes_by_safety_class", {}),
        "ai_agents_by_tool": {
            tool: {
                "installed": info.get("installed", False),
                "allocated_bytes": info.get("allocated_bytes", 0),
            }
            for tool, info in inventory.get("ai_agents", {}).get("by_tool", {}).items()
        },
        "eligible_bytes": summary.get("eligible_bytes", 0),
        "reclaimed_bytes": reclaimed_bytes,
        "coverage_gap_count": len(inventory.get("errors", [])),
        "timings_seconds": inventory.get("timings", {}),
    }


def append_snapshot(state_path: str | os.PathLike[str], snapshot: dict[str, Any]) -> None:
    destination = Path(state_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(snapshot, sort_keys=True, ensure_ascii=False)
    fd, temporary = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if destination.exists():
                handle.write(destination.read_text(encoding="utf-8"))
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def load_history(state_path: str | os.PathLike[str], *, limit: int | None = None) -> list[dict[str, Any]]:
    path = Path(state_path)
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if limit is not None:
        records = records[-limit:]
    return records


def summarize_trends(history: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare the oldest and newest kept snapshots.

    Returns per-category and per-tool byte deltas plus an approximate
    bytes/day rate, so a pattern like "Docker build cache is growing about
    40 GiB/week" is visible without any extra tooling.
    """
    if len(history) < 2:
        return {"snapshot_count": len(history), "category_deltas": {}, "tool_deltas": {}, "days_covered": 0.0}
    oldest, newest = history[0], history[-1]
    try:
        from .util import parse_time

        days = max(
            (parse_time(newest["recorded_at"]) - parse_time(oldest["recorded_at"])).total_seconds() / 86400,
            1e-6,
        )
    except (KeyError, ValueError):
        days = 0.0

    def _value(entry: Any) -> int:
        if isinstance(entry, dict):
            return int(entry.get("allocated_bytes", 0) or 0)
        return int(entry or 0)

    def _deltas(key: str) -> dict[str, dict[str, float]]:
        before = oldest.get(key, {}) or {}
        after = newest.get(key, {}) or {}
        names = set(before) | set(after)
        result: dict[str, dict[str, float]] = {}
        for name in names:
            before_bytes = _value(before.get(name))
            after_bytes = _value(after.get(name))
            delta = after_bytes - before_bytes
            result[name] = {
                "before_bytes": before_bytes,
                "after_bytes": after_bytes,
                "delta_bytes": delta,
                "bytes_per_day": round(delta / days, 1) if days else 0.0,
            }
        return result

    return {
        "snapshot_count": len(history),
        "days_covered": round(days, 2),
        "category_deltas": _deltas("allocated_bytes_by_category"),
        "tool_deltas": _deltas("ai_agents_by_tool"),
        "free_bytes_delta": int(newest.get("disk", {}).get("free_bytes", 0))
        - int(oldest.get("disk", {}).get("free_bytes", 0)),
    }
