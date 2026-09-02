from __future__ import annotations

import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

DEFAULT_MAX_WORKERS = 8


@dataclass
class ProviderOutcome:
    name: str
    available: bool
    items: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "items": self.items,
            "errors": self.errors,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            **self.extra,
        }


def run_provider(name: str, collect: Callable[[], dict[str, Any]]) -> ProviderOutcome:
    """Run one provider's collection function with isolation and timing.

    A provider may raise. This is treated as that one provider being
    unavailable, recorded as an error, and never allowed to stop any other
    provider or the overall analysis run.
    """
    started = time.monotonic()
    try:
        result = collect()
    except Exception as error:  # noqa: BLE001 - provider isolation is intentional
        elapsed = time.monotonic() - started
        return ProviderOutcome(
            name=name,
            available=False,
            errors=[
                {
                    "operation": f"provider:{name}",
                    "error": f"{type(error).__name__}: {error}",
                    "traceback": traceback.format_exc(limit=6),
                }
            ],
            elapsed_seconds=elapsed,
        )
    elapsed = time.monotonic() - started
    items = list(result.get("items", []))
    errors = list(result.get("errors", []))
    available = bool(result.get("available", True))
    extra = {key: value for key, value in result.items() if key not in {"items", "errors", "available"}}
    return ProviderOutcome(
        name=name, available=available, items=items, errors=errors, elapsed_seconds=elapsed, extra=extra
    )


def run_providers(
    jobs: dict[str, Callable[[], dict[str, Any]]], *, max_workers: int = DEFAULT_MAX_WORKERS
) -> dict[str, ProviderOutcome]:
    """Run independent providers concurrently, bounded, isolated, and timed.

    Providers are I/O-bound (filesystem stat calls, Docker CLI subprocesses),
    so a small bounded thread pool gives real wall-clock overlap without
    spawning unbounded concurrent work.
    """
    if not jobs:
        return {}
    outcomes: dict[str, ProviderOutcome] = {}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(jobs))) as executor:
        futures = {
            executor.submit(run_provider, name, collect): name for name, collect in jobs.items()
        }
        for future in futures:
            name = futures[future]
            outcomes[name] = future.result()
    return outcomes
