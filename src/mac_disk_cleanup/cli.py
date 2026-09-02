from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .ai_agents import collect_ai_agents
from .docker import collect_docker
from .errors import CleanupError, ManifestError
from .execution import execute_manifest, summarize_execution, verify_execution
from .history import append_snapshot, build_snapshot, load_history, summarize_trends
from .inventory import (
    inventory_with_ai_agents,
    inventory_with_docker,
    inventory_with_snapshots,
    scan_filesystem,
    scan_hotspots,
)
from .manifest import create_manifest, resolve_candidate_ids, validate_artifact_digest
from .policy import load_policy
from .providers import run_providers
from .recommend import build_recommendations
from .report import inventory_markdown, manifest_markdown, recommendations_markdown
from .snapshots import collect_apfs_snapshots
from .tool_categories import TOOL_CATEGORIES
from .util import atomic_write_json, atomic_write_text, digest, load_json, parse_ids

DEFAULT_HISTORY_PATH = "state/history.jsonl"


def _add_policy_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--policy",
        action="append",
        required=True,
        metavar="FILE",
        help="Policy file; repeat to merge a machine-local overlay",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mac-disk-cleanup",
        description="Audit broadly, recommend conservatively, and execute only approved cleanup manifests.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s 0.1.0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    policy_parser = subparsers.add_parser("policy", help="Validate policy")
    policy_subparsers = policy_parser.add_subparsers(dest="policy_command", required=True)
    validate = policy_subparsers.add_parser("validate", help="Validate and fingerprint policy")
    _add_policy_argument(validate)

    audit = subparsers.add_parser("audit", help="Create a metadata-only inventory")
    _add_policy_argument(audit)
    audit.add_argument(
        "--mode",
        choices=["fast", "deep"],
        default="fast",
        help="fast (default): bounded scan of known high-value locations. "
        "deep: exhaustive recursive scan of every configured root.",
    )
    audit.add_argument(
        "--root",
        action="append",
        help="Deep mode only: override scan roots; repeat as needed",
    )
    audit.add_argument(
        "--project-root",
        action="append",
        dest="project_roots",
        help="Fast mode only: override where the bounded project-artifact walk starts; repeat as needed",
    )
    audit.add_argument(
        "--home",
        default=None,
        help="Override the home directory used for AI-agent, hotspot, and Docker-VM discovery "
        "(mainly for testing/sandboxing; defaults to the real home directory)",
    )
    audit.add_argument(
        "--system-defaults",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Fast mode only: include the built-in system-wide hotspot list (caches, DerivedData, "
        "package-manager stores, ...). Disable together with --home to scan only an explicit "
        "sandbox for testing.",
    )
    audit.add_argument("--include-docker", action=argparse.BooleanOptionalAction, default=None)
    audit.add_argument("--include-ai-agents", action=argparse.BooleanOptionalAction, default=None)
    audit.add_argument(
        "--include-time-machine-snapshots",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    audit.add_argument("--output", required=True, metavar="DIRECTORY")
    audit.add_argument("--state", default=None, help=f"History file to append to (default: {DEFAULT_HISTORY_PATH})")
    audit.add_argument("--no-history", action="store_true", help="Do not append a history snapshot")

    recommend = subparsers.add_parser("recommend", help="Classify inventory with current policy")
    _add_policy_argument(recommend)
    recommend.add_argument("--inventory", required=True)
    recommend.add_argument("--output", required=True, metavar="DIRECTORY")
    recommend.add_argument("--state", default=None, help=f"History file to append to (default: {DEFAULT_HISTORY_PATH})")
    recommend.add_argument("--no-history", action="store_true", help="Do not append a history snapshot")

    history = subparsers.add_parser("history", help="Show historical trends across past runs")
    history.add_argument("--state", default=None, help=f"History file to read (default: {DEFAULT_HISTORY_PATH})")
    history.add_argument("--limit", type=int, default=20, help="Number of recent snapshots to show")

    plan = subparsers.add_parser("plan", help="Create an immutable approval manifest")
    _add_policy_argument(plan)
    plan.add_argument("--inventory", required=True)
    plan.add_argument("--recommendations", required=True)
    plan.add_argument(
        "--select",
        action="append",
        metavar="CANDIDATE_IDS",
        help="Exact candidate IDs; repeat or use comma-separated values",
    )
    plan.add_argument(
        "--select-category",
        action="append",
        metavar="CATEGORY",
        help="Select every eligible candidate in these categories (e.g. docker-build-cache, "
        "claude-chat-history); repeat or comma-separate",
    )
    plan.add_argument(
        "--select-tool",
        action="append",
        metavar="TOOL",
        help=f"Select every eligible candidate for these tools "
        f"({', '.join(sorted(TOOL_CATEGORIES))}); repeat or comma-separate",
    )
    plan.add_argument(
        "--select-safety-class",
        action="append",
        metavar="CLASS",
        help="Select every eligible candidate with this safety_class "
        "(safe_cleanup, rebuild_cost, confirm, destructive); repeat or comma-separate",
    )
    plan.add_argument(
        "--select-all-eligible",
        action="store_true",
        help="Select every candidate current policy already marks eligible for cleanup",
    )
    plan.add_argument(
        "--dry-run",
        action="store_true",
        help="Resolve selectors and print the matched candidates without creating a manifest",
    )
    plan.add_argument(
        "--move-to",
        metavar="DIR",
        default=None,
        help="Relocate selected candidates to this existing directory (e.g. on an external "
        "drive) instead of deleting them. Every selected candidate must be relocatable "
        "(see recommendations' `relocatable` field / the 'Move to external storage' report "
        "section); an unrelated selection fails closed rather than silently deleting instead.",
    )
    plan.add_argument("--ttl-seconds", type=int, default=900)
    plan.add_argument("--repo-root", default=os.getcwd())
    plan.add_argument("--home", default=str(Path.home()))
    plan.add_argument("--output", metavar="FILE", help="Required unless --dry-run")

    execute = subparsers.add_parser("execute", help="Execute exact approved manifest entries")
    _add_policy_argument(execute)
    execute.add_argument("--manifest", required=True)
    approval = execute.add_mutually_exclusive_group(required=True)
    approval.add_argument(
        "--approve",
        action="append",
        metavar="CANDIDATE_IDS",
        help="Approve exact candidate IDs; repeat or use comma-separated values",
    )
    approval.add_argument(
        "--approve-manifest",
        metavar="MANIFEST_ID",
        help="Approve every exact item in the immutable manifest",
    )
    execute.add_argument(
        "--confirm-manifest-id",
        help="Exact manifest ID; required with --approve and implicit with --approve-manifest",
    )
    execute.add_argument("--trash-dir", default=str(Path.home() / ".Trash"))
    execute.add_argument("--repo-root", default=os.getcwd())
    execute.add_argument("--allow-irreversible", action="store_true")
    execute.add_argument("--output", required=True, metavar="FILE")

    verify = subparsers.add_parser("verify", help="Verify a recorded execution")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--execution", required=True)
    verify.add_argument("--output", required=True, metavar="FILE")
    return parser


def _policy(paths: list[str]):
    return load_policy(paths)


def _history_path(args: argparse.Namespace) -> Path:
    return Path(args.state or DEFAULT_HISTORY_PATH)


def _run_audit(args: argparse.Namespace, policy) -> dict[str, Any]:
    home = args.home
    include_docker = (
        bool(policy.scan.get("include_docker", True)) if args.include_docker is None else args.include_docker
    )
    include_ai_agents = (
        bool(policy.scan.get("include_ai_agents", True))
        if args.include_ai_agents is None
        else args.include_ai_agents
    )
    include_snapshots = (
        bool(policy.scan.get("include_time_machine_snapshots", False))
        if args.include_time_machine_snapshots is None
        else args.include_time_machine_snapshots
    )

    if args.mode == "deep":

        def filesystem_job() -> dict[str, Any]:
            return scan_filesystem(policy, args.root)

    else:
        scan_kwargs: dict[str, Any] = {"include_system_defaults": args.system_defaults}
        if home:
            scan_kwargs["home"] = home
        if args.project_roots:
            # Policy.data is a plain mutable dict; overriding it here (like
            # tests already do) keeps scan_hotspots' single source of truth
            # for project_roots without adding a parallel parameter.
            policy.data.setdefault("scan", {})["project_roots"] = args.project_roots

        def filesystem_job() -> dict[str, Any]:
            return scan_hotspots(policy, **scan_kwargs)

    # Every source of data -- the filesystem scan itself included -- runs
    # through the same bounded, isolated, timed dispatch. Docker and the
    # AI-agent scanners are independent I/O (subprocess calls, small
    # targeted directory reads) that would otherwise sit idle while the
    # filesystem hotspot scan runs; overlapping them shortens total
    # wall-clock time instead of paying for each one sequentially.
    jobs: dict[str, Any] = {"filesystem": filesystem_job}
    if include_docker:
        jobs["docker"] = lambda: collect_docker(policy, home=home)
    if include_ai_agents:
        jobs["ai_agents"] = lambda: collect_ai_agents(policy, home=home)
    if include_snapshots:
        jobs["snapshots"] = lambda: collect_apfs_snapshots()

    outcomes = run_providers(jobs, max_workers=len(jobs))
    filesystem_outcome = outcomes.pop("filesystem")
    inventory = {
        "schema_version": 1,
        "scan_mode": args.mode,
        "roots": [],
        "scan_settings": {},
        "totals": {"logical_size": 0, "allocated_size": 0, "entry_count": 0},
        "docker": {"available": False, "items": [], "errors": []},
        **filesystem_outcome.extra,
        "items": filesystem_outcome.items,
        "errors": filesystem_outcome.errors,
    }
    timings = {"filesystem": round(filesystem_outcome.elapsed_seconds, 3)}
    for name, outcome in outcomes.items():
        timings[name] = round(outcome.elapsed_seconds, 3)
        if name == "docker":
            inventory = inventory_with_docker(inventory, outcome.to_dict())
        elif name == "ai_agents":
            inventory = inventory_with_ai_agents(inventory, outcome.to_dict())
        elif name == "snapshots":
            inventory = inventory_with_snapshots(inventory, outcome.to_dict())
    inventory["timings"] = timings
    inventory["inventory_digest"] = digest(
        {key: value for key, value in inventory.items() if key != "inventory_digest"}
    )
    return inventory


def _maybe_append_history(
    args: argparse.Namespace, inventory: dict[str, Any], recommendations: dict[str, Any]
) -> None:
    if getattr(args, "no_history", False):
        return
    snapshot = build_snapshot(inventory, recommendations)
    append_snapshot(_history_path(args), snapshot)


def _handle(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "policy":
        policy = _policy(args.policy)
        return {"valid": True, "policy_digest": policy.digest, "sources": policy.sources}

    if args.command == "audit":
        policy = _policy(args.policy)
        inventory = _run_audit(args, policy)
        output = Path(args.output)
        atomic_write_json(output / "inventory.json", inventory)
        atomic_write_text(output / "inventory.md", inventory_markdown(inventory))
        if not args.no_history:
            _maybe_append_history(args, inventory, build_recommendations(inventory, policy))
        return {
            "inventory": str(output / "inventory.json"),
            "report": str(output / "inventory.md"),
            "inventory_digest": inventory["inventory_digest"],
            "scan_mode": inventory.get("scan_mode"),
            "timings_seconds": inventory.get("timings", {}),
            "coverage_gaps": len(inventory.get("errors", []))
            + len(inventory.get("docker", {}).get("errors", []))
            + len(inventory.get("ai_agents", {}).get("errors", []))
            + len(inventory.get("snapshots", {}).get("errors", [])),
        }

    if args.command == "recommend":
        policy = _policy(args.policy)
        inventory = load_json(args.inventory)
        validate_artifact_digest(inventory, "inventory_digest")
        if inventory.get("scan_digest") != policy.scan_digest:
            raise ManifestError(
                "policy scan settings (roots/excludes/size thresholds/included sources) or "
                "docker.protected_compose_projects/protected_resource_ids changed since this "
                "inventory was collected; run audit again. A change to protect/review/cleanup "
                "rules alone does not require a new audit."
            )
        recommendations = build_recommendations(inventory, policy)
        output = Path(args.output)
        atomic_write_json(output / "recommendations.json", recommendations)
        atomic_write_text(output / "recommendations.md", recommendations_markdown(recommendations))
        _maybe_append_history(args, inventory, recommendations)
        return {
            "recommendations": str(output / "recommendations.json"),
            "report": str(output / "recommendations.md"),
            **recommendations["summary"],
        }

    if args.command == "history":
        history = load_history(_history_path(args), limit=args.limit)
        return {
            "state": str(_history_path(args)),
            "snapshot_count": len(history),
            "snapshots": history,
            "trends": summarize_trends(history),
        }

    if args.command == "plan":
        policy = _policy(args.policy)
        inventory = load_json(args.inventory)
        recommendations = load_json(args.recommendations)
        selected_ids = resolve_candidate_ids(
            recommendations,
            ids=parse_ids(args.select),
            categories=parse_ids(args.select_category),
            tools=parse_ids(args.select_tool),
            safety_classes=parse_ids(args.select_safety_class),
            all_eligible=args.select_all_eligible,
        )
        if not selected_ids:
            raise ManifestError(
                "no candidates matched the given selectors "
                "(--select/--select-category/--select-tool/--select-safety-class/--select-all-eligible)"
            )
        if args.dry_run:
            candidates_by_id = {item["id"]: item for item in recommendations.get("recommendations", [])}
            matched = [candidates_by_id[candidate_id] for candidate_id in sorted(selected_ids)]
            return {
                "dry_run": True,
                "matched_count": len(matched),
                "matched_bytes": sum(int(item.get("allocated_size", 0)) for item in matched),
                "candidates": [
                    {
                        "id": item["id"],
                        "category": item.get("category"),
                        "safety_class": item.get("safety_class"),
                        "allocated_size": item.get("allocated_size"),
                        "relocatable": item.get("relocatable", False),
                        "target": item.get("path") or item.get("name") or item.get("resource_id"),
                    }
                    for item in matched
                ],
                **(
                    {
                        "not_relocatable": sorted(
                            item["id"] for item in matched if not item.get("relocatable")
                        )
                    }
                    if args.move_to
                    else {}
                ),
            }
        if not args.output:
            raise ManifestError("--output is required unless --dry-run is set")
        manifest = create_manifest(
            inventory,
            recommendations,
            policy,
            selected_ids,
            ttl_seconds=args.ttl_seconds,
            move_destination_root=args.move_to,
            repo_root=args.repo_root,
            home=args.home,
        )
        output = Path(args.output)
        atomic_write_json(output, manifest)
        atomic_write_text(output.with_suffix(".md"), manifest_markdown(manifest))
        return {
            "manifest": str(output),
            "report": str(output.with_suffix(".md")),
            "manifest_id": manifest["manifest_id"],
            "expires_at": manifest["expires_at"],
            "candidate_count": len(manifest["items"]),
        }

    if args.command == "execute":
        policy = _policy(args.policy)
        manifest = load_json(args.manifest)
        if args.approve_manifest:
            if args.confirm_manifest_id and args.confirm_manifest_id != args.approve_manifest:
                raise ManifestError(
                    "--confirm-manifest-id conflicts with --approve-manifest"
                )
            approved_ids = {
                str(item.get("candidate_id"))
                for item in manifest.get("items", [])
                if isinstance(item, dict) and item.get("candidate_id")
            }
            confirm_manifest_id = args.approve_manifest
        else:
            if not args.confirm_manifest_id:
                raise ManifestError(
                    "--confirm-manifest-id is required when approving individual candidates"
                )
            approved_ids = parse_ids(args.approve)
            confirm_manifest_id = args.confirm_manifest_id
        execution = execute_manifest(
            manifest,
            policy,
            approved_ids,
            confirm_manifest_id=confirm_manifest_id,
            repo_root=args.repo_root,
            home=str(Path.home()),
            trash_dir=args.trash_dir,
            allow_irreversible=args.allow_irreversible,
        )
        atomic_write_json(args.output, execution)
        return {
            "execution": args.output,
            "execution_id": execution["execution_id"],
            "results": execution["results"],
            "summary": summarize_execution(manifest, execution),
        }

    if args.command == "verify":
        manifest = load_json(args.manifest)
        execution = load_json(args.execution)
        verification = verify_execution(manifest, execution)
        atomic_write_json(args.output, verification)
        return {
            "verification": args.output,
            "verified_estimated_bytes": verification["verified_estimated_bytes"],
            "outcomes": verification["outcomes"],
        }

    raise AssertionError(f"unhandled command: {args.command}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = _handle(args)
    except (CleanupError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0
