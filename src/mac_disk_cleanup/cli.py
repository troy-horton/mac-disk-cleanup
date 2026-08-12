from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

from .docker import collect_docker
from .errors import CleanupError, ManifestError
from .execution import execute_manifest, verify_execution
from .inventory import inventory_with_docker, scan_filesystem
from .manifest import create_manifest, validate_artifact_digest
from .policy import load_policy
from .recommend import build_recommendations
from .report import inventory_markdown, manifest_markdown, recommendations_markdown
from .util import atomic_write_json, atomic_write_text, load_json, parse_ids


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
    audit.add_argument("--root", action="append", help="Override scan roots; repeat as needed")
    audit.add_argument("--include-docker", action=argparse.BooleanOptionalAction, default=None)
    audit.add_argument("--output", required=True, metavar="DIRECTORY")

    recommend = subparsers.add_parser("recommend", help="Classify inventory with current policy")
    _add_policy_argument(recommend)
    recommend.add_argument("--inventory", required=True)
    recommend.add_argument("--output", required=True, metavar="DIRECTORY")

    plan = subparsers.add_parser("plan", help="Create an immutable approval manifest")
    _add_policy_argument(plan)
    plan.add_argument("--inventory", required=True)
    plan.add_argument("--recommendations", required=True)
    plan.add_argument("--select", action="append", required=True, metavar="CANDIDATE_IDS")
    plan.add_argument("--ttl-seconds", type=int, default=900)
    plan.add_argument("--output", required=True, metavar="FILE")

    execute = subparsers.add_parser("execute", help="Execute exact approved manifest entries")
    _add_policy_argument(execute)
    execute.add_argument("--manifest", required=True)
    execute.add_argument("--approve", action="append", required=True, metavar="CANDIDATE_IDS")
    execute.add_argument("--confirm-manifest-id", required=True)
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


def _handle(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "policy":
        policy = _policy(args.policy)
        return {"valid": True, "policy_digest": policy.digest, "sources": policy.sources}

    if args.command == "audit":
        policy = _policy(args.policy)
        inventory = scan_filesystem(policy, args.root)
        include_docker = (
            bool(policy.scan.get("include_docker", True))
            if args.include_docker is None
            else args.include_docker
        )
        if include_docker:
            inventory = inventory_with_docker(inventory, collect_docker(policy))
        output = Path(args.output)
        atomic_write_json(output / "inventory.json", inventory)
        atomic_write_text(output / "inventory.md", inventory_markdown(inventory))
        return {
            "inventory": str(output / "inventory.json"),
            "report": str(output / "inventory.md"),
            "inventory_digest": inventory["inventory_digest"],
            "coverage_gaps": len(inventory.get("errors", []))
            + len(inventory.get("docker", {}).get("errors", [])),
        }

    if args.command == "recommend":
        policy = _policy(args.policy)
        inventory = load_json(args.inventory)
        validate_artifact_digest(inventory, "inventory_digest")
        if inventory.get("policy_digest") != policy.digest:
            raise ManifestError("inventory was created with a different policy; run audit again")
        recommendations = build_recommendations(inventory, policy)
        output = Path(args.output)
        atomic_write_json(output / "recommendations.json", recommendations)
        atomic_write_text(output / "recommendations.md", recommendations_markdown(recommendations))
        return {
            "recommendations": str(output / "recommendations.json"),
            "report": str(output / "recommendations.md"),
            **recommendations["summary"],
        }

    if args.command == "plan":
        policy = _policy(args.policy)
        inventory = load_json(args.inventory)
        recommendations = load_json(args.recommendations)
        manifest = create_manifest(
            inventory,
            recommendations,
            policy,
            parse_ids(args.select),
            ttl_seconds=args.ttl_seconds,
        )
        output = Path(args.output)
        atomic_write_json(output, manifest)
        atomic_write_text(output.with_suffix(".md"), manifest_markdown(manifest))
        return {
            "manifest": str(output),
            "report": str(output.with_suffix(".md")),
            "manifest_id": manifest["manifest_id"],
            "expires_at": manifest["expires_at"],
        }

    if args.command == "execute":
        policy = _policy(args.policy)
        manifest = load_json(args.manifest)
        execution = execute_manifest(
            manifest,
            policy,
            parse_ids(args.approve),
            confirm_manifest_id=args.confirm_manifest_id,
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
    import json

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0
