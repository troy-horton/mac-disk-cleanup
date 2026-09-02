from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from mac_disk_cleanup.cli import main

from .helpers import policy_data, write_policy


class CliTests(unittest.TestCase):
    def test_synthetic_audit_and_recommend_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            (source / "large.log").write_bytes(b"x" * 4096)
            policy_path = base / "policy.yaml"
            write_policy(policy_path, policy_data(str(source)))
            output = base / "reports"
            stdout = StringIO()
            with redirect_stdout(stdout):
                audit_status = main(
                    [
                        "audit",
                        "--policy",
                        str(policy_path),
                        "--mode",
                        "deep",
                        "--no-include-docker",
                        "--no-include-ai-agents",
                        "--no-history",
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(audit_status, 0)
            self.assertTrue((output / "inventory.json").exists())
            before = (source / "large.log").read_bytes()
            with redirect_stdout(StringIO()):
                recommend_status = main(
                    [
                        "recommend",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(output / "inventory.json"),
                        "--output",
                        str(output),
                        "--no-history",
                    ]
                )
            self.assertEqual(recommend_status, 0)
            self.assertEqual((source / "large.log").read_bytes(), before)
            recommendations = json.loads((output / "recommendations.json").read_text())
            self.assertEqual(recommendations["summary"]["eligible_count"], 0)

    def test_execute_can_approve_entire_manifest_by_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            target = source / "cache.bin"
            target.write_bytes(b"cache")
            trash = base / "trash"
            trash.mkdir()
            repo = base / "repo"
            repo.mkdir()
            policy_path = base / "policy.yaml"
            write_policy(
                policy_path,
                policy_data(
                    str(source),
                    rules=[
                        {
                            "id": "cleanup-exact",
                            "decision": "cleanup",
                            "selectors": {"paths": [str(target)]},
                        }
                    ],
                ),
            )
            reports = base / "reports"
            manifest_path = base / "manifest.json"
            execution_path = base / "execution.json"
            with redirect_stdout(StringIO()):
                self.assertEqual(
                    main(
                        [
                            "audit",
                            "--policy",
                            str(policy_path),
                            "--mode",
                            "deep",
                            "--no-include-docker",
                            "--no-include-ai-agents",
                            "--no-history",
                            "--output",
                            str(reports),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "recommend",
                            "--policy",
                            str(policy_path),
                            "--inventory",
                            str(reports / "inventory.json"),
                            "--output",
                            str(reports),
                            "--no-history",
                        ]
                    ),
                    0,
                )
            recommendations = json.loads((reports / "recommendations.json").read_text())
            candidate_id = recommendations["recommendations"][0]["id"]
            with redirect_stdout(StringIO()):
                self.assertEqual(
                    main(
                        [
                            "plan",
                            "--policy",
                            str(policy_path),
                            "--inventory",
                            str(reports / "inventory.json"),
                            "--recommendations",
                            str(reports / "recommendations.json"),
                            "--select",
                            candidate_id,
                            "--output",
                            str(manifest_path),
                        ]
                    ),
                    0,
                )
            manifest = json.loads(manifest_path.read_text())
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                status = main(
                    [
                        "execute",
                        "--policy",
                        str(policy_path),
                        "--manifest",
                        str(manifest_path),
                        "--approve-manifest",
                        manifest["manifest_id"],
                        "--repo-root",
                        str(repo),
                        "--trash-dir",
                        str(trash),
                        "--output",
                        str(execution_path),
                    ]
                )
            self.assertEqual(status, 0)
            execution = json.loads(execution_path.read_text())
            self.assertEqual(execution["approved_ids"], [candidate_id])
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertFalse(target.exists())

    def test_partial_approval_still_requires_manifest_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            policy_path = base / "policy.yaml"
            manifest_path = base / "manifest.json"
            write_policy(policy_path, policy_data(str(base)))
            manifest_path.write_text("{}\n", encoding="utf-8")
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                status = main(
                    [
                        "execute",
                        "--policy",
                        str(policy_path),
                        "--manifest",
                        str(manifest_path),
                        "--approve",
                        "candidate-1",
                        "--output",
                        str(base / "unused.json"),
                    ]
                )
            self.assertEqual(status, 2)

    def test_fast_scan_is_sandboxed_and_finds_ai_agent_storage(self) -> None:
        # A fast-mode audit with --home/--no-system-defaults must never
        # touch anything outside the given sandbox, and must still
        # discover and classify AI-agent storage placed inside it.
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            home = base / "home"
            codex_cache = home / ".codex" / "cache"
            codex_cache.mkdir(parents=True)
            (codex_cache / "c.bin").write_bytes(b"c" * 4096)
            policy_path = base / "policy.yaml"
            write_policy(
                policy_path,
                {
                    "version": 1,
                    "defaults": {"decision": "review"},
                    "scan": {
                        "roots": ["/"],
                        "exclude_paths": [],
                        "min_file_bytes": 1,
                        "min_directory_bytes": 1,
                        "cross_filesystems": False,
                        "include_docker": False,
                        "fast_min_bytes": 1,
                    },
                    "docker": {"protected_compose_projects": [], "protected_resource_ids": []},
                    "rules": [],
                },
            )
            output = base / "reports"
            state = base / "state" / "history.jsonl"
            with redirect_stdout(StringIO()):
                status = main(
                    [
                        "audit",
                        "--policy",
                        str(policy_path),
                        "--mode",
                        "fast",
                        "--home",
                        str(home),
                        "--no-system-defaults",
                        "--no-include-docker",
                        "--state",
                        str(state),
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(status, 0)
            inventory = json.loads((output / "inventory.json").read_text())
            self.assertEqual(inventory["scan_mode"], "fast")
            codex_items = [item for item in inventory["items"] if item.get("category") == "codex-cache"]
            self.assertEqual(len(codex_items), 1)
            self.assertEqual(codex_items[0]["path"], str(codex_cache))
            self.assertIn("filesystem", inventory["timings"])
            self.assertTrue(state.exists())

            with redirect_stdout(StringIO()):
                history_status = main(["history", "--state", str(state), "--limit", "5"])
            self.assertEqual(history_status, 0)

    def _sandboxed_audit_and_recommend(self, base: Path, policy_path: Path, reports: Path) -> None:
        with redirect_stdout(StringIO()):
            self.assertEqual(
                main(
                    [
                        "audit",
                        "--policy",
                        str(policy_path),
                        "--mode",
                        "fast",
                        "--home",
                        str(base / "home"),
                        "--no-system-defaults",
                        "--no-include-docker",
                        "--no-history",
                        "--output",
                        str(reports),
                    ]
                ),
                0,
            )
            self.assertEqual(
                main(
                    [
                        "recommend",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--output",
                        str(reports),
                        "--no-history",
                    ]
                ),
                0,
            )

    def test_rule_only_policy_change_does_not_require_rescan(self) -> None:
        # A protect/review/cleanup rule change must not force a new audit;
        # only a change to scan settings (roots/excludes/thresholds/which
        # sources are included) should.
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            home = base / "home"
            (home / ".codex" / "cache").mkdir(parents=True)
            (home / ".codex" / "cache" / "c.bin").write_bytes(b"c" * 4096)
            policy_path = base / "policy.yaml"
            base_policy = {
                "version": 1,
                "defaults": {"decision": "review"},
                "scan": {
                    "roots": ["/"],
                    "exclude_paths": [],
                    "min_file_bytes": 1,
                    "min_directory_bytes": 1,
                    "cross_filesystems": False,
                    "include_docker": False,
                    "fast_min_bytes": 1,
                },
                "docker": {"protected_compose_projects": [], "protected_resource_ids": []},
                "rules": [],
            }
            write_policy(policy_path, base_policy)
            reports = base / "reports"
            self._sandboxed_audit_and_recommend(base, policy_path, reports)
            inventory_before = (reports / "inventory.json").read_text()

            # Add an unrelated cleanup rule -- a rules-only change.
            rule_changed = {
                **base_policy,
                "rules": [
                    {
                        "id": "cleanup-codex-cache",
                        "decision": "cleanup",
                        "selectors": {"categories": ["codex-cache"]},
                    }
                ],
            }
            write_policy(policy_path, rule_changed)
            with redirect_stdout(StringIO()):
                status = main(
                    [
                        "recommend",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--output",
                        str(reports),
                        "--no-history",
                    ]
                )
            self.assertEqual(status, 0, "a rule-only policy change should not require a new audit")
            self.assertEqual((reports / "inventory.json").read_text(), inventory_before)
            recommendations = json.loads((reports / "recommendations.json").read_text())
            self.assertEqual(recommendations["summary"]["eligible_count"], 1)

            # Now change a scan-affecting setting -- this must require a
            # fresh audit before recommend will run again.
            scan_changed = {**rule_changed, "scan": {**rule_changed["scan"], "fast_min_bytes": 999}}
            write_policy(policy_path, scan_changed)
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stderr:
                status = main(
                    [
                        "recommend",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--output",
                        str(reports),
                        "--no-history",
                    ]
                )
            self.assertEqual(status, 2)
            self.assertIn("run audit again", stderr.getvalue())

    def test_plan_broad_selectors_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            home = base / "home"
            (home / ".codex" / "cache").mkdir(parents=True)
            (home / ".codex" / "cache" / "c.bin").write_bytes(b"c" * 4096)
            policy_path = base / "policy.yaml"
            write_policy(
                policy_path,
                {
                    "version": 1,
                    "defaults": {"decision": "review"},
                    "scan": {
                        "roots": ["/"],
                        "exclude_paths": [],
                        "min_file_bytes": 1,
                        "min_directory_bytes": 1,
                        "cross_filesystems": False,
                        "include_docker": False,
                        "fast_min_bytes": 1,
                    },
                    "docker": {"protected_compose_projects": [], "protected_resource_ids": []},
                    "rules": [
                        {
                            "id": "cleanup-codex-cache",
                            "decision": "cleanup",
                            "selectors": {"categories": ["codex-cache"]},
                        }
                    ],
                },
            )
            reports = base / "reports"
            self._sandboxed_audit_and_recommend(base, policy_path, reports)

            # Dry run by tool: matches without creating a manifest.
            with redirect_stdout(StringIO()) as out:
                status = main(
                    [
                        "plan",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--recommendations",
                        str(reports / "recommendations.json"),
                        "--select-tool",
                        "codex",
                        "--dry-run",
                    ]
                )
            self.assertEqual(status, 0)
            result = json.loads(out.getvalue())
            self.assertTrue(result["dry_run"])
            self.assertEqual(result["matched_count"], 1)
            self.assertEqual(result["candidates"][0]["category"], "codex-cache")

            # Real plan by category creates a manifest.
            manifest_path = base / "manifest.json"
            with redirect_stdout(StringIO()):
                status = main(
                    [
                        "plan",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--recommendations",
                        str(reports / "recommendations.json"),
                        "--select-category",
                        "codex-cache",
                        "--output",
                        str(manifest_path),
                    ]
                )
            self.assertEqual(status, 0)
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(len(manifest["items"]), 1)

            # --select-all-eligible finds the same single eligible item.
            with redirect_stdout(StringIO()) as out:
                main(
                    [
                        "plan",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--recommendations",
                        str(reports / "recommendations.json"),
                        "--select-all-eligible",
                        "--dry-run",
                    ]
                )
            self.assertEqual(json.loads(out.getvalue())["matched_count"], 1)

            # An unknown tool name fails closed with a clear error rather
            # than silently matching nothing.
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stderr:
                status = main(
                    [
                        "plan",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--recommendations",
                        str(reports / "recommendations.json"),
                        "--select-tool",
                        "not-a-tool",
                        "--dry-run",
                    ]
                )
            self.assertEqual(status, 2)
            self.assertIn("unknown --select-tool", stderr.getvalue())

            # A selector matching nothing eligible fails closed too.
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stderr:
                status = main(
                    [
                        "plan",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--recommendations",
                        str(reports / "recommendations.json"),
                        "--select-category",
                        "docker-image",
                        "--dry-run",
                    ]
                )
            self.assertEqual(status, 2)
            self.assertIn("no candidates matched", stderr.getvalue())

    def test_plan_move_to_relocates_instead_of_deleting(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            home = base / "home"
            archive_dir = home / "Downloads"
            archive_dir.mkdir(parents=True)
            archive_file = archive_dir / "old_project.zip"
            archive_file.write_bytes(b"z" * 8192)
            external = base / "external_drive"
            external.mkdir()
            policy_path = base / "policy.yaml"
            write_policy(
                policy_path,
                {
                    "version": 1,
                    "defaults": {"decision": "review"},
                    "scan": {
                        "roots": ["/"],
                        "exclude_paths": [],
                        "min_file_bytes": 1,
                        "min_directory_bytes": 1,
                        "cross_filesystems": False,
                        "include_docker": False,
                        "fast_min_bytes": 1,
                        "project_roots": [],
                        "fast_extra_roots": [str(archive_dir)],
                    },
                    "docker": {"protected_compose_projects": [], "protected_resource_ids": []},
                    "rules": [
                        {"id": "cleanup-archives", "decision": "cleanup", "selectors": {"categories": ["archive"]}}
                    ],
                },
            )
            reports = base / "reports"
            with redirect_stdout(StringIO()):
                main(
                    [
                        "audit",
                        "--policy",
                        str(policy_path),
                        "--mode",
                        "fast",
                        "--home",
                        str(home),
                        "--no-system-defaults",
                        "--no-include-docker",
                        "--no-include-ai-agents",
                        "--no-history",
                        "--output",
                        str(reports),
                    ]
                )
                main(
                    [
                        "recommend",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--output",
                        str(reports),
                        "--no-history",
                    ]
                )

            with redirect_stdout(StringIO()) as out:
                status = main(
                    [
                        "plan",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--recommendations",
                        str(reports / "recommendations.json"),
                        "--select-category",
                        "archive",
                        "--move-to",
                        str(external),
                        "--dry-run",
                    ]
                )
            self.assertEqual(status, 0)
            preview = json.loads(out.getvalue())
            self.assertEqual(preview["matched_count"], 1)
            self.assertTrue(preview["candidates"][0]["relocatable"])

            manifest_path = base / "manifest.json"
            with redirect_stdout(StringIO()):
                status = main(
                    [
                        "plan",
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(reports / "inventory.json"),
                        "--recommendations",
                        str(reports / "recommendations.json"),
                        "--select-category",
                        "archive",
                        "--move-to",
                        str(external),
                        "--output",
                        str(manifest_path),
                    ]
                )
            self.assertEqual(status, 0)
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest["items"][0]["action"]["type"], "move_to_external_volume")

            execution_path = base / "execution.json"
            with redirect_stdout(StringIO()) as out:
                status = main(
                    [
                        "execute",
                        "--policy",
                        str(policy_path),
                        "--manifest",
                        str(manifest_path),
                        "--approve-manifest",
                        manifest["manifest_id"],
                        "--repo-root",
                        str(base / "repo"),
                        "--output",
                        str(execution_path),
                    ]
                )
            self.assertEqual(status, 0)
            execution = json.loads(execution_path.read_text())
            self.assertEqual(execution["results"][0]["status"], "completed")
            self.assertFalse(archive_file.exists())
            destination = Path(execution["results"][0]["detail"]["destination"])
            self.assertTrue(destination.exists())
            self.assertEqual(destination.read_bytes(), b"z" * 8192)
            cli_result = json.loads(out.getvalue())
            self.assertEqual(cli_result["summary"]["reclaimed"]["bytes"], 8192)


if __name__ == "__main__":
    unittest.main()
