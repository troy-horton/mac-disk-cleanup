from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mac_disk_cleanup.ai_agents import collect_ai_agents
from mac_disk_cleanup.ai_agents.claude_code import collect_claude_code
from mac_disk_cleanup.ai_agents.codex import collect_codex
from mac_disk_cleanup.ai_agents.vscode import collect_vscode
from mac_disk_cleanup.recommend import build_recommendations
from mac_disk_cleanup.util import digest

from .helpers import make_policy


def _age(path: Path, days: float) -> None:
    when = time.time() - days * 86400
    os.utime(path, (when, when))


class CodexProviderTests(unittest.TestCase):
    def test_credentials_and_config_are_hard_protected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            codex = home / ".codex"
            codex.mkdir()
            (codex / "auth.json").write_text("{}")
            (codex / "config.toml").write_text("x=1")
            result = collect_codex(policy=None, home=str(home))
            self.assertTrue(result["available"])
            by_path = {item["path"]: item for item in result["items"]}
            self.assertTrue(by_path[str(codex / "auth.json")]["hard_protected"])
            self.assertTrue(by_path[str(codex / "config.toml")]["hard_protected"])

    def test_chat_history_db_is_reported_but_never_splittable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            codex = home / ".codex"
            codex.mkdir()
            (codex / "thread_history_1.sqlite").write_bytes(b"x" * 2048)
            result = collect_codex(policy=None, home=str(home))
            item = next(i for i in result["items"] if i["category"] == "codex-chat-history-db")
            self.assertTrue(item["hard_protected"])
            self.assertIn("single-file-mixed-history-and-state", item["protected_by"])

    def test_cache_dir_is_not_protected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            cache = home / ".codex" / "cache"
            cache.mkdir(parents=True)
            (cache / "c.bin").write_bytes(b"c" * 1024)
            result = collect_codex(policy=None, home=str(home))
            item = next(i for i in result["items"] if i["category"] == "codex-cache")
            self.assertFalse(item["hard_protected"])

    def test_not_installed_reports_unavailable_without_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = collect_codex(policy=None, home=temporary)
            self.assertFalse(result["available"])
            self.assertEqual(result["items"], [])
            self.assertEqual(result["errors"], [])


class ClaudeCodeProviderTests(unittest.TestCase):
    def test_old_session_is_retention_eligible_under_30_day_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            projects = home / ".claude" / "projects" / "-Users-me-app"
            projects.mkdir(parents=True)
            old_session = projects / "old.jsonl"
            old_session.write_text('{"role": "user"}\n')
            _age(old_session, 45)
            new_session = projects / "new.jsonl"
            new_session.write_text('{"role": "user"}\n')
            _age(new_session, 1)
            (home / ".claude" / "CLAUDE.md").write_text("# instructions")

            result = collect_claude_code(policy=None, home=str(home))
            by_path = {item["path"]: item for item in result["items"]}
            self.assertEqual(by_path[str(old_session)]["category"], "claude-chat-history")
            self.assertFalse(by_path[str(old_session)]["hard_protected"])
            self.assertTrue(by_path[str(home / ".claude" / "CLAUDE.md")]["hard_protected"])

            policy = make_policy(
                str(home),
                rules=[
                    {
                        "id": "retain-30-days",
                        "decision": "cleanup",
                        "selectors": {"categories": ["claude-chat-history"], "min_age_days": 30},
                    }
                ],
            )
            inventory = {
                "schema_version": 1,
                "policy_digest": policy.digest,
                "items": result["items"],
                "docker": {"available": False, "items": [], "errors": []},
            }
            inventory["inventory_digest"] = digest(inventory)
            recommendations = build_recommendations(inventory, policy)
            by_path_rec = {item["path"]: item for item in recommendations["recommendations"]}
            self.assertTrue(by_path_rec[str(old_session)]["eligible"])
            self.assertFalse(by_path_rec[str(new_session)]["eligible"])
            self.assertEqual(by_path_rec[str(old_session)]["decision"], "cleanup")
            self.assertEqual(by_path_rec[str(new_session)]["decision"], "review")


class VscodeProviderTests(unittest.TestCase):
    def test_orphaned_workspace_storage_is_cleanup_eligible(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            code_home = home / "Library" / "Application Support" / "Code"
            workspace = code_home / "User" / "workspaceStorage" / "hash1"
            (workspace / "chatSessions").mkdir(parents=True)
            (workspace / "chatSessions" / "s1.json").write_text("{}")
            (workspace / "workspace.json").write_text(
                json.dumps({"folder": "file:///definitely/does/not/exist/xyz"})
            )
            result = collect_vscode(policy=None, home=str(home))
            item = next(
                i for i in result["items"] if i["category"] == "vscode-orphaned-workspace-storage"
            )
            self.assertFalse(item["hard_protected"])
            self.assertEqual(item["path"], str(workspace))

    def test_live_workspace_chat_history_is_separated_from_workspace_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            existing_project = home / "project"
            existing_project.mkdir()
            code_home = home / "Library" / "Application Support" / "Code"
            workspace = code_home / "User" / "workspaceStorage" / "hash2"
            (workspace / "chatSessions").mkdir(parents=True)
            (workspace / "chatSessions" / "s1.json").write_text("{}")
            (workspace / "state.vscdb").write_bytes(b"x" * 100)
            (workspace / "workspace.json").write_text(
                json.dumps({"folder": f"file://{existing_project}"})
            )
            result = collect_vscode(policy=None, home=str(home))
            by_category = {}
            for item in result["items"]:
                by_category.setdefault(item["category"], []).append(item)
            self.assertIn("vscode-chat-history", by_category)
            self.assertFalse(by_category["vscode-chat-history"][0]["hard_protected"])
            self.assertIn("vscode-workspace-state", by_category)
            self.assertTrue(by_category["vscode-workspace-state"][0]["hard_protected"])
            self.assertNotIn("vscode-orphaned-workspace-storage", by_category)

    def test_unsaved_file_backups_are_always_hard_protected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            code_home = home / "Library" / "Application Support" / "Code"
            backups = code_home / "Backups"
            (backups / "1").mkdir(parents=True)
            (backups / "1" / "untitled-1.txt").write_text("unsaved work")
            result = collect_vscode(policy=None, home=str(home))
            item = next(i for i in result["items"] if i["path"] == str(backups))
            self.assertTrue(item["hard_protected"])
            self.assertIn("vscode-unsaved-file-backups", item["protected_by"])

    def test_additional_electron_cache_directories_are_covered_and_not_protected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            code_home = home / "Library" / "Application Support" / "Code"
            for name in ("CachedExtensionVSIXs", "WebStorage", "Crashpad", "Partitions"):
                (code_home / name).mkdir(parents=True)
                (code_home / name / "data.bin").write_bytes(b"x" * 4096)
            result = collect_vscode(policy=None, home=str(home))
            by_path = {i["path"]: i for i in result["items"]}
            for name in ("CachedExtensionVSIXs", "WebStorage", "Crashpad", "Partitions"):
                item = by_path[str(code_home / name)]
                self.assertEqual(item["category"], "vscode-cache")
                self.assertFalse(item["hard_protected"])

    def test_unrecognized_top_level_entry_is_visible_but_hard_protected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            code_home = home / "Library" / "Application Support" / "Code"
            mystery = code_home / "SomeFutureVSCodeDirectory"
            mystery.mkdir(parents=True)
            (mystery / "data.bin").write_bytes(b"x" * 4096)
            result = collect_vscode(policy=None, home=str(home))
            item = next(i for i in result["items"] if i["path"] == str(mystery))
            self.assertTrue(item["hard_protected"])
            self.assertIn("unclassified-vscode-directory", item["protected_by"])


class AiAgentsIsolationTests(unittest.TestCase):
    def test_one_tool_failure_does_not_prevent_others(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            codex = home / ".codex"
            codex.mkdir()
            (codex / "cache").mkdir()
            (codex / "cache" / "c.bin").write_bytes(b"c" * 100)

            def _boom(*args, **kwargs):
                raise RuntimeError("simulated collector failure")

            with patch("mac_disk_cleanup.ai_agents.collect_claude_code", side_effect=_boom):
                result = collect_ai_agents(policy=None, home=str(home))
            self.assertTrue(result["available"])
            self.assertTrue(any(item["category"] == "codex-cache" for item in result["items"]))
            self.assertFalse(result["by_tool"]["claude_code"]["available"])
            self.assertEqual(result["by_tool"]["claude_code"]["error_count"], 1)


if __name__ == "__main__":
    unittest.main()
