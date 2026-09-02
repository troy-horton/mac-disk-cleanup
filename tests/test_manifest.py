from __future__ import annotations

import unittest

from mac_disk_cleanup.errors import ManifestError
from mac_disk_cleanup.manifest import resolve_candidate_ids


def _recommendation(candidate_id, category, safety_class, *, eligible=True):
    return {
        "id": candidate_id,
        "category": category,
        "safety_class": safety_class,
        "eligible": eligible,
    }


class ResolveCandidateIdsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.recommendations = {
            "recommendations": [
                _recommendation("docker-image-1", "docker-image", "safe_cleanup"),
                _recommendation("docker-cache-1", "docker-build-cache", "rebuild_cost"),
                _recommendation("chat-1", "claude-chat-history", "confirm"),
                _recommendation("protected-1", "claude-app-state", "never_delete", eligible=False),
            ]
        }

    def test_select_by_tool_matches_every_category_for_that_tool(self) -> None:
        selected = resolve_candidate_ids(self.recommendations, tools={"docker"})
        self.assertEqual(selected, {"docker-image-1", "docker-cache-1"})

    def test_select_by_tool_is_case_insensitive(self) -> None:
        selected = resolve_candidate_ids(self.recommendations, tools={"Docker", " DOCKER "})
        self.assertEqual(selected, {"docker-image-1", "docker-cache-1"})

    def test_select_by_category(self) -> None:
        selected = resolve_candidate_ids(self.recommendations, categories={"claude-chat-history"})
        self.assertEqual(selected, {"chat-1"})

    def test_select_by_safety_class(self) -> None:
        selected = resolve_candidate_ids(self.recommendations, safety_classes={"safe_cleanup"})
        self.assertEqual(selected, {"docker-image-1"})

    def test_select_all_eligible_never_includes_ineligible_items(self) -> None:
        selected = resolve_candidate_ids(self.recommendations, all_eligible=True)
        self.assertEqual(selected, {"docker-image-1", "docker-cache-1", "chat-1"})
        self.assertNotIn("protected-1", selected)

    def test_broad_selectors_never_pull_in_ineligible_items(self) -> None:
        # An ineligible item matching the category filter must not be
        # selected -- eligibility (decision == cleanup) is not something a
        # broad selector can override.
        recs = {
            "recommendations": [
                _recommendation("blocked", "claude-app-state", "never_delete", eligible=False),
            ]
        }
        self.assertEqual(resolve_candidate_ids(recs, categories={"claude-app-state"}), set())
        self.assertEqual(resolve_candidate_ids(recs, all_eligible=True), set())

    def test_explicit_ids_pass_through_regardless_of_eligibility(self) -> None:
        # Matches the pre-existing --select behavior: create_manifest is
        # what enforces eligibility for explicit IDs, with a specific error.
        selected = resolve_candidate_ids(self.recommendations, ids={"protected-1"})
        self.assertEqual(selected, {"protected-1"})

    def test_selectors_union_with_explicit_ids(self) -> None:
        selected = resolve_candidate_ids(
            self.recommendations, ids={"protected-1"}, tools={"docker"}
        )
        self.assertEqual(selected, {"protected-1", "docker-image-1", "docker-cache-1"})

    def test_no_selectors_and_no_ids_returns_empty(self) -> None:
        self.assertEqual(resolve_candidate_ids(self.recommendations), set())

    def test_unknown_tool_fails_closed_instead_of_matching_nothing_silently(self) -> None:
        with self.assertRaises(ManifestError):
            resolve_candidate_ids(self.recommendations, tools={"not-a-real-tool"})

    def test_unknown_safety_class_fails_closed(self) -> None:
        with self.assertRaises(ManifestError):
            resolve_candidate_ids(self.recommendations, safety_classes={"not-a-real-class"})


def _fs_recommendation(candidate_id, path, category="cache", *, eligible=True):
    return {
        "id": candidate_id,
        "resource_type": "filesystem",
        "path": path,
        "category": category,
        "safety_class": "safe_cleanup",
        "eligible": eligible,
    }


class PreferDeepestCandidatesTests(unittest.TestCase):
    def test_broad_selector_keeps_only_the_deepest_item_in_a_nested_chain(self) -> None:
        # Mirrors ~/Library/Caches: several nested, independently eligible
        # directories reported at every level.
        recommendations = {
            "recommendations": [
                _fs_recommendation("caches", "/Users/me/Library/Caches"),
                _fs_recommendation("google", "/Users/me/Library/Caches/Google"),
                _fs_recommendation("chrome", "/Users/me/Library/Caches/Google/Chrome"),
                _fs_recommendation("profile2", "/Users/me/Library/Caches/Google/Chrome/Profile 2"),
                _fs_recommendation("homebrew", "/Users/me/Library/Caches/Homebrew"),  # isolated, no descendant
            ]
        }
        selected = resolve_candidate_ids(recommendations, categories={"cache"})
        self.assertEqual(selected, {"profile2", "homebrew"})

    def test_does_not_narrow_explicit_ids(self) -> None:
        # An explicit --select of both a parent and child is the caller's
        # stated intent; create_manifest is what fails it closed, not
        # selection.
        recommendations = {
            "recommendations": [
                _fs_recommendation("caches", "/Users/me/Library/Caches"),
                _fs_recommendation("google", "/Users/me/Library/Caches/Google"),
            ]
        }
        selected = resolve_candidate_ids(recommendations, ids={"caches", "google"})
        self.assertEqual(selected, {"caches", "google"})

    def test_non_filesystem_candidates_are_never_narrowed(self) -> None:
        recommendations = {
            "recommendations": [
                {
                    "id": "docker-image-1",
                    "resource_type": "docker",
                    "category": "docker-image",
                    "safety_class": "safe_cleanup",
                    "eligible": True,
                }
            ]
        }
        selected = resolve_candidate_ids(recommendations, categories={"docker-image"})
        self.assertEqual(selected, {"docker-image-1"})

    def test_sibling_subtrees_are_both_kept(self) -> None:
        recommendations = {
            "recommendations": [
                _fs_recommendation("a", "/Users/me/Library/Caches/AppA"),
                _fs_recommendation("b", "/Users/me/Library/Caches/AppB"),
            ]
        }
        selected = resolve_candidate_ids(recommendations, categories={"cache"})
        self.assertEqual(selected, {"a", "b"})


if __name__ == "__main__":
    unittest.main()
