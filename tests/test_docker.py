from __future__ import annotations

import tempfile
import unittest

from mac_disk_cleanup.docker import normalize_buildkit_inventory, normalize_docker_inventory
from mac_disk_cleanup.inventory import inventory_with_docker

from .helpers import make_policy


class DockerTests(unittest.TestCase):
    def test_protected_compose_project_propagates_to_owned_resources(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            policy = make_policy(temporary, protected_projects=["important"])
            raw = {
                "containers": [
                    {
                        "Id": "container-1",
                        "Created": "2024-01-02T03:04:05.123456789Z",
                        "Image": "image-1",
                        "Name": "/db",
                        "Config": {
                            "Labels": {
                                "com.docker.compose.project": "important",
                                "com.docker.compose.project.working_dir": "/work/important",
                            }
                        },
                        "State": {"Running": False},
                        "Mounts": [
                            {"Type": "volume", "Name": "db-data"},
                            {"Type": "bind", "Source": "/work/important/config"},
                        ],
                        "NetworkSettings": {
                            "Networks": {"important_default": {"NetworkID": "network-1"}}
                        },
                    }
                ],
                "images": [{"Id": "image-1", "RepoTags": ["db:latest"], "Size": 100}],
                "volumes": [
                    {
                        "Name": "db-data",
                        "Labels": {"com.docker.compose.project": "important"},
                    },
                    {"Name": "unlabeled", "Labels": {}},
                    {
                        "Name": "other-data",
                        "Labels": {"com.docker.compose.project": "other"},
                    },
                ],
                "networks": [
                    {
                        "Id": "network-1",
                        "Name": "important_default",
                        "Labels": {"com.docker.compose.project": "important"},
                    }
                ],
            }
            items = normalize_docker_inventory(raw, policy)["items"]
            by_resource = {item["resource_id"]: item for item in items}
            for resource_id in ("container-1", "image-1", "db-data", "unlabeled", "network-1"):
                self.assertTrue(by_resource[resource_id]["hard_protected"], resource_id)
            self.assertIsInstance(by_resource["container-1"]["mtime"], float)
            self.assertEqual(
                by_resource["container-1"]["age_evidence"], "creation-time-not-last-use"
            )
            self.assertFalse(by_resource["other-data"]["hard_protected"])
            bind = next(item for item in items if item["resource_type"] == "docker-bind")
            self.assertTrue(bind["hard_protected"])
            protected_paths = {
                item["path"] for item in items if item["resource_type"] == "docker-bind"
            }
            self.assertIn("/work/important", protected_paths)
            self.assertIn("/work/important/config", protected_paths)

    def test_protected_docker_path_vetoes_overlapping_filesystem_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            policy = make_policy(temporary, protected_projects=["important"])
            filesystem = {
                "schema_version": 1,
                "items": [
                    {
                        "id": "fs-parent",
                        "resource_type": "filesystem",
                        "path": "/work",
                        "hard_protected": False,
                        "allocated_size": 100,
                    },
                    {
                        "id": "fs-child",
                        "resource_type": "filesystem",
                        "path": "/work/important/build",
                        "hard_protected": False,
                        "allocated_size": 100,
                    },
                ],
                "docker": {"available": False, "items": [], "errors": []},
            }
            docker = {
                "available": True,
                "errors": [],
                "items": [
                    {
                        "id": "docker-bind",
                        "resource_type": "docker-bind",
                        "path": "/work/important",
                        "hard_protected": True,
                        "allocated_size": 0,
                    }
                ],
            }
            combined = inventory_with_docker(filesystem, docker)
            by_id = {item["id"]: item for item in combined["items"]}
            self.assertTrue(by_id["fs-parent"]["hard_protected"])
            self.assertTrue(by_id["fs-child"]["hard_protected"])

    def test_running_container_is_protected_even_without_compose(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            policy = make_policy(temporary)
            raw = {
                "containers": [
                    {
                        "Id": "running-1",
                        "Image": "image-running",
                        "Config": {"Labels": {}},
                        "State": {"Running": True},
                        "Mounts": [],
                        "NetworkSettings": {"Networks": {}},
                    }
                ],
                "images": [{"Id": "image-running", "Size": 50}],
                "volumes": [],
                "networks": [],
            }
            items = normalize_docker_inventory(raw, policy)["items"]
            self.assertTrue(all(item["hard_protected"] for item in items))

    def test_buildkit_inventory_counts_only_private_reclaimable_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            policy = make_policy(temporary)
            records = [
                {
                    "ID": "private-cache",
                    "Description": "private layer",
                    "Reclaimable": True,
                    "Shared": False,
                    "Mutable": False,
                    "Size": "1.25GB",
                    "Type": "regular",
                    "UsageCount": 1,
                },
                {
                    "ID": "shared-cache",
                    "Reclaimable": True,
                    "Shared": True,
                    "Mutable": False,
                    "Size": "500MB",
                    "Type": "regular",
                    "UsageCount": 1,
                },
                {
                    "ID": "active-cache",
                    "Reclaimable": False,
                    "Shared": False,
                    "Mutable": True,
                    "Size": "2GB",
                    "Type": "regular",
                    "UsageCount": 1,
                },
            ]
            items = normalize_buildkit_inventory(records, "desktop-linux", policy)
            by_id = {item["resource_id"]: item for item in items}
            self.assertEqual(by_id["private-cache"]["allocated_size"], 1_250_000_000)
            self.assertEqual(by_id["shared-cache"]["allocated_size"], 0)
            self.assertEqual(by_id["shared-cache"]["logical_size"], 500_000_000)
            self.assertTrue(by_id["shared-cache"]["hard_protected"])
            self.assertIn(
                "buildkit-shared-with-image", by_id["shared-cache"]["protected_by"]
            )
            self.assertTrue(by_id["active-cache"]["hard_protected"])
            self.assertEqual(by_id["private-cache"]["buildkit_builder"], "desktop-linux")


if __name__ == "__main__":
    unittest.main()
