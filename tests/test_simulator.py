from __future__ import annotations

import unittest

from mac_disk_cleanup.categorize import categorize_path
from mac_disk_cleanup.simulator import simulator_device_udid


class SimulatorDeviceUdidTests(unittest.TestCase):
    def test_matches_exact_device_directory(self) -> None:
        udid = "42A46DEA-2DEE-4429-A469-931CBA235416"
        path = f"/Users/troyhorton/Library/Developer/CoreSimulator/Devices/{udid}"
        self.assertEqual(simulator_device_udid(path), udid)

    def test_does_not_match_the_devices_directory_itself(self) -> None:
        self.assertIsNone(
            simulator_device_udid("/Users/troyhorton/Library/Developer/CoreSimulator/Devices")
        )

    def test_does_not_match_a_path_nested_inside_a_device(self) -> None:
        udid = "42A46DEA-2DEE-4429-A469-931CBA235416"
        path = f"/Users/troyhorton/Library/Developer/CoreSimulator/Devices/{udid}/data"
        self.assertIsNone(simulator_device_udid(path))

    def test_does_not_match_a_non_udid_name(self) -> None:
        self.assertIsNone(
            simulator_device_udid("/Users/troyhorton/Library/Developer/CoreSimulator/Devices/not-a-udid")
        )

    def test_categorize_path_recognizes_a_device_directory(self) -> None:
        udid = "42A46DEA-2DEE-4429-A469-931CBA235416"
        path = f"/Users/troyhorton/Library/Developer/CoreSimulator/Devices/{udid}"
        self.assertEqual(categorize_path(path, "directory"), "ios-simulator-device")

    def test_categorize_path_still_recognizes_the_generic_caches_tree(self) -> None:
        self.assertEqual(
            categorize_path("/Library/Developer/CoreSimulator/Caches", "directory"), "ios-simulator"
        )


if __name__ == "__main__":
    unittest.main()
