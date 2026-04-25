import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from src.utils.packet_discovery import (
    collect_observation_metadata,
    record_packet_observation,
)


class PacketDiscoveryTests(unittest.TestCase):
    def test_collects_item_and_location_hints(self):
        payload = {
            "dropItem": {
                "gid": 991,
                "item_id": 55,
                "position": {"x": 120, "y": 340, "z": 2},
            }
        }

        metadata = collect_observation_metadata(payload)

        self.assertIn("item_candidate", metadata["tags"])
        self.assertIn("location_candidate", metadata["tags"])
        self.assertTrue(
            any(hint["path"] == "root.dropItem.position" for hint in metadata["location_hints"])
        )

    def test_inventory_add_payload_is_marked_as_item_candidate(self):
        payload = {
            "operations": {
                "add": {
                    "8-4653008-6501d20d1309c0002-1": {
                        "a": 676909917,
                        "d": 6,
                        "e": 10,
                    }
                }
            }
        }

        metadata = collect_observation_metadata(payload)

        self.assertIn("item_candidate", metadata["tags"])
        self.assertTrue(metadata["item_hints"])

    def test_record_packet_observation_writes_expected_logs(self):
        payload = {
            "dropItem": {
                "gid": 991,
                "item_id": 55,
                "position": {"x": 120, "y": 340},
            }
        }

        previous_cwd = os.getcwd()
        previous_env = os.environ.get("HS_PACKET_DISCOVERY")
        try:
            temp_dir = tempfile.mkdtemp()
            try:
                os.chdir(temp_dir)
                os.environ["HS_PACKET_DISCOVERY"] = "1"

                record_packet_observation(
                    payload,
                    src="10.0.0.1",
                    dst="10.0.0.2",
                    event_name=None,
                    reason="unclassified_payload",
                )

                log_dir = Path(temp_dir) / "packet_logs"
                decoded_log = log_dir / "decoded_packets.jsonl"
                unknown_log = log_dir / "unknown_packets.jsonl"
                item_log = log_dir / "item_candidates.jsonl"
                location_log = log_dir / "location_candidates.jsonl"

                self.assertTrue(decoded_log.exists())
                self.assertTrue(unknown_log.exists())
                self.assertTrue(item_log.exists())
                self.assertTrue(location_log.exists())

                decoded_entry = json.loads(decoded_log.read_text(encoding="utf-8").splitlines()[0])
                self.assertEqual(decoded_entry["src"], "10.0.0.1")
                self.assertEqual(decoded_entry["dst"], "10.0.0.2")
                self.assertEqual(decoded_entry["reason"], "unclassified_payload")
                self.assertIn("location_candidate", decoded_entry["tags"])
            finally:
                os.chdir(previous_cwd)
                shutil.rmtree(temp_dir)
        finally:
            if previous_env is None:
                os.environ.pop("HS_PACKET_DISCOVERY", None)
            else:
                os.environ["HS_PACKET_DISCOVERY"] = previous_env


if __name__ == "__main__":
    unittest.main()
