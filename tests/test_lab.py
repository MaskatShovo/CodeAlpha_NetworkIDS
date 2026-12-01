import json
from pathlib import Path
import tempfile
import unittest

from scapy.all import ICMP, Raw, TCP, UDP
from generate_traffic import packets
from respond import respond


class LabTests(unittest.TestCase):
    def test_positive_fixture_has_marker_and_two_bursts(self):
        capture = packets()
        self.assertEqual(len(capture), 13)
        self.assertEqual(bytes(capture[0][Raw].load), b"CODEALPHA_IDS_TEST")
        self.assertEqual(sum(ICMP in packet for packet in capture), 6)
        self.assertEqual(sum(TCP in packet for packet in capture), 6)
        self.assertLess(float(capture[-1].time - capture[0].time), 10)

    def test_negative_fixture_has_no_marker_or_bursts(self):
        capture = packets(benign=True)
        self.assertEqual(len(capture), 1)
        self.assertIn(UDP, capture[0])
        self.assertNotIn(b"CODEALPHA_IDS_TEST", bytes(capture[0][Raw].load))

    def test_response_records_alerts_only_and_preserves_previous_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "eve.json"
            output = Path(directory) / "incidents.jsonl"
            source.write_text(json.dumps({"event_type": "stats"}) + "\n" + json.dumps({
                "event_type": "alert", "src_ip": "192.0.2.10", "dest_ip": "192.0.2.20",
                "alert": {"signature_id": 1000001, "signature": "LAB test"}}) + "\n", encoding="utf-8")
            self.assertEqual(respond(source, output), 1)
            record = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(record["signature_id"], 1000001)
            self.assertEqual(record["status"], "needs_human_triage")
            previous = output.read_bytes()
            with self.assertRaises(FileExistsError):
                respond(source, output)
            self.assertEqual(output.read_bytes(), previous)

    def test_invalid_eve_is_a_visible_error(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "eve.json"
            source.write_text("invalid json\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                respond(source, Path(directory) / "incidents.jsonl")


if __name__ == "__main__":
    unittest.main()
