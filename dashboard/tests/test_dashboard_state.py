"""
test_dashboard_state.py - Unit tests for Sigil dashboard state, widgets, and views
"""

import unittest
import time
from sigil_tui.state import DashboardState
from sigil_tui.widgets.sparkline import render_sparkline
from sigil_tui.widgets.hexview import format_hex_lines
from sigil_tui.views.packet_list import render_packet_rows
from sigil_tui.views.flow_table import render_flow_rows
from sigil_tui.views.inspector import render_inspector
from sigil_tui.views.telemetry import render_telemetry


class TestDashboardState(unittest.TestCase):

    def setUp(self):
        self.state = DashboardState(max_packets=100)

    def test_packet_ingestion_and_flow_aggregation(self):
        pkt1 = {
            "packet_id": 1,
            "timestamp": 1000.0,
            "wire_length": 64,
            "capture_length": 64,
            "interface": "eth0",
            "raw_hex": "4500003c00010000400600000a0000010a000002",
            "layers": [
                {"name": "IPv4", "src": "10.0.0.1", "dst": "10.0.0.2"},
                {"name": "TCP", "srcport": 50000, "dstport": 80}
            ]
        }
        self.state.ingest_packet(pkt1)
        self.assertEqual(self.state.total_packets, 1)
        self.assertEqual(self.state.total_bytes, 64)
        self.assertEqual(self.state.protocol_counts.get("TCP"), 1)

        # Ingest return packet (s2c)
        pkt2 = {
            "packet_id": 2,
            "timestamp": 1000.05,
            "wire_length": 128,
            "capture_length": 128,
            "interface": "eth0",
            "raw_hex": "4500008000020000400600000a0000020a000001",
            "layers": [
                {"name": "IPv4", "src": "10.0.0.2", "dst": "10.0.0.1"},
                {"name": "TCP", "srcport": 80, "dstport": 50000}
            ]
        }
        self.state.ingest_packet(pkt2)
        self.assertEqual(self.state.total_packets, 2)

        # Verify flow was unified into single bidirectional flow
        self.assertEqual(len(self.state.flows), 1)
        flow = list(self.state.flows.values())[0]
        self.assertEqual(flow.total_packets, 2)
        self.assertEqual(flow.total_bytes, 192)
        self.assertAlmostEqual(flow.duration, 0.05, places=3)

    def test_flow_view_preserves_the_time_span_when_events_arrive_out_of_order(self):
        for timestamp, start, duration in ((103.0, 103.0, 0.0), (100.0, 100.0, 3.0),
                                           (102.0, 100.0, 3.0), (105.0, 100.0, 5.0)):
            with self.subTest(timestamp=timestamp):
                self.state.ingest_packet({
                    "timestamp": timestamp,
                    "layers": [
                        {"name": "IPv4", "src": "192.0.2.10", "dst": "192.0.2.20"},
                        {"name": "TCP", "srcport": 12345, "dstport": 443},
                    ],
                })
                flow = next(iter(self.state.flows.values()))
                self.assertEqual(flow.start_time, start)
                self.assertEqual(flow.duration, duration)
                self.assertIn(f"{duration:.2f}s", render_flow_rows(self.state, 8, 120)[2])

    def test_live_buffer_rollover_keeps_the_highlighted_packet(self):
        state = DashboardState(max_packets=3)
        for packet_id in (1, 2, 3):
            state.ingest_packet({"packet_id": packet_id})
        state.selected_index = 2
        lines, selected = render_packet_rows(state, 2, 100)
        self.assertEqual(lines[selected].split()[:2], [">", "3"])
        self.assertEqual(state.scroll_offset, 1)

        state.ingest_packet({"packet_id": 4})
        lines, selected = render_packet_rows(state, 2, 100)
        self.assertEqual(lines[selected].split()[:2], [">", "3"])
        self.assertIn("Packet #3", render_inspector(state, 10, 80)[0])
        self.assertEqual(state.scroll_offset, 0)

        state.ingest_packet({"packet_id": 5})
        self.assertIn("Packet #3", render_inspector(state, 10, 80)[0])
        state.ingest_packet({"packet_id": 6})
        lines, selected = render_packet_rows(state, 2, 100)
        self.assertEqual(lines[selected].split()[:2], [">", "4"])
        self.assertIn("Packet #4", render_inspector(state, 10, 80)[0])

    def test_narrow_packet_view_clips_rows_and_keeps_selection(self):
        self.state.ingest_packet({"packet_id": 42, "timestamp": 1.0})
        rows, selected = render_packet_rows(self.state, max_rows=2, width=12)
        self.assertEqual(selected, 0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0]), 12)
        self.assertTrue(rows[0].startswith("> 42"))

    def test_zero_height_packet_view_has_no_selection_or_scroll_change(self):
        self.state.ingest_packet({"packet_id": 42})
        self.assertEqual(render_packet_rows(self.state, max_rows=0, width=80), ([], -1))
        self.assertEqual(self.state.scroll_offset, 0)

    def test_sparkline_widget(self):
        # Empty
        self.assertEqual(render_sparkline([], width=5), "     ")

        # Flat values
        flat = render_sparkline([10.0, 10.0, 10.0], width=3)
        self.assertEqual(len(flat), 3)

        # Rising slope
        rising = render_sparkline([0.0, 25.0, 50.0, 75.0, 100.0], width=5)
        self.assertEqual(len(rising), 5)
        self.assertEqual(rising[0], " ")
        self.assertEqual(rising[-1], "█")

    def test_telemetry_at_narrow_width_shows_the_latest_samples(self):
        self.state.pps_history.extend(range(35))
        self.state.mbps_history.extend(range(35))
        for width in (40, 50, 80):
            with self.subTest(width=width):
                _, packet_rate, bandwidth, *_ = render_telemetry(self.state, max_rows=20, width=width)
                for line in (packet_rate, bandwidth):
                    self.assertLessEqual(len(line), width)
                    self.assertTrue(line.endswith("█]"), line)
                self.assertIn("34.0 pps", packet_rate)
                self.assertIn("34.000 Mbps", bandwidth)

    def test_hexview_widget(self):
        data = b"ABCDEFGH12345678"
        lines = format_hex_lines(data, width=16)
        self.assertEqual(len(lines), 1)
        self.assertIn("00000000", lines[0])
        self.assertIn("41 42 43 44", lines[0])
        self.assertIn("|ABCDEFGH12345678|", lines[0])

    def test_inspector_remains_usable_with_malformed_payload(self):
        for malformed in ("abc", "gg"):
            with self.subTest(payload=malformed):
                state = DashboardState()
                state.ingest_packet({"packet_id": 10, "raw_hex": malformed,
                                     "layers": [{"name": "Ethernet"}]})
                lines = render_inspector(state, 20, 100)
                self.assertIn("Packet #10", lines[0])
                self.assertIn("Ethernet", "\n".join(lines))
                self.assertIn("invalid hexadecimal payload", "\n".join(lines))
        state = DashboardState()
        state.ingest_packet({"raw_hex": "4142"})
        self.assertIn("|AB|", "\n".join(render_inspector(state, 20, 100)))

    def test_views_rendering(self):
        pkt = {
            "packet_id": 10,
            "timestamp": 2000.0,
            "wire_length": 40,
            "capture_length": 40,
            "interface": "eth0",
            "raw_hex": "010203040506",
            "layers": [{"name": "IPv4", "src": "192.168.1.1", "dst": "192.168.1.2"}]
        }
        self.state.ingest_packet(pkt)

        # Packet list view
        lines, sel = render_packet_rows(self.state, max_rows=10, width=80)
        self.assertTrue(any("192.168.1.1" in l for l in lines))

        # Inspector view
        insp = render_inspector(self.state, max_rows=15, width=80)
        self.assertTrue(any("Packet #10" in l for l in insp))

        # Telemetry view
        telem = render_telemetry(self.state, max_rows=20, width=80)
        self.assertTrue(any("Packet Rate" in l for l in telem))


if __name__ == "__main__":
    unittest.main()
