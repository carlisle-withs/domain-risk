import subprocess
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from netprobe.selectors.risk_board import _classify_ping
from netprobe.services.executors import execute_ping_probe

NO_LOSS_OUTPUT = """PING 223.5.5.5 (223.5.5.5) 56(84) bytes of data.
64 bytes from 223.5.5.5: icmp_seq=1 ttl=46 time=9.68 ms
64 bytes from 223.5.5.5: icmp_seq=2 ttl=46 time=11.2 ms
64 bytes from 223.5.5.5: icmp_seq=3 ttl=46 time=6.11 ms

--- 223.5.5.5 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 6.105/9.009/11.238/2.149 ms
"""

PARTIAL_LOSS_OUTPUT = """PING 10.0.0.9 (10.0.0.9) 56(84) bytes of data.
64 bytes from 10.0.0.9: icmp_seq=1 ttl=63 time=0.5 ms

--- 10.0.0.9 ping statistics ---
4 packets transmitted, 1 received, 75% packet loss, time 3005ms
rtt min/avg/max/mdev = 0.512/0.512/0.512/0.000 ms
"""

TOTAL_LOSS_OUTPUT = """PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.

--- 192.0.2.1 ping statistics ---
2 packets transmitted, 0 received, 100% packet loss, time 1008ms
"""


def _run_ping(stdout, returncode, target="223.5.5.5"):
    completed = subprocess.CompletedProcess([], returncode, stdout=stdout, stderr="")
    with mock.patch("netprobe.services.executors.subprocess.run", return_value=completed):
        return execute_ping_probe(target, {"count": 3, "timeout": 2})


class PingLossParsingTests(SimpleTestCase):
    def test_zero_loss_is_reported_as_zero(self):
        result = _run_ping(NO_LOSS_OUTPUT, 0)
        self.assertTrue(result["success"])
        self.assertEqual(result["detail"]["sent_count"], 3)
        self.assertEqual(result["detail"]["recv_count"], 3)
        self.assertEqual(result["detail"]["loss_pct"], 0.0)
        self.assertEqual(result["detail"]["avg_ms"], 9.009)
        self.assertEqual(result["detail"]["ttl"], 46)

    def test_partial_loss_is_reported_as_is(self):
        result = _run_ping(PARTIAL_LOSS_OUTPUT, 0, target="10.0.0.9")
        self.assertTrue(result["success"])
        self.assertEqual(result["detail"]["loss_pct"], 75.0)

    def test_total_loss_fails_with_hundred_percent(self):
        result = _run_ping(TOTAL_LOSS_OUTPUT, 1, target="192.0.2.1")
        self.assertFalse(result["success"])
        self.assertEqual(result["error_code"], "ping_failed")
        self.assertEqual(result["detail"]["loss_pct"], 100.0)

    def test_healthy_ping_is_not_flagged_as_lossy_by_risk_board(self):
        row = SimpleNamespace(success=True, status="success", error_code="", latency_ms=9.009)
        self.assertEqual(_classify_ping(row, {"loss_pct": 0.0, "avg_ms": 9.009}), ("", ""))
        self.assertEqual(_classify_ping(row, {"loss_pct": 100.0, "avg_ms": 9.009}), ("medium", "PING 丢包偏高"))
