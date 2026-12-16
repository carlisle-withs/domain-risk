import os
from unittest import mock

import dns.exception
import dns.message
from django.test import TestCase

from netprobe.services.executors import run_single_dns_query


def _empty_response():
    return dns.message.make_response(dns.message.make_query("www.example.com", "A"))


@mock.patch("netprobe.services.executors.probe_source_for", return_value="")
class DnsQueryTimeoutRetryTestCase(TestCase):
    """单次 DNS 查询超时后重试一次，第二次仍超时才记为超时。"""

    def _query(self, side_effect):
        with mock.patch("dns.query.udp", side_effect=side_effect) as udp:
            result = run_single_dns_query("www.example.com", "A", "223.5.5.5", 3, "udp", "resolver")
        return result, udp.call_count

    def test_timeout_is_retried_once(self, _source):
        result, calls = self._query([dns.exception.Timeout(), _empty_response()])
        self.assertEqual(calls, 2)
        self.assertEqual(result["rcode"], "NOERROR")
        self.assertEqual(result["error_kind"], "")

    def test_second_timeout_is_reported(self, _source):
        result, calls = self._query([dns.exception.Timeout(), dns.exception.Timeout()])
        self.assertEqual(calls, 2)
        self.assertEqual(result["rcode"], "TIMEOUT")
        self.assertEqual(result["error_kind"], "timeout")
        self.assertIsNone(result["latency_ms"])

    def test_successful_query_is_not_repeated(self, _source):
        _result, calls = self._query([_empty_response()])
        self.assertEqual(calls, 1)

    def test_attempts_can_be_limited_to_one(self, _source):
        with mock.patch.dict(os.environ, {"PROBE_DNS_QUERY_ATTEMPTS": "1"}):
            result, calls = self._query([dns.exception.Timeout()])
        self.assertEqual(calls, 1)
        self.assertEqual(result["rcode"], "TIMEOUT")
