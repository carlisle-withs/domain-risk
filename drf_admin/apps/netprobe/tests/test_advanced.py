from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from dnsrisk.models import DnsObservationSnapshot, DnsTrustDomain, DnsTrustHost
from netprobe.services.advanced import (
    desensitize_passive_event,
    detect_dns_traffic_anomalies,
    evaluate_dns_service_quality,
    fuse_distributed_events,
)
from netprobe.services.executors import _parse_edns_options, detect_ttl_path_hijack
from oauth.models import Users


class AdvancedDetectionTestCase(TestCase):
    def setUp(self):
        self.user = Users.objects.create_user(username="advanced-user", password="pass123456", mobile="13800000011")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.domain = DnsTrustDomain.objects.create(domain="advanced.example.com", environment="prod")
        self.host = DnsTrustHost.objects.create(domain=self.domain, fqdn="www.advanced.example.com")

    def _snapshot(self, latency_ms, resolver_ip="8.8.8.8", status="success", rcode="NOERROR"):
        return DnsObservationSnapshot.objects.create(
            host=self.host,
            fqdn="www.advanced.example.com",
            zone_domain="advanced.example.com",
            resolver_ip=resolver_ip,
            status=status,
            rcode=rcode,
            latency_ms=latency_ms,
        )

    def test_dns_service_quality_api(self):
        for _ in range(4):
            self._snapshot(20.0, resolver_ip="8.8.8.8")
        self._snapshot(None, resolver_ip="8.8.8.8", status="failed", rcode="TIMEOUT")
        response = self.client.get("/api/netprobe/dns-service-quality", {"environment": "prod", "window_hours": 24})
        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["resolverCount"], 1)
        resolver = payload["resolvers"][0]
        self.assertEqual(resolver["resolver"], "8.8.8.8")
        self.assertEqual(resolver["sampleCount"], 5)
        self.assertEqual(resolver["successCount"], 4)
        self.assertTrue(0 <= resolver["qualityScore"] <= 100)

    def test_dns_traffic_anomaly_detection(self):
        for i in range(20):
            self._snapshot(10.0 + (i % 3))
        self._snapshot(9999.0)
        payload = detect_dns_traffic_anomalies(environment="prod", window_hours=24)
        self.assertGreaterEqual(payload["anomalyCount"], 1)
        self.assertEqual(payload["anomalies"][0]["metric"], "latency_ms")
        self.assertEqual(payload["anomalies"][0]["fqdn"], "www.advanced.example.com")

    def test_passive_measurement_privacy_and_fusion(self):
        events = [
            {
                "queryDomain": "www.advanced.example.com",
                "clientIp": "192.0.2.10",
                "serverIp": "198.51.100.53",
                "queryType": "A",
                "rcode": "SERVFAIL",
                "alertType": "gtld error",
                "nodeCode": "node-a",
                "timestamp": "2026-12-21T10:00:00",
            },
            {
                "queryDomain": "www.advanced.example.com",
                "clientIp": "192.0.2.10",
                "serverIp": "198.51.100.53",
                "queryType": "A",
                "rcode": "SERVFAIL",
                "alertType": "gtld error",
                "nodeCode": "node-b",
                "timestamp": "2026-12-21T10:01:00",
            },
        ]
        masked = desensitize_passive_event(events[0], salt="lab")
        self.assertNotIn("192.0.2.10", str(masked))
        self.assertNotIn("www.advanced.example.com", str(masked))
        payload = fuse_distributed_events(events, salt="lab")
        self.assertEqual(payload["rawEventCount"], 2)
        self.assertEqual(payload["fusedCount"], 1)
        item = payload["items"][0]
        self.assertEqual(item["count"], 2)
        self.assertEqual(item["nodeCount"], 2)
        self.assertIn("confidence", item)
        response = self.client.post("/api/netprobe/passive-measurement/fusion", {"events": events, "salt": "lab"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["fusedCount"], 1)


class P1ProbeHelperTestCase(TestCase):
    def test_parse_edns_rfc8914_ede_option(self):
        ede_wire = (15).to_bytes(2, "big") + b"stale answer"
        option = SimpleNamespace(otype=15, to_wire=lambda: ede_wire)
        response = SimpleNamespace(options=(option,))
        parsed = _parse_edns_options(response)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["optionCode"], 15)
        self.assertEqual(parsed[0]["infoCode"], 15)
        self.assertEqual(parsed[0]["text"], "stale answer")

    @patch("netprobe.services.executors._dns_query_with_ip_ttl")
    @patch("netprobe.services.executors.subprocess.run")
    def test_detect_ttl_path_hijack_early_response(self, mock_run, mock_query):
        class _OkResponse(object):
            def rcode(self):
                import dns.rcode
                return dns.rcode.NOERROR
            answer = [object()]

        mock_run.return_value = SimpleNamespace(stdout="64 bytes from 192.0.2.1: ttl=54 time=10 ms", stderr="")
        mock_query.side_effect = lambda query_name, record_type, server_ip, timeout, ttl: _OkResponse() if int(ttl) >= 7 else None
        result = detect_ttl_path_hijack("192.0.2.1", query_name="example.com", record_type="A")
        self.assertTrue(result["available"])
        self.assertTrue(result["hijacked"])
        self.assertEqual(result["realHopCount"], 10)
        self.assertEqual(result["hijackHop"], 7)
        self.assertEqual(result["reason"], "early_dns_response_before_target")

    @patch("netprobe.services.executors._dns_query_with_ip_ttl")
    @patch("netprobe.services.executors.subprocess.run")
    def test_detect_ttl_path_hijack_one_hop_or_servfail_is_not_hijack(self, mock_run, mock_query):
        import dns.rcode

        class _ServfailResponse(object):
            answer = []
            def rcode(self):
                return dns.rcode.SERVFAIL

        mock_run.return_value = SimpleNamespace(stdout="64 bytes from 192.0.2.1: ttl=47 time=10 ms", stderr="")
        # 目标本身是 DNS 服务器且返回 SERVFAIL：不是劫持
        mock_query.return_value = _ServfailResponse()
        result = detect_ttl_path_hijack("192.0.2.1", query_name="example.com", record_type="A")
        self.assertFalse(result["hijacked"])

        class _OkResponse(object):
            answer = [object()]
            def rcode(self):
                return dns.rcode.NOERROR

        # 应答跳数只比 ping 估算少 1 跳：属于路径差异，不判劫持
        mock_query.side_effect = lambda query_name, record_type, server_ip, timeout, ttl: _OkResponse() if int(ttl) >= 16 else None
        result = detect_ttl_path_hijack("192.0.2.1", query_name="example.com", record_type="A")
        self.assertFalse(result["hijacked"])

        # 即使跳数较早，但应答来源就是目标 IP 本身，也不判路径劫持
        class _TargetResponse(object):
            answer = [object()]
            _probe_source_ip = "192.0.2.1"
            def rcode(self):
                return dns.rcode.NOERROR

        mock_query.side_effect = lambda query_name, record_type, server_ip, timeout, ttl: _TargetResponse()
        result = detect_ttl_path_hijack("192.0.2.1", query_name="example.com", record_type="A")
        self.assertFalse(result["hijacked"])
