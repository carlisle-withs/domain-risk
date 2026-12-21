from unittest import mock

from django.core.cache import cache
from rest_framework.test import APITestCase

from dnsrisk.models import DnsBatchScanJob, DnsBatchScanResult, DnsObservationSnapshot, DnsTrustDomain, DnsTrustHost
from netprobe.models import NetProbeBatchExecution, NetProbeBatchResult, NetProbeBatchTask, NetProbeExecution, NetProbeExecutionRegion, NetProbeHttpResult, NetProbeNode, NetProbeRegion, NetProbeTask
from oauth.models import Users


class RiskBoardApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.user = Users.objects.create_user(username="riskboard", password="pass123456", mobile="13800000009")
        self.global_region, _ = NetProbeRegion.objects.get_or_create(
            code="global",
            defaults={"name": "全局", "display_order": 0, "map_lng": 105.0, "map_lat": 35.0},
        )
        self.north_region, _ = NetProbeRegion.objects.get_or_create(
            code="north",
            defaults={"name": "华北", "display_order": 1, "map_lng": 116.4, "map_lat": 39.9},
        )
        self.node = NetProbeNode.objects.create(
            region=self.north_region,
            code="node-a",
            name="节点A",
            queue_name="node-a",
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_default=True,
            is_schedulable=True,
            capabilities_text='["http","dns"]',
        )

        domain = DnsTrustDomain.objects.create(domain="example.com", environment="prod", owner="sec")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="www.example.com")
        job = DnsBatchScanJob.objects.create(environment="prod", status="completed", requested_by=self.user)
        snapshot = DnsObservationSnapshot.objects.create(
            scan_job=job,
            host=host,
            fqdn="www.example.com",
            zone_domain="example.com",
            resolver_ip="8.8.8.8",
            region_code="north",
            node_code="node-a",
            status="success",
            rcode="REFUSED",
            unique_ip_set_text='["1.1.1.1"]',
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=domain,
            host=host,
            snapshot=snapshot,
            status="suspicious",
            severity="high",
            suspicious_count=1,
            summary_message="发现 tld_deleted",
            rcode="NXDOMAIN",
            risk_types_text='["tld_deleted"]',
            evidence_text='{"confidenceTier":"high_confidence","verdicts":[{"riskType":"tld_deleted","severity":"high","confidenceTier":"high_confidence","confidenceLabel":"高置信异常","summary":"根区中顶级域委派被删除"}]}',
        )

        task = NetProbeTask.objects.create(
            mode="once",
            protocol="http",
            target="https://api.example.com",
            target_display="api.example.com",
            region_codes_text='["north"]',
            options_text="{}",
            created_by=self.user,
            source="user",
            status="success",
        )
        execution = NetProbeExecution.objects.create(task=task, trigger_type="manual", status="failed")
        region_result = NetProbeExecutionRegion.objects.create(
            execution=execution,
            region=self.north_region,
            node=self.node,
            status="failed",
            success=False,
            resolved_target="https://api.example.com",
            latency_ms=1888.0,
            error_code="timeout",
            error_message="timeout",
        )
        NetProbeHttpResult.objects.create(execution_region=region_result, url="https://api.example.com", http_status=504, total_ms=1888.0)

        batch_task = NetProbeBatchTask.objects.create(
            mode="once",
            protocol="http",
            input_mode="text",
            region_codes_text='["north"]',
            options_text="{}",
            created_by=self.user,
            status="success",
            total_input_count=1,
            valid_target_count=1,
        )
        batch_exec = NetProbeBatchExecution.objects.create(task=batch_task, trigger_type="manual", status="partial")
        NetProbeBatchResult.objects.create(
            execution=batch_exec,
            target="www.service.example",
            protocol="http",
            region=self.north_region,
            node=self.node,
            status="failed",
            success=False,
            resolved_target="https://www.service.example",
            latency_ms=2100.0,
            result_code="timeout",
            error_code="timeout",
            detail_text='{"httpStatus":504,"totalMs":2100}',
        )

    def test_risk_board_requires_login(self):
        response = self.client.get("/api/netprobe/risk-board/meta")
        self.assertIn(response.status_code, (401, 403))

    @mock.patch("netprobe.selectors.risk_board._resolve_hostname_public_ip", return_value="8.8.8.8")
    @mock.patch(
        "netprobe.selectors.risk_board._lookup_ip_geo",
        return_value={"ip": "8.8.8.8", "country": "United States", "region": "California", "city": "Mountain View", "latitude": 37.4, "longitude": -122.1},
    )
    def test_overview_returns_dns_and_protocol_events(self, _geo, _resolve):
        self.client.force_authenticate(self.user)
        response = self.client.get("/api/netprobe/risk-board/overview", {"window": "24h", "protocol": "all", "environment": "prod"})
        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertIn("kpis", payload)
        self.assertIn("globe", payload)
        self.assertIn("riskTypes", payload)
        self.assertGreaterEqual(payload["kpis"]["totalRiskCount"], 2)
        protocols = {item["protocol"] for item in payload["events"]["stream"]}
        self.assertIn("dns", protocols)
        self.assertIn("http", protocols)
        risk_type_payload = payload["riskTypes"]
        self.assertIn("summary", risk_type_payload)
        self.assertIn("categories", risk_type_payload)
        self.assertEqual(risk_type_payload["summary"]["eventCount"], 1)
        categories = {item["riskType"]: item for item in risk_type_payload["categories"]}
        self.assertIn("tld_deleted", categories)
        self.assertEqual(categories["tld_deleted"]["count"], 1)
        self.assertGreater(len(categories["tld_deleted"]["samples"]), 0)
        self.assertTrue(categories["tld_deleted"]["samples"][0]["drilldownUrl"])
        self.assertNotIn("", categories)

    @mock.patch("netprobe.selectors.risk_board._lookup_ip_geo", return_value={"ip": "1.1.1.1", "country": "AU", "region": "NSW", "city": "Sydney", "latitude": -33.8, "longitude": 151.2})
    def test_overview_dns_filter_only_returns_dns_events(self, _geo):
        self.client.force_authenticate(self.user)
        response = self.client.get("/api/netprobe/risk-board/overview", {"protocol": "dns"})
        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        protocols = {item["protocol"] for item in payload["events"]["stream"]}
        self.assertEqual(protocols, {"dns"})

    @mock.patch("netprobe.selectors.risk_board._resolve_hostname_public_ip", return_value="8.8.8.8")
    @mock.patch(
        "netprobe.selectors.risk_board._lookup_ip_geo",
        return_value={"ip": "8.8.8.8", "country": "United States", "region": "California", "city": "Mountain View", "latitude": 37.4, "longitude": -122.1},
    )
    def test_node_distribution_returns_region_and_node_stats(self, _geo, _resolve):
        self.client.force_authenticate(self.user)
        response = self.client.get("/api/netprobe/risk-board/node-distribution", {"window": "24h", "protocol": "all", "environment": "prod"})
        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertIn("summary", payload)
        self.assertIn("regions", payload)
        self.assertIn("nodes", payload)
        self.assertGreaterEqual(payload["summary"]["totalRiskCount"], 2)
        self.assertEqual(payload["summary"]["onlineNodeCount"], 1)
        self.assertTrue(any(item["regionCode"] == "north" and item["riskCount"] >= 1 for item in payload["regions"]))
        self.assertTrue(any(item["nodeCode"] == "node-a" and item["riskCount"] >= 1 for item in payload["nodes"]))

    @mock.patch("netprobe.selectors.risk_board._lookup_ip_geo", return_value={"ip": "1.1.1.1", "country": "AU", "region": "NSW", "city": "Sydney", "latitude": -33.8, "longitude": 151.2})
    def test_batch_risk_overview_returns_batch_only_events(self, _geo):
        self.client.force_authenticate(self.user)
        response = self.client.get("/api/netprobe/risk-board/batch-risk-overview", {"window": "24h", "protocol": "all", "environment": "prod"})
        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertIn("summary", payload)
        self.assertIn("latestExecutions", payload)
        self.assertGreaterEqual(payload["summary"]["failedResultCount"], 1)
        self.assertTrue(payload["events"]["stream"])
        self.assertEqual({item["protocol"] for item in payload["events"]["stream"]}, {"http"})
        self.assertTrue(all("/network-probe/batch-result/" in item["drilldownUrl"] for item in payload["events"]["stream"]))

    def test_batch_risk_overview_dns_filter_returns_empty(self):
        self.client.force_authenticate(self.user)
        response = self.client.get("/api/netprobe/risk-board/batch-risk-overview", {"protocol": "dns"})
        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["summary"]["executionCount"], 0)
        self.assertEqual(payload["events"]["stream"], [])
