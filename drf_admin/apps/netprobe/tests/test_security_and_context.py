from unittest import mock

from django.test import RequestFactory, SimpleTestCase, TestCase
from django.utils import timezone

from dnsrisk.models import DnsTrustDomain, DnsTrustHost
from dnsrisk.services import build_dns_trust_context
from netprobe.selectors.risk_board import _parse_detected_at
from netprobe.services import executors
from oauth.utils import get_request_ip


class ParseDetectedAtTests(SimpleTestCase):
    def test_handles_z_suffix_and_naive_values(self):
        parsed_z = _parse_detected_at("2026-04-21T12:00:00Z")
        self.assertIsNotNone(parsed_z)
        self.assertTrue(timezone.is_aware(parsed_z))
        parsed_naive = _parse_detected_at("2026-04-21T12:00:00")
        self.assertIsNotNone(parsed_naive)
        self.assertTrue(timezone.is_aware(parsed_naive))
        self.assertIsNone(_parse_detected_at(""))
        self.assertIsNone(_parse_detected_at("not-a-time"))


class GetRequestIpTests(SimpleTestCase):
    def test_ignores_forwarded_for_from_untrusted_proxy(self):
        request = RequestFactory().get("/", HTTP_X_FORWARDED_FOR="1.2.3.4, 10.0.0.1", REMOTE_ADDR="10.0.0.9")
        with self.settings(TRUSTED_PROXY_IPS=[]):
            self.assertEqual(get_request_ip(request), "10.0.0.9")

    def test_uses_last_hop_from_trusted_proxy(self):
        request = RequestFactory().get("/", HTTP_X_FORWARDED_FOR="1.2.3.4, 10.0.0.1", REMOTE_ADDR="10.0.0.9")
        with self.settings(TRUSTED_PROXY_IPS=["10.0.0.9"]):
            self.assertEqual(get_request_ip(request), "10.0.0.1")


class TrustContextTests(TestCase):
    def test_build_dns_trust_context_snapshot_and_executor_uses_it_without_db(self):
        domain = DnsTrustDomain.objects.create(domain="example.com", environment="prod")
        DnsTrustHost.objects.create(domain=domain, fqdn="www.example.com", allow_rebind=True)

        context = build_dns_trust_context("www.example.com")
        self.assertTrue(context["has_trust"])
        self.assertEqual(context["zone_domain"], "example.com")
        self.assertTrue(context["allow_rebind"])

        # 执行器拿到快照后不应再查询主控数据库
        with mock.patch("netprobe.services.executors.find_trust_host", side_effect=AssertionError("must not hit DB")):
            plan, zone = executors.build_compare_query_plan(
                "www.example.com",
                {"compare_with_trust": True, "trust_context": context, "record_type": "A"},
            )
        self.assertEqual(zone, "example.com")
        self.assertTrue(any(step["record_type"] == "NS" for step in plan))


class ApiAuthSmokeTests(TestCase):
    def setUp(self):
        from rest_framework.test import APIClient
        from oauth.models import Users

        self.client = APIClient()
        self.user = Users.objects.create_user(username="smoke", password="SmokePass123", mobile="13800000002")

    def test_private_endpoint_requires_login(self):
        unauth = self.client.get("/api/netprobe/meta")
        self.assertIn(unauth.status_code, (401, 403))
        self.client.force_authenticate(user=self.user)
        auth = self.client.get("/api/netprobe/meta")
        self.assertEqual(auth.status_code, 200)

    def test_swagger_requires_login_and_accepts_query_token(self):
        from rest_framework_jwt.settings import api_settings

        self.assertIn(self.client.get("/api/swagger.json").status_code, (401, 403))
        token = api_settings.JWT_ENCODE_HANDLER(api_settings.JWT_PAYLOAD_HANDLER(self.user))
        resp = self.client.get("/api/swagger.json?token=%s" % token)
        self.assertEqual(resp.status_code, 200)
        page = self.client.get("/api/swagger/?token=%s" % token)
        self.assertEqual(page.status_code, 200)


class SingleTaskAccessTests(TestCase):
    def test_once_task_detail_only_visible_to_owner(self):
        from rest_framework.test import APIClient
        from netprobe.models import NetProbeTask
        from oauth.models import Users

        owner = Users.objects.create_user(username="owner", password="Pass123456", mobile="13800000003")
        other = Users.objects.create_user(username="other", password="Pass123456", mobile="13800000004")
        task = NetProbeTask.objects.create(
            mode=NetProbeTask.MODE_ONCE,
            protocol=NetProbeTask.PROTOCOL_DNS,
            target="example.com",
            target_display="example.com",
            created_by=owner,
            source=NetProbeTask.SOURCE_USER,
        )
        client = APIClient()
        client.force_authenticate(user=other)
        self.assertEqual(client.get("/api/netprobe/tasks/%s" % task.id).status_code, 403)
        client.force_authenticate(user=owner)
        self.assertEqual(client.get("/api/netprobe/tasks/%s" % task.id).status_code, 200)


class MethodEvidenceCacheTests(TestCase):
    def test_cache_reuses_result_and_singleflights_concurrent_callers(self):
        import threading
        import time
        from netprobe.services import executors

        executors.clear_method_evidence_cache()
        calls = []

        def factory():
            calls.append(1)
            time.sleep(0.1)
            return {"targetIp": "10.0.0.1", "status": "success"}

        key = ("route_path_analysis", "10.0.0.1", 2, 16)
        results = []

        def worker():
            results.append(executors._get_or_compute_method_evidence(key, factory))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(calls), 1)
        self.assertEqual(len(results), 4)
        self.assertTrue(all(item["status"] == "success" for item in results))
        # 再次调用直接命中缓存
        executors._get_or_compute_method_evidence(key, factory)
        self.assertEqual(len(calls), 1)
        executors.clear_method_evidence_cache()

    def test_clean_options_keeps_route_path_switch(self):
        from netprobe.services.executors import clean_dns_probe_options

        cleaned_fast = clean_dns_probe_options(
            "example.com",
            {"compare_with_trust": True, "trace_resolution_path": False, "authority_method_analysis": False, "route_path_analysis": False},
        )
        self.assertFalse(cleaned_fast["trace_resolution_path"])
        self.assertFalse(cleaned_fast["authority_method_analysis"])
        self.assertFalse(cleaned_fast["route_path_analysis"])

        cleaned_default = clean_dns_probe_options("example.com", {"compare_with_trust": True})
        self.assertTrue(cleaned_default["trace_resolution_path"])
        self.assertTrue(cleaned_default["authority_method_analysis"])
        self.assertTrue(cleaned_default["route_path_analysis"])


class TraceTransportTests(TestCase):
    def test_clean_options_preserves_trace_and_latency_transport(self):
        from netprobe.services.executors import clean_dns_probe_options

        cleaned = clean_dns_probe_options(
            "example.com",
            {"compare_with_trust": True, "trace_transport": "tcp", "latency_transport": "tcp"},
        )
        self.assertEqual(cleaned["trace_transport"], "tcp")
        self.assertEqual(cleaned["latency_transport"], "tcp")
        default = clean_dns_probe_options("example.com", {"compare_with_trust": True})
        self.assertEqual(default["trace_transport"], "udp")
        self.assertEqual(default["latency_transport"], "udp")

    def test_trace_resolution_path_uses_tcp_transport(self):
        from unittest import mock
        from netprobe.services import executors

        calls = []

        def fake_query(**kwargs):
            calls.append(kwargs)
            return {"rcode": "NOERROR", "error_kind": "", "answer": ["qq.com. 1 IN A 1.2.3.4"], "authority": [], "additional": [], "flags": {"aa": True}, "latency_ms": 1}

        with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query):
            trace = executors.trace_resolution_path("qq.com", timeout=2, root_servers=["198.41.0.4"], transport="tcp")
        self.assertEqual(trace["status"], "complete")
        self.assertTrue(calls)
        self.assertTrue(all(item["transport"] == "tcp" for item in calls))
