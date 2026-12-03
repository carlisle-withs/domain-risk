import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase
from django.utils import timezone
from django_celery_beat.models import PeriodicTask
from rest_framework.exceptions import ValidationError
from rest_framework.test import APITestCase

from netprobe.models import NetProbeBatchExecution, NetProbeBatchResult, NetProbeBatchTask, NetProbeNode, NetProbeRegion
from netprobe.services.batch import BATCH_MAX_VALID_TARGETS, build_batch_probe_target, clean_batch_options, parse_batch_input
from netprobe.services.executors import clean_dns_probe_options
from netprobe.tasks import dispatch_batch_execution


User = get_user_model()


class BatchParsingServiceTests(TestCase):
    def test_parse_text_targets_tracks_valid_invalid_duplicate(self):
        payload = parse_batch_input(
            protocol="http",
            input_mode="text",
            targets_text="\n# comment\nExample.com\nbad_domain\nexample.com\napi.example.com.\n",
        )
        self.assertEqual(payload["stats"]["total_input_count"], 4)
        self.assertEqual(payload["stats"]["valid_target_count"], 2)
        self.assertEqual(payload["stats"]["invalid_target_count"], 1)
        self.assertEqual(payload["stats"]["duplicate_count"], 1)
        valid_items = [item for item in payload["records"] if item["input_status"] == "valid"]
        self.assertEqual(valid_items[0]["normalized_target"], "example.com")
        self.assertEqual(valid_items[1]["normalized_target"], "api.example.com")

    def test_parse_text_targets_enforces_valid_target_limit(self):
        self.assertIsNotNone(BATCH_MAX_VALID_TARGETS)
        with self.assertRaises(ValidationError):
            parse_batch_input(
                protocol="dns",
                input_mode="text",
                targets_text="\n".join("host%d.example.com" % index for index in range(BATCH_MAX_VALID_TARGETS + 1)),
            )
        payload = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="bad_domain\n"
            + "\n".join("host%d.example.com" % index for index in range(BATCH_MAX_VALID_TARGETS))
            + "\nhost0.example.com",
        )
        self.assertEqual(payload["stats"]["valid_target_count"], BATCH_MAX_VALID_TARGETS)
        self.assertEqual(payload["stats"]["invalid_target_count"], 1)
        self.assertEqual(payload["stats"]["duplicate_count"], 1)

    def test_parse_csv_prefers_domain_header(self):
        upload = SimpleUploadedFile(
            "domains.csv",
            b"domain,owner\nexample.com,ops\napi.example.com,api\n",
            content_type="text/csv",
        )
        payload = parse_batch_input(protocol="dns", input_mode="file", uploaded_file=upload)
        self.assertEqual(payload["stats"]["valid_target_count"], 2)
        self.assertEqual(payload["records"][0]["normalized_target"], "example.com")
        self.assertEqual(payload["records"][1]["normalized_target"], "api.example.com")

    def test_parse_txt_file_supports_utf8_sig(self):
        upload = SimpleUploadedFile(
            "domains.txt",
            "\ufeffexample.com\napi.example.com\n".encode("utf-8"),
            content_type="text/plain",
        )
        payload = parse_batch_input(protocol="http", input_mode="file", uploaded_file=upload)
        self.assertEqual(payload["stats"]["valid_target_count"], 2)

    def test_http_batch_target_uses_https_scheme(self):
        self.assertEqual(build_batch_probe_target("http", "example.com"), "https://example.com")
        self.assertEqual(build_batch_probe_target("ping", "example.com"), "example.com")
        self.assertEqual(build_batch_probe_target("dns", "example.com"), "example.com")

    def test_all_protocol_options_merge_defaults(self):
        payload = clean_batch_options("all", {"http": {"timeout": 5}, "ping": {"count": 3}})
        self.assertEqual(payload["http"]["timeout"], 5)
        self.assertEqual(payload["http"]["method"], "GET")
        self.assertEqual(payload["ping"]["count"], 3)
        self.assertEqual(payload["dns"]["record_type"], "A")
        self.assertEqual(payload["mtr"]["max_hops"], 20)
        self.assertEqual(payload["traceroute"]["query_count"], 3)


class BatchDnsOptionsTests(SimpleTestCase):
    def test_dns_batch_options_do_not_carry_placeholder_query_plan(self):
        # 批量 options 借占位域名补全默认值；查询计划必须留到执行时按每个真实目标生成
        for payload in (clean_batch_options("dns", {"resolver": "223.5.5.5", "record_type": "A"}), clean_batch_options("all", {})["dns"]):
            self.assertEqual(payload["record_type"], "A")
            self.assertNotIn("query_plan", payload)
            self.assertNotIn("zone_domain", payload)

    def test_each_batch_target_gets_its_own_query_plan(self):
        options = clean_batch_options("dns", {"resolver": "223.5.5.5", "record_type": "A"})
        plan_names = [
            clean_dns_probe_options(target, options)["query_plan"][0]["query_name"]
            for target in ("www.bupt.edu.cn", "www.baidu.com", "no-such-host-zz9.invalid")
        ]
        self.assertEqual(plan_names, ["www.bupt.edu.cn", "www.baidu.com", "no-such-host-zz9.invalid"])


class BatchApiTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="batch-user", password="test-pass-123")

    @staticmethod
    def ensure_region_node(region_code, node_code):
        region = NetProbeRegion.objects.get(code=region_code)
        return NetProbeNode.objects.create(
            region=region,
            code=node_code,
            name=node_code,
            queue_name=node_code,
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_default=False,
            is_schedulable=True,
            capabilities_text='["http","ping","dns","mtr","traceroute"]',
        )

    @staticmethod
    def unwrap(response):
        body = response.json()
        return body.get("data", body)

    @staticmethod
    def fake_batch_probe(protocol, normalized_target, options, region=None, node=None):
        if protocol == "http":
            if normalized_target == "api.example.com":
                return {
                    "success": False,
                    "status": "failed",
                    "resolved_target": normalized_target,
                    "latency_ms": 42.4,
                    "error_code": "http_status_error",
                    "error_message": "HTTP 返回状态异常",
                    "raw_payload": {"target": normalized_target},
                    "detail": {
                        "url": "https://%s" % normalized_target,
                        "http_status": 503,
                        "total_ms": 42.4,
                        "redirect_count": 0,
                        "body_size": 0,
                        "response_headers_text": "{}",
                        "tls_info_text": "{}",
                    },
                }
            return {
                "success": True,
                "status": "success",
                "resolved_target": normalized_target,
                "latency_ms": 15.2,
                "error_code": "",
                "error_message": "",
                "raw_payload": {"target": normalized_target},
                "detail": {
                    "url": "https://%s" % normalized_target,
                    "http_status": 200,
                    "total_ms": 15.2,
                    "redirect_count": 1,
                    "body_size": 128,
                    "response_headers_text": "{\"server\": \"test\"}",
                    "tls_info_text": "{\"is_https\": true}",
                },
            }
        if protocol == "dns":
            return {
                "success": normalized_target != "bad.example.com",
                "status": "success" if normalized_target != "bad.example.com" else "failed",
                "resolved_target": "1.1.1.1" if normalized_target != "bad.example.com" else normalized_target,
                "latency_ms": 8.6,
                "error_code": "" if normalized_target != "bad.example.com" else "dns_failed",
                "error_message": "" if normalized_target != "bad.example.com" else "DNS 无有效答案",
                "raw_payload": {"target": normalized_target},
                "detail": {
                    "resolver_ip": "8.8.8.8",
                    "record_type": "A",
                    "rcode": "NOERROR" if normalized_target != "bad.example.com" else "NXDOMAIN",
                    "query_ms": 8.6,
                    "answers_text": "[\"1.1.1.1\"]" if normalized_target != "bad.example.com" else "[]",
                    "authority_text": "[]",
                    "additional_text": "[]",
                    "resolved_ips_text": "[\"1.1.1.1\"]" if normalized_target != "bad.example.com" else "[]",
                    "cname_chain_text": "[]",
                },
            }
        if protocol == "ping":
            return {
                "success": True,
                "status": "success",
                "resolved_target": normalized_target,
                "latency_ms": 12.8,
                "error_code": "",
                "error_message": "",
                "raw_payload": {"target": normalized_target},
                "detail": {
                    "sent_count": 4,
                    "recv_count": 4,
                    "loss_pct": 0,
                    "min_ms": 10.2,
                    "avg_ms": 12.8,
                    "max_ms": 17.4,
                    "mdev_ms": 2.1,
                    "ttl": 56,
                    "raw_output_text": "PING OK",
                },
            }
        if protocol == "mtr":
            return {
                "success": True,
                "status": "success",
                "resolved_target": "1.1.1.1",
                "latency_ms": 23.4,
                "error_code": "",
                "error_message": "",
                "raw_payload": {"target": normalized_target},
                "detail": {
                    "max_hops": 20,
                    "probe_count": 3,
                    "hop_count": 5,
                    "destination_reached": True,
                    "packet_loss_pct": 0,
                    "best_latency_ms": 20.1,
                    "avg_latency_ms": 23.4,
                    "worst_latency_ms": 27.2,
                    "jitter_ms": 2.5,
                    "hops_text": "[{\"hop\": 1, \"address\": \"10.0.0.1\"}]",
                    "raw_output_text": "MTR OK",
                },
            }
        return {
            "success": True,
            "status": "success",
            "resolved_target": "1.1.1.1",
            "latency_ms": 34.1,
            "error_code": "",
            "error_message": "",
            "raw_payload": {"target": normalized_target},
            "detail": {
                "max_hops": 20,
                "query_count": 3,
                "hop_count": 6,
                "destination_reached": True,
                "resolved_ip": "1.1.1.1",
                "hops_text": "[{\"hop\": 1, \"address\": \"10.0.0.1\"}]",
                "raw_output_text": "TRACEROUTE OK",
            },
        }

    def test_batch_task_requires_login(self):
        response = self.client.post(
            "/api/netprobe/batch/tasks",
            {"protocol": "http", "input_mode": "text", "targets_text": "example.com"},
            format="multipart",
        )
        self.assertEqual(response.status_code, 403)

    @patch("netprobe.views.enqueue_batch_execution")
    def test_create_text_batch_task_and_query_results(self, enqueue_mock):
        enqueue_mock.return_value.id = "test-worker"
        self.client.force_authenticate(self.user)
        response = self.client.post(
            "/api/netprobe/batch/tasks",
            {
                "protocol": "http",
                "input_mode": "text",
                "regions": ["global"],
                "targets_text": "example.com\nbad_domain\nexample.com\napi.example.com\n",
                "options": json.dumps({"method": "GET", "timeout": 5}),
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 201)
        payload = self.unwrap(response)
        self.assertEqual(payload["inputStats"]["validTargetCount"], 2)
        self.assertEqual(payload["inputStats"]["invalidTargetCount"], 1)
        self.assertEqual(payload["inputStats"]["duplicateCount"], 1)
        enqueue_mock.assert_called_once()

        execution_id = payload["executionId"]
        with patch("netprobe.tasks.run_batch_target_probe", side_effect=self.fake_batch_probe):
            result = dispatch_batch_execution(execution_id)
        self.assertEqual(result["status"], NetProbeBatchExecution.STATUS_PARTIAL)

        task = NetProbeBatchTask.objects.get(id=payload["taskId"])
        self.assertEqual(task.status, NetProbeBatchTask.STATUS_PARTIAL)

        detail_response = self.client.get(f"/api/netprobe/batch/executions/{execution_id}")
        self.assertEqual(detail_response.status_code, 200)
        detail_payload = self.unwrap(detail_response)
        self.assertEqual(detail_payload["overview"]["successCount"], 1)
        self.assertEqual(detail_payload["overview"]["failedCount"], 1)
        self.assertEqual(len(detail_payload["invalidTargets"]), 1)
        self.assertEqual(len(detail_payload["duplicateTargets"]), 1)

        list_response = self.client.get(
            f"/api/netprobe/batch/executions/{execution_id}/results",
            {"status": "failed", "sort": "latency_desc"},
        )
        self.assertEqual(list_response.status_code, 200)
        list_payload = self.unwrap(list_response)
        self.assertEqual(list_payload["total"], 1)
        self.assertEqual(list_payload["results"][0]["target"], "api.example.com")

        result_id = NetProbeBatchResult.objects.get(target="example.com").id
        result_response = self.client.get(f"/api/netprobe/batch/results/{result_id}")
        self.assertEqual(result_response.status_code, 200)
        result_payload = self.unwrap(result_response)
        self.assertEqual(result_payload["resultCode"], "200")
        self.assertEqual(result_payload["detail"]["url"], "https://example.com")
        self.assertEqual(result_payload["protocol"], "http")

    @patch("netprobe.views.enqueue_batch_execution")
    def test_create_all_batch_task_and_filter_by_protocol(self, enqueue_mock):
        enqueue_mock.return_value.id = "test-worker"
        self.client.force_authenticate(self.user)
        response = self.client.post(
            "/api/netprobe/batch/tasks",
            {
                "protocol": "all",
                "input_mode": "text",
                "regions": ["global"],
                "targets_text": "example.com\napi.example.com\n",
                "options": json.dumps({"http": {"timeout": 5}, "ping": {"count": 2}}),
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 201)
        payload = self.unwrap(response)
        self.assertEqual(payload["task"]["protocol"], "all")
        enqueue_mock.assert_called_once()

        execution_id = payload["executionId"]
        with patch("netprobe.tasks.run_batch_target_probe", side_effect=self.fake_batch_probe):
            result = dispatch_batch_execution(execution_id)
        self.assertEqual(result["status"], NetProbeBatchExecution.STATUS_PARTIAL)

        detail_response = self.client.get(f"/api/netprobe/batch/executions/{execution_id}")
        self.assertEqual(detail_response.status_code, 200)
        detail_payload = self.unwrap(detail_response)
        self.assertEqual(detail_payload["overview"]["successCount"], 9)
        self.assertEqual(detail_payload["overview"]["failedCount"], 1)
        self.assertEqual(detail_payload["overview"]["totalCheckCount"], 10)
        self.assertEqual(len(detail_payload["task"]["expandedProtocols"]), 5)

        list_response = self.client.get(
            f"/api/netprobe/batch/executions/{execution_id}/results",
            {"protocol": "ping", "sort": "latest"},
        )
        self.assertEqual(list_response.status_code, 200)
        list_payload = self.unwrap(list_response)
        self.assertEqual(list_payload["total"], 2)
        self.assertEqual({item["protocol"] for item in list_payload["results"]}, {"ping"})

        result_id = NetProbeBatchResult.objects.filter(protocol="traceroute").first().id
        result_response = self.client.get(f"/api/netprobe/batch/results/{result_id}")
        self.assertEqual(result_response.status_code, 200)
        result_payload = self.unwrap(result_response)
        self.assertEqual(result_payload["protocol"], "traceroute")
        self.assertEqual(result_payload["detail"]["resolvedIp"], "1.1.1.1")

    @patch("netprobe.views.enqueue_batch_execution")
    def test_create_csv_batch_task(self, enqueue_mock):
        enqueue_mock.return_value.id = "test-worker"
        self.client.force_authenticate(self.user)
        upload = SimpleUploadedFile(
            "batch.csv",
            b"target,owner\nexample.com,ops\nbad.example.com,ops\n",
            content_type="text/csv",
        )
        response = self.client.post(
            "/api/netprobe/batch/tasks",
            {
                "protocol": "dns",
                "input_mode": "file",
                "regions": ["global"],
                "file": upload,
                "options": json.dumps({"resolver": "8.8.8.8", "record_type": "A"}),
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 201)
        payload = self.unwrap(response)
        self.assertEqual(payload["task"]["protocol"], "dns")
        self.assertEqual(payload["inputStats"]["validTargetCount"], 2)
        enqueue_mock.assert_called_once()

    def test_create_schedule_batch_task_and_run_by_task_id(self):
        self.client.force_authenticate(self.user)
        response = self.client.post(
            "/api/netprobe/batch/tasks",
            {
                "mode": "schedule",
                "protocol": "all",
                "input_mode": "text",
                "regions": ["global"],
                "targets_text": "example.com\napi.example.com\n",
                "schedule": "*/5 * * * *",
                "options": json.dumps({"http": {"timeout": 5}, "ping": {"count": 2}}),
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 201)
        payload = self.unwrap(response)
        self.assertEqual(payload["task"]["mode"], "schedule")
        self.assertIsNone(payload["executionId"])

        task = NetProbeBatchTask.objects.get(id=payload["taskId"])
        self.assertEqual(task.protocol, "all")
        self.assertTrue(PeriodicTask.objects.filter(name=f"netprobe-batch-{task.task_no}").exists())

        list_response = self.client.get("/api/netprobe/batch/tasks", {"mode": "schedule"})
        self.assertEqual(list_response.status_code, 200)
        list_payload = self.unwrap(list_response)
        self.assertEqual(list_payload["total"], 1)

        with patch("netprobe.tasks.run_batch_target_probe", side_effect=self.fake_batch_probe):
            result = dispatch_batch_execution(task_id=task.id, trigger_type=NetProbeBatchExecution.TRIGGER_SCHEDULE)
        self.assertEqual(result["status"], NetProbeBatchExecution.STATUS_PARTIAL)

        task.refresh_from_db()
        self.assertIsNotNone(task.last_run_at)
        self.assertIsNotNone(task.next_run_at)

        history_response = self.client.get(f"/api/netprobe/batch/tasks/{task.id}/executions")
        self.assertEqual(history_response.status_code, 200)
        history_payload = self.unwrap(history_response)
        self.assertEqual(history_payload["results"][0]["triggerType"], NetProbeBatchExecution.TRIGGER_SCHEDULE)

        patch_response = self.client.patch(
            f"/api/netprobe/batch/tasks/{task.id}",
            {"is_enabled": "False", "schedule": "*/10 * * * *"},
            format="multipart",
        )
        self.assertEqual(patch_response.status_code, 200)
        patch_payload = self.unwrap(patch_response)
        self.assertFalse(patch_payload["isEnabled"])

    def test_list_batch_tasks_supports_pagination_and_date_range(self):
        self.client.force_authenticate(self.user)
        base_time = timezone.now()
        for index in range(3):
            task = NetProbeBatchTask.objects.create(
                task_no=f"history-page-{index}",
                mode=NetProbeBatchTask.MODE_ONCE,
                protocol="dns",
                input_mode=NetProbeBatchTask.INPUT_MODE_TEXT,
                status=NetProbeBatchTask.STATUS_SUCCESS,
                created_by=self.user,
                valid_target_count=1,
            )
            task.set_region_codes(["global"])
            task.create_time = base_time - timezone.timedelta(days=index)
            task.save(update_fields=["region_codes_text", "create_time", "update_time"])

        page_response = self.client.get("/api/netprobe/batch/tasks", {"page": 2, "size": 1})
        self.assertEqual(page_response.status_code, 200)
        page_payload = self.unwrap(page_response)
        self.assertEqual(page_payload["total"], 3)
        self.assertEqual(len(page_payload["results"]), 1)
        self.assertEqual(page_payload["results"][0]["taskNo"], "history-page-1")

        target_date = (base_time - timezone.timedelta(days=1)).date().isoformat()
        range_response = self.client.get(
            "/api/netprobe/batch/tasks",
            {"start_date": target_date, "end_date": target_date, "size": 10},
        )
        self.assertEqual(range_response.status_code, 200)
        range_payload = self.unwrap(range_response)
        self.assertEqual(range_payload["total"], 1)
        self.assertEqual(range_payload["results"][0]["taskNo"], "history-page-1")

    @patch("netprobe.views.enqueue_batch_execution")
    def test_batch_task_uses_selected_regions_instead_of_global_hardcode(self, enqueue_mock):
        enqueue_mock.return_value.id = "test-worker"
        self.client.force_authenticate(self.user)
        self.ensure_region_node("east", "east-node")
        response = self.client.post(
            "/api/netprobe/batch/tasks",
            {
                "protocol": "dns",
                "input_mode": "text",
                "regions": ["east"],
                "targets_text": "example.com\n",
                "options": json.dumps({"resolver": "8.8.8.8", "record_type": "A"}),
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 201)
        payload = self.unwrap(response)
        self.assertEqual(payload["task"]["regions"], ["east"])
        enqueue_mock.assert_called_once()

        execution_id = payload["executionId"]
        with patch("netprobe.tasks.run_batch_target_probe", side_effect=self.fake_batch_probe):
            result = dispatch_batch_execution(execution_id)
        self.assertEqual(result["status"], NetProbeBatchExecution.STATUS_SUCCESS)

        detail_response = self.client.get(f"/api/netprobe/batch/executions/{execution_id}")
        self.assertEqual(detail_response.status_code, 200)
        detail_payload = self.unwrap(detail_response)
        self.assertEqual(detail_payload["task"]["regions"], ["east"])
        self.assertEqual(detail_payload["regionSummary"], "华东")

        list_response = self.client.get(f"/api/netprobe/batch/executions/{execution_id}/results")
        self.assertEqual(list_response.status_code, 200)
        list_payload = self.unwrap(list_response)
        self.assertEqual(list_payload["total"], 1)
        self.assertEqual(list_payload["results"][0]["regionName"], "华东")
