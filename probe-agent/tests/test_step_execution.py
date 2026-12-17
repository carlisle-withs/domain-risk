import os
import sys
from datetime import date, datetime
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import django


ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "probe-agent"))
sys.path.insert(0, str(ROOT_DIR / "drf_admin" / "apps"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "drf_admin.settings.local_demo")
django.setup()

from probe_agent.step_execution import execute_job_payload, execute_step_payload


class ProbeAgentStepExecutionTests(TestCase):
    @patch("probe_agent.step_execution.execute_probe")
    def test_execute_step_payload_shapes_probe_result(self, execute_probe_mock):
        execute_probe_mock.return_value = {
            "success": True,
            "resolved_target": "https://example.com",
            "latency_ms": 18.4,
            "result_code": "HTTP_OK",
            "error_code": "",
            "error_message": "",
            "detail": {"http_status": 200},
            "raw_payload": {"ok": True},
        }

        payload = execute_step_payload(
            {
                "stepId": 7,
                "sequence": 1,
                "protocol": "http",
                "target": "https://example.com",
                "options": {"timeout": 5},
            }
        )

        self.assertTrue(payload["success"])
        self.assertEqual(payload["stepId"], 7)
        self.assertEqual(payload["resolvedTarget"], "https://example.com")
        self.assertEqual(payload["latencyMs"], 18.4)
        self.assertEqual(payload["resultCode"], "HTTP_OK")
        self.assertEqual(payload["detail"], {"http_status": 200})

    @patch("probe_agent.step_execution.execute_probe")
    def test_execute_job_payload_shapes_parallel_job_result(self, execute_probe_mock):
        execute_probe_mock.side_effect = [
            {
                "success": True,
                "resolved_target": "1.1.1.1",
                "latency_ms": 9.6,
                "result_code": "NOERROR",
                "error_code": "",
                "error_message": "",
                "detail": {"observation_payload": {"observed_at": datetime(2026, 4, 21, 12, 0, 0)}},
                "raw_payload": {"day": date(2026, 4, 21)},
            },
            {
                "success": False,
                "resolved_target": "",
                "latency_ms": None,
                "result_code": "",
                "error_code": "dns_failed",
                "error_message": "timeout",
                "detail": {},
                "raw_payload": {},
            },
        ]

        payload = execute_job_payload(
            "job-1",
            [
                {"stepId": 7, "sequence": 1, "protocol": "dns", "target": "example.com", "options": {}},
                {"stepId": 8, "sequence": 2, "protocol": "dns", "target": "example.org", "options": {}},
            ],
            step_workers=2,
        )

        self.assertEqual(payload["jobId"], "job-1")
        self.assertEqual(payload["summary"]["totalSteps"], 2)
        self.assertEqual(payload["summary"]["successSteps"], 1)
        self.assertEqual(payload["summary"]["failedSteps"], 1)
        # 多步任务会做体积压缩：detail 只保留协议白名单字段（其中的时间已转成 ISO 字符串），
        # rawPayload 一律清空，避免批量任务把 MQTT 消息撑爆。
        self.assertEqual(payload["steps"][0]["detail"]["observation_payload"]["observed_at"], "2026-04-21T12:00:00")
        self.assertEqual(payload["steps"][0]["rawPayload"], {})
