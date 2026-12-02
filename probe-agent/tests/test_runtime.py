import json
import os
import sys
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

import django


ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "probe-agent"))
sys.path.insert(0, str(ROOT_DIR / "drf_admin" / "apps"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "drf_admin.settings.local_demo")
django.setup()

from probe_agent.runtime import ProbeAgentRuntime


class FakeAsyncResult(object):
    def __init__(self, payload):
        self.payload = payload
        self.forgot = False

    def get(self, timeout=None, propagate=True):
        return self.payload

    def forget(self):
        self.forgot = True


class ProbeAgentRuntimeTests(TestCase):
    @patch("probe_agent.runtime.execute_probe_job.apply_async")
    def test_process_job_submits_job_to_celery_queue(self, apply_async_mock):
        runtime = ProbeAgentRuntime()
        runtime.runtime_config = {
            "topics": {
                "results": "probe/results",
                "status": "probe/status",
                "events": "probe/events",
            },
            "broker": {"qos": 1},
            "executionBackend": "celery",
            "celeryQueue": "probe-agent-demo",
            "celeryTaskTimeoutSec": 30,
        }
        runtime.client = Mock()
        apply_async_mock.return_value = FakeAsyncResult(
            {
                "jobId": "job-1",
                "startedAt": "2026-04-21T00:00:00Z",
                "finishedAt": "2026-04-21T00:00:01Z",
                "steps": [
                    {
                        "stepId": 1,
                        "sequence": 1,
                        "protocol": "dns",
                        "target": "example.com",
                        "success": True,
                        "resolvedTarget": "1.1.1.1",
                        "latencyMs": 6.2,
                        "resultCode": "NOERROR",
                        "errorCode": "",
                        "errorMessage": "",
                        "detail": {},
                        "rawPayload": {},
                        "startedAt": "2026-04-21T00:00:00Z",
                        "finishedAt": "2026-04-21T00:00:01Z",
                    },
                    {
                        "stepId": 2,
                        "sequence": 2,
                        "protocol": "dns",
                        "target": "example.org",
                        "success": False,
                        "resolvedTarget": "",
                        "latencyMs": None,
                        "resultCode": "",
                        "errorCode": "dns_failed",
                        "errorMessage": "timeout",
                        "detail": {},
                        "rawPayload": {},
                        "startedAt": "2026-04-21T00:00:00Z",
                        "finishedAt": "2026-04-21T00:00:01Z",
                    },
                ],
                "summary": {
                    "totalSteps": 2,
                    "successSteps": 1,
                    "failedSteps": 1,
                },
            }
        )

        runtime._process_job(
            {
                "jobId": "job-1",
                "steps": [
                    {"stepId": 1, "sequence": 1, "protocol": "dns", "target": "example.com", "options": {}},
                    {"stepId": 2, "sequence": 2, "protocol": "dns", "target": "example.org", "options": {}},
                ],
            }
        )

        self.assertEqual(apply_async_mock.call_count, 1)
        call = apply_async_mock.call_args_list[0]
        self.assertEqual(call.kwargs["queue"], "probe-agent-demo")
        self.assertEqual(call.kwargs["routing_key"], "probe-agent-demo")
        self.assertEqual(call.kwargs["kwargs"]["job_id"], "job-1")
        self.assertEqual(call.kwargs["kwargs"]["step_workers"], 2)

        result_call = next(
            call for call in runtime.client.publish.call_args_list if call.args[0] == "probe/results/job-1"
        )
        payload = json.loads(result_call.args[1])
        self.assertEqual(payload["summary"]["totalSteps"], 2)
        self.assertEqual(payload["summary"]["successSteps"], 1)
        self.assertEqual(payload["summary"]["failedSteps"], 1)
