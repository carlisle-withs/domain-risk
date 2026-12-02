from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APITestCase

from netprobe.models import (
    NetProbeBatchExecution,
    NetProbeBatchResult,
    NetProbeBatchTask,
    NetProbeExecution,
    NetProbeExecutionRegion,
    NetProbeNode,
    NetProbeRegion,
    NetProbeTask,
    ProbeAgent,
    ProbeJob,
)
from oauth.models import Users


class NetProbeQueryBudgetTests(APITestCase):
    def setUp(self):
        self.user = Users.objects.create_user(
            username="query-budget",
            password="pass123456",
            mobile="13800000018",
        )
        self.region, _ = NetProbeRegion.objects.get_or_create(
            code="global",
            defaults={
                "name": "Global",
                "display_order": 0,
                "is_active": True,
                "map_lng": 116.4,
                "map_lat": 39.9,
            },
        )
        self.node = NetProbeNode.objects.create(
            region=self.region,
            code="query-budget-node",
            name="Query Budget Node",
            queue_name="query-budget-node",
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_schedulable=True,
            capabilities_text='["http","ping","dns","mtr","traceroute"]',
        )
        self.client.force_authenticate(self.user)

    def test_task_list_query_count_is_stable_for_multiple_rows(self):
        for index in range(10):
            task = NetProbeTask.objects.create(
                mode=NetProbeTask.MODE_SCHEDULE,
                protocol=NetProbeTask.PROTOCOL_HTTP,
                target=f"https://task-{index}.example.com",
                target_display=f"task-{index}.example.com",
                created_by=self.user,
                source=NetProbeTask.SOURCE_USER,
                status=NetProbeTask.STATUS_SUCCESS,
            )
            task.set_region_codes(["global"])
            task.set_options({})
            task.save(update_fields=["region_codes_text", "options_text", "update_time"])
            execution = NetProbeExecution.objects.create(
                task=task,
                trigger_type=NetProbeExecution.TRIGGER_SCHEDULE,
                status=NetProbeExecution.STATUS_SUCCESS,
                finished_at=timezone.now(),
                success_region_count=1,
                total_region_count=1,
            )
            NetProbeExecutionRegion.objects.create(
                execution=execution,
                region=self.region,
                node=self.node,
                status=NetProbeExecutionRegion.STATUS_SUCCESS,
                success=True,
                latency_ms=12.3,
            )

        with CaptureQueriesContext(connection) as captured:
            response = self.client.get("/api/netprobe/tasks", {"mode": "schedule"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["total"], 10)
        self.assertLessEqual(len(captured.captured_queries), 8)

    def test_batch_task_list_query_count_is_stable_for_multiple_rows(self):
        for index in range(10):
            task = NetProbeBatchTask.objects.create(
                mode=NetProbeBatchTask.MODE_SCHEDULE,
                protocol=NetProbeTask.PROTOCOL_HTTP,
                input_mode=NetProbeBatchTask.INPUT_MODE_TEXT,
                created_by=self.user,
                status=NetProbeBatchTask.STATUS_SUCCESS,
                valid_target_count=1,
            )
            task.set_region_codes(["global"])
            task.set_options({})
            task.save(update_fields=["region_codes_text", "options_text", "update_time"])
            execution = NetProbeBatchExecution.objects.create(
                task=task,
                trigger_type=NetProbeBatchExecution.TRIGGER_SCHEDULE,
                status=NetProbeBatchExecution.STATUS_SUCCESS,
                finished_at=timezone.now(),
                success_count=1,
                failed_count=0,
            )
            NetProbeBatchResult.objects.create(
                execution=execution,
                target=f"batch-{index}.example.com",
                protocol=NetProbeTask.PROTOCOL_HTTP,
                region=self.region,
                node=self.node,
                status=NetProbeBatchResult.STATUS_SUCCESS,
                success=True,
                result_code="200",
                latency_ms=10.5,
            )

        with CaptureQueriesContext(connection) as captured:
            response = self.client.get("/api/netprobe/batch/tasks", {"mode": "schedule", "size": 10})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["total"], 10)
        self.assertLessEqual(len(captured.captured_queries), 8)

    def test_agent_list_query_count_is_stable_for_multiple_rows(self):
        for index in range(10):
            agent = ProbeAgent.objects.create(
                code=f"query-agent-{index}",
                node=self.node if index == 0 else None,
                status="online",
                is_enabled=True,
            )
            ProbeJob.objects.create(
                agent=agent,
                node=self.node,
                job_no=f"query-job-{index}",
                kind=ProbeJob.KIND_SINGLE,
                status=ProbeJob.STATUS_SUCCESS,
            )

        with CaptureQueriesContext(connection) as captured:
            response = self.client.get("/api/netprobe/agents")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data["data"]["results"]), 10)
        self.assertLessEqual(len(captured.captured_queries), 3)
