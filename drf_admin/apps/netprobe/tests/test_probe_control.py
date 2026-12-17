import datetime
import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APITestCase

from netprobe.models import (
    NetProbeBatchExecution,
    NetProbeBatchResult,
    NetProbeBatchTarget,
    NetProbeBatchTask,
    NetProbeExecution,
    NetProbeHttpResult,
    NetProbeNode,
    NetProbeRegion,
    NetProbeTask,
    ProbeAgent,
    ProbeJob,
    ProbeJobStep,
)
from netprobe.services.batch import create_batch_task_with_execution, parse_batch_input
from netprobe.services.probe_control import (
    ACTIVE_JOB_STATUSES,
    PROBE_JOB_STATUS_PUBLISHED,
    apply_probe_job_result,
    handle_agent_status_message,
    mark_probe_job_published,
    requeue_stale_probe_jobs,
)
from netprobe.services.scheduling import build_execution
from netprobe.tasks import dispatch_batch_execution, dispatch_probe_execution


User = get_user_model()


def ensure_region():
    region, _ = NetProbeRegion.objects.get_or_create(
        code="global",
        defaults={
            "name": "Global",
            "display_order": 0,
            "is_active": True,
            "map_lng": 116.4,
            "map_lat": 39.9,
        },
    )
    return region


def create_mqtt_node_agent():
    region = ensure_region()
    node, _ = NetProbeNode.objects.update_or_create(
        code="probe-demo-agent",
        defaults={
            "region": region,
            "name": "probe-demo-agent",
            "queue_name": "mqtt:demo-agent",
            "transport": "mqtt",
            "status": NetProbeNode.STATUS_ONLINE,
            "is_default": True,
            "is_schedulable": True,
            "agent_ref": "demo-agent",
            "broker_client_id": "probe-demo-agent",
            "capabilities_text": json.dumps(["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False),
            "last_heartbeat": timezone.now(),
        },
    )
    agent, _ = ProbeAgent.objects.update_or_create(
        code="demo-agent",
        defaults={
            "node": node,
            "runtime": "linux-docker",
            "version": "0.1.0",
            "broker_client_id": "probe-demo-agent",
            "certificate_fingerprint": "fingerprint-001",
            "certificate_subject": "CN=demo-agent",
            "status": "online",
            "is_enabled": True,
            "capabilities_text": json.dumps(["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False),
            "runtime_meta_text": "{}",
            "last_seen_at": timezone.now(),
            "last_event_at": timezone.now(),
        },
    )
    return region, node, agent


class ProbeControlApiTests(APITestCase):
    @staticmethod
    def unwrap(response):
        body = response.json()
        return body.get("data", body)

    @override_settings(PROBE_ALLOW_INSECURE_LOCAL_REGISTER=True)
    def test_probe_agent_register_creates_node_and_agent(self):
        response = self.client.post(
            "/api/probe-agents/register",
            {
                "agent_code": "register-agent",
                "version": "1.2.3",
                "region": "global",
                "runtime": "linux-docker",
                "capabilities": ["http", "dns"],
                "broker_client_id": "probe-register-agent",
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        payload = self.unwrap(response)
        self.assertEqual(payload["agentCode"], "register-agent")
        self.assertEqual(payload["topics"]["jobs"], "probe/jobs/register-agent")
        agent = ProbeAgent.objects.get(code="register-agent")
        self.assertEqual(agent.status, "online")
        self.assertEqual(agent.node.transport, "mqtt")
        self.assertEqual(agent.node.agent_ref, "register-agent")

    @override_settings(PROBE_REGISTER_SHARED_TOKEN="probe-token", PROBE_ALLOW_INSECURE_LOCAL_REGISTER=False)
    def test_probe_agent_register_accepts_shared_token_without_mtls(self):
        response = self.client.post(
            "/api/probe-agents/register",
            {
                "agent_code": "token-agent",
                "version": "1.0.0",
                "region": "global",
                "runtime": "linux-docker",
                "capabilities": ["http"],
            },
            format="json",
            HTTP_X_PROBE_TOKEN="probe-token",
        )
        self.assertEqual(response.status_code, 200)
        payload = self.unwrap(response)
        self.assertEqual(payload["agentCode"], "token-agent")
        self.assertEqual(ProbeAgent.objects.get(code="token-agent").certificate_subject, "CN=probe-token")

    def setUp(self):
        ensure_region()
        self.user = User.objects.create_user(username="probe-user", password="test-pass-123")

    @patch("netprobe.views.dispatch_probe_execution.delay")
    def test_once_mtr_task_defaults_to_complete_on_unreached(self, dispatch_mock):
        response = self.client.post(
            "/api/netprobe/tasks",
            {
                "mode": "once",
                "protocol": "mtr",
                "target": "example.com",
                "regions": ["global"],
                "options": {
                    "max_hops": 5,
                    "query_count": 1,
                    "timeout": 1,
                    "numeric": True,
                },
            },
            format="json",
        )
        self.assertEqual(response.status_code, 201)
        task = NetProbeTask.objects.latest("id")
        self.assertTrue(task.options.get("complete_on_unreached"))
        dispatch_mock.assert_called_once()


class ProbeControlServiceTests(TestCase):
    def setUp(self):
        self.region, self.node, self.agent = create_mqtt_node_agent()
        self.user = User.objects.create_user(username="probe-owner", password="test-pass-123")

    def test_dispatch_single_execution_to_mqtt_creates_job_and_apply_result(self):
        task = NetProbeTask.objects.create(
            mode=NetProbeTask.MODE_ONCE,
            protocol=NetProbeTask.PROTOCOL_HTTP,
            target="https://example.com",
            target_display="example.com",
            created_by=self.user,
            source=NetProbeTask.SOURCE_USER,
        )
        task.set_region_codes(["global"])
        task.set_options({"method": "GET", "timeout": 5, "follow_redirects": True, "verify_tls": True})
        task.save(update_fields=["region_codes_text", "options_text", "update_time"])
        execution = build_execution(task)

        result = dispatch_probe_execution(execution.id)
        self.assertEqual(result["remoteJobs"], 1)
        execution.refresh_from_db()
        self.assertEqual(execution.status, NetProbeExecution.STATUS_RUNNING)

        job = ProbeJob.objects.get(execution_region__execution=execution)
        step = job.steps.get()
        apply_probe_job_result(
            {
                "jobId": job.job_no,
                "agentCode": self.agent.code,
                "startedAt": timezone.now().isoformat(),
                "finishedAt": timezone.now().isoformat(),
                "steps": [
                    {
                        "stepId": step.id,
                        "sequence": 1,
                        "success": True,
                        "resolvedTarget": "https://example.com",
                        "latencyMs": 12.3,
                        "detail": {
                            "url": "https://example.com",
                            "method": "GET",
                            "http_status": 200,
                            "dns_ms": None,
                            "connect_ms": None,
                            "ttfb_ms": 12.3,
                            "total_ms": 12.3,
                            "redirect_count": 0,
                            "body_size": 128,
                            "response_headers_text": "{}",
                            "tls_info_text": "{}",
                        },
                        "rawPayload": {"ok": True},
                    }
                ],
                "summary": {"successSteps": 1},
            }
        )

        execution.refresh_from_db()
        self.assertEqual(execution.status, NetProbeExecution.STATUS_SUCCESS)
        self.assertEqual(NetProbeHttpResult.objects.filter(execution_region__execution=execution).count(), 1)
        self.assertEqual(job.steps.get().status, ProbeJobStep.STATUS_SUCCESS)

    @patch("netprobe.tasks.execute_probe")
    @override_settings(NETPROBE_SINGLE_EXECUTION_MODE="local")
    def test_dispatch_single_execution_can_force_controller_local_mode(self, execute_probe_mock):
        NetProbeNode.objects.create(
            region=self.region,
            code="local-single-node",
            name="local-single-node",
            queue_name="netprobe_default",
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_default=True,
            is_schedulable=True,
            capabilities_text=json.dumps(["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False),
            last_heartbeat=timezone.now(),
        )
        execute_probe_mock.return_value = {
            "success": True,
            "status": "success",
            "resolved_target": "https://example.com",
            "latency_ms": 18.5,
            "error_code": "",
            "error_message": "",
            "raw_payload": {"ok": True},
            "detail": {
                "url": "https://example.com",
                "method": "GET",
                "http_status": 200,
                "dns_ms": None,
                "connect_ms": None,
                "ttfb_ms": 18.5,
                "total_ms": 18.5,
                "redirect_count": 0,
                "body_size": 128,
                "response_headers_text": "{}",
                "tls_info_text": "{}",
            },
        }
        task = NetProbeTask.objects.create(
            mode=NetProbeTask.MODE_ONCE,
            protocol=NetProbeTask.PROTOCOL_HTTP,
            target="https://example.com",
            target_display="example.com",
            created_by=self.user,
            source=NetProbeTask.SOURCE_USER,
        )
        task.set_region_codes(["global"])
        task.set_options({"method": "GET", "timeout": 5, "follow_redirects": True, "verify_tls": True})
        task.save(update_fields=["region_codes_text", "options_text", "update_time"])
        execution = build_execution(task)

        result = dispatch_probe_execution(execution.id)

        execution.refresh_from_db()
        region_result = execution.region_results.get()
        self.assertEqual(result["remoteJobs"], 0)
        self.assertEqual(execution.status, NetProbeExecution.STATUS_SUCCESS)
        self.assertEqual(region_result.node.transport, "local")
        self.assertEqual(ProbeJob.objects.filter(execution_region__execution=execution).count(), 0)
        execute_probe_mock.assert_called_once()

    @override_settings(PROBE_JOB_CHUNK_SIZE=4)
    def test_dispatch_batch_all_to_mqtt_creates_chunked_jobs(self):
        parsed_input = parse_batch_input(
            protocol="all",
            input_mode="text",
            targets_text="example.com\napi.example.com\nopenai.com\n",
        )
        task, execution = create_batch_task_with_execution(
            protocol="all",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )
        result = dispatch_batch_execution(execution.id)
        self.assertEqual(result["remoteJobs"], 4)
        self.assertEqual(ProbeJob.objects.filter(batch_execution=execution).count(), 4)
        self.assertEqual(ProbeJobStep.objects.filter(job__batch_execution=execution).count(), 15)
        execution.refresh_from_db()
        self.assertEqual(execution.status, NetProbeBatchExecution.STATUS_RUNNING)
        self.assertEqual(task.executions.count(), 1)

    @patch("netprobe.tasks.run_batch_target_probe")
    @override_settings(PROBE_JOB_CHUNK_SIZE=8, NETPROBE_BATCH_EXECUTION_MODE="hybrid")
    def test_dispatch_batch_prefers_remote_probe_in_hybrid_mode(self, local_probe_mock):
        local_probe_mock.return_value = {
            "success": True,
            "status": "success",
            "resolved_target": "1.1.1.1",
            "latency_ms": 6.4,
            "error_code": "",
            "error_message": "",
            "raw_payload": {"target": "local"},
            "detail": {
                "resolver_ip": "8.8.8.8",
                "record_type": "A",
                "rcode": "NOERROR",
                "query_ms": 6.4,
                "answers_text": "[\"1.1.1.1\"]",
                "authority_text": "[]",
                "additional_text": "[]",
                "resolved_ips_text": "[\"1.1.1.1\"]",
                "cname_chain_text": "[]",
            },
        }
        NetProbeNode.objects.create(
            region=self.region,
            code="local-batch-node",
            name="local-batch-node",
            queue_name="local-batch-node",
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_default=True,
            is_schedulable=True,
            capabilities_text=json.dumps(["dns"], ensure_ascii=False),
            last_heartbeat=timezone.now(),
        )
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="example.com\napi.example.com\nopenai.com\ncloudflare.com\nbaidu.com\n",
        )
        _task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )

        result = dispatch_batch_execution(execution.id)

        self.assertEqual(result["remoteJobs"], 1)
        self.assertEqual(ProbeJob.objects.filter(batch_execution=execution).count(), 1)
        self.assertEqual(NetProbeBatchResult.objects.filter(execution=execution).count(), 0)
        local_probe_mock.assert_not_called()

    @patch("netprobe.services.probe_control.dispatch_probe_job_via_celery")
    @override_settings(
        PROBE_JOB_CHUNK_SIZE=8,
        NETPROBE_BATCH_EXECUTION_MODE="hybrid",
        NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND="celery",
    )
    def test_dispatch_batch_can_directly_send_remote_jobs_via_celery(self, dispatch_probe_job_mock):
        dispatch_probe_job_mock.side_effect = lambda job, agent=None: mark_probe_job_published(job)
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="example.com\napi.example.com\nopenai.com\ncloudflare.com\nbaidu.com\n",
        )
        _task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )

        result = dispatch_batch_execution(execution.id)

        self.assertEqual(result["remoteJobs"], 1)
        job = ProbeJob.objects.get(batch_execution=execution)
        self.assertEqual(job.status, ProbeJob.STATUS_PUBLISHED)
        self.assertTrue(job.publish_topic.startswith("celery://"))
        self.assertEqual(job.summary.get("dispatchBackend"), "celery")
        dispatch_probe_job_mock.assert_called_once()

    @patch("netprobe.services.probe_control.dispatch_probe_job_via_celery")
    @patch("netprobe.tasks.run_batch_target_probe")
    @override_settings(
        PROBE_JOB_CHUNK_SIZE=8,
        NETPROBE_BATCH_EXECUTION_MODE="mixed",
        NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND="celery",
        NETPROBE_BATCH_REMOTE_NODE_WEIGHT=1,
        NETPROBE_BATCH_LOCAL_NODE_WEIGHT=1,
        NETPROBE_BATCH_LOCAL_MAX_WORKERS=8,
    )
    def test_dispatch_batch_can_split_work_between_controller_and_probe_in_mixed_mode(
        self,
        local_probe_mock,
        dispatch_probe_job_mock,
    ):
        dispatch_probe_job_mock.side_effect = lambda job, agent=None: mark_probe_job_published(job)
        local_probe_mock.return_value = {
            "success": True,
            "status": "success",
            "resolved_target": "1.1.1.1",
            "latency_ms": 5.8,
            "error_code": "",
            "error_message": "",
            "raw_payload": {"target": "local-mixed"},
            "detail": {
                "resolver_ip": "8.8.8.8",
                "record_type": "A",
                "rcode": "NOERROR",
                "query_ms": 5.8,
                "answers_text": "[\"1.1.1.1\"]",
                "authority_text": "[]",
                "additional_text": "[]",
                "resolved_ips_text": "[\"1.1.1.1\"]",
                "cname_chain_text": "[]",
            },
        }
        NetProbeNode.objects.create(
            region=self.region,
            code="local-mixed-node",
            name="local-mixed-node",
            queue_name="local-mixed-node",
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_default=True,
            is_schedulable=True,
            capabilities_text=json.dumps(["dns"], ensure_ascii=False),
            last_heartbeat=timezone.now(),
        )
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="example.com\napi.example.com\nopenai.com\ncloudflare.com\n",
        )
        _task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )

        result = dispatch_batch_execution(execution.id)

        self.assertEqual(result["remoteJobs"], 1)
        self.assertEqual(ProbeJob.objects.filter(batch_execution=execution).count(), 1)
        self.assertEqual(NetProbeBatchResult.objects.filter(execution=execution).count(), 2)
        self.assertEqual(local_probe_mock.call_count, 2)
        dispatch_probe_job_mock.assert_called_once()
        remote_job = ProbeJob.objects.get(batch_execution=execution)
        self.assertTrue(remote_job.publish_topic.startswith("celery://"))
        self.assertEqual(remote_job.status, ProbeJob.STATUS_PUBLISHED)

    @patch("netprobe.tasks.run_batch_target_probe")
    @override_settings(
        PROBE_JOB_CHUNK_SIZE=8,
        NETPROBE_BATCH_EXECUTION_MODE="mixed",
        NETPROBE_BATCH_REMOTE_NODE_WEIGHT=1,
        NETPROBE_BATCH_LOCAL_NODE_WEIGHT=1,
        NETPROBE_BATCH_LOCAL_MAX_WORKERS=8,
    )
    def test_dispatch_batch_falls_back_to_local_when_remote_agent_is_not_dispatchable(self, local_probe_mock):
        local_probe_mock.return_value = {
            "success": True,
            "status": "success",
            "resolved_target": "1.1.1.1",
            "latency_ms": 5.8,
            "error_code": "",
            "error_message": "",
            "raw_payload": {"target": "local-fallback"},
            "detail": {
                "resolver_ip": "8.8.8.8",
                "record_type": "A",
                "rcode": "NOERROR",
                "query_ms": 5.8,
                "answers_text": "[\"1.1.1.1\"]",
                "authority_text": "[]",
                "additional_text": "[]",
                "resolved_ips_text": "[\"1.1.1.1\"]",
                "cname_chain_text": "[]",
            },
        }
        NetProbeNode.objects.create(
            region=self.region,
            code="local-fallback-node",
            name="local-fallback-node",
            queue_name="local-fallback-node",
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_default=True,
            is_schedulable=True,
            capabilities_text=json.dumps(["dns"], ensure_ascii=False),
            last_heartbeat=timezone.now(),
        )
        self.agent.status = "offline"
        self.agent.save(update_fields=["status", "update_time"])
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="example.com\napi.example.com\nopenai.com\ncloudflare.com\n",
        )
        _task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )

        result = dispatch_batch_execution(execution.id)

        self.assertEqual(result["remoteJobs"], 0)
        self.assertEqual(ProbeJob.objects.filter(batch_execution=execution).count(), 0)
        self.assertEqual(NetProbeBatchResult.objects.filter(execution=execution).count(), 4)
        self.assertEqual(local_probe_mock.call_count, 4)

    @patch("netprobe.tasks.run_batch_target_probe")
    @override_settings(
        PROBE_JOB_CHUNK_SIZE=8,
        NETPROBE_BATCH_EXECUTION_MODE="local",
        NETPROBE_BATCH_LOCAL_MAX_WORKERS=8,
    )
    def test_dispatch_batch_can_force_controller_local_mode(self, local_probe_mock):
        local_probe_mock.return_value = {
            "success": True,
            "status": "success",
            "resolved_target": "1.1.1.1",
            "latency_ms": 5.8,
            "error_code": "",
            "error_message": "",
            "raw_payload": {"target": "local-only"},
            "detail": {
                "resolver_ip": "8.8.8.8",
                "record_type": "A",
                "rcode": "NOERROR",
                "query_ms": 5.8,
                "answers_text": "[\"1.1.1.1\"]",
                "authority_text": "[]",
                "additional_text": "[]",
                "resolved_ips_text": "[\"1.1.1.1\"]",
                "cname_chain_text": "[]",
            },
        }
        NetProbeNode.objects.create(
            region=self.region,
            code="local-only-node",
            name="local-only-node",
            queue_name="local-only-node",
            transport="local",
            status=NetProbeNode.STATUS_ONLINE,
            is_default=True,
            is_schedulable=True,
            capabilities_text=json.dumps(["dns"], ensure_ascii=False),
            last_heartbeat=timezone.now(),
        )
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="example.com\napi.example.com\nopenai.com\n",
        )
        _task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )

        result = dispatch_batch_execution(execution.id)

        self.assertEqual(result["remoteJobs"], 0)
        self.assertEqual(ProbeJob.objects.filter(batch_execution=execution).count(), 0)
        self.assertEqual(NetProbeBatchResult.objects.filter(execution=execution).count(), 3)
        self.assertEqual(local_probe_mock.call_count, 3)

    @override_settings(PROBE_JOB_CHUNK_SIZE=8)
    def test_apply_batch_result_is_idempotent_for_existing_rows(self):
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="example.com\napi.example.com\nbad.example.com\n",
        )
        task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )

        result = dispatch_batch_execution(execution.id)
        self.assertEqual(result["remoteJobs"], 1)
        job = ProbeJob.objects.get(batch_execution=execution)
        steps = list(job.steps.order_by("sequence"))

        def build_step_payload(step, success, latency_ms, resolved_target):
            return {
                "stepId": step.id,
                "sequence": step.sequence,
                "success": success,
                "resolvedTarget": resolved_target,
                "latencyMs": latency_ms,
                "errorCode": "" if success else "dns_failed",
                "errorMessage": "" if success else "DNS 无有效答案",
                "detail": {
                    "resolver_ip": "8.8.8.8",
                    "record_type": "A",
                    "rcode": "NOERROR" if success else "NXDOMAIN",
                    "query_ms": latency_ms,
                    "answers_text": "[\"1.1.1.1\"]" if success else "[]",
                    "authority_text": "[]",
                    "additional_text": "[]",
                    "resolved_ips_text": "[\"1.1.1.1\"]" if success else "[]",
                    "cname_chain_text": "[]",
                },
                "rawPayload": {"target": step.target},
            }

        payload = {
            "jobId": job.job_no,
            "agentCode": self.agent.code,
            "startedAt": timezone.now().isoformat(),
            "finishedAt": timezone.now().isoformat(),
            "steps": [
                build_step_payload(steps[0], True, 6.1, "1.1.1.1"),
                build_step_payload(steps[1], True, 7.4, "1.1.1.1"),
                build_step_payload(steps[2], False, None, steps[2].target),
            ],
            "summary": {"successSteps": 2, "failedSteps": 1},
        }
        apply_probe_job_result(payload, agent_code=self.agent.code)

        execution.refresh_from_db()
        self.assertEqual(execution.status, NetProbeBatchExecution.STATUS_PARTIAL)
        self.assertEqual(NetProbeBatchResult.objects.filter(execution=execution).count(), 3)

        payload["steps"][0]["latencyMs"] = 8.8
        apply_probe_job_result(payload, agent_code=self.agent.code)

        self.assertEqual(NetProbeBatchResult.objects.filter(execution=execution).count(), 3)
        first_result = NetProbeBatchResult.objects.get(
            execution=execution,
            target=steps[0].batch_target.normalized_target,
            protocol="dns",
        )
        self.assertEqual(first_result.latency_ms, 8.8)
        self.assertEqual(ProbeJobStep.objects.filter(job=job, status=ProbeJobStep.STATUS_FAILED).count(), 1)

    @override_settings(PROBE_JOB_CHUNK_SIZE=2)
    def test_handle_agent_status_marks_multiple_jobs_running(self):
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="a.example.com\nb.example.com\nc.example.com\nd.example.com\ne.example.com\n",
        )
        _task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )

        result = dispatch_batch_execution(execution.id)
        self.assertEqual(result["remoteJobs"], 3)
        jobs = list(ProbeJob.objects.filter(batch_execution=execution).order_by("id"))

        handle_agent_status_message(
            self.agent.code,
            {
                "status": "online",
                "currentJobIds": [jobs[0].job_no, jobs[1].job_no],
            },
        )

        self.assertEqual(ProbeJob.objects.filter(id__in=[jobs[0].id, jobs[1].id], status=ProbeJob.STATUS_RUNNING).count(), 2)
        self.assertIn(ProbeJob.objects.get(id=jobs[2].id).status, {ProbeJob.STATUS_QUEUED, ProbeJob.STATUS_PUBLISHED})

    @patch("netprobe.services.probe_control.dispatch_probe_job_via_celery")
    @override_settings(
        PROBE_JOB_CHUNK_SIZE=4,
        NETPROBE_BATCH_EXECUTION_MODE="hybrid",
        NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND="celery",
    )
    def test_handle_agent_status_does_not_requeue_direct_celery_jobs(self, dispatch_probe_job_mock):
        dispatch_probe_job_mock.side_effect = lambda job, agent=None: mark_probe_job_published(job)
        parsed_input = parse_batch_input(
            protocol="dns",
            input_mode="text",
            targets_text="a.example.com\nb.example.com\nc.example.com\n",
        )
        _task, execution = create_batch_task_with_execution(
            protocol="dns",
            input_mode="text",
            source_file_name="",
            region_codes=["global"],
            options={"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
            parsed_input=parsed_input,
            created_by=self.user,
            client_ip="127.0.0.1",
            mode=NetProbeBatchTask.MODE_ONCE,
        )
        dispatch_batch_execution(execution.id)
        job = ProbeJob.objects.get(batch_execution=execution)
        job.published_at = timezone.now() - datetime.timedelta(seconds=30)
        job.save(update_fields=["published_at", "update_time"])

        handle_agent_status_message(self.agent.code, {"status": "online"})

        job.refresh_from_db()
        self.assertEqual(job.status, ProbeJob.STATUS_PUBLISHED)

    def test_requeue_expired_probe_job_marks_timeout_after_retry_limit(self):
        task = NetProbeTask.objects.create(
            mode=NetProbeTask.MODE_ONCE,
            protocol=NetProbeTask.PROTOCOL_DNS,
            target="example.com",
            target_display="example.com",
            created_by=self.user,
            source=NetProbeTask.SOURCE_USER,
        )
        task.set_region_codes(["global"])
        task.set_options({"resolver": "8.8.8.8", "record_type": "A", "timeout": 3})
        task.save(update_fields=["region_codes_text", "options_text", "update_time"])
        execution = build_execution(task)
        dispatch_probe_execution(execution.id)
        job = ProbeJob.objects.get(execution_region__execution=execution)
        job.status = ProbeJob.STATUS_RUNNING
        job.max_attempts = 1
        job.retry_count = 0
        job.leased_until = timezone.now() - datetime.timedelta(seconds=5)
        job.save(update_fields=["status", "max_attempts", "retry_count", "leased_until", "update_time"])

        summary = requeue_stale_probe_jobs()
        self.assertEqual(summary["timedOut"], 1)
        job.refresh_from_db()
        execution.refresh_from_db()
        self.assertEqual(job.status, ProbeJob.STATUS_TIMEOUT)
        self.assertEqual(execution.status, NetProbeExecution.STATUS_FAILED)


    @patch("netprobe.services.probe_control.dispatch_probe_job_via_celery")
    def test_requeue_recovers_running_job_without_lease(self, dispatch_mock):
        """running 且 leased_until 为 NULL（部分结果回传后）的作业必须能被租约回收重新排队，不能永久卡死。"""
        task = NetProbeTask.objects.create(
            mode=NetProbeTask.MODE_ONCE,
            protocol=NetProbeTask.PROTOCOL_DNS,
            target="example.com",
            target_display="example.com",
            created_by=self.user,
            source=NetProbeTask.SOURCE_USER,
        )
        task.set_region_codes(["global"])
        task.set_options({"resolver": "8.8.8.8", "record_type": "A", "timeout": 3})
        task.save(update_fields=["region_codes_text", "options_text", "update_time"])
        execution = build_execution(task)
        dispatch_probe_execution(execution.id)
        job = ProbeJob.objects.get(execution_region__execution=execution)
        job.status = ProbeJob.STATUS_RUNNING
        job.max_attempts = 2
        job.retry_count = 0
        job.leased_until = None
        job.save(update_fields=["status", "max_attempts", "retry_count", "leased_until", "update_time"])

        summary = requeue_stale_probe_jobs()

        self.assertEqual(summary["requeued"], 1)
        job.refresh_from_db()
        self.assertEqual(job.status, ProbeJob.STATUS_QUEUED)
        self.assertEqual(job.retry_count, 1)
        self.assertIsNotNone(job.leased_until)


class MarkProbeJobPublishedTests(SimpleTestCase):
    """派发和结果回传是并发的：结果回调可能先把作业置为终态，之后才轮到派发方标记 published。"""

    def test_does_not_overwrite_terminal_status(self):
        for terminal in (ProbeJob.STATUS_SUCCESS, ProbeJob.STATUS_PARTIAL, ProbeJob.STATUS_FAILED):
            job = ProbeJob(id=1, status=terminal)
            with patch("netprobe.services.probe_control.ProbeJob.objects") as manager:
                manager.filter.return_value.update.return_value = 0
                mark_probe_job_published(job)
                manager.filter.assert_called_once_with(pk=1, status__in=ACTIVE_JOB_STATUSES)
            self.assertEqual(job.status, terminal)

    def test_marks_active_job_as_published(self):
        job = ProbeJob(id=2, status=ProbeJob.STATUS_QUEUED)
        with patch("netprobe.services.probe_control.ProbeJob.objects") as manager:
            manager.filter.return_value.update.return_value = 1
            mark_probe_job_published(job)
            update_kwargs = manager.filter.return_value.update.call_args.kwargs
            self.assertEqual(update_kwargs["status"], PROBE_JOB_STATUS_PUBLISHED)
        self.assertEqual(job.status, PROBE_JOB_STATUS_PUBLISHED)
        self.assertIsNotNone(job.published_at)
