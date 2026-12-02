import datetime
import json
import os

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from django.utils import timezone

from dnsrisk.models import (
    DnsBatchScanJob,
    DnsBatchScanResult,
    DnsObservationRecord,
    DnsObservationSnapshot,
    DnsRiskVerdictLatest,
    DnsTrustCandidateBatch,
    DnsTrustCandidateRecord,
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
)
from netprobe.models import (
    NetProbeBatchExecution,
    NetProbeBatchResult,
    NetProbeBatchTarget,
    NetProbeBatchTask,
    NetProbeDailyMetric,
    NetProbeExecution,
    NetProbeExecutionRegion,
    NetProbeHttpResult,
    NetProbeNode,
    NetProbeRegion,
    NetProbeTask,
    ProbeAgent,
    ProbeJob,
)


User = get_user_model()


class Command(BaseCommand):
    help = "Seed local demo data for the drf_admin presentation environment"

    def handle(self, *args, **options):
        now = timezone.now()
        # 演示账号口令由环境变量 SEED_DEMO_PASSWORD 指定（见 .env.example）；未设置时不改动已有账号的密码
        seed_password = os.getenv("SEED_DEMO_PASSWORD", "")
        admin = self.ensure_user("admin", seed_password, "平台管理员", "13800000001", is_superuser=True)
        self.ensure_user("visitor", seed_password, "演示访客", "13800000002", is_superuser=False)

        regions = self.ensure_regions()
        nodes = self.ensure_nodes(regions, now)
        agents = self.ensure_agents(nodes, now)
        single_execution = self.ensure_single_probe_demo(admin, regions, nodes, now)
        batch_execution = self.ensure_batch_probe_demo(admin, regions, nodes, now)
        self.ensure_single_monitor_demo(admin, regions, nodes, now)
        self.ensure_batch_monitor_demo(admin, regions, nodes, now)
        scan_job = self.ensure_dns_trust_demo(admin, regions, nodes, now, single_execution)
        self.ensure_agent_jobs(agents, single_execution, batch_execution, now)

        self.stdout.write(self.style.SUCCESS("Demo data seeded successfully."))
        self.stdout.write("Admin username: admin")
        self.stdout.write("Admin password: %s" % (seed_password or "<未设置 SEED_DEMO_PASSWORD，已有账号密码保持不变>"))
        self.stdout.write("Single probe result URL: /network-probe/result/%s" % single_execution.id)
        self.stdout.write("Batch result URL: /network-probe/batch-result/%s" % batch_execution.id)
        self.stdout.write("DNS scan URL: /network-probe/dns-trust/scans?jobId=%s" % scan_job.id)

    def ensure_user(self, username, password, name, mobile, is_superuser=False):
        user, created = User.objects.get_or_create(
            username=username,
            defaults={
                "name": name,
                "mobile": mobile,
                "is_superuser": is_superuser,
                "is_staff": is_superuser,
                "is_active": True,
            },
        )
        if password and (created or not user.check_password(password)):
            user.set_password(password)
        user.name = name
        user.mobile = mobile
        user.is_superuser = is_superuser
        user.is_staff = is_superuser
        user.is_active = True
        user.save()
        return user

    def ensure_regions(self):
        defaults = {
            "global": ("全局调度", 0, 105.0, 35.0),
            "north": ("华北", 10, 116.40, 39.90),
            "east": ("华东", 20, 121.47, 31.23),
            "south": ("华南", 30, 113.27, 23.13),
        }
        region_map = {}
        for code, payload in defaults.items():
            name, order, lng, lat = payload
            region, _ = NetProbeRegion.objects.update_or_create(
                code=code,
                defaults={
                    "name": name,
                    "display_order": order,
                    "is_active": True,
                    "map_lng": lng,
                    "map_lat": lat,
                },
            )
            region_map[code] = region
        return region_map

    def ensure_nodes(self, regions, now):
        node_specs = [
            ("default-node", regions["global"], "默认调度节点", "netprobe_default", "local", "online", True, True, "127.0.0.1"),
            ("probe-north-01", regions["north"], "华北远程探针", "mqtt:north-01", "mqtt", "online", False, True, "203.0.113.21"),
            ("probe-east-01", regions["east"], "华东远程探针", "mqtt:east-01", "mqtt", "online", False, True, "203.0.113.22"),
            ("probe-south-01", regions["south"], "华南远程探针", "mqtt:south-01", "mqtt", "maintenance", False, False, "203.0.113.23"),
        ]
        node_map = {}
        for code, region, name, queue_name, transport, status, is_default, is_schedulable, public_ip in node_specs:
            node, _ = NetProbeNode.objects.update_or_create(
                code=code,
                defaults={
                    "region": region,
                    "name": name,
                    "queue_name": queue_name,
                    "transport": transport,
                    "host": "%s.local" % code,
                    "public_ip": public_ip,
                    "status": status,
                    "is_default": is_default,
                    "is_schedulable": is_schedulable,
                    "agent_ref": code if transport == "mqtt" else "",
                    "broker_client_id": code if transport == "mqtt" else "",
                    "capabilities_text": json.dumps(["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False),
                    "last_heartbeat": now,
                },
            )
            node_map[code] = node
        return node_map

    def ensure_agents(self, nodes, now):
        agent_specs = [
            ("probe-north-01", nodes["probe-north-01"], "online", True, ""),
            ("probe-east-01", nodes["probe-east-01"], "online", True, ""),
            ("probe-south-01", nodes["probe-south-01"], "disabled", False, "证书待更新，当前暂停调度"),
        ]
        agents = {}
        for code, node, status, is_enabled, last_error in agent_specs:
            agent, _ = ProbeAgent.objects.update_or_create(
                code=code,
                defaults={
                    "node": node,
                    "runtime": "linux-docker",
                    "version": "0.2.0-demo",
                    "broker_client_id": code,
                    "certificate_fingerprint": "fp-%s" % code,
                    "certificate_subject": "CN=%s" % code,
                    "status": status,
                    "is_enabled": is_enabled,
                    "capabilities_text": json.dumps(["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False),
                    "runtime_meta_text": json.dumps({"os": "linux", "arch": "amd64"}, ensure_ascii=False),
                    "last_seen_at": now,
                    "last_event_at": now,
                    "last_job_at": now - datetime.timedelta(minutes=5),
                    "last_error": last_error,
                },
            )
            agents[code] = agent
        return agents

    def ensure_single_probe_demo(self, user, regions, nodes, now):
        task, _ = NetProbeTask.objects.update_or_create(
            target="https://status.example.com/health",
            mode=NetProbeTask.MODE_ONCE,
            protocol=NetProbeTask.PROTOCOL_HTTP,
            defaults={
                "target_display": "status.example.com/health",
                "created_by": user,
                "source": NetProbeTask.SOURCE_USER,
                "status": NetProbeTask.STATUS_PARTIAL,
                "client_ip": "127.0.0.1",
            },
        )
        task.set_region_codes(["north", "east", "south"])
        task.set_options({"method": "GET", "timeout": 8, "follow_redirects": True, "verify_tls": True})
        task.last_run_at = now - datetime.timedelta(minutes=8)
        task.save()

        execution, _ = NetProbeExecution.objects.update_or_create(
            task=task,
            execution_no="demo-single-exec-001",
            defaults={
                "trigger_type": NetProbeExecution.TRIGGER_MANUAL,
                "status": NetProbeExecution.STATUS_PARTIAL,
                "planned_at": now - datetime.timedelta(minutes=8),
                "started_at": now - datetime.timedelta(minutes=8),
                "finished_at": now - datetime.timedelta(minutes=7, seconds=40),
                "success_region_count": 2,
                "total_region_count": 3,
                "availability_ratio": 66.67,
                "summary_message": "本次拨测共覆盖 3 个地区，其中 2 个地区响应正常，1 个地区存在高延迟异常。",
            },
        )

        region_rows = [
            (regions["north"], nodes["probe-north-01"], True, "success", "https://status.example.com/health", 126.0, "", "", 200),
            (regions["east"], nodes["probe-east-01"], True, "success", "https://status.example.com/health", 184.0, "", "", 200),
            (regions["south"], nodes["probe-south-01"], False, "failed", "https://status.example.com/health", 1888.0, "timeout", "南区出口链路超时", 504),
        ]
        for region, node, success, status, resolved_target, latency_ms, error_code, error_message, http_status in region_rows:
            region_result, _ = NetProbeExecutionRegion.objects.update_or_create(
                execution=execution,
                region=region,
                defaults={
                    "node": node,
                    "status": status,
                    "success": success,
                    "resolved_target": resolved_target,
                    "latency_ms": latency_ms,
                    "started_at": execution.started_at,
                    "finished_at": execution.finished_at,
                    "error_code": error_code,
                    "error_message": error_message,
                    "raw_payload_text": json.dumps({"status": http_status, "region": region.code}, ensure_ascii=False),
                },
            )
            NetProbeHttpResult.objects.update_or_create(
                execution_region=region_result,
                defaults={
                    "url": resolved_target,
                    "method": "GET",
                    "http_status": http_status,
                    "dns_ms": 12 if success else None,
                    "connect_ms": 35 if success else None,
                    "ttfb_ms": latency_ms,
                    "total_ms": latency_ms,
                    "redirect_count": 0,
                    "body_size": 2048 if success else 0,
                    "response_headers_text": json.dumps({"content-type": "application/json"}, ensure_ascii=False),
                    "tls_info_text": json.dumps({"is_https": True, "http_version": "HTTP/1.1"}, ensure_ascii=False),
                },
            )

        self.seed_daily_metrics(task, [98.6, 99.1, 97.8, 100.0, 99.4, 98.9, 99.0], [168, 172, 180, 165, 174, 170, 169], regions["north"])
        return execution

    def ensure_batch_probe_demo(self, user, regions, nodes, now):
        task, _ = NetProbeBatchTask.objects.update_or_create(
            task_no="demo-batch-task-001",
            defaults={
                "mode": NetProbeBatchTask.MODE_ONCE,
                "protocol": NetProbeBatchTask.PROTOCOL_ALL,
                "input_mode": NetProbeBatchTask.INPUT_MODE_TEXT,
                "source_file_name": "demo-domains.txt",
                "status": NetProbeBatchTask.STATUS_PARTIAL,
                "created_by": user,
                "client_ip": "127.0.0.1",
                "total_input_count": 5,
                "valid_target_count": 4,
                "invalid_target_count": 1,
                "duplicate_count": 0,
                "last_run_at": now - datetime.timedelta(minutes=20),
            },
        )
        task.set_region_codes(["north", "east"])
        task.set_options(
            {
                "http": {"method": "GET", "timeout": 8, "follow_redirects": True, "verify_tls": True},
                "ping": {"count": 4, "timeout": 2},
                "dns": {"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
                "mtr": {"max_hops": 12, "query_count": 2, "timeout": 2, "numeric": True},
                "traceroute": {"max_hops": 12, "query_count": 2, "timeout": 2, "numeric": True},
            }
        )
        task.save()

        targets = [
            (1, "status.example.com", "status.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
            (2, "api.example.com", "api.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
            (3, "broken-domain", "", NetProbeBatchTarget.STATUS_INVALID, "域名格式不符合要求"),
            (4, "portal.example.com", "portal.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
            (5, "edge.example.com", "edge.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
        ]
        for line_no, raw_target, normalized_target, input_status, skip_reason in targets:
            NetProbeBatchTarget.objects.update_or_create(
                task=task,
                line_no=line_no,
                defaults={
                    "raw_target": raw_target,
                    "normalized_target": normalized_target,
                    "input_status": input_status,
                    "skip_reason": skip_reason,
                },
            )

        execution, _ = NetProbeBatchExecution.objects.update_or_create(
            task=task,
            execution_no="demo-batch-exec-001",
            defaults={
                "trigger_type": NetProbeBatchExecution.TRIGGER_MANUAL,
                "status": NetProbeBatchExecution.STATUS_PARTIAL,
                "started_at": now - datetime.timedelta(minutes=20),
                "finished_at": now - datetime.timedelta(minutes=18),
                "success_count": 32,
                "failed_count": 8,
                "availability_ratio": 80.0,
                "avg_latency_ms": 242.5,
                "summary_message": "批量任务已完成，共校验 40 项协议检查，发现 8 项异常结果。",
            },
        )

        result_specs = [
            ("status.example.com", "http", regions["north"], nodes["probe-north-01"], True, 132.0, "http_200", "", "", {"httpStatus": 200, "totalMs": 132}),
            ("status.example.com", "dns", regions["north"], nodes["probe-north-01"], True, 46.0, "dns_noerror", "", "", {"rcode": "NOERROR", "answersText": "[\"1.1.1.1\"]"}),
            ("api.example.com", "http", regions["east"], nodes["probe-east-01"], False, 1880.0, "timeout", "timeout", "接口网关在东区超时", {"httpStatus": 504, "totalMs": 1880}),
            ("portal.example.com", "ping", regions["north"], nodes["probe-north-01"], True, 86.0, "ping_success", "", "", {"avgMs": 86, "lossPct": 0}),
            ("edge.example.com", "traceroute", regions["east"], nodes["probe-east-01"], False, 920.0, "hop_exceeded", "hop_exceeded", "路径跳数超过阈值", {"hopCount": 23, "avgLatencyMs": 920}),
        ]
        for target, protocol, region, node, success, latency_ms, result_code, error_code, error_message, detail in result_specs:
            NetProbeBatchResult.objects.update_or_create(
                execution=execution,
                target=target,
                protocol=protocol,
                region=region,
                node=node,
                defaults={
                    "status": NetProbeBatchResult.STATUS_SUCCESS if success else NetProbeBatchResult.STATUS_FAILED,
                    "success": success,
                    "resolved_target": target,
                    "latency_ms": latency_ms,
                    "result_code": result_code,
                    "error_code": error_code,
                    "error_message": error_message,
                    "detail_text": json.dumps(detail, ensure_ascii=False),
                    "raw_payload_text": json.dumps({"target": target, "protocol": protocol}, ensure_ascii=False),
                },
            )

        return execution

    def ensure_single_monitor_demo(self, user, regions, nodes, now):
        task, _ = NetProbeTask.objects.update_or_create(
            target="https://portal.example.com/login",
            mode=NetProbeTask.MODE_SCHEDULE,
            protocol=NetProbeTask.PROTOCOL_HTTP,
            defaults={
                "target_display": "portal.example.com/login",
                "created_by": user,
                "source": NetProbeTask.SOURCE_USER,
                "status": NetProbeTask.STATUS_SUCCESS,
                "client_ip": "127.0.0.1",
                "schedule_cron": "*/10 * * * *",
                "is_enabled": True,
                "last_run_at": now - datetime.timedelta(minutes=10),
                "next_run_at": now + datetime.timedelta(minutes=10),
            },
        )
        task.set_region_codes(["north", "east"])
        task.set_options({"method": "GET", "timeout": 8, "follow_redirects": True, "verify_tls": True})
        task.save()

        execution_specs = [
            ("demo-monitor-single-exec-001", now - datetime.timedelta(days=2), 100.0, 2, 2, "近两日持续监控稳定，所有地区均可正常访问。", [
                (regions["north"], nodes["probe-north-01"], True, "success", 118.0, "", "", 200),
                (regions["east"], nodes["probe-east-01"], True, "success", 142.0, "", "", 200),
            ]),
            ("demo-monitor-single-exec-002", now - datetime.timedelta(days=1), 100.0, 2, 2, "登录页响应稳定，未发现异常地区。", [
                (regions["north"], nodes["probe-north-01"], True, "success", 126.0, "", "", 200),
                (regions["east"], nodes["probe-east-01"], True, "success", 149.0, "", "", 200),
            ]),
            ("demo-monitor-single-exec-003", now - datetime.timedelta(minutes=10), 100.0, 2, 2, "当前监控周期执行完成，双地区访问正常。", [
                (regions["north"], nodes["probe-north-01"], True, "success", 122.0, "", "", 200),
                (regions["east"], nodes["probe-east-01"], True, "success", 138.0, "", "", 200),
            ]),
        ]

        for execution_no, started_at, availability_ratio, success_count, total_count, summary_message, rows in execution_specs:
            execution, _ = NetProbeExecution.objects.update_or_create(
                task=task,
                execution_no=execution_no,
                defaults={
                    "trigger_type": NetProbeExecution.TRIGGER_SCHEDULE,
                    "status": NetProbeExecution.STATUS_SUCCESS,
                    "planned_at": started_at,
                    "started_at": started_at,
                    "finished_at": started_at + datetime.timedelta(seconds=30),
                    "success_region_count": success_count,
                    "total_region_count": total_count,
                    "availability_ratio": availability_ratio,
                    "summary_message": summary_message,
                },
            )
            for region, node, success, status, latency_ms, error_code, error_message, http_status in rows:
                region_result, _ = NetProbeExecutionRegion.objects.update_or_create(
                    execution=execution,
                    region=region,
                    defaults={
                        "node": node,
                        "status": status,
                        "success": success,
                        "resolved_target": task.target,
                        "latency_ms": latency_ms,
                        "started_at": execution.started_at,
                        "finished_at": execution.finished_at,
                        "error_code": error_code,
                        "error_message": error_message,
                        "raw_payload_text": json.dumps({"status": http_status, "region": region.code}, ensure_ascii=False),
                    },
                )
                NetProbeHttpResult.objects.update_or_create(
                    execution_region=region_result,
                    defaults={
                        "url": task.target,
                        "method": "GET",
                        "http_status": http_status,
                        "dns_ms": 10,
                        "connect_ms": 30,
                        "ttfb_ms": latency_ms,
                        "total_ms": latency_ms,
                        "redirect_count": 0,
                        "body_size": 4096,
                        "response_headers_text": json.dumps({"content-type": "text/html; charset=utf-8"}, ensure_ascii=False),
                        "tls_info_text": json.dumps({"is_https": True, "http_version": "HTTP/2"}, ensure_ascii=False),
                    },
                )

        self.seed_daily_metrics(task, [99.2, 99.5, 99.7, 100.0, 99.8, 99.9, 100.0], [144, 142, 139, 138, 140, 137, 136], regions["north"])
        return task

    def ensure_batch_monitor_demo(self, user, regions, nodes, now):
        task, _ = NetProbeBatchTask.objects.update_or_create(
            task_no="demo-batch-monitor-001",
            defaults={
                "mode": NetProbeBatchTask.MODE_SCHEDULE,
                "protocol": NetProbeBatchTask.PROTOCOL_ALL,
                "input_mode": NetProbeBatchTask.INPUT_MODE_TEXT,
                "source_file_name": "monitor-domains.txt",
                "status": NetProbeBatchTask.STATUS_PARTIAL,
                "created_by": user,
                "client_ip": "127.0.0.1",
                "schedule_cron": "0 */1 * * *",
                "is_enabled": True,
                "total_input_count": 4,
                "valid_target_count": 4,
                "invalid_target_count": 0,
                "duplicate_count": 0,
                "last_run_at": now - datetime.timedelta(hours=1),
                "next_run_at": now + datetime.timedelta(hours=1),
            },
        )
        task.set_region_codes(["north", "east"])
        task.set_options(
            {
                "http": {"method": "GET", "timeout": 8, "follow_redirects": True, "verify_tls": True},
                "ping": {"count": 4, "timeout": 2},
                "dns": {"resolver": "8.8.8.8", "record_type": "A", "timeout": 3},
                "mtr": {"max_hops": 12, "query_count": 2, "timeout": 2, "numeric": True},
                "traceroute": {"max_hops": 12, "query_count": 2, "timeout": 2, "numeric": True},
            }
        )
        task.save()

        monitor_targets = [
            (1, "portal.example.com", "portal.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
            (2, "api.example.com", "api.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
            (3, "cdn.example.com", "cdn.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
            (4, "pay.example.com", "pay.example.com", NetProbeBatchTarget.STATUS_VALID, ""),
        ]
        for line_no, raw_target, normalized_target, input_status, skip_reason in monitor_targets:
            NetProbeBatchTarget.objects.update_or_create(
                task=task,
                line_no=line_no,
                defaults={
                    "raw_target": raw_target,
                    "normalized_target": normalized_target,
                    "input_status": input_status,
                    "skip_reason": skip_reason,
                },
            )

        execution_specs = [
            ("demo-monitor-batch-exec-001", now - datetime.timedelta(days=2), NetProbeBatchExecution.STATUS_SUCCESS, 20, 0, 100.0, 168.0, "批量监控执行完成，所有协议检查均正常。", [
                ("portal.example.com", "http", regions["north"], nodes["probe-north-01"], True, 132.0, "http_200", "", "", {"httpStatus": 200, "totalMs": 132}),
                ("api.example.com", "dns", regions["east"], nodes["probe-east-01"], True, 42.0, "dns_noerror", "", "", {"rcode": "NOERROR", "answersText": "[\"203.0.113.80\"]"}),
            ]),
            ("demo-monitor-batch-exec-002", now - datetime.timedelta(days=1), NetProbeBatchExecution.STATUS_PARTIAL, 17, 3, 85.0, 224.0, "东区 API 链路偶发超时，建议持续观察。", [
                ("portal.example.com", "http", regions["north"], nodes["probe-north-01"], True, 141.0, "http_200", "", "", {"httpStatus": 200, "totalMs": 141}),
                ("api.example.com", "http", regions["east"], nodes["probe-east-01"], False, 1860.0, "timeout", "timeout", "东区接口网关超时", {"httpStatus": 504, "totalMs": 1860}),
                ("cdn.example.com", "ping", regions["north"], nodes["probe-north-01"], True, 78.0, "ping_success", "", "", {"avgMs": 78, "lossPct": 0}),
            ]),
            ("demo-monitor-batch-exec-003", now - datetime.timedelta(hours=1), NetProbeBatchExecution.STATUS_PARTIAL, 18, 2, 90.0, 198.0, "当前监控周期完成，发现 2 项协议异常。", [
                ("portal.example.com", "http", regions["north"], nodes["probe-north-01"], True, 136.0, "http_200", "", "", {"httpStatus": 200, "totalMs": 136}),
                ("pay.example.com", "traceroute", regions["east"], nodes["probe-east-01"], False, 930.0, "hop_exceeded", "hop_exceeded", "路径跳数超过阈值", {"hopCount": 23, "avgLatencyMs": 930}),
                ("api.example.com", "dns", regions["east"], nodes["probe-east-01"], True, 48.0, "dns_noerror", "", "", {"rcode": "NOERROR", "answersText": "[\"203.0.113.80\"]"}),
            ]),
        ]

        for execution_no, started_at, status, success_count, failed_count, availability_ratio, avg_latency_ms, summary_message, rows in execution_specs:
            execution, _ = NetProbeBatchExecution.objects.update_or_create(
                task=task,
                execution_no=execution_no,
                defaults={
                    "trigger_type": NetProbeBatchExecution.TRIGGER_SCHEDULE,
                    "status": status,
                    "started_at": started_at,
                    "finished_at": started_at + datetime.timedelta(minutes=2),
                    "success_count": success_count,
                    "failed_count": failed_count,
                    "availability_ratio": availability_ratio,
                    "avg_latency_ms": avg_latency_ms,
                    "summary_message": summary_message,
                },
            )
            for target, protocol, region, node, success, latency_ms, result_code, error_code, error_message, detail in rows:
                NetProbeBatchResult.objects.update_or_create(
                    execution=execution,
                    target=target,
                    protocol=protocol,
                    region=region,
                    node=node,
                    defaults={
                        "status": NetProbeBatchResult.STATUS_SUCCESS if success else NetProbeBatchResult.STATUS_FAILED,
                        "success": success,
                        "resolved_target": target,
                        "latency_ms": latency_ms,
                        "result_code": result_code,
                        "error_code": error_code,
                        "error_message": error_message,
                        "detail_text": json.dumps(detail, ensure_ascii=False),
                        "raw_payload_text": json.dumps({"target": target, "protocol": protocol}, ensure_ascii=False),
                    },
                )

        return task

    def ensure_dns_trust_demo(self, user, regions, nodes, now, single_execution):
        domain, _ = DnsTrustDomain.objects.update_or_create(
            domain="example.com",
            environment=DnsTrustDomain.ENV_PROD,
            defaults={
                "owner": "安全运营中心",
                "importance": DnsTrustDomain.IMPORTANCE_CRITICAL,
                "enabled": True,
                "notes": "用于演示关键业务域名的可信基线与风险核验流程。",
            },
        )
        host, _ = DnsTrustHost.objects.update_or_create(
            domain=domain,
            fqdn="www.example.com",
            defaults={
                "baseline_source": DnsTrustHost.SOURCE_MANUAL,
                "baseline_status": DnsTrustHost.STATUS_TRUSTED,
                "allow_wildcard": False,
                "allow_axfr": False,
                "allow_rebind": False,
                "dnssec_expected": False,
                "enabled": True,
                "notes": "生产入口主机，需进行持续基线监测。",
            },
        )
        baseline_records = [
            ("answer", "www.example.com", "A", "1.1.1.1", 300, 300, True),
            ("authority", "example.com", "NS", "ns1.example.com.", 300, 300, True),
            ("additional", "ns1.example.com", "A", "1.1.1.53", 300, 300, True),
        ]
        for section, rrname, rrtype, rrvalue, ttl_min, ttl_max, is_required in baseline_records:
            DnsTrustRecordBaseline.objects.update_or_create(
                host=host,
                section=section,
                rrname=rrname,
                rrtype=rrtype,
                rrvalue=rrvalue,
                defaults={"ttl_min": ttl_min, "ttl_max": ttl_max, "is_required": is_required},
            )

        snapshot, _ = DnsObservationSnapshot.objects.update_or_create(
            host=host,
            fqdn=host.fqdn,
            zone_domain=domain.domain,
            scan_job=None,
            execution_region=NetProbeExecutionRegion.objects.filter(execution=single_execution).first(),
            defaults={
                "resolver_ip": "8.8.8.8",
                "server_mode": "resolver",
                "compare_with_trust": True,
                "region_code": "north",
                "node_code": "probe-north-01",
                "status": DnsObservationSnapshot.STATUS_SUCCESS,
                "summary_message": "观测结果已写入可信比对快照，用于风险判定。",
                "started_at": now - datetime.timedelta(minutes=15),
                "finished_at": now - datetime.timedelta(minutes=15) + datetime.timedelta(seconds=1),
                "latency_ms": 48.0,
                "rcode": "NOERROR",
                "query_plan_text": json.dumps([{"query_name": host.fqdn, "record_type": "A"}], ensure_ascii=False),
                "flags_text": json.dumps({"authoritative": False, "dnssec": False}, ensure_ascii=False),
                "ns_name_list_text": json.dumps(["ns1.example.com."], ensure_ascii=False),
                "ns_glue_ip_list_text": json.dumps(["6.6.6.6"], ensure_ascii=False),
                "unique_ip_set_text": json.dumps(["1.1.1.1"], ensure_ascii=False),
                "soa_mname": "ns1.example.com.",
                "soa_serial": "2026041801",
                "random_label": "",
                "wildcard_hit": False,
                "axfr_success": False,
                "axfr_record_count": 0,
                "axfr_zone_hash": "",
                "raw_output_text": ";; status: NOERROR",
            },
        )
        observation_rows = [
            (1, 1, host.fqdn, "A", "udp", "resolver", "answer", "www.example.com", "A", "1.1.1.1", 300, "ip", "public", "www.example.com. 300 IN A 1.1.1.1"),
            (2, 1, domain.domain, "NS", "udp", "resolver", "authority", "example.com", "NS", "ns1.bad-actor.lab.", 300, "domain", "", "example.com. 300 IN NS ns1.bad-actor.lab."),
            (2, 1, domain.domain, "NS", "udp", "resolver", "additional", "ns1.bad-actor.lab.", "A", "6.6.6.6", 300, "ip", "public", "ns1.bad-actor.lab. 300 IN A 6.6.6.6"),
        ]
        for step_index, repeat_index, query_name, query_type, transport, server_mode, section, rrname, rrtype, rrvalue, ttl, value_kind, ip_class, raw_line in observation_rows:
            DnsObservationRecord.objects.update_or_create(
                snapshot=snapshot,
                step_index=step_index,
                repeat_index=repeat_index,
                query_name=query_name,
                query_type=query_type,
                section=section,
                rrname=rrname,
                rrtype=rrtype,
                rrvalue=rrvalue,
                defaults={
                    "transport": transport,
                    "server_mode": server_mode,
                    "ttl": ttl,
                    "value_kind": value_kind,
                    "ip_class": ip_class,
                    "raw_line": raw_line,
                },
            )

        verdict_specs = [
            ("ns_ip_hijack", "suspicious", "medium", "需复核异常：NS 主机 IP 偏离可信集合，建议结合变更记录复核。"),
            ("ns_name_hijack", "suspicious", "medium", "需复核异常：权威 NS 名称与可信基线不一致。"),
        ]
        for risk_type, status, severity, summary_message in verdict_specs:
            DnsRiskVerdictLatest.objects.update_or_create(
                host=host,
                risk_type=risk_type,
                defaults={
                    "snapshot": snapshot,
                    "status": status,
                    "severity": severity,
                    "summary_message": summary_message,
                    "detected_at": now - datetime.timedelta(minutes=15),
                    "evidence_text": json.dumps({"baselineNs": ["ns1.example.com."], "observedNs": ["ns1.bad-actor.lab."]}, ensure_ascii=False),
                },
            )

        batch = DnsTrustCandidateBatch.objects.create(
            source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
            source_label="自动候选发现演示批次",
            environment=DnsTrustDomain.ENV_PROD,
            status=DnsTrustCandidateBatch.STATUS_DRAFT,
            requested_by=user,
            summary_message="系统发现 1 条候选记录，等待人工审核。",
            manifest_text="",
            meta_text=json.dumps({"source": "demo-seed"}, ensure_ascii=False),
        )
        DnsTrustCandidateRecord.objects.update_or_create(
            batch=batch,
            host=host,
            section="answer",
            rrname="www.example.com",
            rrtype="A",
            rrvalue="1.1.1.1",
            defaults={
                "status": DnsTrustCandidateRecord.STATUS_DRAFT,
                "ttl_min": 300,
                "ttl_max": 300,
                "is_required": True,
                "review_note": "",
            },
        )

        scan_job, _ = DnsBatchScanJob.objects.update_or_create(
            id=1,
            defaults={
                "environment": DnsTrustDomain.ENV_PROD,
                "status": DnsBatchScanJob.STATUS_COMPLETED,
                "requested_by": user,
                "resolver_ip": "8.8.8.8",
                "timeout_seconds": 3,
                "concurrency": 10,
                "total_domains": 1,
                "total_hosts": 1,
                "processed_hosts": 1,
                "success_hosts": 0,
                "suspicious_hosts": 1,
                "error_hosts": 0,
                "started_at": now - datetime.timedelta(minutes=14),
                "finished_at": now - datetime.timedelta(minutes=13),
                "summary_message": "本轮扫描已完成，发现 1 个需进一步复核的 DNS 风险目标。",
                "last_error": "",
                "filters_text": json.dumps({"environment": "prod"}, ensure_ascii=False),
                "summary_text": json.dumps(
                    {
                        "processedHosts": 1,
                        "totalHosts": 1,
                        "successHosts": 0,
                        "suspiciousHosts": 1,
                        "errorHosts": 0,
                        "riskTypeCounts": {"ns_ip_hijack": 1, "ns_name_hijack": 1},
                        "severityCounts": {"medium": 1},
                        "confidenceCounts": {"review_required": 1},
                        "topRiskDomains": [{"domain": domain.domain, "riskCount": 2}],
                        "progressPercent": 100,
                    },
                    ensure_ascii=False,
                ),
            },
        )
        DnsBatchScanResult.objects.update_or_create(
            job=scan_job,
            host=host,
            defaults={
                "domain": domain,
                "snapshot": snapshot,
                "status": DnsBatchScanResult.STATUS_SUSPICIOUS,
                "severity": "medium",
                "suspicious_count": 2,
                "summary_message": "检测到 NS 名称与 NS Glue IP 同时偏离可信基线。",
                "rcode": "NOERROR",
                "error_kind": "",
                "latency_ms": 48.0,
                "risk_types_text": json.dumps(["ns_ip_hijack", "ns_name_hijack"], ensure_ascii=False),
                "evidence_text": json.dumps(
                    {
                        "confidenceTier": "review_required",
                        "verdicts": [
                            {"riskType": "ns_ip_hijack", "severity": "medium", "confidenceTier": "review_required", "confidenceLabel": "需复核异常", "summary": "NS 主机 IP 与可信集合不一致"},
                            {"riskType": "ns_name_hijack", "severity": "medium", "confidenceTier": "review_required", "confidenceLabel": "需复核异常", "summary": "权威 NS 名称发生异常漂移"},
                        ],
                    },
                    ensure_ascii=False,
                ),
            },
        )
        return scan_job

    def ensure_agent_jobs(self, agents, single_execution, batch_execution, now):
        for agent_code, status, logical_task_id, execution_region, batch_exec, summary in [
            ("probe-north-01", ProbeJob.STATUS_SUCCESS, single_execution.task_id, single_execution.region_results.first(), None, {"successSteps": 1}),
            ("probe-east-01", ProbeJob.STATUS_PARTIAL, batch_execution.task_id, None, batch_execution, {"successSteps": 6, "failedSteps": 2}),
        ]:
            agent = agents[agent_code]
            ProbeJob.objects.update_or_create(
                job_no="demo-job-%s" % agent_code,
                defaults={
                    "agent": agent,
                    "node": agent.node,
                    "kind": ProbeJob.KIND_SINGLE if execution_region else ProbeJob.KIND_BATCH,
                    "logical_task_id": logical_task_id,
                    "execution_region": execution_region,
                    "batch_execution": batch_exec,
                    "chunk_index": 1,
                    "total_steps": 1 if execution_region else 8,
                    "status": status,
                    "publish_topic": "probe/jobs/%s" % agent.code,
                    "payload_text": json.dumps({"jobNo": "demo-job-%s" % agent_code}, ensure_ascii=False),
                    "summary_text": json.dumps(summary, ensure_ascii=False),
                    "max_attempts": 3,
                    "retry_count": 0,
                    "leased_until": now,
                    "published_at": now - datetime.timedelta(minutes=10),
                    "started_at": now - datetime.timedelta(minutes=10),
                    "finished_at": now - datetime.timedelta(minutes=9),
                    "deadline_at": now - datetime.timedelta(minutes=8),
                    "last_error": "" if status == ProbeJob.STATUS_SUCCESS else "部分协议校验失败",
                },
            )

    def seed_daily_metrics(self, task, availability_values, latency_values, region):
        today = timezone.now().date()
        for index, (availability, latency) in enumerate(zip(availability_values, latency_values)):
            NetProbeDailyMetric.objects.update_or_create(
                task=task,
                protocol=task.protocol,
                region=region,
                metric_date=today - datetime.timedelta(days=len(availability_values) - index - 1),
                defaults={
                    "run_count": 12,
                    "success_count": int(round(12 * (availability / 100.0))),
                    "availability_pct": availability,
                    "avg_latency_ms": latency,
                    "p95_latency_ms": latency + 18,
                    "error_breakdown_text": json.dumps({"timeout": 1 if availability < 99 else 0}, ensure_ascii=False),
                },
            )
