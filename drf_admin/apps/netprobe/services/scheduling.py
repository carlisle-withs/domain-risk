import datetime
import json
from collections import defaultdict

import pytz
from croniter import croniter
from django.conf import settings
from django.db.models import Avg, Count, Q
from django.utils import timezone
from django_celery_beat.models import CrontabSchedule, PeriodicTask

from netprobe.constants import NODE_TRANSPORT_LOCAL
from netprobe.models import (
    NetProbeBatchExecution,
    NetProbeBatchTask,
    NetProbeDailyMetric,
    NetProbeExecution,
    NetProbeExecutionRegion,
    NetProbeNode,
    NetProbeRegion,
    NetProbeTask,
)


ASIA_SHANGHAI = pytz.timezone("Asia/Shanghai")


def now():
    return timezone.now()


def get_node_heartbeat_grace_seconds(node=None):
    if node and node.transport == NODE_TRANSPORT_LOCAL:
        return max(300, int(getattr(settings, "NETPROBE_LOCAL_NODE_HEARTBEAT_GRACE_SECONDS", 900)))
    heartbeat_interval = max(5, int(getattr(settings, "PROBE_HEARTBEAT_INTERVAL_SECONDS", 30)))
    default_remote_grace = max(heartbeat_interval * 3, 90)
    return max(30, int(getattr(settings, "NETPROBE_REMOTE_NODE_HEARTBEAT_GRACE_SECONDS", default_remote_grace)))


def is_node_heartbeat_fresh(node, reference_time=None):
    if not node or not node.last_heartbeat:
        return False
    reference_time = reference_time or now()
    return node.last_heartbeat >= reference_time - datetime.timedelta(seconds=get_node_heartbeat_grace_seconds(node))


def is_node_currently_online(node, reference_time=None):
    return bool(node and node.status == NetProbeNode.STATUS_ONLINE and is_node_heartbeat_fresh(node, reference_time))


def compute_next_run_at(cron_expr, base_time=None):
    if not cron_expr:
        return None
    base_time = base_time or now()
    return croniter(cron_expr, base_time).get_next(datetime.datetime)


def get_region_pool_snapshot():
    regions = list(NetProbeRegion.objects.filter(is_active=True).order_by("display_order", "id"))
    nodes = list(
        NetProbeNode.objects.select_related("region")
        .filter(region__isnull=False)
        .order_by("-is_default", "id")
    )
    current_time = now()
    nodes_by_region = defaultdict(list)
    for node in nodes:
        if node.region_id:
            nodes_by_region[node.region.code].append(node)

    snapshot = []
    for region in regions:
        schedulable_nodes = [node for node in nodes_by_region.get(region.code, []) if node.is_schedulable]
        online_nodes = [node for node in schedulable_nodes if is_node_currently_online(node, current_time)]
        remote_nodes = [node for node in schedulable_nodes if node.transport != NODE_TRANSPORT_LOCAL]
        online_remote_nodes = [node for node in remote_nodes if is_node_currently_online(node, current_time)]
        snapshot.append(
            {
                "region": region,
                "nodes": schedulable_nodes,
                "online_nodes": online_nodes,
                "remote_nodes": remote_nodes,
                "online_remote_nodes": online_remote_nodes,
            }
        )
    return snapshot


def get_default_region_codes(limit=1):
    snapshot = get_region_pool_snapshot()
    if not snapshot:
        return []

    ranked = sorted(
        snapshot,
        key=lambda item: (
            0 if item["online_remote_nodes"] else 1,
            0 if item["online_nodes"] else 1,
            0 if item["nodes"] else 1,
            0 if item["region"].code != "global" else 1,
            item["region"].display_order,
            item["region"].id,
        ),
    )
    return [item["region"].code for item in ranked[: max(limit, 1)]]


def normalize_region_codes(region_codes=None, limit=None):
    normalized = []
    active_codes = set(NetProbeRegion.objects.filter(is_active=True).values_list("code", flat=True))
    for code in region_codes or []:
        if code in active_codes and code not in normalized:
            normalized.append(code)
    if normalized:
        return normalized[:limit] if limit else normalized
    defaults = get_default_region_codes(limit=limit or 1)
    return defaults[:limit] if limit else defaults


def _rank_node(node):
    return (
        0 if is_node_currently_online(node) else 1,
        0 if node.status == NetProbeNode.STATUS_ONLINE else 1,
        0 if node.transport != NODE_TRANSPORT_LOCAL else 1,
        0 if node.is_default else 1,
        node.id,
    )


def get_default_node(region_code=None):
    queryset = list(NetProbeNode.objects.filter(is_schedulable=True).select_related("region"))
    if not queryset:
        return NetProbeNode.objects.order_by("-is_default", "id").first()

    preferred_nodes = queryset
    if region_code:
        preferred_nodes = [node for node in queryset if node.region and node.region.code == region_code]
    if preferred_nodes:
        return sorted(preferred_nodes, key=_rank_node)[0]
    return sorted(queryset, key=_rank_node)[0]


def build_execution(task, trigger_type=NetProbeExecution.TRIGGER_MANUAL, planned_at=None):
    region_codes = normalize_region_codes(task.region_codes)
    execution = NetProbeExecution.objects.create(
        task=task,
        trigger_type=trigger_type,
        status=NetProbeExecution.STATUS_PENDING,
        planned_at=planned_at,
        total_region_count=len(region_codes),
    )
    regions = list(NetProbeRegion.objects.filter(code__in=region_codes, is_active=True))
    region_map = {region.code: region for region in regions}
    region_results = []
    for code in region_codes:
        region = region_map.get(code)
        if not region:
            continue
        region_results.append(
            NetProbeExecutionRegion(
                execution=execution,
                region=region,
                node=get_default_node(code),
                status=NetProbeExecutionRegion.STATUS_PENDING,
            )
        )
    if region_results:
        NetProbeExecutionRegion.objects.bulk_create(region_results)
    execution.total_region_count = len(region_results)
    execution.save(update_fields=["total_region_count"])
    return execution


def sync_periodic_task(task):
    if task.mode != NetProbeTask.MODE_SCHEDULE or not task.schedule_cron:
        return None
    minute, hour, day_of_month, month_of_year, day_of_week = task.schedule_cron.split()
    schedule, _ = CrontabSchedule.objects.get_or_create(
        minute=minute,
        hour=hour,
        day_of_month=day_of_month,
        month_of_year=month_of_year,
        day_of_week=day_of_week,
        timezone=ASIA_SHANGHAI.zone,
    )
    name = "netprobe-%s" % task.task_no
    periodic_task_result = PeriodicTask.objects.update_or_create(
        name=name,
        defaults={
            "crontab": schedule,
            "task": "netprobe.tasks.dispatch_probe_execution",
            "kwargs": json.dumps({"task_id": task.id, "trigger_type": NetProbeExecution.TRIGGER_SCHEDULE}),
            "enabled": task.is_enabled,
        },
    )
    if isinstance(periodic_task_result, tuple):
        periodic_task = periodic_task_result[0]
    else:
        periodic_task = periodic_task_result
    task.scheduler_ref = periodic_task.name
    task.next_run_at = compute_next_run_at(task.schedule_cron)
    task.save(update_fields=["scheduler_ref", "next_run_at", "update_time"])
    return periodic_task


def disable_or_delete_periodic_task(task, delete=False):
    periodic_task_name = task.scheduler_ref or "netprobe-%s" % task.task_no
    periodic_task = PeriodicTask.objects.filter(name=periodic_task_name).first()
    if not periodic_task:
        return
    if delete:
        periodic_task.delete()
    else:
        periodic_task.enabled = task.is_enabled
        periodic_task.save(update_fields=["enabled"])


def sync_batch_periodic_task(task):
    if task.mode != NetProbeBatchTask.MODE_SCHEDULE or not task.schedule_cron:
        return None
    minute, hour, day_of_month, month_of_year, day_of_week = task.schedule_cron.split()
    schedule, _ = CrontabSchedule.objects.get_or_create(
        minute=minute,
        hour=hour,
        day_of_month=day_of_month,
        month_of_year=month_of_year,
        day_of_week=day_of_week,
        timezone=ASIA_SHANGHAI.zone,
    )
    name = "netprobe-batch-%s" % task.task_no
    periodic_task_result = PeriodicTask.objects.update_or_create(
        name=name,
        defaults={
            "crontab": schedule,
            "task": "netprobe.tasks.dispatch_batch_execution",
            "kwargs": json.dumps({"task_id": task.id, "trigger_type": NetProbeBatchExecution.TRIGGER_SCHEDULE}),
            "enabled": task.is_enabled,
        },
    )
    if isinstance(periodic_task_result, tuple):
        periodic_task = periodic_task_result[0]
    else:
        periodic_task = periodic_task_result
    task.scheduler_ref = periodic_task.name
    task.next_run_at = compute_next_run_at(task.schedule_cron)
    task.save(update_fields=["scheduler_ref", "next_run_at", "update_time"])
    return periodic_task


def disable_or_delete_batch_periodic_task(task, delete=False):
    periodic_task_name = task.scheduler_ref or "netprobe-batch-%s" % task.task_no
    periodic_task = PeriodicTask.objects.filter(name=periodic_task_name).first()
    if not periodic_task:
        return
    if delete:
        periodic_task.delete()
    else:
        periodic_task.enabled = task.is_enabled
        periodic_task.save(update_fields=["enabled"])


def update_daily_metrics_for_execution(execution):
    metric_date = (execution.finished_at or now()).date()
    region_ids = execution.region_results.values_list("region_id", flat=True).distinct()
    for region_id in region_ids:
        queryset = NetProbeExecutionRegion.objects.filter(
            execution__task=execution.task,
            execution__finished_at__date=metric_date,
            region_id=region_id,
        )
        if not queryset.exists():
            continue
        stats = queryset.aggregate(
            run_count=Count("id"),
            success_count=Count("id", filter=Q(success=True)),
            avg_latency=Avg("latency_ms"),
        )
        latencies = list(queryset.exclude(latency_ms__isnull=True).values_list("latency_ms", flat=True))
        latencies.sort()
        p95_latency = None
        if latencies:
            index = max(int(len(latencies) * 0.95) - 1, 0)
            p95_latency = latencies[index]
        error_breakdown = {}
        for item in queryset.exclude(error_code="").values("error_code").annotate(count=Count("id")):
            error_breakdown[item["error_code"]] = item["count"]
        NetProbeDailyMetric.objects.update_or_create(
            task=execution.task,
            protocol=execution.task.protocol,
            region_id=region_id,
            metric_date=metric_date,
            defaults={
                "run_count": stats["run_count"] or 0,
                "success_count": stats["success_count"] or 0,
                "availability_pct": round(((stats["success_count"] or 0) / max(stats["run_count"] or 1, 1)) * 100, 2),
                "avg_latency_ms": stats["avg_latency"],
                "p95_latency_ms": p95_latency,
                "error_breakdown_text": json.dumps(error_breakdown, ensure_ascii=False),
            },
        )


def rebuild_daily_metrics(task_id=None, metric_date=None):
    queryset = NetProbeExecution.objects.filter(finished_at__isnull=False)
    if task_id:
        queryset = queryset.filter(task_id=task_id)
    if metric_date:
        queryset = queryset.filter(finished_at__date=metric_date)
    for execution in queryset.select_related("task"):
        update_daily_metrics_for_execution(execution)
