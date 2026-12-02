from collections import defaultdict

from django.db.models import Count, Max, Q

from netprobe.models import NetProbeBatchExecution, NetProbeBatchResult, NetProbeBatchTarget, NetProbeRegion
from netprobe.services.batch import BATCH_RESULT_PAGE_SIZE, build_batch_targets_text, expand_batch_protocols
from netprobe.selectors.reporting import loads_text, normalize_region_codes_from_context
from netprobe.services.scheduling import normalize_region_codes


def _calculate_expected_check_count(task, region_codes=None):
    if not task:
        return 0
    region_count = len(region_codes if region_codes is not None else normalize_region_codes(task.region_codes, limit=None))
    protocol_count = len(expand_batch_protocols(task.protocol))
    return int(task.valid_target_count or 0) * max(region_count, 1) * max(protocol_count, 1)


def build_batch_execution_summary(execution, region_codes=None):
    if not execution:
        return None
    expected_check_count = _calculate_expected_check_count(execution.task, region_codes=region_codes)
    completed_check_count = int(execution.success_count or 0) + int(execution.failed_count or 0)
    progress_percent = round((completed_check_count / max(expected_check_count, 1)) * 100, 2) if expected_check_count else 0
    return {
        "id": execution.id,
        "executionNo": execution.execution_no,
        "triggerType": execution.trigger_type,
        "status": execution.status,
        "startedAt": execution.started_at,
        "finishedAt": execution.finished_at,
        "successCount": execution.success_count,
        "failedCount": execution.failed_count,
        "totalCheckCount": execution.success_count + execution.failed_count,
        "expectedCheckCount": expected_check_count,
        "completedCheckCount": completed_check_count,
        "progressPercent": progress_percent,
        "availabilityRatio": execution.availability_ratio,
        "avgLatencyMs": execution.avg_latency_ms,
        "summaryMessage": execution.summary_message,
        "workerTaskId": execution.worker_task_id,
        "stopRequestedAt": execution.stop_requested_at,
        "cancelledAt": execution.cancelled_at,
        "canStop": execution.status in (
            NetProbeBatchExecution.STATUS_PENDING,
            NetProbeBatchExecution.STATUS_RUNNING,
        ),
    }


def build_batch_task_trend(task, days):
    executions = task.executions.filter(finished_at__isnull=False).order_by("-finished_at")[: max(days * 8, 30)]
    return build_batch_task_trend_from_executions(executions, days)


def build_batch_task_trend_from_executions(executions, days):
    grouped = defaultdict(lambda: {"runCount": 0, "successChecks": 0, "totalChecks": 0, "latency": []})
    for execution in executions:
        key = execution.finished_at.date().isoformat()
        grouped[key]["runCount"] += 1
        grouped[key]["successChecks"] += execution.success_count
        grouped[key]["totalChecks"] += execution.success_count + execution.failed_count
        if execution.avg_latency_ms is not None:
            grouped[key]["latency"].append(execution.avg_latency_ms)
    result = []
    for date_key in sorted(grouped.keys()):
        item = grouped[date_key]
        result.append(
            {
                "date": date_key,
                "runCount": item["runCount"],
                "successCount": item["successChecks"],
                "availabilityPct": round((item["successChecks"] / max(item["totalChecks"], 1)) * 100, 2),
                "avgLatencyMs": round(sum(item["latency"]) / len(item["latency"]), 2) if item["latency"] else None,
            }
        )
    return result[-days:]


def build_batch_task_payloads(tasks):
    task_list = list(tasks)
    context = build_batch_task_payload_context(task_list)
    return [build_batch_task_payload(task, context=context) for task in task_list]


def build_batch_task_payload_context(tasks):
    task_list = list(tasks)
    task_ids = [task.id for task in task_list]
    region_codes = sorted({code for task in task_list for code in task.region_codes})
    latest_by_task = {}
    executions_by_task = defaultdict(list)
    active_regions = list(NetProbeRegion.objects.filter(is_active=True))
    active_region_codes = {region.code for region in active_regions}
    needs_default_region = any(
        not any(code in active_region_codes for code in task.region_codes)
        for task in task_list
    )
    if task_ids:
        latest_ids = [
            row["latest_id"]
            for row in NetProbeBatchExecution.objects.filter(task_id__in=task_ids)
            .values("task_id")
            .annotate(latest_id=Max("id"))
            if row["latest_id"]
        ]
        latest_by_task = {
            execution.task_id: execution
            for execution in NetProbeBatchExecution.objects.filter(id__in=latest_ids).select_related("task")
        }
        for execution in (
            NetProbeBatchExecution.objects.filter(task_id__in=task_ids, finished_at__isnull=False)
            .order_by("task_id", "-finished_at")
        ):
            if len(executions_by_task[execution.task_id]) < 30:
                executions_by_task[execution.task_id].append(execution)
    return {
        "latest_by_task": latest_by_task,
        "executions_by_task": executions_by_task,
        "active_region_codes": active_region_codes,
        "default_region_codes": normalize_region_codes([], limit=None) if needs_default_region else [],
        "region_map": {region.code: region.name for region in active_regions if not region_codes or region.code in region_codes},
    }


def build_batch_task_payload(task, context=None):
    if context is None:
        latest_execution = task.executions.order_by("-id").first()
        region_codes = normalize_region_codes(task.region_codes, limit=None)
        region_map = {item.code: item.name for item in NetProbeRegion.objects.filter(code__in=region_codes)}
        trend7d = build_batch_task_trend(task, 7)
        trend30d = build_batch_task_trend(task, 30)
    else:
        latest_execution = context["latest_by_task"].get(task.id)
        region_codes = normalize_region_codes_from_context(task.region_codes, context, limit=None)
        region_map = context["region_map"]
        executions = context["executions_by_task"].get(task.id, [])
        trend7d = build_batch_task_trend_from_executions(executions, 7)
        trend30d = build_batch_task_trend_from_executions(executions, 30)
    return {
        "id": task.id,
        "taskNo": task.task_no,
        "mode": task.mode,
        "protocol": task.protocol,
        "expandedProtocols": expand_batch_protocols(task.protocol),
        "inputMode": task.input_mode,
        "sourceFileName": task.source_file_name,
        "targetDisplay": "%s 个域名" % task.valid_target_count,
        "regions": region_codes,
        "regionNames": [region_map.get(code, code) for code in region_codes],
        "regionSummary": " / ".join([region_map.get(code, code) for code in region_codes]) or "--",
        "schedule": task.schedule_cron,
        "isEnabled": task.is_enabled,
        "status": task.status,
        "options": task.options,
        "totalInputCount": task.total_input_count,
        "validTargetCount": task.valid_target_count,
        "invalidTargetCount": task.invalid_target_count,
        "duplicateCount": task.duplicate_count,
        "startedAt": task.started_at,
        "finishedAt": task.finished_at,
        "lastRunAt": task.last_run_at,
        "nextRunAt": task.next_run_at,
        "createdAt": task.create_time,
        "createdBy": getattr(task.created_by, "username", ""),
        "latestExecution": build_batch_execution_summary(latest_execution, region_codes=region_codes),
        "trend7d": trend7d,
        "trend30d": trend30d,
    }


def build_batch_target_preview(task, input_status, limit=50):
    queryset = task.targets.filter(input_status=input_status).order_by("line_no", "id")[:limit]
    return [
        {
            "id": item.id,
            "lineNo": item.line_no,
            "rawTarget": item.raw_target,
            "normalizedTarget": item.normalized_target,
            "status": item.input_status,
            "skipReason": item.skip_reason,
        }
        for item in queryset
    ]


def build_batch_execution_payload(execution):
    execution = NetProbeBatchExecution.objects.select_related("task", "task__created_by").get(id=execution.id)
    result_queryset = execution.results.all()
    region_names = sorted({name for name in result_queryset.values_list("region__name", flat=True) if name})
    node_names = sorted({name for name in result_queryset.values_list("node__name", flat=True) if name})
    fallback_region_summary = " / ".join(build_batch_task_payload(execution.task)["regionNames"]) or "--"
    code_distribution = list(
        result_queryset.exclude(result_code="")
        .values("result_code")
        .annotate(count=Count("id"))
        .order_by("-count", "result_code")[:10]
    )
    protocol_distribution = list(
        result_queryset.values("protocol")
        .annotate(count=Count("id"))
        .order_by("-count", "protocol")
    )
    slow_targets = list(
        result_queryset.exclude(latency_ms__isnull=True)
        .order_by("-latency_ms", "id")
        .values("id", "target", "protocol", "latency_ms", "result_code", "status")[:20]
    )
    task = execution.task
    return {
        "overview": build_batch_execution_summary(execution),
        "task": build_batch_task_payload(task),
        "inputStats": {
            "totalInputCount": task.total_input_count,
            "validTargetCount": task.valid_target_count,
            "invalidTargetCount": task.invalid_target_count,
            "duplicateCount": task.duplicate_count,
        },
        "regionSummary": " / ".join(region_names) or fallback_region_summary,
        "nodeSummary": " / ".join(node_names) or "--",
        "charts": {
            "successFailure": [
                {"name": "成功", "value": execution.success_count},
                {"name": "失败", "value": execution.failed_count},
            ],
            "resultCodeDistribution": [
                {"label": item["result_code"] or "--", "count": item["count"]} for item in code_distribution
            ],
            "protocolDistribution": [
                {"label": item["protocol"].upper(), "count": item["count"]} for item in protocol_distribution
            ],
            "slowTargets": [
                {
                    "id": item["id"],
                    "target": item["target"],
                    "protocol": item["protocol"],
                    "latencyMs": item["latency_ms"],
                    "resultCode": item["result_code"],
                    "status": item["status"],
                }
                for item in slow_targets
            ],
        },
        "invalidTargets": build_batch_target_preview(task, NetProbeBatchTarget.STATUS_INVALID),
        "duplicateTargets": build_batch_target_preview(task, NetProbeBatchTarget.STATUS_DUPLICATE),
    }


def build_batch_task_detail_payload(task):
    payload = build_batch_task_payload(task)
    payload["targetsText"] = build_batch_targets_text(task)
    return payload


def build_batch_task_executions_payload(task):
    executions = task.executions.order_by("-id")[:50]
    return [build_batch_execution_summary(execution) for execution in executions]


def build_batch_results_payload(execution, filters):
    page = filters.get("page") or 1
    size = filters.get("size") or BATCH_RESULT_PAGE_SIZE
    queryset = execution.results.select_related("region", "node").all()
    if filters.get("status"):
        queryset = queryset.filter(status=filters["status"])
    if filters.get("protocol"):
        queryset = queryset.filter(protocol=filters["protocol"])
    if filters.get("result_code"):
        queryset = queryset.filter(result_code=filters["result_code"])
    if filters.get("keyword"):
        keyword = filters["keyword"]
        queryset = queryset.filter(
            Q(target__icontains=keyword)
            | Q(resolved_target__icontains=keyword)
            | Q(error_message__icontains=keyword)
        )
    sort = filters.get("sort") or "latest"
    if sort == "latency_desc":
        queryset = queryset.order_by("-latency_ms", "id")
    elif sort == "latency_asc":
        queryset = queryset.order_by("latency_ms", "id")
    else:
        queryset = queryset.order_by("-id")

    total = queryset.count()
    start = (page - 1) * size
    end = start + size
    rows = queryset[start:end]
    return {
        "page": page,
        "size": size,
        "total": total,
        "results": [
            {
                "id": item.id,
                "target": item.target,
                "protocol": item.protocol,
                "status": item.status,
                "success": item.success,
                "resolvedTarget": item.resolved_target,
                "latencyMs": item.latency_ms,
                "resultCode": item.result_code,
                "errorCode": item.error_code,
                "errorMessage": item.error_message,
                "regionName": item.region.name if item.region else "",
                "nodeName": item.node.name if item.node else "",
            }
            for item in rows
        ],
    }


def build_batch_result_detail_payload(result):
    result = NetProbeBatchResult.objects.select_related(
        "execution",
        "execution__task",
        "execution__task__created_by",
        "region",
        "node",
    ).get(id=result.id)
    return {
        "id": result.id,
        "target": result.target,
        "protocol": result.protocol,
        "status": result.status,
        "success": result.success,
        "resolvedTarget": result.resolved_target,
        "latencyMs": result.latency_ms,
        "resultCode": result.result_code,
        "errorCode": result.error_code,
        "errorMessage": result.error_message,
        "regionName": result.region.name if result.region else "",
        "nodeName": result.node.name if result.node else "",
        "detail": loads_text(result.detail_text, {}),
        "rawPayload": loads_text(result.raw_payload_text, {}),
    }
