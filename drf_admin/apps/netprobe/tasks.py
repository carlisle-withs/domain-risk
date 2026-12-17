import json
from concurrent.futures import ThreadPoolExecutor, as_completed

from celery import shared_task
from django.conf import settings
from django.utils import timezone

from netprobe.constants import NODE_TRANSPORT_LOCAL
from netprobe.models import (
    NetProbeBatchExecution,
    NetProbeBatchResult,
    NetProbeBatchTarget,
    NetProbeBatchTask,
    NetProbeExecution,
    NetProbeExecutionRegion,
    NetProbeNode,
    NetProbeTask,
)
from netprobe.services.batch import (
    BATCH_MAX_WORKERS,
    BATCH_RESULT_FLUSH_SIZE,
    build_batch_execution,
    build_batch_result_code,
    expand_batch_protocols,
    get_batch_max_workers,
    get_batch_result_flush_size,
    normalize_batch_detail,
    run_batch_target_probe,
)
from netprobe.services.executors import (
    execute_dns_probe,
    execute_http_probe,
    execute_mtr_probe,
    execute_ping_probe,
    execute_probe,
    execute_traceroute_probe,
)
from netprobe.services.probe_control import (
    apply_probe_job_result,
    create_batch_probe_jobs,
    create_single_probe_job,
    get_agent_for_node,
    has_inflight_probe_jobs,
    is_agent_dispatchable,
    is_remote_node,
    persist_protocol_result,
    refresh_batch_execution_status,
    refresh_execution_status,
    requeue_stale_probe_jobs,
)
from netprobe.services.scheduling import (
    build_execution,
    compute_next_run_at,
    get_default_node,
    is_node_currently_online,
    normalize_region_codes,
    rebuild_daily_metrics,
)


def _rank_batch_node(node):
    return (
        0 if is_node_currently_online(node) else 1,
        0 if node.status == NetProbeNode.STATUS_ONLINE else 1,
        0 if node.transport != NODE_TRANSPORT_LOCAL else 1,
        0 if node.is_default else 1,
        node.id,
    )


def _rank_single_node(node):
    return (
        0 if is_node_currently_online(node) else 1,
        0 if node.status == NetProbeNode.STATUS_ONLINE else 1,
        0 if node.transport == NODE_TRANSPORT_LOCAL else 1,
        0 if node.is_default else 1,
        node.id,
    )


def get_single_execution_mode():
    mode = str(getattr(settings, "NETPROBE_SINGLE_EXECUTION_MODE", "auto") or "auto").strip().lower()
    if mode in {"auto", "local", "remote"}:
        return mode
    return "auto"


def get_single_execution_node(region_code=None):
    queryset = list(NetProbeNode.objects.filter(is_schedulable=True).select_related("region"))
    if region_code:
        queryset = [node for node in queryset if node.region and node.region.code == region_code]
    mode = get_single_execution_mode()
    if mode == "local":
        local_nodes = [node for node in queryset if node.transport == NODE_TRANSPORT_LOCAL]
        if local_nodes:
            queryset = local_nodes
    elif mode == "remote":
        remote_nodes = [node for node in queryset if node.transport != NODE_TRANSPORT_LOCAL]
        if remote_nodes:
            queryset = remote_nodes
    if not queryset:
        return get_default_node(region_code)
    online_nodes = [node for node in queryset if is_node_currently_online(node)]
    return sorted(online_nodes or queryset, key=_rank_single_node)[0]


def _batch_node_weight(node):
    mode = get_batch_execution_mode()
    if node.transport == NODE_TRANSPORT_LOCAL:
        default_weight = 32 if mode == "mixed" else 1
        return max(1, int(getattr(settings, "NETPROBE_BATCH_LOCAL_NODE_WEIGHT", default_weight)))
    default_weight = 32
    return max(1, int(getattr(settings, "NETPROBE_BATCH_REMOTE_NODE_WEIGHT", default_weight)))


def _is_dispatchable_remote_batch_node(node):
    return bool(
        node
        and node.transport != NODE_TRANSPORT_LOCAL
        and is_agent_dispatchable(get_agent_for_node(node), node=node)
    )


def _get_local_batch_fallback_nodes(region_code=None):
    queryset = list(
        NetProbeNode.objects.filter(
            is_schedulable=True,
            transport=NODE_TRANSPORT_LOCAL,
        ).select_related("region")
    )
    if not queryset:
        return []
    if region_code:
        region_nodes = [node for node in queryset if node.region and node.region.code == region_code]
        if region_nodes:
            online_region_nodes = [node for node in region_nodes if is_node_currently_online(node)]
            return sorted(online_region_nodes or region_nodes, key=_rank_batch_node)
    online_nodes = [node for node in queryset if is_node_currently_online(node)]
    return sorted(online_nodes or queryset, key=_rank_batch_node)


def get_batch_execution_mode():
    mode = str(getattr(settings, "NETPROBE_BATCH_EXECUTION_MODE", "hybrid") or "hybrid").strip().lower()
    if mode in {"local", "remote", "hybrid", "mixed"}:
        return mode
    return "hybrid"


def get_batch_execution_nodes(region_code=None):
    queryset = list(NetProbeNode.objects.filter(is_schedulable=True).select_related("region"))
    if region_code:
        queryset = [node for node in queryset if node.region and node.region.code == region_code]
    mode = get_batch_execution_mode()
    if mode == "local":
        local_nodes = [node for node in queryset if node.transport == NODE_TRANSPORT_LOCAL]
        if local_nodes:
            queryset = local_nodes
    elif mode == "remote":
        remote_nodes = [node for node in queryset if node.transport != NODE_TRANSPORT_LOCAL]
        if remote_nodes:
            queryset = remote_nodes
    if not queryset:
        fallback = get_default_node(region_code)
        return [fallback] if fallback else []
    online_nodes = [node for node in queryset if is_node_currently_online(node)]
    ranked_nodes = sorted(online_nodes or queryset, key=_rank_batch_node)
    dispatchable_remote_nodes = [node for node in ranked_nodes if _is_dispatchable_remote_batch_node(node)]
    local_nodes = [node for node in ranked_nodes if node.transport == NODE_TRANSPORT_LOCAL]
    local_fallback_nodes = _get_local_batch_fallback_nodes(region_code)
    if mode == "remote":
        return dispatchable_remote_nodes
    if mode == "hybrid":
        if dispatchable_remote_nodes:
            return dispatchable_remote_nodes
        if local_nodes:
            return local_nodes
        if local_fallback_nodes:
            return local_fallback_nodes
        return ranked_nodes
    if mode == "mixed":
        mixed_nodes = dispatchable_remote_nodes + local_nodes
        if mixed_nodes:
            return mixed_nodes
        if local_fallback_nodes:
            return local_fallback_nodes
    return ranked_nodes


def get_preferred_batch_node(region_code=None):
    nodes = get_batch_execution_nodes(region_code)
    return nodes[0] if nodes else None


def _split_work_items_across_nodes(work_items, nodes):
    if not work_items or not nodes:
        return []
    ranked_nodes = list(nodes)
    remaining_weights = {node.id: _batch_node_weight(node) for node in ranked_nodes}
    weighted_nodes = []
    while True:
        appended = False
        for node in ranked_nodes:
            if remaining_weights[node.id] <= 0:
                continue
            weighted_nodes.append(node)
            remaining_weights[node.id] -= 1
            appended = True
        if not appended:
            break
    assignments = {node.id: [] for node in ranked_nodes}
    for index, item in enumerate(work_items):
        node = weighted_nodes[index % len(weighted_nodes)]
        assignments[node.id].append(item)
    return [(node, assignments[node.id]) for node in ranked_nodes if assignments[node.id]]


def _mark_schedule_overlap_execution(execution, summary_message):
    now = timezone.now()
    execution.status = execution.task.STATUS_FAILED
    execution.started_at = now
    execution.finished_at = now
    execution.summary_message = summary_message
    execution.save(update_fields=["status", "started_at", "finished_at", "summary_message", "update_time"])
    execution.region_results.update(
        status=NetProbeExecutionRegion.STATUS_FAILED,
        success=False,
        started_at=now,
        finished_at=now,
        error_code="job_overlap",
        error_message=summary_message[:255],
        raw_payload_text=json.dumps({"reason": summary_message}, ensure_ascii=False),
    )
    execution.task.status = NetProbeTask.STATUS_RUNNING
    execution.task.last_run_at = now
    execution.task.next_run_at = compute_next_run_at(execution.task.schedule_cron, now)
    execution.task.save(update_fields=["status", "last_run_at", "next_run_at", "update_time"])
    return execution


def _mark_schedule_overlap_batch_execution(execution, summary_message):
    now = timezone.now()
    execution.status = execution.task.STATUS_FAILED
    execution.started_at = now
    execution.finished_at = now
    execution.summary_message = summary_message
    execution.failed_count = 0
    execution.save(
        update_fields=["status", "started_at", "finished_at", "summary_message", "failed_count", "update_time"]
    )
    execution.task.status = NetProbeBatchTask.STATUS_RUNNING
    execution.task.last_run_at = now
    execution.task.next_run_at = compute_next_run_at(execution.task.schedule_cron, now)
    execution.task.save(update_fields=["status", "last_run_at", "next_run_at", "update_time"])
    return execution


def _create_failed_batch_results_for_region(execution, region, node, work_items, error_code, error_message):
    results_buffer = []
    for batch_target, protocol, _options in work_items:
        payload = {"success": False, "detail": {}, "error_code": error_code}
        results_buffer.append(
            NetProbeBatchResult(
                execution=execution,
                target=batch_target.normalized_target,
                protocol=protocol,
                region=region,
                node=node,
                status=NetProbeBatchResult.STATUS_FAILED,
                success=False,
                resolved_target="",
                latency_ms=None,
                result_code=build_batch_result_code(protocol, payload),
                error_code=error_code,
                error_message=error_message[:255],
                detail_text=json.dumps({}, ensure_ascii=False),
                raw_payload_text=json.dumps({"reason": error_message}, ensure_ascii=False),
            )
        )
        if len(results_buffer) >= 100:
            NetProbeBatchResult.objects.bulk_create(results_buffer, batch_size=100)
            results_buffer = []
    if results_buffer:
        NetProbeBatchResult.objects.bulk_create(results_buffer, batch_size=100)


def _flush_batch_results_buffer(execution, results_buffer):
    if not results_buffer:
        return []
    NetProbeBatchResult.objects.bulk_create(results_buffer, batch_size=100)
    refresh_batch_execution_status(execution.id)
    return []


def _shrink_text(value, limit=1024):
    return str(value or "")[:limit]


def _iter_batch_work_chunks(work_items, size):
    chunk_size = max(1, int(size))
    for start in range(0, len(work_items), chunk_size):
        yield work_items[start:start + chunk_size]


def _is_batch_stop_requested(execution_id):
    return NetProbeBatchExecution.objects.filter(
        id=execution_id,
        stop_requested_at__isnull=False,
    ).exists()


def _mark_batch_execution_cancelled(execution, success_count=None, failed_count=None):
    now = timezone.now()
    refreshed = NetProbeBatchExecution.objects.select_related("task").get(id=execution.id)
    task = refreshed.task
    success_total = int(success_count if success_count is not None else refreshed.success_count or 0)
    failed_total = int(failed_count if failed_count is not None else refreshed.failed_count or 0)
    total_count = success_total + failed_total

    refreshed.status = NetProbeBatchExecution.STATUS_CANCELLED
    refreshed.finished_at = now
    refreshed.cancelled_at = refreshed.cancelled_at or now
    refreshed.success_count = success_total
    refreshed.failed_count = failed_total
    refreshed.availability_ratio = round((success_total / max(total_count, 1)) * 100, 2) if total_count else 0
    refreshed.summary_message = "执行已停止，已完成 %s 项检测" % total_count
    refreshed.save(
        update_fields=[
            "status",
            "finished_at",
            "cancelled_at",
            "success_count",
            "failed_count",
            "availability_ratio",
            "summary_message",
            "update_time",
        ]
    )

    task.status = NetProbeBatchTask.STATUS_CANCELLED
    task.finished_at = now
    task.last_run_at = now
    if task.mode == NetProbeBatchTask.MODE_SCHEDULE:
        task.next_run_at = compute_next_run_at(task.schedule_cron, now)
    task.save(update_fields=["status", "finished_at", "last_run_at", "next_run_at", "update_time"])
    return refreshed


def _execute_single_region(task, region_result):
    try:
        result = execute_probe(task.protocol, task.target, task.options, region=region_result.region, node=region_result.node)
    except Exception as exc:
        result = {
            "success": False,
            "status": "failed",
            "resolved_target": "",
            "latency_ms": None,
            "error_code": "dispatch_error",
            "error_message": str(exc),
            "raw_payload": {},
            "detail": {},
        }
    region_result.status = NetProbeExecutionRegion.STATUS_SUCCESS if result["success"] else NetProbeExecutionRegion.STATUS_FAILED
    region_result.success = result["success"]
    region_result.resolved_target = _shrink_text(result.get("resolved_target", ""))
    region_result.latency_ms = result.get("latency_ms")
    region_result.error_code = _shrink_text(result.get("error_code", ""), 64)
    region_result.error_message = _shrink_text(result.get("error_message", ""), 255)
    region_result.finished_at = timezone.now()
    region_result.raw_payload_text = json.dumps(result.get("raw_payload", {}), ensure_ascii=False)
    region_result.save()

    try:
        persist_protocol_result(task.protocol, region_result, result.get("detail", {}))
    except Exception as exc:
        region_result.status = NetProbeExecutionRegion.STATUS_FAILED
        region_result.success = False
        region_result.error_code = "detail_persist_error"
        region_result.error_message = str(exc)[:255]
        region_result.save(update_fields=["status", "success", "error_code", "error_message", "update_time"])


@shared_task(name="netprobe.tasks.run_http_probe")
def run_http_probe(target, options=None, region_id=None, node_id=None):
    return execute_http_probe(target, options or {})


@shared_task(name="netprobe.tasks.run_ping_probe")
def run_ping_probe(target, options=None, region_id=None, node_id=None):
    return execute_ping_probe(target, options or {})


@shared_task(name="netprobe.tasks.run_dns_probe")
def run_dns_probe(target, options=None, region_id=None, node_id=None):
    return execute_dns_probe(target, options or {})


@shared_task(name="netprobe.tasks.run_mtr_probe")
def run_mtr_probe(target, options=None, region_id=None, node_id=None):
    return execute_mtr_probe(target, options or {})


@shared_task(name="netprobe.tasks.run_traceroute_probe")
def run_traceroute_probe(target, options=None, region_id=None, node_id=None):
    return execute_traceroute_probe(target, options or {})


@shared_task(name="netprobe.tasks.dispatch_probe_execution")
def dispatch_probe_execution(execution_id=None, task_id=None, trigger_type=NetProbeExecution.TRIGGER_MANUAL):
    if not execution_id:
        if not task_id:
            raise ValueError("execution_id or task_id is required")
        task = NetProbeTask.objects.get(id=task_id)
        if trigger_type == NetProbeExecution.TRIGGER_SCHEDULE and has_inflight_probe_jobs("single", task.id):
            execution = build_execution(task, trigger_type=trigger_type, planned_at=timezone.now())
            _mark_schedule_overlap_execution(execution, "上一次远程拨测任务仍在执行，本次调度已跳过")
            return {"execution_id": execution.id, "status": "skipped"}
        execution = build_execution(task, trigger_type=trigger_type, planned_at=timezone.now())
    else:
        execution = NetProbeExecution.objects.select_related("task").get(id=execution_id)

    task = execution.task
    execution.status = NetProbeExecution.STATUS_RUNNING
    execution.started_at = execution.started_at or timezone.now()
    execution.save(update_fields=["status", "started_at", "update_time"])
    task.status = NetProbeTask.STATUS_RUNNING
    task.save(update_fields=["status", "update_time"])

    remote_jobs = 0
    for region_result in execution.region_results.select_related("region", "node").all():
        if region_result.status == NetProbeExecutionRegion.STATUS_SUCCESS:
            continue
        desired_node = get_single_execution_node(region_result.region.code if region_result.region else None)
        if desired_node and region_result.node_id != desired_node.id:
            region_result.node = desired_node
            region_result.save(update_fields=["node", "update_time"])
        region_result.status = NetProbeExecutionRegion.STATUS_RUNNING
        region_result.started_at = region_result.started_at or timezone.now()
        region_result.save(update_fields=["status", "started_at", "update_time"])
        if is_remote_node(region_result.node):
            if create_single_probe_job(region_result):
                remote_jobs += 1
            continue
        _execute_single_region(task, region_result)

    refresh_execution_status(execution.id)
    execution.refresh_from_db()
    return {"execution_id": execution.id, "status": execution.status, "remoteJobs": remote_jobs}


@shared_task(bind=True, name="netprobe.tasks.dispatch_batch_execution")
def dispatch_batch_execution(self, execution_id=None, task_id=None, trigger_type=NetProbeBatchExecution.TRIGGER_MANUAL):
    from netprobe.models import NetProbeRegion

    if not execution_id:
        if not task_id:
            raise ValueError("execution_id or task_id is required")
        task = NetProbeBatchTask.objects.get(id=task_id)
        if trigger_type == NetProbeBatchExecution.TRIGGER_SCHEDULE and has_inflight_probe_jobs("batch", task.id):
            execution = build_batch_execution(task, trigger_type=trigger_type)
            _mark_schedule_overlap_batch_execution(execution, "上一次远程批量拨测任务仍在执行，本次调度已跳过")
            return {"execution_id": execution.id, "status": "skipped"}
        execution = build_batch_execution(task, trigger_type=trigger_type)
    else:
        execution = NetProbeBatchExecution.objects.select_related("task").get(id=execution_id)

    task = execution.task
    request_id = getattr(getattr(self, "request", None), "id", "") or execution.worker_task_id
    if request_id and execution.worker_task_id != request_id:
        execution.worker_task_id = request_id
    if execution.stop_requested_at or execution.cancelled_at:
        cancelled = _mark_batch_execution_cancelled(execution)
        return {"execution_id": cancelled.id, "status": cancelled.status, "remoteJobs": 0}

    region_codes = normalize_region_codes(task.region_codes, limit=None)
    regions = list(NetProbeRegion.objects.filter(code__in=region_codes, is_active=True).order_by("display_order", "id"))
    region_map = {region.code: region for region in regions}
    selected_regions = [region_map[code] for code in region_codes if code in region_map]

    task.status = NetProbeBatchTask.STATUS_RUNNING
    task.started_at = task.started_at or timezone.now()
    task.save(update_fields=["status", "started_at", "update_time"])

    execution.status = NetProbeBatchExecution.STATUS_RUNNING
    execution.started_at = execution.started_at or timezone.now()
    execution.trigger_type = trigger_type or execution.trigger_type
    execution.save(update_fields=["status", "started_at", "trigger_type", "worker_task_id", "update_time"])

    targets = list(
        task.targets.filter(input_status=NetProbeBatchTarget.STATUS_VALID).order_by("line_no", "id")
    )
    protocols = expand_batch_protocols(task.protocol)
    if not selected_regions:
        execution.status = NetProbeBatchExecution.STATUS_FAILED
        execution.finished_at = timezone.now()
        execution.failed_count = 0
        execution.summary_message = "没有可用地区可执行批量拨测"
        execution.save(
            update_fields=["status", "finished_at", "failed_count", "summary_message", "update_time"]
        )
        task.status = NetProbeBatchTask.STATUS_FAILED
        task.finished_at = execution.finished_at
        task.save(update_fields=["status", "finished_at", "update_time"])
        return {"execution_id": execution.id, "status": execution.status}
    if not targets:
        execution.status = NetProbeBatchExecution.STATUS_FAILED
        execution.finished_at = timezone.now()
        execution.failed_count = 0
        execution.summary_message = "没有可执行的有效域名"
        execution.save(
            update_fields=["status", "finished_at", "failed_count", "summary_message", "update_time"]
        )
        task.status = NetProbeBatchExecution.STATUS_FAILED
        task.finished_at = execution.finished_at
        task.save(update_fields=["status", "finished_at", "update_time"])
        return {"execution_id": execution.id, "status": execution.status}

    success_count = 0
    latency_values = []
    results_buffer = []
    base_work_items = [
        (
            target,
            protocol,
            (task.options or {}).get(protocol, {}) if task.protocol == NetProbeBatchTask.PROTOCOL_ALL else task.options,
        )
        for target in targets
        for protocol in protocols
    ]

    remote_jobs = []
    local_work_items = []
    for region in selected_regions:
        nodes = get_batch_execution_nodes(region.code)
        if not nodes:
            _create_failed_batch_results_for_region(
                execution,
                region,
                None,
                base_work_items,
                "node_unavailable",
                "该地区没有可调度的探针节点",
            )
            continue
        for node, node_work_items in _split_work_items_across_nodes(base_work_items, nodes):
            if node.transport != NODE_TRANSPORT_LOCAL:
                remote_jobs.extend(create_batch_probe_jobs(execution, node, work_items=node_work_items))
                continue
            local_work_items.extend(
                [(region, node, target, protocol, options) for target, protocol, options in node_work_items]
            )

    if local_work_items:
        local_max_workers = get_batch_max_workers()
        flush_size = get_batch_result_flush_size()
        chunk_size = max(1, min(local_max_workers, len(local_work_items)))
        for work_chunk in _iter_batch_work_chunks(local_work_items, chunk_size):
            if _is_batch_stop_requested(execution.id):
                if results_buffer:
                    results_buffer = _flush_batch_results_buffer(execution, results_buffer)
                completed_count = NetProbeBatchResult.objects.filter(execution=execution).count()
                cancelled = _mark_batch_execution_cancelled(
                    execution,
                    success_count=success_count,
                    failed_count=max(completed_count - success_count, 0),
                )
                return {"execution_id": cancelled.id, "status": cancelled.status, "remoteJobs": len(remote_jobs)}
            with ThreadPoolExecutor(max_workers=min(local_max_workers, len(work_chunk))) as executor_pool:
                future_map = {
                    executor_pool.submit(
                        run_batch_target_probe,
                        protocol,
                        batch_target.normalized_target,
                        options,
                        region,
                        node,
                    ): (
                        region,
                        node,
                        batch_target.normalized_target,
                        protocol,
                    )
                    for region, node, batch_target, protocol, options in work_chunk
                }
                for future in as_completed(future_map):
                    region, node, target, protocol = future_map[future]
                    try:
                        result = future.result()
                    except Exception as exc:
                        result = {
                            "success": False,
                            "status": "failed",
                            "resolved_target": "",
                            "latency_ms": None,
                            "error_code": "batch_dispatch_error",
                            "error_message": str(exc),
                            "raw_payload": {},
                            "detail": {},
                        }

                    if result.get("success"):
                        success_count += 1
                    if result.get("latency_ms") is not None:
                        latency_values.append(float(result["latency_ms"]))

                    results_buffer.append(
                        NetProbeBatchResult(
                            execution=execution,
                            target=target,
                            protocol=protocol,
                            region=region,
                            node=node,
                            status=NetProbeBatchResult.STATUS_SUCCESS if result.get("success") else NetProbeBatchResult.STATUS_FAILED,
                            success=bool(result.get("success")),
                            resolved_target=_shrink_text(result.get("resolved_target", "")),
                            latency_ms=result.get("latency_ms"),
                            result_code=build_batch_result_code(protocol, result),
                            error_code=result.get("error_code", ""),
                            error_message=(result.get("error_message", "") or "")[:255],
                            detail_text=json.dumps(normalize_batch_detail(protocol, result.get("detail") or {}), ensure_ascii=False),
                            raw_payload_text=json.dumps(result.get("raw_payload", {}), ensure_ascii=False),
                        )
                    )
                    if len(results_buffer) >= flush_size:
                        results_buffer = _flush_batch_results_buffer(execution, results_buffer)

    if results_buffer:
        results_buffer = _flush_batch_results_buffer(execution, results_buffer)

    if remote_jobs:
        refresh_batch_execution_status(execution.id)
        execution.refresh_from_db()
        return {"execution_id": execution.id, "status": execution.status, "remoteJobs": len(remote_jobs)}

    total_count = len(base_work_items) * len(selected_regions)
    failed_count = total_count - success_count
    execution.finished_at = timezone.now()
    execution.success_count = success_count
    execution.failed_count = failed_count
    execution.availability_ratio = round((success_count / max(total_count, 1)) * 100, 2)
    execution.avg_latency_ms = round(sum(latency_values) / len(latency_values), 2) if latency_values else None
    if success_count == total_count:
        execution.status = NetProbeBatchExecution.STATUS_SUCCESS
        execution.summary_message = "全部 %s 项拨测成功" % total_count
        task.status = NetProbeBatchTask.STATUS_SUCCESS
    elif success_count > 0:
        execution.status = NetProbeBatchExecution.STATUS_PARTIAL
        execution.summary_message = "共 %s 项拨测，成功 %s 项" % (total_count, success_count)
        task.status = NetProbeBatchTask.STATUS_PARTIAL
    else:
        execution.status = NetProbeBatchExecution.STATUS_FAILED
        execution.summary_message = "全部 %s 项拨测失败" % total_count
        task.status = NetProbeBatchTask.STATUS_FAILED
    execution.save(
        update_fields=[
            "status",
            "finished_at",
            "success_count",
            "failed_count",
            "availability_ratio",
            "avg_latency_ms",
            "summary_message",
            "update_time",
        ]
    )

    task.finished_at = execution.finished_at
    task.last_run_at = execution.finished_at
    if task.mode == NetProbeBatchTask.MODE_SCHEDULE:
        task.next_run_at = compute_next_run_at(task.schedule_cron, execution.finished_at)
    task.save(update_fields=["status", "finished_at", "last_run_at", "next_run_at", "update_time"])
    return {"execution_id": execution.id, "status": execution.status, "remoteJobs": 0}


@shared_task(name="netprobe.tasks.consume_probe_job_result")
def consume_probe_job_result(result_payload, agent_code=None):
    job = apply_probe_job_result(result_payload or {}, agent_code=agent_code)
    if not job:
        return {"jobId": "", "status": ""}
    return {"jobId": job.job_no, "status": job.status}


@shared_task(name="netprobe.tasks.aggregate_daily_metrics")
def aggregate_daily_metrics(task_id=None, metric_date=None):
    rebuild_daily_metrics(task_id=task_id, metric_date=metric_date)
    return {"task_id": task_id, "metric_date": metric_date}


@shared_task(name="netprobe.tasks.requeue_probe_jobs")
def requeue_probe_jobs():
    return requeue_stale_probe_jobs()


@shared_task(name="netprobe.tasks.heartbeat_node")
def heartbeat_node(
    node_code="default-node",
    status=NetProbeNode.STATUS_ONLINE,
    host="",
    public_ip=None,
    queue_name="netprobe_default",
    region_code="global",
    capabilities=None,
):
    from netprobe.models import NetProbeRegion

    region = NetProbeRegion.objects.filter(code=region_code).first()
    node, _ = NetProbeNode.objects.update_or_create(
        code=node_code,
        defaults={
            "region": region,
            "name": node_code,
            "queue_name": queue_name,
            "transport": NODE_TRANSPORT_LOCAL,
            "host": host,
            "public_ip": public_ip,
            "status": status,
            "last_heartbeat": timezone.now(),
            "is_default": True,
            "is_schedulable": True,
            "capabilities_text": json.dumps(
                capabilities or ["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False
            ),
        },
    )
    return {"node_id": node.id, "status": node.status}
