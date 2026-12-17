import datetime
import json

from celery import signature
from django.conf import settings
from django.db import transaction
from django.db.models import Avg, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dnsrisk.services import record_dns_observation
from netprobe.constants import (
    AGENT_STATUS_DISABLED,
    AGENT_STATUS_OFFLINE,
    AGENT_STATUS_ONLINE,
    NODE_TRANSPORT_MQTT,
    PROBE_JOB_KIND_BATCH,
    PROBE_JOB_KIND_SINGLE,
    PROBE_JOB_STATUS_FAILED,
    PROBE_JOB_STATUS_PARTIAL,
    PROBE_JOB_STATUS_PUBLISHED,
    PROBE_JOB_STATUS_QUEUED,
    PROBE_JOB_STATUS_RUNNING,
    PROBE_JOB_STATUS_SUCCESS,
    PROBE_JOB_STATUS_TIMEOUT,
    PROBE_PROTOCOLS,
    PROTOCOL_DNS,
    PROBE_STEP_STATUS_FAILED,
    PROBE_STEP_STATUS_PENDING,
    PROBE_STEP_STATUS_RUNNING,
    PROBE_STEP_STATUS_SUCCESS,
)
from netprobe.models import (
    NetProbeBatchExecution,
    NetProbeBatchResult,
    NetProbeBatchTarget,
    NetProbeBatchTask,
    NetProbeDnsResult,
    NetProbeExecution,
    NetProbeExecutionRegion,
    NetProbeHttpResult,
    NetProbeMtrResult,
    NetProbeNode,
    NetProbePingResult,
    NetProbeTask,
    NetProbeTracerouteResult,
    ProbeAgent,
    ProbeJob,
    ProbeJobStep,
)
from netprobe.services.batch import (
    build_batch_probe_target,
    build_batch_result_code,
    expand_batch_protocols,
    normalize_batch_detail,
)
from netprobe.services.mqtt_bridge import build_job_payload, build_job_payload_from_steps, build_job_topic
from netprobe.services.scheduling import (
    compute_next_run_at,
    is_node_currently_online,
    normalize_region_codes,
    update_daily_metrics_for_execution,
)


ACTIVE_JOB_STATUSES = [
    PROBE_JOB_STATUS_QUEUED,
    PROBE_JOB_STATUS_PUBLISHED,
    PROBE_JOB_STATUS_RUNNING,
]
CELERY_DISPATCH_TOPIC_PREFIX = "celery://"


def _json_dumps(value, default):
    return json.dumps(value if value is not None else default, ensure_ascii=False)


def _shrink_text(value, limit=1024):
    return str(value or "")[:limit]


def _parse_ts(value):
    if not value:
        return None
    if isinstance(value, str):
        parsed = parse_datetime(value)
        if parsed is not None:
            if not settings.USE_TZ and timezone.is_aware(parsed):
                parsed = timezone.make_naive(parsed, timezone.get_default_timezone())
            return parsed
    return value


def get_probe_job_chunk_size():
    return max(1, int(getattr(settings, "PROBE_JOB_CHUNK_SIZE", 128)))


def get_probe_job_lease_seconds():
    return max(30, int(getattr(settings, "PROBE_JOB_LEASE_SECONDS", 900)))


def get_probe_execution_deadline_seconds():
    return max(60, int(getattr(settings, "PROBE_EXECUTION_DEADLINE_SECONDS", 600)))


def get_probe_heartbeat_interval_seconds():
    return max(5, int(getattr(settings, "PROBE_HEARTBEAT_INTERVAL_SECONDS", 30)))


def get_batch_remote_dispatch_backend():
    backend = str(getattr(settings, "NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND", "mqtt") or "mqtt").strip().lower()
    if backend in {"mqtt", "celery"}:
        return backend
    return "mqtt"


def get_agent_celery_queue(agent):
    if not agent:
        return ""
    runtime_meta = agent.runtime_meta or {}
    queue = runtime_meta.get("celeryQueue") or runtime_meta.get("celery_queue")
    queue = str(queue or "probe-agent-%s" % agent.code).strip()
    return queue or ("probe-agent-%s" % agent.code)


def get_agent_step_workers(agent):
    if not agent:
        return max(1, int(getattr(settings, "PROBE_AGENT_STEP_WORKERS", 8)))
    runtime_meta = agent.runtime_meta or {}
    raw_value = runtime_meta.get("stepWorkers") or runtime_meta.get("step_workers")
    try:
        return max(1, int(raw_value))
    except (TypeError, ValueError):
        return max(1, int(getattr(settings, "PROBE_AGENT_STEP_WORKERS", 8)))


def is_celery_dispatch_topic(value):
    return str(value or "").startswith(CELERY_DISPATCH_TOPIC_PREFIX)


def get_probe_job_dispatch_backend(job):
    if not job:
        return "mqtt"
    if is_celery_dispatch_topic(getattr(job, "publish_topic", "")):
        return "celery"
    summary = job.summary or {}
    backend = str(summary.get("dispatchBackend") or summary.get("dispatch_backend") or "mqtt").strip().lower()
    return backend if backend in {"mqtt", "celery"} else "mqtt"


def _merge_probe_job_summary(job, extra):
    summary = dict(job.summary or {})
    summary.update(extra or {})
    job.set_summary(summary)
    return summary


def persist_protocol_result(protocol, region_result, detail):
    if protocol == NetProbeTask.PROTOCOL_HTTP:
        NetProbeHttpResult.objects.update_or_create(
            execution_region=region_result,
            defaults=detail,
        )
    elif protocol == NetProbeTask.PROTOCOL_PING:
        NetProbePingResult.objects.update_or_create(
            execution_region=region_result,
            defaults=detail,
        )
    elif protocol == NetProbeTask.PROTOCOL_DNS:
        detail = dict(detail or {})
        observation_payload = detail.pop("observation_payload", None)
        NetProbeDnsResult.objects.update_or_create(
            execution_region=region_result,
            defaults=detail,
        )
        if observation_payload:
            record_dns_observation(region_result, observation_payload)
    elif protocol == NetProbeTask.PROTOCOL_MTR:
        NetProbeMtrResult.objects.update_or_create(
            execution_region=region_result,
            defaults=detail,
        )
    elif protocol == NetProbeTask.PROTOCOL_TRACEROUTE:
        NetProbeTracerouteResult.objects.update_or_create(
            execution_region=region_result,
            defaults=detail,
        )


def get_agent_for_node(node):
    if not node or node.transport != NODE_TRANSPORT_MQTT:
        return None
    try:
        if getattr(node, "agent", None):
            return node.agent
    except ProbeAgent.DoesNotExist:
        pass
    if node.agent_ref:
        agent = ProbeAgent.objects.filter(code=node.agent_ref).first()
        if agent:
            return agent
    return ProbeAgent.objects.filter(node=node).first()


def is_agent_dispatchable(agent, node=None):
    effective_node = node or getattr(agent, "node", None)
    return bool(
        agent
        and agent.is_enabled
        and agent.status == AGENT_STATUS_ONLINE
        and is_node_currently_online(effective_node)
    )


def has_inflight_probe_jobs(kind, logical_task_id):
    return ProbeJob.objects.filter(
        kind=kind,
        logical_task_id=logical_task_id,
        status__in=ACTIVE_JOB_STATUSES,
    ).exists()


def is_remote_node(node):
    return bool(node and node.transport == NODE_TRANSPORT_MQTT)



def _hydrate_remote_options(protocol, target, options):
    """远程执行前把 DNS 可信基线快照写进 options，探针执行器不再回连主控数据库。"""
    options = dict(options or {})
    if str(protocol or "").lower() != PROTOCOL_DNS:
        return options
    if not options.get("compare_with_trust") or options.get("query_plan") or options.get("trust_context"):
        return options
    from dnsrisk.services import build_dns_trust_context

    options["trust_context"] = build_dns_trust_context(target)
    return options


def create_single_probe_job(region_result):
    node = region_result.node
    agent = get_agent_for_node(node)
    if not is_agent_dispatchable(agent, node=node):
        region_result.status = NetProbeExecutionRegion.STATUS_FAILED
        region_result.success = False
        region_result.error_code = "agent_unavailable"
        region_result.error_message = "远程探针不可用"
        region_result.finished_at = timezone.now()
        region_result.save(
            update_fields=[
                "status",
                "success",
                "error_code",
                "error_message",
                "finished_at",
                "update_time",
            ]
        )
        return None

    execution = region_result.execution
    job = ProbeJob.objects.create(
        agent=agent,
        node=node,
        kind=PROBE_JOB_KIND_SINGLE,
        logical_task_id=execution.task_id,
        execution_region=region_result,
        chunk_index=0,
        total_steps=1,
        status=PROBE_JOB_STATUS_QUEUED,
        publish_topic=build_job_topic(agent.code),
        leased_until=timezone.now() + datetime.timedelta(seconds=get_probe_job_lease_seconds()),
        deadline_at=timezone.now() + datetime.timedelta(seconds=get_probe_execution_deadline_seconds()),
    )
    single_options = _hydrate_remote_options(execution.task.protocol, execution.task.target, execution.task.options)
    step = ProbeJobStep.objects.create(
        job=job,
        sequence=1,
        protocol=execution.task.protocol,
        target=execution.task.target,
        options_text=_json_dumps(single_options, {}),
    )
    job.set_payload(
        build_job_payload_from_steps(
            job,
            [
                {
                    "stepId": step.id,
                    "sequence": 1,
                    "protocol": step.protocol,
                    "target": step.target,
                    "options": single_options,
                }
            ],
        )
    )
    job.total_steps = 1
    job.save(update_fields=["payload_text", "total_steps", "update_time"])
    agent.last_job_at = timezone.now()
    agent.save(update_fields=["last_job_at", "update_time"])
    return job


def _build_batch_work_items(task):
    targets = list(
        task.targets.filter(input_status=NetProbeBatchTarget.STATUS_VALID).order_by("line_no", "id")
    )
    protocols = expand_batch_protocols(task.protocol)
    if task.protocol == NetProbeBatchTask.PROTOCOL_ALL:
        return [
            (target, protocol, (task.options or {}).get(protocol, {}))
            for target in targets
            for protocol in protocols
        ]
    return [(target, protocol, task.options or {}) for target in targets for protocol in protocols]


def _create_failed_batch_results(execution, node, work_items, error_code, error_message):
    region = node.region if node else None
    buffer = []
    for batch_target, protocol, _options in work_items:
        payload = {"success": False, "detail": {}, "error_code": error_code}
        buffer.append(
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
                detail_text="{}",
                raw_payload_text=_json_dumps({"reason": error_message}, {}),
            )
        )
    if buffer:
        NetProbeBatchResult.objects.bulk_create(buffer, batch_size=100)


def create_batch_probe_jobs(execution, node, work_items=None):
    task = execution.task
    work_items = work_items or _build_batch_work_items(task)
    if not work_items:
        return []

    agent = get_agent_for_node(node)
    if not is_agent_dispatchable(agent, node=node):
        _create_failed_batch_results(execution, node, work_items, "agent_unavailable", "远程探针不可用")
        return []

    chunk_size = get_probe_job_chunk_size()
    dispatch_backend = get_batch_remote_dispatch_backend()
    celery_queue = get_agent_celery_queue(agent) if dispatch_backend == "celery" else ""
    jobs = []
    for chunk_index in range(0, len(work_items), chunk_size):
        chunk = work_items[chunk_index: chunk_index + chunk_size]
        payload_steps = []
        job = ProbeJob.objects.create(
            agent=agent,
            node=node,
            kind=PROBE_JOB_KIND_BATCH,
            logical_task_id=task.id,
            batch_execution=execution,
            chunk_index=(chunk_index // chunk_size) + 1,
            total_steps=len(chunk),
            status=PROBE_JOB_STATUS_QUEUED,
            publish_topic=(
                CELERY_DISPATCH_TOPIC_PREFIX + celery_queue
                if dispatch_backend == "celery"
                else build_job_topic(agent.code)
            ),
            leased_until=timezone.now() + datetime.timedelta(seconds=get_probe_job_lease_seconds()),
            deadline_at=timezone.now() + datetime.timedelta(seconds=get_probe_execution_deadline_seconds()),
        )
        hydrated_chunk = [
            (
                batch_target,
                protocol,
                _hydrate_remote_options(
                    protocol,
                    build_batch_probe_target(protocol, batch_target.normalized_target),
                    options,
                ),
            )
            for batch_target, protocol, options in chunk
        ]
        ProbeJobStep.objects.bulk_create(
            [
                ProbeJobStep(
                    job=job,
                    sequence=offset + 1,
                    protocol=protocol,
                    target=build_batch_probe_target(protocol, batch_target.normalized_target),
                    batch_target=batch_target,
                    options_text=_json_dumps(options, {}),
                )
                for offset, (batch_target, protocol, options) in enumerate(hydrated_chunk)
            ],
            batch_size=100,
        )
        for offset, (batch_target, protocol, options) in enumerate(hydrated_chunk):
            payload_steps.append(
                {
                    "sequence": offset + 1,
                    "protocol": protocol,
                    "target": build_batch_probe_target(protocol, batch_target.normalized_target),
                    "options": options or {},
                }
            )
        job.set_payload(build_job_payload_from_steps(job, payload_steps))
        _merge_probe_job_summary(
            job,
            {
                "dispatchBackend": dispatch_backend,
                "celeryQueue": celery_queue if dispatch_backend == "celery" else "",
            },
        )
        job.save(update_fields=["payload_text", "summary_text", "update_time"])
        if dispatch_backend == "celery":
            try:
                dispatch_probe_job_via_celery(job, agent=agent)
            except Exception as exc:
                mark_probe_job_published(job, "celery dispatch failed: %s" % exc)
        jobs.append(job)
    agent.last_job_at = timezone.now()
    agent.save(update_fields=["last_job_at", "update_time"])
    return jobs


def dispatch_probe_job_via_celery(job, agent=None):
    probe_job = job if isinstance(job, ProbeJob) else ProbeJob.objects.select_related("agent").get(id=job)
    agent = agent or probe_job.agent
    queue_name = get_agent_celery_queue(agent)
    payload = probe_job.payload or build_job_payload(probe_job)
    steps = payload.get("steps") or []
    async_result = signature(
        "probe_agent.execute_probe_job",
        kwargs={
            "job_id": probe_job.job_no,
            "steps": steps,
            "step_workers": min(len(steps), get_agent_step_workers(agent)),
        },
        queue=queue_name,
        routing_key=queue_name,
    ).apply_async(
        link=signature(
            "netprobe.tasks.consume_probe_job_result",
            kwargs={"agent_code": agent.code},
            queue="netprobe_default",
            routing_key="netprobe_default",
        )
    )
    _merge_probe_job_summary(
        probe_job,
        {
            "dispatchBackend": "celery",
            "celeryQueue": queue_name,
            "probeTaskId": async_result.id,
        },
    )
    probe_job.save(update_fields=["summary_text", "update_time"])
    mark_probe_job_published(probe_job)
    return async_result


def mark_probe_job_published(job, error_message=""):
    if isinstance(job, ProbeJob):
        probe_job = job
    else:
        probe_job = ProbeJob.objects.filter(job_no=job).first()
    if not probe_job:
        return
    if error_message:
        probe_job.status = PROBE_JOB_STATUS_FAILED
        probe_job.last_error = str(error_message)[:255]
        probe_job.finished_at = timezone.now()
        probe_job.leased_until = None
        probe_job.save(update_fields=["status", "last_error", "finished_at", "leased_until", "update_time"])
        finalize_probe_job_failure(probe_job, "publish_failed", str(error_message))
        return
    # 走到这里时任务已经发给探针了，探针可能已经回传结果并把作业置成 success 等终态（本机探针跑小任务只要 100ms）。
    # 所以只能做"仅推进仍在活动的作业"的条件更新：无条件保存会把终态覆写回 published，
    # 批量执行会永远停在 running，定时单目标拨测会被当成"上一轮未结束"而一直被跳过。
    now = timezone.now()
    leased_until = now + datetime.timedelta(seconds=get_probe_job_lease_seconds())
    updated = ProbeJob.objects.filter(pk=probe_job.pk, status__in=ACTIVE_JOB_STATUSES).update(
        status=PROBE_JOB_STATUS_PUBLISHED,
        published_at=now,
        leased_until=leased_until,
        update_time=now,
    )
    if not updated:
        return
    probe_job.status = PROBE_JOB_STATUS_PUBLISHED
    probe_job.published_at = now
    probe_job.leased_until = leased_until


def _serialize_result_code(protocol, success, detail, error_code):
    return build_batch_result_code(
        protocol,
        {
            "success": success,
            "detail": detail or {},
            "error_code": error_code or "",
        },
    )


def _apply_single_step_result(step, result_payload):
    region_result = step.job.execution_region
    if not region_result:
        return
    success = bool(result_payload.get("success"))
    region_result.status = (
        NetProbeExecutionRegion.STATUS_SUCCESS if success else NetProbeExecutionRegion.STATUS_FAILED
    )
    region_result.success = success
    region_result.resolved_target = _shrink_text(result_payload.get("resolved_target", "") or "")
    region_result.latency_ms = result_payload.get("latency_ms")
    region_result.error_code = result_payload.get("error_code", "") or ""
    region_result.error_message = (result_payload.get("error_message", "") or "")[:255]
    region_result.started_at = _parse_ts(result_payload.get("started_at")) or region_result.started_at or timezone.now()
    region_result.finished_at = _parse_ts(result_payload.get("finished_at")) or timezone.now()
    region_result.raw_payload_text = _json_dumps(result_payload.get("raw_payload"), {})
    region_result.save()
    persist_protocol_result(step.protocol, region_result, result_payload.get("detail") or {})


def _apply_batch_step_result(step, result_payload):
    job = step.job
    execution = job.batch_execution
    if not execution:
        return
    detail = normalize_batch_detail(step.protocol, result_payload.get("detail") or {})
    result_code = result_payload.get("result_code") or _serialize_result_code(
        step.protocol,
        bool(result_payload.get("success")),
        result_payload.get("detail") or {},
        result_payload.get("error_code"),
    )
    region = job.node.region if job.node else None
    NetProbeBatchResult.objects.update_or_create(
        execution=execution,
        target=step.batch_target.normalized_target if step.batch_target else step.target,
        protocol=step.protocol,
        region=region,
        node=job.node,
        defaults={
            "status": NetProbeBatchResult.STATUS_SUCCESS if result_payload.get("success") else NetProbeBatchResult.STATUS_FAILED,
            "success": bool(result_payload.get("success")),
            "resolved_target": _shrink_text(result_payload.get("resolved_target", "") or ""),
            "latency_ms": result_payload.get("latency_ms"),
            "result_code": result_code,
            "error_code": result_payload.get("error_code", "") or "",
            "error_message": (result_payload.get("error_message", "") or "")[:255],
            "detail_text": _json_dumps(detail, {}),
            "raw_payload_text": _json_dumps(result_payload.get("raw_payload"), {}),
        },
    )


def _batch_result_key(target, protocol, region_id, node_id):
    return target, protocol, region_id or 0, node_id or 0


def _prepare_step_result(step, item, now):
    success = bool(item.get("success"))
    step.status = PROBE_STEP_STATUS_SUCCESS if success else PROBE_STEP_STATUS_FAILED
    step.resolved_target = item.get("resolvedTarget") or item.get("resolved_target") or ""
    step.latency_ms = item.get("latencyMs") if item.get("latencyMs") is not None else item.get("latency_ms")
    step.result_code = item.get("resultCode") or item.get("result_code") or ""
    step.error_code = item.get("errorCode") or item.get("error_code") or ""
    step.error_message = (item.get("errorMessage") or item.get("error_message") or "")[:255]
    step.detail_text = _json_dumps(item.get("detail"), {})
    step.raw_payload_text = _json_dumps(item.get("rawPayload") or item.get("raw_payload"), {})
    step.started_at = _parse_ts(item.get("startedAt") or item.get("started_at")) or step.started_at or now
    step.finished_at = _parse_ts(item.get("finishedAt") or item.get("finished_at")) or now
    step.update_time = now
    return {
        "success": success,
        "resolved_target": step.resolved_target,
        "latency_ms": step.latency_ms,
        "result_code": step.result_code,
        "error_code": step.error_code,
        "error_message": step.error_message,
        "detail": item.get("detail") or {},
        "raw_payload": item.get("rawPayload") or item.get("raw_payload") or {},
        "started_at": step.started_at,
        "finished_at": step.finished_at,
    }


def _bulk_apply_batch_step_results(job, step_results, now):
    execution = job.batch_execution
    if not execution or not step_results:
        return

    region = job.node.region if job.node else None
    region_id = region.id if region else None
    node_id = job.node_id
    targets = set()
    protocols = set()
    payload_by_key = {}

    for step, result_payload in step_results:
        target = step.batch_target.normalized_target if step.batch_target else step.target
        key = _batch_result_key(target, step.protocol, region_id, node_id)
        payload_by_key[key] = (step, target, result_payload)
        targets.add(target)
        protocols.add(step.protocol)

    existing_queryset = NetProbeBatchResult.objects.filter(
        execution=execution,
        target__in=list(targets),
        protocol__in=list(protocols),
    )
    if region_id:
        existing_queryset = existing_queryset.filter(region_id=region_id)
    else:
        existing_queryset = existing_queryset.filter(region__isnull=True)
    if node_id:
        existing_queryset = existing_queryset.filter(node_id=node_id)
    else:
        existing_queryset = existing_queryset.filter(node__isnull=True)
    existing_map = {
        _batch_result_key(item.target, item.protocol, item.region_id, item.node_id): item
        for item in existing_queryset
    }

    to_create = []
    to_update = []
    for key, (step, target, result_payload) in payload_by_key.items():
        detail = normalize_batch_detail(step.protocol, result_payload.get("detail") or {})
        result_code = result_payload.get("result_code") or _serialize_result_code(
            step.protocol,
            bool(result_payload.get("success")),
            result_payload.get("detail") or {},
            result_payload.get("error_code"),
        )
        defaults = {
            "status": NetProbeBatchResult.STATUS_SUCCESS if result_payload.get("success") else NetProbeBatchResult.STATUS_FAILED,
            "success": bool(result_payload.get("success")),
            "resolved_target": _shrink_text(result_payload.get("resolved_target", "") or ""),
            "latency_ms": result_payload.get("latency_ms"),
            "result_code": result_code,
            "error_code": result_payload.get("error_code", "") or "",
            "error_message": (result_payload.get("error_message", "") or "")[:255],
            "detail_text": _json_dumps(detail, {}),
            "raw_payload_text": _json_dumps(result_payload.get("raw_payload"), {}),
        }
        current = existing_map.get(key)
        if current:
            for field, value in defaults.items():
                setattr(current, field, value)
            current.update_time = now
            to_update.append(current)
            continue
        to_create.append(
            NetProbeBatchResult(
                execution=execution,
                target=target,
                protocol=step.protocol,
                region=region,
                node=job.node,
                **defaults
            )
        )

    if to_create:
        NetProbeBatchResult.objects.bulk_create(to_create, batch_size=1000)
    if to_update:
        NetProbeBatchResult.objects.bulk_update(
            to_update,
            [
                "status",
                "success",
                "resolved_target",
                "latency_ms",
                "result_code",
                "error_code",
                "error_message",
                "detail_text",
                "raw_payload_text",
                "update_time",
            ],
            batch_size=1000,
        )


def _compute_job_status(step_statuses):
    if not step_statuses:
        return PROBE_JOB_STATUS_FAILED
    if all(status == PROBE_STEP_STATUS_SUCCESS for status in step_statuses):
        return PROBE_JOB_STATUS_SUCCESS
    if all(status == PROBE_STEP_STATUS_FAILED for status in step_statuses):
        return PROBE_JOB_STATUS_FAILED
    if any(status == PROBE_STEP_STATUS_SUCCESS for status in step_statuses):
        return PROBE_JOB_STATUS_PARTIAL
    return PROBE_JOB_STATUS_RUNNING


def _get_batch_execution_total_expected(task):
    return task.valid_target_count * len(expand_batch_protocols(task.protocol)) * max(
        len(normalize_region_codes(task.region_codes, limit=None)),
        1,
    )


def _update_batch_execution_progress(batch_execution_id, success_delta=0, failed_delta=0):
    execution = NetProbeBatchExecution.objects.select_related("task").get(id=batch_execution_id)
    task = execution.task
    total_expected = _get_batch_execution_total_expected(task)
    success_count = max(0, int(execution.success_count or 0) + int(success_delta or 0))
    failure_count = max(0, int(execution.failed_count or 0) + int(failed_delta or 0))
    completed_count = success_count + failure_count
    active_jobs = execution.probe_jobs.filter(status__in=ACTIVE_JOB_STATUSES).exists()

    execution.success_count = success_count
    execution.failed_count = failure_count
    execution.availability_ratio = round((success_count / max(total_expected, 1)) * 100, 2)

    if execution.cancelled_at or execution.status == NetProbeBatchExecution.STATUS_CANCELLED:
        execution.status = NetProbeBatchExecution.STATUS_CANCELLED
        execution.summary_message = "执行已停止，已完成 %s 项检测" % completed_count
        execution.save(
            update_fields=[
                "success_count",
                "failed_count",
                "availability_ratio",
                "status",
                "summary_message",
                "update_time",
            ]
        )
        task.status = NetProbeBatchTask.STATUS_CANCELLED
        task.finished_at = execution.cancelled_at or execution.finished_at or timezone.now()
        task.last_run_at = task.finished_at
        if task.mode == NetProbeBatchTask.MODE_SCHEDULE:
            task.next_run_at = compute_next_run_at(task.schedule_cron, task.last_run_at)
        task.save(update_fields=["status", "finished_at", "last_run_at", "next_run_at", "update_time"])
        return execution

    if active_jobs or completed_count < total_expected:
        execution.status = NetProbeBatchExecution.STATUS_RUNNING
        execution.summary_message = "批量检测进行中 (%s/%s)" % (completed_count, total_expected)
        execution.save(
            update_fields=[
                "success_count",
                "failed_count",
                "availability_ratio",
                "status",
                "summary_message",
                "update_time",
            ]
        )
        task.status = NetProbeBatchTask.STATUS_RUNNING
        task.save(update_fields=["status", "update_time"])
        return execution

    execution.finished_at = timezone.now()
    avg_latency = execution.results.exclude(latency_ms__isnull=True).aggregate(value=Avg("latency_ms"))["value"]
    execution.avg_latency_ms = round(float(avg_latency), 2) if avg_latency is not None else None
    if success_count == total_expected:
        execution.status = NetProbeBatchExecution.STATUS_SUCCESS
        execution.summary_message = "全部 %s 项拨测成功" % total_expected
        task.status = NetProbeBatchTask.STATUS_SUCCESS
    elif success_count > 0:
        execution.status = NetProbeBatchExecution.STATUS_PARTIAL
        execution.summary_message = "共 %s 项拨测，成功 %s 项" % (total_expected, success_count)
        task.status = NetProbeBatchTask.STATUS_PARTIAL
    else:
        execution.status = NetProbeBatchExecution.STATUS_FAILED
        execution.summary_message = "全部 %s 项拨测失败" % total_expected
        task.status = NetProbeBatchTask.STATUS_FAILED
    execution.save(
        update_fields=[
            "finished_at",
            "success_count",
            "failed_count",
            "availability_ratio",
            "avg_latency_ms",
            "status",
            "summary_message",
            "update_time",
        ]
    )
    task.finished_at = execution.finished_at
    task.last_run_at = execution.finished_at
    if task.mode == NetProbeBatchTask.MODE_SCHEDULE:
        task.next_run_at = compute_next_run_at(task.schedule_cron, execution.finished_at)
    task.save(update_fields=["status", "finished_at", "last_run_at", "next_run_at", "update_time"])
    return execution


@transaction.atomic
def apply_probe_job_result(payload, agent_code=None):
    job_no = payload.get("jobId") or payload.get("job_no")
    if not job_no:
        return None
    job = ProbeJob.objects.select_for_update().select_related(
        "agent",
        "node",
        "execution_region",
        "batch_execution",
    ).filter(job_no=job_no).first()
    if not job:
        return None

    now = timezone.now()
    effective_agent_code = agent_code or payload.get("agentCode") or payload.get("agent_code") or job.agent.code
    if job.agent.code != effective_agent_code:
        job.last_error = "agent mismatch"
        job.save(update_fields=["last_error", "update_time"])
        return job

    steps = list(ProbeJobStep.objects.select_for_update().filter(job=job).order_by("sequence", "id"))
    step_map = {str(step.id): step for step in steps}
    sequence_map = {step.sequence: step for step in steps}
    previous_status_map = {step.id: step.status for step in steps}
    step_payloads = payload.get("steps") or []
    prepared_steps = []
    for item in step_payloads:
        step = None
        if item.get("stepId") is not None:
            step = step_map.get(str(item.get("stepId")))
        if not step and item.get("sequence") is not None:
            step = sequence_map.get(int(item.get("sequence")))
        if not step:
            continue
        prepared_steps.append((step, _prepare_step_result(step, item, now)))

    batch_success_delta = 0
    batch_failed_delta = 0
    if prepared_steps and job.kind == PROBE_JOB_KIND_BATCH:
        previous_success_count = len(
            [1 for step, _result_payload in prepared_steps if previous_status_map.get(step.id) == PROBE_STEP_STATUS_SUCCESS]
        )
        previous_failed_count = len(
            [1 for step, _result_payload in prepared_steps if previous_status_map.get(step.id) == PROBE_STEP_STATUS_FAILED]
        )
        current_success_count = len([1 for _step, result_payload in prepared_steps if result_payload.get("success")])
        current_failed_count = len(prepared_steps) - current_success_count
        batch_success_delta = current_success_count - previous_success_count
        batch_failed_delta = current_failed_count - previous_failed_count

    if prepared_steps:
        ProbeJobStep.objects.bulk_update(
            [step for step, _result_payload in prepared_steps],
            [
                "status",
                "resolved_target",
                "latency_ms",
                "result_code",
                "error_code",
                "error_message",
                "detail_text",
                "raw_payload_text",
                "started_at",
                "finished_at",
                "update_time",
            ],
            batch_size=1000,
        )
        if job.kind == PROBE_JOB_KIND_SINGLE:
            for step, result_payload in prepared_steps:
                _apply_single_step_result(step, result_payload)
        else:
            _bulk_apply_batch_step_results(job, prepared_steps, now)

    job.status = _compute_job_status([step.status for step in steps])
    job.started_at = _parse_ts(payload.get("startedAt") or payload.get("started_at")) or job.started_at or now
    job.finished_at = _parse_ts(payload.get("finishedAt") or payload.get("finished_at")) or now
    summary_payload = payload.get("summary")
    if isinstance(summary_payload, dict):
        summary_error = summary_payload.get("error") or ""
        merged_summary = dict(job.summary or {})
        merged_summary.update(summary_payload)
    else:
        summary_error = ""
        merged_summary = dict(job.summary or {})
        if summary_payload:
            merged_summary["message"] = str(summary_payload)
    # 只有终态才释放租约；仍有 step 未回传（状态仍是 running）时必须续租，
    # 否则 leased_until 为 NULL 会让 requeue_stale_probe_jobs 永远扫不到，作业卡死。
    if job.status in (PROBE_JOB_STATUS_SUCCESS, PROBE_JOB_STATUS_PARTIAL, PROBE_JOB_STATUS_FAILED, PROBE_JOB_STATUS_TIMEOUT):
        job.leased_until = None
    else:
        job.leased_until = now + datetime.timedelta(seconds=get_probe_job_lease_seconds())
    job.last_error = str(summary_error)[:255]
    job.summary_text = _json_dumps(merged_summary, {})
    job.save(update_fields=["status", "started_at", "finished_at", "leased_until", "last_error", "summary_text", "update_time"])

    agent = job.agent
    agent.last_seen_at = now
    agent.last_event_at = now
    agent.status = AGENT_STATUS_ONLINE if agent.is_enabled else AGENT_STATUS_DISABLED
    agent.save(update_fields=["last_seen_at", "last_event_at", "status", "update_time"])

    single_execution_id = None
    batch_execution_id = None
    if job.kind == PROBE_JOB_KIND_SINGLE and job.execution_region_id:
        single_execution_id = job.execution_region.execution_id
    elif job.kind == PROBE_JOB_KIND_BATCH and job.batch_execution_id:
        batch_execution_id = job.batch_execution_id

    # Refresh immediately for in-process callers, and schedule a post-commit
    # refresh to avoid stale aggregate state when the bridge finishes inside an
    # open transaction.
    if single_execution_id:
        refresh_execution_status(single_execution_id)
        transaction.on_commit(lambda execution_id=single_execution_id: refresh_execution_status(execution_id))
    elif batch_execution_id:
        _update_batch_execution_progress(
            batch_execution_id,
            success_delta=batch_success_delta,
            failed_delta=batch_failed_delta,
        )
    return job


def refresh_execution_status(execution_id):
    execution = NetProbeExecution.objects.select_related("task").prefetch_related("region_results").get(id=execution_id)
    results = list(execution.region_results.all())
    total_count = len(results)
    success_count = len([item for item in results if item.success])
    running_count = len(
        [
            item
            for item in results
            if item.status in (NetProbeExecutionRegion.STATUS_PENDING, NetProbeExecutionRegion.STATUS_RUNNING)
        ]
    )
    execution.success_region_count = success_count
    execution.total_region_count = total_count
    execution.availability_ratio = round((success_count / max(total_count, 1)) * 100, 2)

    if running_count > 0:
        execution.status = NetProbeExecution.STATUS_RUNNING
        execution.summary_message = "等待远程探针回传 (%s/%s)" % (total_count - running_count, total_count)
        execution.save(
            update_fields=[
                "success_region_count",
                "total_region_count",
                "availability_ratio",
                "status",
                "summary_message",
                "update_time",
            ]
        )
        task = execution.task
        task.status = NetProbeTask.STATUS_RUNNING
        task.save(update_fields=["status", "update_time"])
        return execution

    execution.finished_at = timezone.now()
    task = execution.task
    if success_count == total_count:
        execution.status = NetProbeExecution.STATUS_SUCCESS
        execution.summary_message = "全部地区拨测成功"
        task.status = NetProbeTask.STATUS_SUCCESS
    elif success_count > 0:
        execution.status = NetProbeExecution.STATUS_PARTIAL
        execution.summary_message = "部分地区拨测成功"
        task.status = NetProbeTask.STATUS_PARTIAL
    else:
        execution.status = NetProbeExecution.STATUS_FAILED
        execution.summary_message = "全部地区拨测失败"
        task.status = NetProbeTask.STATUS_FAILED
    execution.save(
        update_fields=[
            "finished_at",
            "success_region_count",
            "total_region_count",
            "availability_ratio",
            "status",
            "summary_message",
            "update_time",
        ]
    )
    task.last_run_at = execution.finished_at
    if task.mode == NetProbeTask.MODE_SCHEDULE:
        task.next_run_at = compute_next_run_at(task.schedule_cron, execution.finished_at)
    task.save(update_fields=["status", "last_run_at", "next_run_at", "update_time"])
    update_daily_metrics_for_execution(execution)
    return execution


def refresh_batch_execution_status(execution_id):
    execution = NetProbeBatchExecution.objects.select_related("task").prefetch_related("results", "probe_jobs").get(id=execution_id)
    task = execution.task
    total_expected = _get_batch_execution_total_expected(task)
    result_queryset = execution.results.all()
    success_count = result_queryset.filter(success=True).count()
    failure_count = result_queryset.filter(success=False).count()
    completed_count = success_count + failure_count
    latency_values = list(result_queryset.exclude(latency_ms__isnull=True).values_list("latency_ms", flat=True))
    active_jobs = execution.probe_jobs.filter(status__in=ACTIVE_JOB_STATUSES).exists()

    execution.success_count = success_count
    execution.failed_count = failure_count
    execution.availability_ratio = round((success_count / max(total_expected, 1)) * 100, 2)
    execution.avg_latency_ms = round(sum(latency_values) / len(latency_values), 2) if latency_values else None

    if execution.cancelled_at or execution.status == NetProbeBatchExecution.STATUS_CANCELLED:
        execution.status = NetProbeBatchExecution.STATUS_CANCELLED
        execution.summary_message = "执行已停止，已完成 %s 项检测" % (success_count + failure_count)
        execution.save(
            update_fields=[
                "success_count",
                "failed_count",
                "availability_ratio",
                "avg_latency_ms",
                "status",
                "summary_message",
                "update_time",
            ]
        )
        task.status = NetProbeBatchTask.STATUS_CANCELLED
        task.finished_at = execution.cancelled_at or execution.finished_at or timezone.now()
        task.last_run_at = task.finished_at
        if task.mode == NetProbeBatchTask.MODE_SCHEDULE:
            task.next_run_at = compute_next_run_at(task.schedule_cron, task.last_run_at)
        task.save(update_fields=["status", "finished_at", "last_run_at", "next_run_at", "update_time"])
        return execution

    if active_jobs or completed_count < total_expected:
        execution.status = NetProbeBatchExecution.STATUS_RUNNING
        execution.summary_message = "批量检测进行中 (%s/%s)" % (completed_count, total_expected)
        execution.save(
            update_fields=[
                "success_count",
                "failed_count",
                "availability_ratio",
                "avg_latency_ms",
                "status",
                "summary_message",
                "update_time",
            ]
        )
        task.status = NetProbeBatchTask.STATUS_RUNNING
        task.save(update_fields=["status", "update_time"])
        return execution

    execution.finished_at = timezone.now()
    if success_count == total_expected:
        execution.status = NetProbeBatchExecution.STATUS_SUCCESS
        execution.summary_message = "全部 %s 项拨测成功" % total_expected
        task.status = NetProbeBatchTask.STATUS_SUCCESS
    elif success_count > 0:
        execution.status = NetProbeBatchExecution.STATUS_PARTIAL
        execution.summary_message = "共 %s 项拨测，成功 %s 项" % (total_expected, success_count)
        task.status = NetProbeBatchTask.STATUS_PARTIAL
    else:
        execution.status = NetProbeBatchExecution.STATUS_FAILED
        execution.summary_message = "全部 %s 项拨测失败" % total_expected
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
    return execution


def finalize_probe_job_failure(job, error_code, error_message):
    for step in job.steps.all():
        if step.status == PROBE_STEP_STATUS_SUCCESS:
            continue
        step.status = PROBE_STEP_STATUS_FAILED
        step.error_code = error_code
        step.error_message = error_message[:255]
        step.finished_at = timezone.now()
        step.save(update_fields=["status", "error_code", "error_message", "finished_at", "update_time"])
        payload = {
            "success": False,
            "resolved_target": "",
            "latency_ms": None,
            "result_code": _serialize_result_code(step.protocol, False, {}, error_code),
            "error_code": error_code,
            "error_message": error_message,
            "detail": {},
            "raw_payload": {"error": error_message},
            "finished_at": step.finished_at,
        }
        if job.kind == PROBE_JOB_KIND_SINGLE:
            _apply_single_step_result(step, payload)
        else:
            _apply_batch_step_result(step, payload)
    if job.kind == PROBE_JOB_KIND_SINGLE and job.execution_region_id:
        refresh_execution_status(job.execution_region.execution_id)
    elif job.kind == PROBE_JOB_KIND_BATCH and job.batch_execution_id:
        refresh_batch_execution_status(job.batch_execution_id)


def requeue_stale_probe_jobs():
    now = timezone.now()
    expired_jobs = list(
        ProbeJob.objects.select_related("execution_region", "batch_execution", "agent")
        .prefetch_related("steps")
        .filter(
            Q(status__in=[PROBE_JOB_STATUS_PUBLISHED, PROBE_JOB_STATUS_RUNNING], leased_until__lt=now)
            | Q(status__in=[PROBE_JOB_STATUS_PUBLISHED, PROBE_JOB_STATUS_RUNNING], leased_until__isnull=True)
        )
    )
    requeued = 0
    timed_out = 0
    for job in expired_jobs:
        if (job.retry_count + 1) >= job.max_attempts:
            job.status = PROBE_JOB_STATUS_TIMEOUT
            job.retry_count += 1
            job.finished_at = now
            job.leased_until = None
            job.last_error = "lease expired"
            job.save(update_fields=["status", "retry_count", "finished_at", "leased_until", "last_error", "update_time"])
            finalize_probe_job_failure(job, "lease_timeout", "远程探针执行超时")
            timed_out += 1
            continue
        job.status = PROBE_JOB_STATUS_QUEUED
        job.retry_count += 1
        job.published_at = None
        job.started_at = None
        job.leased_until = now + datetime.timedelta(seconds=get_probe_job_lease_seconds())
        job.last_error = "lease expired, requeued"
        job.save(
            update_fields=[
                "status",
                "retry_count",
                "published_at",
                "started_at",
                "leased_until",
                "last_error",
                "update_time",
            ]
        )
        job.steps.exclude(status=PROBE_STEP_STATUS_SUCCESS).update(
            status=PROBE_STEP_STATUS_PENDING,
            error_code="",
            error_message="",
            started_at=None,
            finished_at=None,
        )
        if get_probe_job_dispatch_backend(job) == "celery":
            try:
                dispatch_probe_job_via_celery(job, agent=job.agent)
            except Exception as exc:
                mark_probe_job_published(job, "celery redispatch failed: %s" % exc)
        requeued += 1
    return {"requeued": requeued, "timedOut": timed_out}


def requeue_unstarted_published_jobs_for_agent(agent, republish_after_seconds=15):
    if not agent:
        return 0
    threshold = timezone.now() - datetime.timedelta(seconds=max(1, int(republish_after_seconds)))
    jobs = list(
        ProbeJob.objects.filter(
            agent=agent,
            status=PROBE_JOB_STATUS_PUBLISHED,
            started_at__isnull=True,
            published_at__isnull=False,
            published_at__lt=threshold,
        )
        .exclude(publish_topic__startswith=CELERY_DISPATCH_TOPIC_PREFIX)
        .only("id")
    )
    if not jobs:
        return 0
    job_ids = [job.id for job in jobs]
    ProbeJob.objects.filter(id__in=job_ids).update(
        status=PROBE_JOB_STATUS_QUEUED,
        published_at=None,
        leased_until=timezone.now() + datetime.timedelta(seconds=get_probe_job_lease_seconds()),
        last_error="agent reconnected, queued for republish",
    )
    return len(job_ids)


def handle_agent_status_message(agent_code, payload):
    payload = payload or {}
    agent = ProbeAgent.objects.filter(code=agent_code).select_related("node").first()
    if not agent:
        return None
    now = timezone.now()
    agent.version = payload.get("version") or agent.version
    agent.runtime = payload.get("runtime") or agent.runtime
    if payload.get("brokerClientId"):
        agent.broker_client_id = payload["brokerClientId"]
    if payload.get("capabilities") is not None:
        agent.set_capabilities(payload.get("capabilities") or [])
    agent.set_runtime_meta(payload.get("runtimeMeta") or payload.get("runtime_meta") or agent.runtime_meta)
    agent.last_seen_at = now
    agent.last_event_at = now
    desired_status = payload.get("status") or payload.get("state") or AGENT_STATUS_ONLINE
    agent.status = desired_status if agent.is_enabled else AGENT_STATUS_DISABLED
    agent.save(
        update_fields=[
            "version",
            "runtime",
            "broker_client_id",
            "capabilities_text",
            "runtime_meta_text",
            "last_seen_at",
            "last_event_at",
            "status",
            "update_time",
        ]
    )
    node = agent.node
    if node:
        node.status = NetProbeNode.STATUS_ONLINE if desired_status == AGENT_STATUS_ONLINE else NetProbeNode.STATUS_OFFLINE
        node.last_heartbeat = now
        node.transport = NODE_TRANSPORT_MQTT
        node.agent_ref = agent.code
        node.broker_client_id = agent.broker_client_id
        if payload.get("publicIp"):
            node.public_ip = payload.get("publicIp")
        if payload.get("host"):
            node.host = payload.get("host")
        if payload.get("capabilities") is not None:
            node.set_capabilities(payload.get("capabilities") or [])
        node.save(
            update_fields=[
                "status",
                "last_heartbeat",
                "transport",
                "agent_ref",
                "broker_client_id",
                "public_ip",
                "host",
                "capabilities_text",
                "update_time",
            ]
        )
    current_job_ids = payload.get("currentJobIds") or payload.get("current_job_ids") or []
    if isinstance(current_job_ids, str):
        current_job_ids = [current_job_ids]
    elif not isinstance(current_job_ids, (list, tuple, set)):
        current_job_ids = list(current_job_ids or [])
    current_job_id = payload.get("currentJobId") or payload.get("current_job_id")
    if current_job_id and current_job_id not in current_job_ids:
        current_job_ids = list(current_job_ids) + [current_job_id]
    if current_job_ids:
        ProbeJob.objects.filter(job_no__in=current_job_ids, agent=agent).update(
            status=PROBE_JOB_STATUS_RUNNING,
            started_at=now,
            leased_until=now + datetime.timedelta(seconds=get_probe_job_lease_seconds()),
        )
    elif desired_status == AGENT_STATUS_ONLINE:
        requeue_unstarted_published_jobs_for_agent(agent)
    return agent


def handle_agent_event_message(agent_code, payload):
    payload = payload or {}
    agent = ProbeAgent.objects.filter(code=agent_code).select_related("node").first()
    if not agent:
        return None
    now = timezone.now()
    event_name = payload.get("event") or payload.get("type") or ""
    error_message = payload.get("message") or ""
    agent.last_event_at = now
    if error_message:
        agent.last_error = str(error_message)[:255]
    if event_name in {"offline", "disconnected"}:
        agent.status = AGENT_STATUS_OFFLINE
    elif event_name in {"maintenance"}:
        agent.status = AGENT_STATUS_DISABLED
    else:
        agent.status = AGENT_STATUS_ONLINE if agent.is_enabled else AGENT_STATUS_DISABLED
    agent.save(update_fields=["last_event_at", "last_error", "status", "update_time"])
    if agent.node:
        agent.node.status = NetProbeNode.STATUS_OFFLINE if agent.status == AGENT_STATUS_OFFLINE else NetProbeNode.STATUS_ONLINE
        agent.node.last_heartbeat = now
        agent.node.save(update_fields=["status", "last_heartbeat", "update_time"])
    return agent


def mark_agent_offline(agent_code, reason="offline"):
    agent = ProbeAgent.objects.filter(code=agent_code).select_related("node").first()
    if not agent:
        return None
    now = timezone.now()
    agent.status = AGENT_STATUS_OFFLINE
    agent.last_event_at = now
    agent.last_error = str(reason)[:255]
    agent.save(update_fields=["status", "last_event_at", "last_error", "update_time"])
    if agent.node:
        agent.node.status = NetProbeNode.STATUS_OFFLINE
        agent.node.last_heartbeat = now
        agent.node.save(update_fields=["status", "last_heartbeat", "update_time"])
    return agent
