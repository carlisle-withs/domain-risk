import json
from collections import defaultdict

from django.db.models import Max

from dnsrisk.risk_rules import STABLE_BATCH_RISKS
from netprobe.constants import DEFAULT_PROTOCOL_OPTIONS
from netprobe.models import NetProbeDailyMetric, NetProbeExecution, NetProbeRegion, NetProbeTask
from netprobe.models import ProbeAgent
from netprobe.services.scheduling import get_region_pool_snapshot, normalize_region_codes
from netprobe.services.batch import BATCH_MAX_FILE_SIZE, BATCH_MAX_VALID_TARGETS


def loads_text(value, default):
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def build_meta_payload():
    from netprobe.models import NetProbeNode, NetProbeRegion

    protocols = [
        {"code": "http", "name": "HTTP", "enabled": True},
        {"code": "ping", "name": "PING", "enabled": True},
        {"code": "dns", "name": "DNS", "enabled": True},
        {"code": "mtr", "name": "MTR", "enabled": True},
        {"code": "traceroute", "name": "Traceroute", "enabled": True},
    ]
    region_snapshot = get_region_pool_snapshot()
    regions = []
    for item in region_snapshot:
        region = item["region"]
        probe_count = len(item["nodes"])
        online_probe_count = len(item["online_nodes"])
        online_remote_probe_count = len(item["online_remote_nodes"])
        pool_status = "online" if online_probe_count else ("idle" if probe_count else "offline")
        regions.append(
            {
                "code": region.code,
                "name": region.name,
                "mapLng": region.map_lng,
                "mapLat": region.map_lat,
                "probeCount": probe_count,
                "onlineProbeCount": online_probe_count,
                "onlineRemoteProbeCount": online_remote_probe_count,
                "poolStatus": pool_status,
                "probeSummary": "%s/%s 在线" % (online_probe_count, probe_count) if probe_count else "无可调度探针",
                "probeNames": [node.name for node in item["nodes"]],
            }
        )
    nodes = [
        {
            "code": node.code,
            "name": node.name,
            "regionCode": node.region.code if node.region else "",
            "status": node.status,
            "isDefault": node.is_default,
            "transport": node.transport,
            "isSchedulable": node.is_schedulable,
            "queueName": node.queue_name,
            "agentRef": node.agent_ref,
            "brokerClientId": node.broker_client_id,
            "lastHeartbeat": node.last_heartbeat,
            "capabilities": loads_text(node.capabilities_text, []),
        }
        for node in NetProbeNode.objects.select_related("region").order_by("-is_default", "code")
    ]
    defaults = {
        "protocol": NetProbeTask.PROTOCOL_HTTP,
        "regions": normalize_region_codes([], limit=1),
        "http": dict(DEFAULT_PROTOCOL_OPTIONS["http"]),
        "ping": dict(DEFAULT_PROTOCOL_OPTIONS["ping"]),
        "dns": dict(DEFAULT_PROTOCOL_OPTIONS["dns"]),
        "mtr": dict(DEFAULT_PROTOCOL_OPTIONS["mtr"]),
        "traceroute": dict(DEFAULT_PROTOCOL_OPTIONS["traceroute"]),
    }
    batch = {
        "enabled": True,
        "protocols": ["http", "ping", "dns", "mtr", "traceroute", "all"],
        "maxTargets": BATCH_MAX_VALID_TARGETS,
        "maxFileSizeBytes": BATCH_MAX_FILE_SIZE,
        "defaults": {"regions": normalize_region_codes([], limit=1)},
    }
    probe_control = {
        "transportOptions": [
            {"code": "local", "name": "本地执行"},
            {"code": "mqtt", "name": "MQTT 探针"},
        ],
        "agentStats": {
            "total": ProbeAgent.objects.count(),
            "online": ProbeAgent.objects.filter(status="online", is_enabled=True).count(),
        },
    }
    return {
        "protocols": protocols,
        "regions": regions,
        "nodes": nodes,
        "defaults": defaults,
        "batch": batch,
        "probeControl": probe_control,
    }


def build_task_payloads(tasks):
    task_list = list(tasks)
    context = build_task_payload_context(task_list)
    return [build_task_payload(task, context=context) for task in task_list]


def build_task_payload_context(tasks):
    task_list = list(tasks)
    task_ids = [task.id for task in task_list]
    region_codes = sorted({code for task in task_list for code in task.region_codes})
    latest_by_task = {}
    metrics_by_task = defaultdict(list)
    active_regions = list(NetProbeRegion.objects.filter(is_active=True))
    active_region_codes = {region.code for region in active_regions}
    needs_default_region = any(
        not any(code in active_region_codes for code in task.region_codes)
        for task in task_list
    )
    if task_ids:
        latest_ids = [
            row["latest_id"]
            for row in NetProbeExecution.objects.filter(task_id__in=task_ids)
            .values("task_id")
            .annotate(latest_id=Max("id"))
            if row["latest_id"]
        ]
        latest_by_task = {
            execution.task_id: execution
            for execution in NetProbeExecution.objects.filter(id__in=latest_ids)
        }
        for metric in NetProbeDailyMetric.objects.filter(task_id__in=task_ids).order_by("task_id", "-metric_date"):
            metrics_by_task[metric.task_id].append(metric)
    return {
        "latest_by_task": latest_by_task,
        "metrics_by_task": metrics_by_task,
        "active_region_codes": active_region_codes,
        "default_region_codes": normalize_region_codes([], limit=None) if needs_default_region else [],
        "region_map": {region.code: region.name for region in active_regions if not region_codes or region.code in region_codes},
    }


def build_task_payload(task, context=None):
    if context is None:
        latest_execution = task.executions.order_by("-id").first()
        region_codes = normalize_region_codes(task.region_codes)
        region_map = {item.code: item.name for item in NetProbeRegion.objects.filter(code__in=region_codes)}
        trend7d = build_task_trend(task, 7)
        trend30d = build_task_trend(task, 30)
    else:
        latest_execution = context["latest_by_task"].get(task.id)
        region_codes = normalize_region_codes_from_context(task.region_codes, context)
        region_map = context["region_map"]
        metrics = context["metrics_by_task"].get(task.id, [])
        trend7d = build_task_trend_from_metrics(task, 7, metrics)
        trend30d = build_task_trend_from_metrics(task, 30, metrics)
    return {
        "id": task.id,
        "taskNo": task.task_no,
        "mode": task.mode,
        "protocol": task.protocol,
        "target": task.target,
        "targetDisplay": task.target_display,
        "regions": region_codes,
        "regionNames": [region_map.get(code, code) for code in region_codes],
        "options": task.options,
        "schedule": task.schedule_cron,
        "status": task.status,
        "isEnabled": task.is_enabled,
        "lastRunAt": task.last_run_at,
        "nextRunAt": task.next_run_at,
        "createdAt": task.create_time,
        "latestExecution": build_execution_summary(latest_execution) if latest_execution else None,
        "trend7d": trend7d,
        "trend30d": trend30d,
    }


def normalize_region_codes_from_context(region_codes, context, limit=None):
    normalized = []
    active_codes = context["active_region_codes"]
    for code in region_codes or []:
        if code in active_codes and code not in normalized:
            normalized.append(code)
    if normalized:
        return normalized[:limit] if limit else normalized
    defaults = context["default_region_codes"]
    return defaults[:limit] if limit else defaults


def build_execution_summary(execution):
    if not execution:
        return None
    return {
        "id": execution.id,
        "executionNo": execution.execution_no,
        "status": execution.status,
        "triggerType": execution.trigger_type,
        "startedAt": execution.started_at,
        "finishedAt": execution.finished_at,
        "successRegionCount": execution.success_region_count,
        "totalRegionCount": execution.total_region_count,
        "availabilityRatio": execution.availability_ratio,
        "summaryMessage": execution.summary_message,
    }


def build_task_trend(task, days):
    metrics = NetProbeDailyMetric.objects.filter(task=task).order_by("-metric_date")[: days * max(len(task.region_codes), 1)]
    return build_task_trend_from_metrics(task, days, metrics)


def build_task_trend_from_metrics(task, days, metrics):
    metrics = list(metrics)[: days * max(len(task.region_codes), 1)]
    grouped = defaultdict(lambda: {"runCount": 0, "successCount": 0, "latency": []})
    for metric in metrics:
        key = metric.metric_date.isoformat()
        grouped[key]["runCount"] += metric.run_count
        grouped[key]["successCount"] += metric.success_count
        if metric.avg_latency_ms is not None:
            grouped[key]["latency"].append(metric.avg_latency_ms)
    result = []
    for date_key in sorted(grouped.keys()):
        item = grouped[date_key]
        result.append(
            {
                "date": date_key,
                "runCount": item["runCount"],
                "successCount": item["successCount"],
                "availabilityPct": round((item["successCount"] / max(item["runCount"], 1)) * 100, 2),
                "avgLatencyMs": round(sum(item["latency"]) / len(item["latency"]), 2) if item["latency"] else None,
            }
        )
    return result


def build_task_executions_payload(task):
    executions = task.executions.order_by("-id")[:50]
    return [build_execution_summary(execution) for execution in executions]


def build_execution_payload(execution):
    execution = NetProbeExecution.objects.select_related("task").prefetch_related(
        "region_results__region",
        "region_results__node",
        "region_results__http_result",
        "region_results__ping_result",
        "region_results__dns_result",
        "region_results__dns_observation_snapshot__records",
        "region_results__dns_observation_snapshot__verdicts",
        "region_results__mtr_result",
        "region_results__traceroute_result",
    ).get(id=execution.id)
    region_results = []
    protocol_detail = []
    for result in execution.region_results.all():
        detail = build_region_detail(result, execution.task.protocol)
        region_results.append(detail)
        protocol_detail.append(
            {
                "regionCode": result.region.code,
                "regionName": result.region.name,
                "success": result.success,
                "status": result.status,
                "detail": detail["detail"],
            }
        )
    map_points = [
        {
            "name": item["regionName"],
            "value": [item["mapLng"], item["mapLat"], 1 if item["success"] else 0],
            "status": item["status"],
        }
        for item in region_results
    ]
    return {
        "overview": build_execution_summary(execution),
        "task": {
            "id": execution.task.id,
            "taskNo": execution.task.task_no,
            "mode": execution.task.mode,
            "protocol": execution.task.protocol,
            "target": execution.task.target,
            "targetDisplay": execution.task.target_display,
        },
        "regions": region_results,
        "maps": {"points": map_points},
        "trends": {"days7": build_task_trend(execution.task, 7), "days30": build_task_trend(execution.task, 30)},
        "details": protocol_detail,
    }


def build_region_detail(result, protocol):
    detail = {}
    if protocol == NetProbeTask.PROTOCOL_HTTP and hasattr(result, "http_result"):
        detail = {
            "url": result.http_result.url,
            "method": result.http_result.method,
            "httpStatus": result.http_result.http_status,
            "dnsMs": result.http_result.dns_ms,
            "connectMs": result.http_result.connect_ms,
            "ttfbMs": result.http_result.ttfb_ms,
            "totalMs": result.http_result.total_ms,
            "redirectCount": result.http_result.redirect_count,
            "bodySize": result.http_result.body_size,
            "responseHeaders": loads_text(result.http_result.response_headers_text, {}),
            "tlsInfo": loads_text(result.http_result.tls_info_text, {}),
        }
    elif protocol == NetProbeTask.PROTOCOL_PING and hasattr(result, "ping_result"):
        detail = {
            "sentCount": result.ping_result.sent_count,
            "recvCount": result.ping_result.recv_count,
            "lossPct": result.ping_result.loss_pct,
            "minMs": result.ping_result.min_ms,
            "avgMs": result.ping_result.avg_ms,
            "maxMs": result.ping_result.max_ms,
            "mdevMs": result.ping_result.mdev_ms,
            "ttl": result.ping_result.ttl,
            "rawOutput": result.ping_result.raw_output_text,
        }
    elif protocol == NetProbeTask.PROTOCOL_DNS and hasattr(result, "dns_result"):
        try:
            snapshot = result.dns_observation_snapshot
        except Exception:
            snapshot = None
        detail = {
            "resolverIp": result.dns_result.resolver_ip,
            "recordType": result.dns_result.record_type,
            "rcode": result.dns_result.rcode,
            "queryMs": result.dns_result.query_ms,
            "answers": loads_text(result.dns_result.answers_text, []),
            "authority": loads_text(result.dns_result.authority_text, []),
            "additional": loads_text(result.dns_result.additional_text, []),
            "resolvedIps": loads_text(result.dns_result.resolved_ips_text, []),
            "cnameChain": loads_text(result.dns_result.cname_chain_text, []),
            "observation": {
                "fqdn": snapshot.fqdn,
                "zoneDomain": snapshot.zone_domain,
                "serverMode": snapshot.server_mode,
                "compareWithTrust": snapshot.compare_with_trust,
                "errorKind": snapshot.error_kind,
                "flags": snapshot.flags,
                "soaMname": snapshot.soa_mname,
                "soaSerial": snapshot.soa_serial,
                "randomLabel": snapshot.random_label,
                "wildcardHit": snapshot.wildcard_hit,
                "axfrSuccess": snapshot.axfr_success,
                "axfrRecordCount": snapshot.axfr_record_count,
                "axfrZoneHash": snapshot.axfr_zone_hash,
                "nsNameList": snapshot.ns_name_list,
                "nsGlueIpList": snapshot.ns_glue_ip_list,
                "uniqueIpSet": snapshot.unique_ip_set,
                "queryPlan": snapshot.query_plan,
                "rawOutput": snapshot.raw_output_text,
                "records": [
                    {
                        "stepIndex": item.step_index,
                        "repeatIndex": item.repeat_index,
                        "queryName": item.query_name,
                        "queryType": item.query_type,
                        "transport": item.transport,
                        "serverMode": item.server_mode,
                        "section": item.section,
                        "rrname": item.rrname,
                        "rrtype": item.rrtype,
                        "rrvalue": item.rrvalue,
                        "ttl": item.ttl,
                        "valueKind": item.value_kind,
                        "ipClass": item.ip_class,
                    }
                    for item in snapshot.records.all()
                ],
                "verdicts": [
                    {
                        "riskType": item.risk_type,
                        "status": item.status,
                        "severity": item.severity,
                        "summaryMessage": item.summary_message,
                        "evidence": item.evidence,
                    }
                    for item in snapshot.verdicts.all().filter(risk_type__in=STABLE_BATCH_RISKS).order_by("risk_type")
                ],
            } if snapshot else None,
        }
    elif protocol == NetProbeTask.PROTOCOL_MTR and hasattr(result, "mtr_result"):
        detail = {
            "maxHops": result.mtr_result.max_hops,
            "probeCount": result.mtr_result.probe_count,
            "hopCount": result.mtr_result.hop_count,
            "destinationReached": result.mtr_result.destination_reached,
            "packetLossPct": result.mtr_result.packet_loss_pct,
            "bestLatencyMs": result.mtr_result.best_latency_ms,
            "avgLatencyMs": result.mtr_result.avg_latency_ms,
            "worstLatencyMs": result.mtr_result.worst_latency_ms,
            "jitterMs": result.mtr_result.jitter_ms,
            "hops": loads_text(result.mtr_result.hops_text, []),
            "rawOutput": result.mtr_result.raw_output_text,
        }
    elif protocol == NetProbeTask.PROTOCOL_TRACEROUTE and hasattr(result, "traceroute_result"):
        detail = {
            "maxHops": result.traceroute_result.max_hops,
            "queryCount": result.traceroute_result.query_count,
            "hopCount": result.traceroute_result.hop_count,
            "destinationReached": result.traceroute_result.destination_reached,
            "resolvedIp": result.traceroute_result.resolved_ip,
            "hops": loads_text(result.traceroute_result.hops_text, []),
            "rawOutput": result.traceroute_result.raw_output_text,
        }
    return {
        "id": result.id,
        "regionCode": result.region.code,
        "regionName": result.region.name,
        "mapLng": result.region.map_lng,
        "mapLat": result.region.map_lat,
        "nodeCode": result.node.code if result.node else "",
        "nodeName": result.node.name if result.node else "",
        "status": result.status,
        "success": result.success,
        "resolvedTarget": result.resolved_target,
        "latencyMs": result.latency_ms,
        "errorCode": result.error_code,
        "errorMessage": result.error_message,
        "startedAt": result.started_at,
        "finishedAt": result.finished_at,
        "rawPayload": loads_text(result.raw_payload_text, {}),
        "detail": detail,
    }
