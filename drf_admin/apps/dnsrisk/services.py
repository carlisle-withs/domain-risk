import hashlib
import ipaddress
import json
import os
import statistics
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from uuid import uuid4

from celery import Celery
from django.db import IntegrityError, close_old_connections, connection, connections, transaction
from django.conf import settings
from django.utils import timezone
from ruamel.yaml import YAML
import tldextract

from dnsrisk.models import (
    DnsBatchScanJob,
    DnsBatchScanResult,
    DnsObservationMethodEvidence,
    DnsObservationRecord,
    DnsObservationSnapshot,
    DnsOwnershipMonitorProfile,
    DnsRiskVerdictLatest,
    DnsTrustBuildJob,
    DnsTrustCandidateBatch,
    DnsTrustCandidateRecord,
    DnsTrustDelegationBaseline,
    DnsRiskFeedback,
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
    DnsTrustTldBaseline,
)
from dnsrisk.egress import get_dnsrisk_egress_version

from dnsrisk import risk_rules
from dnsrisk.risk_rules import (  # noqa: F401  —— 再导出：保持 dnsrisk.services 既有导入点与 patch 点不变
    DEFAULT_MONITOR_RESOLVER_POOL,
    HIGH_CONFIDENCE_RISKS,
    OWNERSHIP_METHOD_CATALOG,
    REVIEW_REQUIRED_RISKS,
    RISK_ORDER,
    RISK_SEVERITY,
    SEVERITY_RANK,
    STABLE_BATCH_RISKS,
    UNSUPPORTED_PUBLIC_RISKS,
    build_method_catalog,
    classify_ip_class,
    classify_value_kind,
    create_or_update_verdict,
    evaluate_resolver_divergence,
    evaluate_snapshot,
    get_highest_confidence_tier,
    get_method_code_by_risk,
    get_method_label_by_code,
    get_risk_confidence_label,
    get_risk_confidence_tier,
    get_zone_reference_host,
    get_zone_related_baseline_records,
    infer_zone_domain,
    json_dumps,
    normalize_name,
    normalize_resolver_pool,
    parse_rr_line,
    values_from_records,
    _evaluate_risk,
    _is_ns_host,
    _root_tld_name,
)



LAB_DEFAULT_PUBLIC_SCAN_SCENARIOS = [
    "normal",
    "unreach",
    "no_service",
    "tld_deleted",
    "tld_tampered",
    "refused",
    "empty_answer",
    "record_deletion",
    "ns_ip_hijack",
    "ns_name_hijack",
]
LAB_DEFAULT_PUBLIC_SCAN_HOSTS_PER_SCENARIO = 200

LAB_DEFAULT_PUBLIC_SCAN_PREFIXES = {
    "normal": "www.normal-",
    "unreach": "any.unreach-",
    "no_service": "any.no-service-",
    "tld_deleted": "www.tlddel-",
    "tld_tampered": "www.tldtamper-",
    "refused": "www.refused-",
    "empty_answer": "www.empty-",
    "record_deletion": "www.deleted-",
    "ns_ip_hijack": "ns1.ns-ip-",
    "ns_name_hijack": "ns-name-",
}


LAB_IMPORT_SCENARIOS = {
    "normal",
    "unreach",
    "no_service",
    "tld_deleted",
    "tld_tampered",
    "refused",
    "empty_answer",
    "record_deletion",
    "resolution_path_anomaly",
    "latency_distribution_anomaly",
    "route_path_anomaly",
    "ns_ip_hijack",
    "ns_name_hijack",
    "dns_rebind",
    "axfr_exposed",
    "wildcard_poisoning",
}


_SCAN_JOB_THREADS = {}
_SCAN_JOB_LOCK = threading.Lock()
_PROBE_DISPATCH_APP = None
_PROBE_DISPATCH_APP_LOCK = threading.Lock()
# Celery Redis 结果后端的 pubsub 结果消费者不支持同一进程内多线程并发 get()；
# 多线程同时等待会互相覆盖订阅导致部分任务永久超时，这里串行等待（任务本身仍并行执行）。
_REMOTE_RESULT_WAIT_LOCK = threading.Lock()


SYNTHETIC_BENCHMARK_PREFIX = "__dnsrisk_benchmark__"


_FAKE_PROBE_IP_NETWORKS = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("2001:2::/64"),
)


def is_fake_probe_ip(value):
    """检测 Clash/TUN fake-IP 等代理保留地址，避免污染探测与基线。"""
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return False
    return any(ip.version == net.version and ip in net for net in _FAKE_PROBE_IP_NETWORKS)


def _find_fake_probe_ips(records):
    values = set()
    for item in records or []:
        rrtype = str(item.get("rrtype") or "").upper()
        if rrtype not in {"A", "AAAA"}:
            continue
        value = str(item.get("rrvalue") or "").strip()
        if is_fake_probe_ip(value):
            values.add(value)
    return sorted(values)


def normalize_integer_list(values):
    normalized = []
    seen = set()
    for value in values or []:
        try:
            current = int(value)
        except (TypeError, ValueError):
            continue
        if current <= 0 or current in seen:
            continue
        seen.add(current)
        normalized.append(current)
    return normalized


def chunked(items, size):
    size = max(1, int(size or 1))
    for index in range(0, len(items), size):
        yield items[index : index + size]


def get_dnsrisk_execution_mode():
    default_mode = getattr(settings, "NETPROBE_BATCH_EXECUTION_MODE", "mixed")
    mode = str(getattr(settings, "DNSRISK_EXECUTION_MODE", default_mode) or default_mode).strip().lower()
    if mode in {"local", "remote", "hybrid", "mixed"}:
        return mode
    return "mixed"


def _load_dnsrisk_node_dependencies():
    from netprobe.constants import NODE_TRANSPORT_LOCAL
    from netprobe.models import NetProbeNode
    from netprobe.services.scheduling import is_node_currently_online

    return NODE_TRANSPORT_LOCAL, NetProbeNode, is_node_currently_online


def _rank_dnsrisk_node(node):
    NODE_TRANSPORT_LOCAL, NetProbeNode, is_node_currently_online = _load_dnsrisk_node_dependencies()
    return (
        0 if is_node_currently_online(node) else 1,
        0 if node.status == NetProbeNode.STATUS_ONLINE else 1,
        0 if node.transport != NODE_TRANSPORT_LOCAL else 1,
        0 if node.is_default else 1,
        node.id,
    )


def get_dnsrisk_execution_nodes(region_code="global"):
    NODE_TRANSPORT_LOCAL, NetProbeNode, is_node_currently_online = _load_dnsrisk_node_dependencies()
    queryset = list(NetProbeNode.objects.filter(is_schedulable=True).select_related("region"))
    if region_code:
        queryset = [node for node in queryset if node.region and node.region.code == region_code]
    mode = get_dnsrisk_execution_mode()
    if mode == "local":
        local_nodes = [node for node in queryset if node.transport == NODE_TRANSPORT_LOCAL]
        if local_nodes:
            queryset = local_nodes
    elif mode == "remote":
        remote_nodes = [node for node in queryset if node.transport != NODE_TRANSPORT_LOCAL]
        if remote_nodes:
            queryset = remote_nodes
    if not queryset:
        return []
    online_nodes = [node for node in queryset if is_node_currently_online(node)]
    ranked_nodes = sorted(online_nodes or queryset, key=_rank_dnsrisk_node)
    if mode == "hybrid":
        remote_online_nodes = [node for node in ranked_nodes if node.transport != NODE_TRANSPORT_LOCAL]
        if remote_online_nodes:
            return remote_online_nodes
    return ranked_nodes


def _dnsrisk_node_weight(node):
    NODE_TRANSPORT_LOCAL, _NetProbeNode, _is_node_currently_online = _load_dnsrisk_node_dependencies()
    mode = get_dnsrisk_execution_mode()
    if node.transport == NODE_TRANSPORT_LOCAL:
        default_weight = getattr(settings, "NETPROBE_BATCH_LOCAL_NODE_WEIGHT", 32 if mode == "mixed" else 1)
        return max(1, int(getattr(settings, "DNSRISK_LOCAL_NODE_WEIGHT", default_weight)))
    default_weight = getattr(settings, "NETPROBE_BATCH_REMOTE_NODE_WEIGHT", 32)
    return max(1, int(getattr(settings, "DNSRISK_REMOTE_NODE_WEIGHT", default_weight)))


def split_dnsrisk_work_items_across_nodes(work_items, nodes):
    if not work_items or not nodes:
        return []
    ranked_nodes = list(nodes)
    remaining_weights = {node.id: _dnsrisk_node_weight(node) for node in ranked_nodes}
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


def get_dnsrisk_local_max_workers(default_value=10):
    configured = getattr(settings, "DNSRISK_LOCAL_MAX_WORKERS", None)
    if configured is not None:
        return max(1, int(configured or default_value or 1))
    return max(1, get_dnsrisk_recommended_local_workers(default_value=default_value))


def get_dnsrisk_remote_chunk_size(default_value=32):
    configured = getattr(settings, "DNSRISK_REMOTE_CHUNK_SIZE", None)
    if configured is None:
        configured = default_value
    return max(1, int(configured or default_value or 1))


def get_dnsrisk_probe_task_timeout_seconds(default_value=180):
    configured = getattr(settings, "DNSRISK_PROBE_TASK_TIMEOUT_SECONDS", None)
    if configured is None:
        configured = default_value
    return max(30, int(configured or default_value or 30))


def get_dnsrisk_trust_build_max_workers(default_value=4):
    configured = getattr(settings, "DNSRISK_TRUST_BUILD_MAX_WORKERS", None)
    if configured is None:
        configured = default_value
    return max(1, int(configured or default_value or 1))


def get_dnsrisk_trust_build_effective_chunk_size(default_value=100):
    configured = getattr(settings, "DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE", None)
    if configured is None:
        configured = default_value
    return max(1, int(configured or default_value or 1))


def get_dnsrisk_trust_review_batch_size(default_value=100):
    configured = getattr(settings, "DNSRISK_TRUST_REVIEW_BATCH_SIZE", None)
    if configured is None:
        configured = default_value
    return max(1, int(configured or default_value or 1))


def get_dnsrisk_dispatch_max_workers(default_value=32):
    configured = getattr(settings, "DNSRISK_DISPATCH_MAX_WORKERS", None)
    if configured is not None:
        return max(1, int(configured or default_value or 1))
    local_target = get_dnsrisk_recommended_local_workers(default_value=default_value)
    return max(8, min(128, max(local_target * 2, default_value or 1)))


def _read_available_memory_mb():
    if os.name != "posix":
        return 0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            values = {}
            for line in handle:
                if ":" not in line:
                    continue
                key, raw_value = line.split(":", 1)
                token = raw_value.strip().split()[0]
                try:
                    values[key.strip()] = int(token)
                except (TypeError, ValueError):
                    continue
        available_kb = values.get("MemAvailable") or (values.get("MemFree", 0) + values.get("Buffers", 0) + values.get("Cached", 0))
        return max(0, int(available_kb // 1024))
    except OSError:
        return 0


def get_dnsrisk_recommended_local_workers(default_value=10):
    cpu_count = max(1, int(os.cpu_count() or 1))
    available_mb = _read_available_memory_mb()
    cpu_target = cpu_count * 24
    memory_target = max(16, int(available_mb // 32)) if available_mb else cpu_target
    return max(8, min(128, max(int(default_value or 1), min(cpu_target, memory_target))))


def get_dnsrisk_recommended_scan_concurrency(default_value=10):
    recommended = get_dnsrisk_recommended_local_workers(default_value=default_value)
    try:
        nodes = get_dnsrisk_execution_nodes("global")
    except Exception:
        nodes = []
    if not nodes:
        return recommended

    try:
        NODE_TRANSPORT_LOCAL, _NetProbeNode, _is_node_currently_online = _load_dnsrisk_node_dependencies()
        _get_agent_celery_queue, get_agent_for_node, get_agent_step_workers, is_agent_dispatchable = _load_probe_dispatch_helpers()
    except Exception:
        return recommended

    remote_capacity = 0
    for node in nodes:
        if node.transport == NODE_TRANSPORT_LOCAL:
            continue
        agent = get_agent_for_node(node)
        if not agent or not is_agent_dispatchable(agent, node=node):
            continue
        remote_capacity += max(1, int(get_agent_step_workers(agent)))
    return max(8, min(128, recommended + remote_capacity))


def _probe_dispatch_backend_urls():
    broker_url = (
        os.getenv("PROBE_AGENT_CELERY_BROKER_URL")
        or os.getenv("CELERY_BROKER_URL")
        or "redis://127.0.0.1:6379/5"
    )
    result_backend = (
        os.getenv("PROBE_AGENT_CELERY_RESULT_BACKEND")
        or os.getenv("CELERY_RESULT_BACKEND")
        or broker_url
    )
    # 主控 Celery 的结果后端是 django-db，但 probe-agent 使用的是 Redis；
    # 远程同步扫描用 async_result.get() 取结果，必须与 probe-agent 的结果后端一致，
    # 否则任务已成功执行仍会一直等到超时。
    if not result_backend or str(result_backend).strip().lower().startswith("django-db"):
        result_backend = os.getenv("PROBE_AGENT_CELERY_BROKER_URL") or broker_url
    return broker_url, result_backend


def get_probe_dispatch_app():
    global _PROBE_DISPATCH_APP
    if _PROBE_DISPATCH_APP is not None:
        return _PROBE_DISPATCH_APP
    with _PROBE_DISPATCH_APP_LOCK:
        if _PROBE_DISPATCH_APP is not None:
            return _PROBE_DISPATCH_APP
        broker_url, result_backend = _probe_dispatch_backend_urls()
        app = Celery("dnsrisk_probe_dispatch", set_as_current=False)
        app.conf.update(
            broker_url=broker_url,
            result_backend=result_backend,
            task_serializer="json",
            result_serializer="json",
            accept_content=["json"],
            enable_utc=False,
            # 默认 result_backend_thread_safe=False 时 app._backend 存在线程局部变量里，
            # 后台线程会各自退回 django-db；必须开启为进程共享缓存，Remote 扫描线程才都拿到 Redis 后端。
            result_backend_thread_safe=True,
        )
        # Celery 的 Settings.result_backend 属性会优先读取环境变量 CELERY_RESULT_BACKEND；
        # 后端容器里该变量是 django-db，仅 update conf 无法覆盖。这里显式按 probe 结果后端
        # 初始化 backend 并缓存到 app._backend，保证 AsyncResult.get() 去 Redis 读取结果。
        if str(app.conf.result_backend or "").strip().lower().startswith("django-db"):
            from celery.app import backends as celery_backends

            backend_cls, backend_url = celery_backends.by_url(result_backend, app.loader)
            app._backend = backend_cls(app=app, url=backend_url)
        _PROBE_DISPATCH_APP = app
    return _PROBE_DISPATCH_APP


def _load_probe_dispatch_helpers():
    from netprobe.services.probe_control import (
        get_agent_celery_queue,
        get_agent_for_node,
        get_agent_step_workers,
        is_agent_dispatchable,
    )

    return get_agent_celery_queue, get_agent_for_node, get_agent_step_workers, is_agent_dispatchable


def build_records_from_section(lines, section, step_index, repeat_index, query_name, query_type, transport, server_mode):
    rows = []
    for line in lines or []:
        parsed = parse_rr_line(line)
        if not parsed:
            continue
        parsed.update(
            {
                "step_index": step_index,
                "repeat_index": repeat_index,
                "query_name": normalize_name(query_name),
                "query_type": str(query_type or "").upper(),
                "transport": transport,
                "server_mode": server_mode,
                "section": section,
            }
        )
        rows.append(parsed)
    return rows


def find_trust_host(fqdn, host_id=None, environment=""):
    queryset = DnsTrustHost.objects.select_related("domain").filter(fqdn=normalize_name(fqdn), enabled=True, domain__enabled=True)
    if host_id:
        # 同名主机可能同时存在于生产和实验环境，调用方指定了主机时只认该主机
        return queryset.filter(pk=host_id).first()
    if environment:
        queryset = queryset.filter(domain__environment=str(environment).strip())
    return queryset.first()


def build_dns_trust_context(fqdn, host_id=None):
    """把执行器需要的可信基线信息（是否有基线 / 区域域 / 是否允许 rebind）固化成一个纯数据快照。

    控制器在构造远程探测步骤时把它写进 options，探针执行器只读该快照、不再回连主控数据库。
    """
    trust_host = find_trust_host(fqdn, host_id=host_id)
    return {
        "has_trust": bool(trust_host),
        "zone_domain": trust_host.domain.domain if trust_host and trust_host.domain_id else infer_zone_domain(fqdn),
        "allow_rebind": bool(getattr(trust_host, "allow_rebind", False)) if trust_host else False,
    }


def build_snapshot_summary(payload):
    answers = len(
        [item for item in payload.get("records") or [] if item.get("section") == DnsTrustRecordBaseline.SECTION_ANSWER]
    )
    return "%s / answers=%s" % (payload.get("rcode") or "UNKNOWN", answers)


@transaction.atomic
def record_dns_observation(region_result, observation_payload, scan_job=None, allowed_risks=STABLE_BATCH_RISKS, host=None):
    if not observation_payload:
        return None
    fqdn = normalize_name(observation_payload.get("fqdn"))
    # 判定要记在任务指定的主机上；拿不到时才按域名查找，并优先采用探测结果带回的主机 id
    if host is not None and normalize_name(getattr(host, "fqdn", "")) != fqdn:
        host = None
    if host is None:
        host = find_trust_host(
            fqdn,
            host_id=observation_payload.get("host_id") or observation_payload.get("hostId"),
            environment=(getattr(scan_job, "environment", "") if scan_job else ""),
        )
    fake_probe_ips = _find_fake_probe_ips(observation_payload.get("records") or [])
    snapshot_defaults = {
        "scan_job": scan_job,
        "host": host,
        "fqdn": fqdn,
        "zone_domain": normalize_name(observation_payload.get("zone_domain")),
        "resolver_ip": str(observation_payload.get("resolver_ip") or ""),
        "server_mode": str(observation_payload.get("server_mode") or "resolver"),
        "compare_with_trust": bool(observation_payload.get("compare_with_trust")),
        "region_code": str(observation_payload.get("region_code") or ""),
        "node_code": str(observation_payload.get("node_code") or ""),
        "status": observation_payload.get("status") or DnsObservationSnapshot.STATUS_SUCCESS,
        "summary_message": observation_payload.get("summary_message") or build_snapshot_summary(observation_payload),
        "started_at": observation_payload.get("started_at"),
        "finished_at": observation_payload.get("finished_at"),
        "latency_ms": observation_payload.get("latency_ms"),
        "rcode": observation_payload.get("rcode") or "",
        "error_code": observation_payload.get("error_code") or "",
        "error_kind": observation_payload.get("error_kind") or "",
        "egress_version": get_dnsrisk_egress_version(),
        "query_plan_text": json_dumps(observation_payload.get("query_plan"), []),
        "raw_output_text": str(observation_payload.get("raw_output") or ""),
        "flags_text": json_dumps(observation_payload.get("flags"), {}),
        "ns_name_list_text": json_dumps(observation_payload.get("ns_name_list"), []),
        "ns_glue_ip_list_text": json_dumps(observation_payload.get("ns_glue_ip_list"), []),
        "unique_ip_set_text": json_dumps(observation_payload.get("unique_ip_set"), []),
        "soa_mname": str(observation_payload.get("soa_mname") or ""),
        "soa_serial": str(observation_payload.get("soa_serial") or ""),
        "random_label": str(observation_payload.get("random_label") or ""),
        "wildcard_hit": bool(observation_payload.get("wildcard_hit")),
        "axfr_success": bool(observation_payload.get("axfr_success")),
        "axfr_record_count": int(observation_payload.get("axfr_record_count") or 0),
        "axfr_zone_hash": str(observation_payload.get("axfr_zone_hash") or ""),
    }
    if fake_probe_ips:
        snapshot_defaults.update(
            {
                "status": DnsObservationSnapshot.STATUS_FAILED,
                "error_code": "fake_ip_detected",
                "error_kind": "environment_fake_ip",
                "summary_message": "检测到 fake-IP 解析结果（%s），疑似环境 DNS 污染，已跳过风险判定" % ",".join(fake_probe_ips[:3]),
            }
        )
    if region_result is None:
        snapshot = DnsObservationSnapshot.objects.create(execution_region=None, **snapshot_defaults)
    else:
        snapshot, _ = DnsObservationSnapshot.objects.update_or_create(
            execution_region=region_result,
            defaults=snapshot_defaults,
        )
    snapshot.records.all().delete()
    DnsObservationRecord.objects.bulk_create(
        [DnsObservationRecord(snapshot=snapshot, **record) for record in observation_payload.get("records") or []],
        batch_size=200,
    )
    snapshot.method_evidence.all().delete()
    method_evidence_rows = []
    for item in observation_payload.get("method_evidence") or []:
        method_code = str(item.get("methodCode") or item.get("method_code") or "").strip()
        if not method_code:
            continue
        method_evidence_rows.append(
            DnsObservationMethodEvidence(
                snapshot=snapshot,
                scan_job=scan_job,
                host=host,
                method_code=method_code,
                target_kind=str(item.get("targetKind") or item.get("target_kind") or "")[:32],
                target_name=str(item.get("targetName") or item.get("target_name") or "")[:255],
                target_ip=str(item.get("targetIp") or item.get("target_ip") or "")[:64],
                status=str(item.get("status") or DnsObservationMethodEvidence.STATUS_SUCCESS)[:16],
                egress_version=get_dnsrisk_egress_version(),
                summary_message=str(item.get("summary") or item.get("summaryMessage") or "")[:255],
                metrics_text=json_dumps(item.get("metrics"), {}),
                evidence_text=json_dumps(item.get("evidence"), {}),
                raw_output_text=str(item.get("rawOutput") or item.get("raw_output") or ""),
            )
        )
    if method_evidence_rows:
        DnsObservationMethodEvidence.objects.bulk_create(method_evidence_rows, batch_size=20)
    if (
        not fake_probe_ips
        and snapshot.compare_with_trust
        and snapshot.host_id
        and snapshot.host.baseline_status == DnsTrustHost.STATUS_TRUSTED
    ):
        evaluate_snapshot(snapshot, allowed_risks=allowed_risks)
    return snapshot


def build_lab_seed_queries(scenario_code, sample_name):
    sample_name = normalize_name(sample_name)
    if scenario_code == "ns_name_hijack":
        return [{"name": sample_name, "record_type": "NS", "transport": "udp", "server_mode": "resolver"}]
    if scenario_code == "dns_rebind":
        return [{"name": sample_name, "record_type": "A", "transport": "udp", "server_mode": "authoritative_rebind"}]
    if scenario_code == "axfr_exposed":
        return [
            {"name": sample_name, "record_type": "A", "transport": "udp", "server_mode": "resolver"},
            {"name": sample_name, "record_type": "NS", "transport": "udp", "server_mode": "resolver"},
        ]
    return [{"name": sample_name, "record_type": "A", "transport": "udp", "server_mode": "resolver"}]


@transaction.atomic
def import_lab_trusted_baseline():
    from dnslab import services as lab_services

    state = lab_services.load_state()
    if any(bool(value) for value in (state.get("dynamic_states") or {}).values()):
        raise RuntimeError("请先将 DNS 靶场恢复到基线态后再导入可信库")
    if not lab_services.is_running():
        raise RuntimeError("DNS 靶场尚未启动，无法执行基线导入")

    meta = lab_services.get_meta_payload()
    imported_host_count = 0
    imported_record_count = 0
    skipped_hosts = []
    for scenario in meta.get("scenarios") or []:
        if scenario.get("code") not in LAB_IMPORT_SCENARIOS:
            continue
        for sample_name in scenario.get("sampleTargets") or []:
            zone_domain = infer_zone_domain(sample_name, fallback=sample_name)
            domain_obj, _ = DnsTrustDomain.objects.update_or_create(
                domain=zone_domain,
                environment=DnsTrustDomain.ENV_LAB,
                defaults={"owner": "dnslab", "importance": DnsTrustDomain.IMPORTANCE_MEDIUM, "enabled": True, "notes": "由 DNS Threat Lab 导入"},
            )
            host_obj, created = DnsTrustHost.objects.get_or_create(
                domain=domain_obj,
                fqdn=normalize_name(sample_name),
                defaults={
                    "baseline_source": DnsTrustHost.SOURCE_LAB_SEED,
                    "baseline_status": DnsTrustHost.STATUS_TRUSTED,
                    "allow_wildcard": False,
                    "allow_axfr": False,
                    "allow_rebind": False,
                    "dnssec_expected": False,
                    "enabled": True,
                    "notes": "lab scenario=%s" % scenario.get("code"),
                },
            )
            if not created and host_obj.baseline_source == DnsTrustHost.SOURCE_MANUAL:
                skipped_hosts.append(host_obj.fqdn)
                continue
            host_obj.baseline_source = DnsTrustHost.SOURCE_LAB_SEED
            host_obj.baseline_status = DnsTrustHost.STATUS_TRUSTED
            host_obj.allow_wildcard = False
            host_obj.allow_axfr = False
            host_obj.allow_rebind = False
            host_obj.enabled = True
            host_obj.notes = "lab scenario=%s" % scenario.get("code")
            host_obj.save()
            host_obj.baseline_records.all().delete()
            baseline_records = []
            if scenario.get("code") in {"unreach", "no_service", "refused"}:
                baseline_records.append(
                    DnsTrustRecordBaseline(
                        host=host_obj,
                        section=DnsTrustRecordBaseline.SECTION_ANSWER,
                        rrname=normalize_name(sample_name),
                        rrtype="A",
                        rrvalue=lab_services.STATIC_IPS["normal_ip"],
                        ttl_min=300,
                        ttl_max=300,
                        is_required=True,
                    )
                )
            for query in [] if baseline_records else build_lab_seed_queries(scenario.get("code"), sample_name):
                result = lab_services.run_query(
                    name=query["name"],
                    record_type=query["record_type"],
                    transport=query["transport"],
                    server_mode=query["server_mode"],
                    edns=True,
                    dnssec=False,
                )
                for section_name, section_code in (
                    ("answer", DnsTrustRecordBaseline.SECTION_ANSWER),
                    ("authority", DnsTrustRecordBaseline.SECTION_AUTHORITY),
                    ("additional", DnsTrustRecordBaseline.SECTION_ADDITIONAL),
                ):
                    for row in result.get(section_name) or []:
                        parsed = parse_rr_line(row)
                        if not parsed:
                            continue
                        baseline_records.append(
                            DnsTrustRecordBaseline(
                                host=host_obj,
                                section=section_code,
                                rrname=parsed["rrname"],
                                rrtype=parsed["rrtype"],
                                rrvalue=parsed["rrvalue"],
                                ttl_min=parsed["ttl"],
                                ttl_max=parsed["ttl"],
                                is_required=True,
                            )
                        )
            if baseline_records:
                DnsTrustRecordBaseline.objects.bulk_create(baseline_records, batch_size=200)
            imported_host_count += 1
            imported_record_count += len(baseline_records)
    # 根区 TLD 委派基线：靶场内 TLD 的正常基线统一为 ns1.<tld> / 10.250.30.55
    lab_tlds = set()
    for scenario in meta.get("scenarios") or []:
        if scenario.get("code") not in LAB_IMPORT_SCENARIOS:
            continue
        for sample_name in scenario.get("sampleTargets") or []:
            sample = normalize_name(sample_name)
            if sample:
                lab_tlds.add(sample.split(".")[-1])
    lab_tlds.update({"test", "tlddel", "tldtamper"})
    now = timezone.now()
    egress_version = get_dnsrisk_egress_version()
    for tld_name in sorted(lab_tlds):
        if not tld_name:
            continue
        DnsTrustTldBaseline.objects.update_or_create(
            environment=DnsTrustDomain.ENV_LAB,
            tld=tld_name,
            defaults={
                "ns_names_text": json_dumps(["ns1.%s" % tld_name], []),
                "glue_ips_text": json_dumps([lab_services.STATIC_IPS["lab_tld"]], []),
                "egress_version": egress_version,
                "captured_at": now,
                "enabled": True,
                "notes": "由 DNS Threat Lab 导入",
            },
        )
    return {
        "importedHostCount": imported_host_count,
        "importedRecordCount": imported_record_count,
        "skippedHosts": skipped_hosts,
    }


def parse_manifest_text(manifest_text, format_code):
    text = str(manifest_text or "").strip()
    if not text:
        raise ValueError("主清单不能为空")
    format_code = str(format_code or "auto").lower()
    if format_code == "auto":
        format_code = "json" if text[:1] in {"[", "{"} else "yaml"
    if format_code == "json":
        return json.loads(text), "json"
    if format_code == "yaml":
        return YAML(typ="safe").load(text), "yaml"
    raise ValueError("不支持的主清单格式: %s" % format_code)


def normalize_manifest_host(host_payload, default_domain):
    if isinstance(host_payload, str):
        payload = {"fqdn": host_payload}
    else:
        payload = dict(host_payload or {})
    fqdn = normalize_name(payload.get("fqdn") or payload.get("host") or payload.get("name"))
    if not fqdn:
        raise ValueError("主清单中的主机名不能为空")
    return {
        "fqdn": fqdn,
        "allow_wildcard": bool(payload.get("allow_wildcard", False)),
        "allow_axfr": bool(payload.get("allow_axfr", False)),
        "allow_rebind": bool(payload.get("allow_rebind", False)),
        "dnssec_expected": bool(payload.get("dnssec_expected", False)),
        "enabled": bool(payload.get("enabled", True)),
        "notes": str(payload.get("notes") or ""),
        "role": str(payload.get("role") or ""),
        "baseline_source": DnsTrustHost.SOURCE_MANUAL,
        "baseline_status": DnsTrustHost.STATUS_DRAFT,
        "domain": normalize_name(default_domain),
    }


def normalize_manifest_payload(raw_payload):
    payload = raw_payload or {}
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = payload.get("domains") or payload.get("items") or []
    else:
        raise ValueError("主清单结构无效")
    normalized_items = []
    environment = None
    for item in items:
        domain = normalize_name((item or {}).get("domain") or (item or {}).get("zone_domain"))
        if not domain:
            raise ValueError("主清单中的域名不能为空")
        item_env = str((item or {}).get("environment") or DnsTrustDomain.ENV_PROD).lower()
        if item_env not in {DnsTrustDomain.ENV_PROD, DnsTrustDomain.ENV_LAB}:
            raise ValueError("不支持的环境: %s" % item_env)
        if environment and environment != item_env:
            raise ValueError("单次导入只能包含同一环境的数据")
        environment = item_env
        raw_hosts = list((item or {}).get("key_hosts") or (item or {}).get("hosts") or [])
        normalized_hosts = []
        seen_hosts = set()
        for host_payload in raw_hosts:
            host_data = normalize_manifest_host(host_payload, domain)
            if host_data["fqdn"] in seen_hosts:
                continue
            seen_hosts.add(host_data["fqdn"])
            normalized_hosts.append(host_data)
        if domain not in seen_hosts:
            normalized_hosts.insert(
                0,
                {
                    "fqdn": domain,
                    "allow_wildcard": bool((item or {}).get("allow_wildcard", False)),
                    "allow_axfr": bool((item or {}).get("allow_axfr", False)),
                    "allow_rebind": bool((item or {}).get("allow_rebind", False)),
                    "dnssec_expected": bool((item or {}).get("dnssec_expected", False)),
                    "enabled": True,
                    "notes": "manifest auto apex",
                    "role": "apex",
                    "baseline_source": DnsTrustHost.SOURCE_MANUAL,
                    "baseline_status": DnsTrustHost.STATUS_DRAFT,
                    "domain": domain,
                },
            )
        normalized_items.append(
            {
                "domain": domain,
                "owner": str((item or {}).get("owner") or ""),
                "importance": str((item or {}).get("importance") or DnsTrustDomain.IMPORTANCE_HIGH),
                "environment": item_env,
                "enabled": bool((item or {}).get("enabled", True)),
                "notes": str((item or {}).get("notes") or ""),
                "key_hosts": normalized_hosts,
            }
        )
    return normalized_items, environment or DnsTrustDomain.ENV_PROD


def _build_import_batch_meta(environment, source_format, normalized_items):
    return {
        "format": source_format,
        "environment": environment,
        "domainCount": len(normalized_items),
        "hostCount": sum(len(item["key_hosts"]) for item in normalized_items),
        "domains": [item["domain"] for item in normalized_items[:200]],
    }


@transaction.atomic
def import_trust_manifest(manifest_text, format_code="auto", source_label="", requested_by=None):
    parsed_payload, detected_format = parse_manifest_text(manifest_text, format_code)
    normalized_items, environment = normalize_manifest_payload(parsed_payload)
    batch = DnsTrustCandidateBatch.objects.create(
        source_type=DnsTrustCandidateBatch.SOURCE_MANIFEST,
        source_label=str(source_label or "manual manifest import")[:128],
        environment=environment,
        status=DnsTrustCandidateBatch.STATUS_DRAFT,
        egress_version=get_dnsrisk_egress_version(),
        requested_by=requested_by,
        summary_message="主清单导入中",
        manifest_text=str(manifest_text or ""),
        meta_text=json_dumps(_build_import_batch_meta(environment, detected_format, normalized_items), {}),
    )
    created_domain_count = 0
    created_host_count = 0
    updated_domain_count = 0
    updated_host_count = 0
    domain_ids = []
    host_ids = []
    for item in normalized_items:
        domain_defaults = {
            "owner": item["owner"],
            "importance": item["importance"],
            "enabled": item["enabled"],
            "notes": item["notes"],
        }
        domain_obj, created = DnsTrustDomain.objects.get_or_create(
            domain=item["domain"],
            environment=item["environment"],
            defaults=domain_defaults,
        )
        domain_ids.append(domain_obj.id)
        if created:
            created_domain_count += 1
        else:
            changed = False
            if not domain_obj.owner and item["owner"]:
                domain_obj.owner = item["owner"]
                changed = True
            if item["importance"] == DnsTrustDomain.IMPORTANCE_CRITICAL and domain_obj.importance != DnsTrustDomain.IMPORTANCE_CRITICAL:
                domain_obj.importance = item["importance"]
                changed = True
            elif item["importance"] == DnsTrustDomain.IMPORTANCE_HIGH and domain_obj.importance == DnsTrustDomain.IMPORTANCE_MEDIUM:
                domain_obj.importance = item["importance"]
                changed = True
            if not domain_obj.notes and item["notes"]:
                domain_obj.notes = item["notes"]
                changed = True
            if not domain_obj.enabled and item["enabled"]:
                domain_obj.enabled = True
                changed = True
            if changed:
                domain_obj.save(update_fields=["owner", "importance", "notes", "enabled", "update_time"])
                updated_domain_count += 1
        for host_item in item["key_hosts"]:
            host_defaults = {
                "baseline_source": host_item["baseline_source"],
                "baseline_status": host_item["baseline_status"],
                "allow_wildcard": host_item["allow_wildcard"],
                "allow_axfr": host_item["allow_axfr"],
                "allow_rebind": host_item["allow_rebind"],
                "dnssec_expected": host_item["dnssec_expected"],
                "enabled": host_item["enabled"],
                "notes": host_item["notes"][:65535],
            }
            host_obj, host_created = DnsTrustHost.objects.get_or_create(
                domain=domain_obj,
                fqdn=host_item["fqdn"],
                defaults=host_defaults,
            )
            host_ids.append(host_obj.id)
            if host_created:
                created_host_count += 1
            else:
                changed = False
                if not host_obj.notes and host_item["notes"]:
                    host_obj.notes = host_item["notes"][:65535]
                    changed = True
                if not host_obj.enabled and host_item["enabled"]:
                    host_obj.enabled = True
                    changed = True
                if changed:
                    host_obj.save(update_fields=["notes", "enabled", "update_time"])
                    updated_host_count += 1
    batch.summary_message = "主清单导入完成: %s 个域名 / %s 个主机" % (len(domain_ids), len(host_ids))
    batch.meta_text = json_dumps(
        {
            **_build_import_batch_meta(environment, detected_format, normalized_items),
            "createdDomainCount": created_domain_count,
            "updatedDomainCount": updated_domain_count,
            "createdHostCount": created_host_count,
            "updatedHostCount": updated_host_count,
            "domainIds": domain_ids[:1000],
            "hostIds": host_ids[:2000],
        },
        {},
    )
    batch.save(update_fields=["summary_message", "meta_text", "update_time"])
    return {
        "batchId": batch.id,
        "environment": environment,
        "createdDomainCount": created_domain_count,
        "updatedDomainCount": updated_domain_count,
        "createdHostCount": created_host_count,
        "updatedHostCount": updated_host_count,
        "domainCount": len(domain_ids),
        "hostCount": len(host_ids),
    }


def _configured_query_transport():
    transport = str(getattr(settings, "DNSRISK_QUERY_TRANSPORT", "udp") or "udp").strip().lower()
    return transport if transport in {"udp", "tcp"} else "udp"


def build_host_discovery_plan(host, transport=None):
    zone_domain = normalize_name(host.domain.domain)
    role_notes = str(host.notes or "").lower()
    is_apex = normalize_name(host.fqdn) == zone_domain
    is_ns_host = "role=ns_host" in role_notes or role_notes.startswith("ns host") or host.fqdn.startswith("ns")
    transport = str(transport or _configured_query_transport()).strip().lower()
    if transport not in {"udp", "tcp"}:
        transport = "udp"
    if is_apex:
        return [
            {"query_name": zone_domain, "record_type": "A", "transport": transport, "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "AAAA", "transport": transport, "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "NS", "transport": transport, "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "SOA", "transport": transport, "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "A", "transport": transport, "server_mode": "resolver", "random_label": True},
            {"query_name": zone_domain, "record_type": "AXFR", "transport": "tcp", "server_mode": "authoritative"},
        ]
    if is_ns_host:
        return [
            {"query_name": host.fqdn, "record_type": "A", "transport": transport, "server_mode": "resolver"},
            {"query_name": host.fqdn, "record_type": "AAAA", "transport": transport, "server_mode": "resolver"},
        ]
    return [
        {"query_name": host.fqdn, "record_type": "A", "transport": transport, "server_mode": "resolver"},
        {"query_name": host.fqdn, "record_type": "AAAA", "transport": transport, "server_mode": "resolver"},
        {"query_name": host.fqdn, "record_type": "CNAME", "transport": transport, "server_mode": "resolver"},
    ]


def _candidate_tuple_from_record(record):
    return (
        record["section"],
        normalize_name(record["rrname"]),
        str(record["rrtype"]).upper(),
        str(record["rrvalue"]).strip(),
    )


def _build_candidate_records_from_dns_result(step_result, host, step):
    if step.get("random_label") or step.get("record_type") == "AXFR":
        return []
    rows = []
    for section_name in ("answer", "authority", "additional"):
        section_code = getattr(DnsTrustRecordBaseline, "SECTION_%s" % section_name.upper())
        section_rows = build_records_from_section(
            step_result.get(section_name) or [],
            section_code,
            1,
            1,
            step["query_name"],
            step["record_type"],
            step["transport"],
            step["server_mode"],
        )
        for item in section_rows:
            rows.append(
                {
                    "host": host,
                    "section": item["section"],
                    "rrname": item["rrname"],
                    "rrtype": item["rrtype"],
                    "rrvalue": item["rrvalue"],
                    "ttl_min": item["ttl"],
                    "ttl_max": item["ttl"],
                    "is_required": True,
                }
            )
    return rows


def _ensure_ns_host(domain_obj, fqdn):
    fqdn = normalize_name(fqdn)
    host_obj, created = DnsTrustHost.objects.get_or_create(
        domain=domain_obj,
        fqdn=fqdn,
        defaults={
            "baseline_source": DnsTrustHost.SOURCE_MANUAL,
            "baseline_status": DnsTrustHost.STATUS_DRAFT,
            "allow_wildcard": False,
            "allow_axfr": False,
            "allow_rebind": False,
            "dnssec_expected": False,
            "enabled": True,
            "notes": "role=ns_host; auto discovered from apex NS",
        },
    )
    return host_obj, created


def _build_discovery_probe_options(host, resolver, timeout):
    options = {
        "resolver": resolver,
        "record_type": "A",
        "timeout": timeout,
        "transport": _configured_query_transport(),
        "server_mode": "resolver",
        "compare_with_trust": False,
        "query_plan": build_host_discovery_plan(host),
    }
    # 所有主机都采集解析路径：需要从链路中捕获中间委派层（如 pn.pinning.example）的 NS/Glue 基线
    trace_transport = str(getattr(settings, "DNSRISK_TRACE_TRANSPORT", "udp") or "udp").strip().lower()
    options.update(
        {
            "trace_resolution_path": True,
            "trace_transport": trace_transport if trace_transport in {"udp", "tcp"} else "udp",
        }
    )
    if normalize_name(host.fqdn) == normalize_name(host.domain.domain):
        # apex 额外采集上级委派 NS/Glue 基线（独立表）
        options["capture_delegation_baseline"] = True
    return options


def _build_candidate_rows_from_observation(host, observation_payload):
    records_by_step = defaultdict(list)
    for item in observation_payload.get("records") or []:
        records_by_step[int(item.get("step_index") or 0)].append(item)
    outcome_by_step = {}
    for item in observation_payload.get("step_outcomes") or []:
        outcome_by_step[int(item.get("step_index") or 0)] = item

    rows = []
    ns_values = set()
    summary = {}
    query_plan = observation_payload.get("query_plan") or build_host_discovery_plan(host)
    for step_index, step in enumerate(query_plan, start=1):
        outcome = outcome_by_step.get(step_index) or {}
        if step.get("random_label"):
            summary["wildcardHit"] = bool(observation_payload.get("wildcard_hit"))
            if observation_payload.get("random_label"):
                summary["randomLabel"] = observation_payload.get("random_label")
            continue
        if step.get("record_type") == "AXFR":
            summary["axfrSuccess"] = bool(observation_payload.get("axfr_success"))
            summary["axfrRecordCount"] = int(observation_payload.get("axfr_record_count") or 0)
            if outcome.get("error_message"):
                summary.setdefault("errors", []).append(
                    {
                        "query_name": outcome.get("query_name") or step.get("query_name") or host.fqdn,
                        "record_type": step.get("record_type") or "",
                        "server_mode": step.get("server_mode") or outcome.get("server_mode") or "resolver",
                        "error": outcome.get("error_message"),
                    }
                )
            continue
        if outcome.get("error_message"):
            summary.setdefault("errors", []).append(
                {
                    "query_name": outcome.get("query_name") or step.get("query_name") or host.fqdn,
                    "record_type": step.get("record_type") or "",
                    "server_mode": step.get("server_mode") or outcome.get("server_mode") or "resolver",
                    "error": outcome.get("error_message"),
                }
            )
        for record in records_by_step.get(step_index, []):
            row = {
                "host": host,
                "section": record.get("section"),
                "rrname": record.get("rrname"),
                "rrtype": record.get("rrtype"),
                "rrvalue": record.get("rrvalue"),
                "ttl_min": int(record.get("ttl") or 0),
                "ttl_max": int(record.get("ttl") or 0),
                "is_required": True,
            }
            rows.append(row)
            if (
                normalize_name(host.fqdn) == normalize_name(host.domain.domain)
                and step.get("record_type") == "NS"
                and str(record.get("rrtype") or "").upper() == "NS"
            ):
                ns_values.add(normalize_name(record.get("rrvalue")))
    # 把解析路径中经过的各级委派 NS/Glue 也写入候选基线，用于检测中间委派层 NS 变更
    delegation_chain = ((observation_payload.get("flags") or {}).get("delegationChain")) or []
    if isinstance(delegation_chain, list):
        for item in delegation_chain:
            if not isinstance(item, dict):
                continue
            zone_name = normalize_name(item.get("zone") or "")
            if not zone_name:
                continue
            for ns_name in item.get("nsNames") or []:
                normalized_ns = normalize_name(ns_name)
                if not normalized_ns:
                    continue
                rows.append(
                    {
                        "host": host,
                        "section": DnsTrustRecordBaseline.SECTION_AUTHORITY,
                        "rrname": zone_name,
                        "rrtype": "NS",
                        "rrvalue": normalized_ns,
                        "ttl_min": 300,
                        "ttl_max": 300,
                        "is_required": True,
                    }
                )
            glue_map = item.get("glueMap") if isinstance(item.get("glueMap"), dict) else {}
            if not glue_map and item.get("glueIps"):
                glue_map = {normalized_ns: list(item.get("glueIps") or []) for normalized_ns in [normalize_name(ns_name) for ns_name in item.get("nsNames") or []] if normalized_ns}
            for ns_name, ips in glue_map.items():
                normalized_ns = normalize_name(ns_name)
                for ip in ips or []:
                    current_ip = str(ip or "").strip()
                    if not current_ip:
                        continue
                    rows.append(
                        {
                            "host": host,
                            "section": DnsTrustRecordBaseline.SECTION_ADDITIONAL,
                            "rrname": normalized_ns,
                            "rrtype": "AAAA" if ":" in current_ip else "A",
                            "rrvalue": current_ip,
                            "ttl_min": 300,
                            "ttl_max": 300,
                            "is_required": True,
                        }
                    )
    fake_values = sorted(
        {
            str(row.get("rrvalue") or "").strip()
            for row in rows
            if str(row.get("rrtype") or "").upper() in {"A", "AAAA"} and is_fake_probe_ip(row.get("rrvalue"))
        }
    )
    if fake_values:
        summary.setdefault("errors", []).append(
            {
                "query_name": host.fqdn,
                "record_type": "A/AAAA",
                "server_mode": "resolver",
                "error": "fake-ip detected: %s" % ",".join(fake_values[:3]),
            }
        )
        summary["environmentFakeIp"] = True
        return [], set(), summary
    return rows, ns_values, summary


def _extract_discovery_host_payload(host, result_payload=None, error_message=""):
    if error_message:
        return {
            "host": host,
            "rows": [],
            "nsValues": [],
            "summary": {
                "errors": [
                    {
                        "query_name": host.fqdn,
                        "record_type": "PLAN",
                        "server_mode": "resolver",
                        "error": str(error_message),
                    }
                ]
            },
        }
    observation_payload = ((result_payload.get("detail") or {}).get("observation_payload")) or {}
    if not observation_payload:
        return _extract_discovery_host_payload(host, None, "missing observation payload")
    rows, ns_values, summary = _build_candidate_rows_from_observation(host, observation_payload)
    raw_delegation = ((observation_payload.get("flags") or {}).get("delegationBaseline")) or {}
    delegation = {}
    if isinstance(raw_delegation, dict):
        delegation_ns = sorted(
            {
                normalize_name(name)
                for name in (raw_delegation.get("nsNames") or [])
                if normalize_name(name)
            }
        )
        delegation_glue = sorted(
            {
                str(ip).strip()
                for ip in (raw_delegation.get("glueIps") or [])
                if str(ip or "").strip()
            }
        )
        if delegation_ns or delegation_glue:
            delegation = {"nsNames": delegation_ns, "glueIps": delegation_glue}
    return {
        "host": host,
        "rows": rows,
        "nsValues": sorted(ns_values),
        "delegation": delegation,
        "summary": summary,
    }


def _execute_discovery_host_locally(host, resolver, timeout):
    from netprobe.services.executors import execute_dns_probe

    close_old_connections()
    try:
        payload = execute_dns_probe(host.fqdn, _build_discovery_probe_options(host, resolver, timeout))
        return _extract_discovery_host_payload(host, payload)
    except Exception as exc:
        return _extract_discovery_host_payload(host, None, exc)
    finally:
        close_old_connections()


def _run_remote_discovery_chunk(hosts, resolver, timeout, agent, batch_id):
    close_old_connections()
    try:
        steps = [
            {
                "stepId": host.id,
                "sequence": index,
                "protocol": "dns",
                "target": host.fqdn,
                "options": _build_discovery_probe_options(host, resolver, timeout),
            }
            for index, host in enumerate(hosts, start=1)
        ]
        async_result = _dispatch_probe_steps_to_agent(steps, agent, "dnsrisk-discovery", batch_id)
    except Exception:
        try:
            return [_execute_discovery_host_locally(host, resolver, timeout) for host in hosts]
        finally:
            close_old_connections()
    try:
        try:
            payload = _wait_for_remote_task_result(async_result, get_dnsrisk_probe_task_timeout_seconds())
        except Exception:
            return [_execute_discovery_host_locally(host, resolver, timeout) for host in hosts]
        step_map = {str(item.get("stepId")): item for item in (payload or {}).get("steps") or []}
        results = []
        for host in hosts:
            step_result = step_map.get(str(host.id))
            if not step_result:
                results.append(_execute_discovery_host_locally(host, resolver, timeout))
                continue
            results.append(_extract_discovery_host_payload(host, _normalize_probe_step_result(step_result)))
        return results
    finally:
        try:
            async_result.forget()
        except Exception:
            pass
        close_old_connections()


def discover_candidate_records(environment=DnsTrustDomain.ENV_PROD, domain_ids=None, host_ids=None, resolver="8.8.8.8", timeout=3, source_label="", requested_by=None):
    queryset = DnsTrustHost.objects.select_related("domain").filter(enabled=True, domain__enabled=True, domain__environment=environment)
    if domain_ids:
        queryset = queryset.filter(domain_id__in=list(domain_ids))
    if host_ids:
        queryset = queryset.filter(id__in=list(host_ids))
    hosts = list(queryset.order_by("domain__domain", "fqdn"))
    if not hosts:
        raise ValueError("没有可发现的可信主机")

    batch_egress_version = get_dnsrisk_egress_version()
    batch = DnsTrustCandidateBatch.objects.create(
        source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
        source_label=str(source_label or "dns candidate discovery")[:128],
        environment=environment,
        status=DnsTrustCandidateBatch.STATUS_DRAFT,
        egress_version=batch_egress_version,
        requested_by=requested_by,
        summary_message="候选发现执行中",
        manifest_text="",
        meta_text=json_dumps(
            {
                "resolver": resolver,
                "timeout": timeout,
                "egressVersion": batch_egress_version,
                "hostIds": [host.id for host in hosts[:1000]],
            },
            {},
        ),
    )
    candidate_rows = []
    candidate_seen = set()
    discovered_ns_hosts = []
    delegation_baselines = {}
    host_summaries = defaultdict(dict)
    processed_host_ids = set()
    queue = list(hosts)
    while queue:
        current_hosts = []
        while queue:
            host = queue.pop(0)
            if host.id in processed_host_ids:
                continue
            processed_host_ids.add(host.id)
            current_hosts.append(host)
        if not current_hosts:
            continue

        nodes = get_dnsrisk_execution_nodes("global")
        NODE_TRANSPORT_LOCAL, _NetProbeNode, _is_node_currently_online = _load_dnsrisk_node_dependencies()
        _get_agent_celery_queue, get_agent_for_node, _get_agent_step_workers, is_agent_dispatchable = _load_probe_dispatch_helpers()
        local_hosts = []
        remote_chunks = []
        if nodes:
            for node, assigned_hosts in split_dnsrisk_work_items_across_nodes(current_hosts, nodes):
                if node.transport != NODE_TRANSPORT_LOCAL:
                    agent = get_agent_for_node(node)
                    if agent and is_agent_dispatchable(agent, node=node):
                        for host_chunk in chunked(
                            assigned_hosts,
                            min(get_dnsrisk_remote_chunk_size(16), len(assigned_hosts)),
                        ):
                            remote_chunks.append((agent, list(host_chunk)))
                        continue
                local_hosts.extend(assigned_hosts)
        else:
            local_hosts = list(current_hosts)

        task_specs = [("remote", agent, host_chunk) for agent, host_chunk in remote_chunks]
        task_specs.extend(("local", host, None) for host in local_hosts)
        discovery_payloads = []
        local_max_workers = min(get_dnsrisk_local_max_workers(len(local_hosts)), len(local_hosts)) if local_hosts else 0
        dispatch_max_workers = get_dnsrisk_dispatch_max_workers(max(local_max_workers, 16))
        max_workers = min(len(task_specs), max(dispatch_max_workers, local_max_workers or 1)) if task_specs else 0
        if connection.vendor == "sqlite":
            # 探测 worker 只执行网络探测并返回结果，落库由主线程 flush 串行完成，
            # 因此 SQLite 下只需要限制并发上限，不必退化成单线程。
            sqlite_max_workers = max(1, int(getattr(settings, "DNSRISK_SQLITE_MAX_WORKERS", 32) or 32))
            max_workers = min(max_workers, sqlite_max_workers)
        if max_workers <= 1:
            for task_type, item, host_chunk in task_specs:
                if task_type == "remote":
                    discovery_payloads.extend(_run_remote_discovery_chunk(host_chunk, resolver, timeout, item, batch.id))
                else:
                    discovery_payloads.append(_execute_discovery_host_locally(item, resolver, timeout))
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {}
                for task_type, item, host_chunk in task_specs:
                    if task_type == "remote":
                        future = executor.submit(_run_remote_discovery_chunk, host_chunk, resolver, timeout, item, batch.id)
                    else:
                        future = executor.submit(_execute_discovery_host_locally, item, resolver, timeout)
                    future_map[future] = (task_type, item, host_chunk)
                for future in as_completed(future_map):
                    task_type, item, host_chunk = future_map[future]
                    try:
                        payload = future.result()
                    except Exception as exc:
                        if task_type == "remote":
                            payload = [_extract_discovery_host_payload(host, None, exc) for host in host_chunk]
                        else:
                            payload = _extract_discovery_host_payload(item, None, exc)
                    if task_type == "remote":
                        discovery_payloads.extend(payload)
                    else:
                        discovery_payloads.append(payload)

        for payload in discovery_payloads:
            host = payload["host"]
            if payload.get("delegation"):
                delegation_baselines[str(host.id)] = payload["delegation"]
            host_summary = host_summaries[host.fqdn]
            if payload["summary"].get("errors"):
                host_summary.setdefault("errors", []).extend(payload["summary"]["errors"])
            for key in ("wildcardHit", "randomLabel", "axfrSuccess", "axfrRecordCount"):
                if key in payload["summary"]:
                    host_summary[key] = payload["summary"][key]
            for row in payload["rows"]:
                row_key = (host.id,) + _candidate_tuple_from_record(row)
                if row_key in candidate_seen:
                    continue
                candidate_seen.add(row_key)
                candidate_rows.append(
                    DnsTrustCandidateRecord(
                        batch=batch,
                        host=host,
                        status=DnsTrustCandidateRecord.STATUS_DRAFT,
                        section=row["section"],
                        rrname=row["rrname"],
                        rrtype=row["rrtype"],
                        rrvalue=row["rrvalue"],
                        ttl_min=row["ttl_min"],
                        ttl_max=row["ttl_max"],
                        is_required=row["is_required"],
                    )
                )
            for ns_name in payload["nsValues"]:
                ns_host, created = _ensure_ns_host(host.domain, ns_name)
                if created:
                    discovered_ns_hosts.append(ns_host.fqdn)
                if ns_host.id not in processed_host_ids:
                    queue.append(ns_host)

    if candidate_rows:
        DnsTrustCandidateRecord.objects.bulk_create(candidate_rows, batch_size=500)
    batch.summary_message = "候选发现完成: %s 主机 / %s 条候选记录" % (len(processed_host_ids), len(candidate_rows))
    batch.meta_text = json_dumps(
        {
            "resolver": resolver,
            "timeout": timeout,
            "egressVersion": batch_egress_version,
            "processedHostCount": len(processed_host_ids),
            "candidateCount": len(candidate_rows),
            "discoveredNsHosts": discovered_ns_hosts[:500],
            "delegationBaselines": delegation_baselines,
            "hostSummaries": host_summaries,
        },
        {},
    )
    batch.save(update_fields=["summary_message", "meta_text", "update_time"])
    return {
        "batchId": batch.id,
        "processedHostCount": len(processed_host_ids),
        "candidateCount": len(candidate_rows),
        "discoveredNsHostCount": len(discovered_ns_hosts),
        "delegationCaptureCount": len(delegation_baselines),
    }


def _serialize_candidate_record(record, diff_status):
    return {
        "id": record.id,
        "status": record.status,
        "section": record.section,
        "rrname": record.rrname,
        "rrtype": record.rrtype,
        "rrvalue": record.rrvalue,
        "ttl_min": record.ttl_min,
        "ttl_max": record.ttl_max,
        "is_required": record.is_required,
        "reviewedBy": getattr(getattr(record, "reviewed_by", None), "username", ""),
        "reviewed_at": record.reviewed_at,
        "review_note": record.review_note,
        "diffStatus": diff_status,
    }


def _refresh_candidate_batch_status(batch, reviewer=None):
    records = list(batch.records.all())
    if not records:
        batch.status = DnsTrustCandidateBatch.STATUS_DRAFT
        batch.approved_by = None
        batch.approved_at = None
    elif any(record.status == DnsTrustCandidateRecord.STATUS_DRAFT for record in records):
        batch.status = DnsTrustCandidateBatch.STATUS_DRAFT
    elif any(record.status == DnsTrustCandidateRecord.STATUS_APPROVED for record in records):
        batch.status = DnsTrustCandidateBatch.STATUS_APPROVED
        if reviewer:
            batch.approved_by = reviewer
            batch.approved_at = timezone.now()
    else:
        batch.status = DnsTrustCandidateBatch.STATUS_REJECTED
    batch.save(update_fields=["status", "approved_by", "approved_at", "update_time"])
    return batch


def get_host_candidate_payload(host_id):
    host = DnsTrustHost.objects.select_related("domain").filter(pk=host_id).first()
    if not host:
        raise ValueError("可信主机不存在")
    baseline_records = list(host.baseline_records.order_by("section", "rrname", "rrtype", "rrvalue"))
    baseline_exact = {
        (record.section, normalize_name(record.rrname), record.rrtype.upper(), record.rrvalue.strip()): record
        for record in baseline_records
    }
    baseline_group = {
        (record.section, normalize_name(record.rrname), record.rrtype.upper())
        for record in baseline_records
    }
    grouped = []
    host_candidate_qs = host.candidate_records.select_related("batch", "reviewed_by").order_by("-batch_id", "section", "rrname", "rrtype", "rrvalue")
    batch_map = {}
    candidate_keys_by_batch = defaultdict(set)
    for record in host_candidate_qs:
        batch_id = record.batch_id
        if batch_id not in batch_map:
            batch_map[batch_id] = {
                "batch": {
                    "id": record.batch.id,
                    "source_type": record.batch.source_type,
                    "source_label": record.batch.source_label,
                    "environment": record.batch.environment,
                    "status": record.batch.status,
                    "requestedBy": getattr(getattr(record.batch, "requested_by", None), "username", ""),
                    "approvedBy": getattr(getattr(record.batch, "approved_by", None), "username", ""),
                    "approved_at": record.batch.approved_at,
                    "summary_message": record.batch.summary_message,
                    "create_time": record.batch.create_time,
                    "candidateCount": 0,
                },
                "records": [],
            }
        exact_key = (record.section, normalize_name(record.rrname), record.rrtype.upper(), record.rrvalue.strip())
        candidate_keys_by_batch[batch_id].add(exact_key)
        diff_status = "unchanged" if exact_key in baseline_exact else ("changed" if exact_key[:3] in baseline_group else "added")
        batch_map[batch_id]["records"].append(_serialize_candidate_record(record, diff_status))
        batch_map[batch_id]["batch"]["candidateCount"] += 1
    for batch_id, payload in batch_map.items():
        removed = []
        for key, record in baseline_exact.items():
            if key not in candidate_keys_by_batch[batch_id]:
                removed.append(
                    {
                        "id": record.id,
                        "status": "baseline",
                        "section": record.section,
                        "rrname": record.rrname,
                        "rrtype": record.rrtype,
                        "rrvalue": record.rrvalue,
                        "ttl_min": record.ttl_min,
                        "ttl_max": record.ttl_max,
                        "is_required": record.is_required,
                        "reviewedBy": "",
                        "reviewed_at": None,
                        "review_note": "",
                        "diffStatus": "removed",
                    }
                )
        payload["removedRecords"] = removed
        grouped.append(payload)
    return {
        "host": host,
        "batches": grouped,
    }


@transaction.atomic
def review_host_candidates(host_id, batch_id, reviewer=None, approve=True, review_note="", refresh_batch=True):
    host = DnsTrustHost.objects.select_related("domain").filter(pk=host_id).first()
    if not host:
        raise ValueError("可信主机不存在")
    batch = DnsTrustCandidateBatch.objects.filter(pk=batch_id).first()
    if not batch:
        raise ValueError("候选批次不存在")
    records = list(batch.records.select_for_update().filter(host=host, status=DnsTrustCandidateRecord.STATUS_DRAFT))
    if not records:
        raise ValueError("当前主机在该批次下没有待审核候选")
    now = timezone.now()
    if approve:
        fake_values = sorted(
            {
                str(record.rrvalue or "").strip()
                for record in records
                if str(record.rrtype or "").upper() in {"A", "AAAA"} and is_fake_probe_ip(record.rrvalue)
            }
        )
        if fake_values:
            raise ValueError("候选记录包含 fake-IP 地址（%s），拒绝写入可信基线" % ",".join(fake_values[:3]))
        host.baseline_records.all().delete()
        batch_egress_version = str(batch.egress_version or "")[:64]
        DnsTrustRecordBaseline.objects.bulk_create(
            [
                DnsTrustRecordBaseline(
                    host=host,
                    section=record.section,
                    rrname=record.rrname,
                    rrtype=record.rrtype,
                    rrvalue=record.rrvalue,
                    ttl_min=record.ttl_min,
                    ttl_max=record.ttl_max,
                    is_required=record.is_required,
                    egress_version=batch_egress_version,
                )
                for record in records
            ],
            batch_size=200,
        )
        delegation_map = batch.meta.get("delegationBaselines") or {}
        delegation_payload = delegation_map.get(str(host.id)) or delegation_map.get(host.id)
        if isinstance(delegation_payload, dict) and (
            delegation_payload.get("nsNames") or delegation_payload.get("glueIps")
        ):
            DnsTrustDelegationBaseline.objects.update_or_create(
                host=host,
                defaults={
                    "batch": batch,
                    "egress_version": batch_egress_version,
                    "ns_names_text": json_dumps(
                        sorted(
                            {
                                normalize_name(name)
                                for name in (delegation_payload.get("nsNames") or [])
                                if normalize_name(name)
                            }
                        ),
                        [],
                    ),
                    "glue_ips_text": json_dumps(
                        sorted(
                            {
                                str(ip).strip()
                                for ip in (delegation_payload.get("glueIps") or [])
                                if str(ip or "").strip()
                            }
                        ),
                        [],
                    ),
                    "captured_at": timezone.now(),
                },
            )
        else:
            DnsTrustDelegationBaseline.objects.filter(host=host).delete()
        host.baseline_status = DnsTrustHost.STATUS_TRUSTED
        host.baseline_egress_version = batch_egress_version
        host.baseline_batch = batch
        host.baseline_approved_by = reviewer
        host.baseline_approved_at = now
        host.baseline_note = str(review_note or "")
        if host.domain.environment == DnsTrustDomain.ENV_PROD:
            host.baseline_source = DnsTrustHost.SOURCE_MANUAL
        host.save(
            update_fields=[
                "baseline_status",
                "baseline_egress_version",
                "baseline_batch",
                "baseline_approved_by",
                "baseline_approved_at",
                "baseline_note",
                "baseline_source",
                "update_time",
            ]
        )
    DnsTrustCandidateRecord.objects.filter(id__in=[record.id for record in records]).update(
        status=DnsTrustCandidateRecord.STATUS_APPROVED if approve else DnsTrustCandidateRecord.STATUS_REJECTED,
        reviewed_by=reviewer,
        reviewed_at=now,
        review_note=str(review_note or ""),
    )
    if refresh_batch:
        _refresh_candidate_batch_status(batch, reviewer=reviewer if approve else None)
    return {
        "hostId": host.id,
        "batchId": batch.id,
        "approved": bool(approve),
        "recordCount": len(records),
        "baselineCount": host.baseline_records.count(),
    }


def bulk_review_host_candidates(
    batch_id,
    reviewer=None,
    approve=True,
    review_note="",
    host_ids=None,
    domain_ids=None,
    refresh_batch=True,
    progress_callback=None,
    host_batch_size=None,
):
    batch = DnsTrustCandidateBatch.objects.filter(pk=batch_id).first()
    if not batch:
        raise ValueError("候选批次不存在")
    queryset = DnsTrustHost.objects.filter(
        candidate_records__batch=batch,
        candidate_records__status=DnsTrustCandidateRecord.STATUS_DRAFT,
    ).distinct()
    if host_ids:
        queryset = queryset.filter(id__in=list(host_ids))
    if domain_ids:
        queryset = queryset.filter(domain_id__in=list(domain_ids))
    target_host_ids = list(queryset.order_by("domain_id", "fqdn").values_list("id", flat=True))
    if not target_host_ids:
        raise ValueError("当前筛选范围内没有待审核候选")

    normalized_batch_size = max(1, int(host_batch_size or get_dnsrisk_trust_review_batch_size(100)))
    reviewed_count = 0
    record_count = 0
    for host_id in target_host_ids:
        payload = review_host_candidates(
            host_id=host_id,
            batch_id=batch_id,
            reviewer=reviewer,
            approve=approve,
            review_note=review_note,
            refresh_batch=False,
        )
        reviewed_count += 1
        record_count += payload["recordCount"]
        if progress_callback and (reviewed_count % normalized_batch_size == 0 or reviewed_count == len(target_host_ids)):
            progress_callback(reviewed_count, len(target_host_ids), record_count)
        if reviewed_count % normalized_batch_size == 0:
            close_old_connections()
    if refresh_batch:
        _refresh_candidate_batch_status(batch, reviewer=reviewer if approve else None)
    batch.refresh_from_db()
    return {
        "batchId": batch.id,
        "approved": bool(approve),
        "hostCount": reviewed_count,
        "recordCount": record_count,
        "status": batch.status,
    }


_BASELINE_EXTRA_QUERY_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV", "CAA")


def _baseline_required_answer_types(host, fqdn):
    if not host or not getattr(host, "pk", None):
        return []
    result = []
    seen = set()
    try:
        rows = host.baseline_records.filter(
            section=DnsTrustRecordBaseline.SECTION_ANSWER,
            is_required=True,
        ).values_list("rrname", "rrtype")
    except Exception:
        return []
    normalized_fqdn = normalize_name(fqdn)
    for rrname, rrtype in rows:
        if normalize_name(rrname) != normalized_fqdn:
            continue
        record_type = str(rrtype or "").upper().strip()
        if record_type in _BASELINE_EXTRA_QUERY_TYPES and record_type not in seen:
            seen.add(record_type)
            result.append(record_type)
    return result


def build_batch_scan_query_plan(host, transport=None):
    zone_domain = normalize_name(host.domain.domain)
    fqdn = normalize_name(host.fqdn)
    transport = str(transport or _configured_query_transport()).strip().lower()
    if transport not in {"udp", "tcp"}:
        transport = "udp"
    if fqdn == zone_domain:
        plan = [
            {"query_name": zone_domain, "record_type": "A", "transport": transport, "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "AAAA", "transport": transport, "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "NS", "transport": transport, "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "SOA", "transport": transport, "server_mode": "resolver"},
        ]
    elif _is_ns_host(host):
        plan = [
            {"query_name": fqdn, "record_type": "A", "transport": transport, "server_mode": "resolver"},
            {"query_name": fqdn, "record_type": "AAAA", "transport": transport, "server_mode": "resolver"},
        ]
    else:
        plan = [
            {"query_name": fqdn, "record_type": "A", "transport": transport, "server_mode": "resolver"},
            {"query_name": fqdn, "record_type": "AAAA", "transport": transport, "server_mode": "resolver"},
            {"query_name": fqdn, "record_type": "CNAME", "transport": transport, "server_mode": "resolver"},
        ]
    existing_types = {str(item.get("record_type") or "").upper() for item in plan if item.get("query_name") == fqdn}
    for record_type in _baseline_required_answer_types(host, fqdn):
        if record_type in existing_types:
            continue
        plan.append({"query_name": fqdn, "record_type": record_type, "transport": transport, "server_mode": "resolver"})
        existing_types.add(record_type)
    return plan


def _highest_severity(verdicts):
    level = ""
    for verdict in verdicts:
        severity = str(getattr(verdict, "severity", "") or "")
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(level, 0):
            level = severity
    return level


def _serialize_verdict_summary(verdict):
    method_code = get_method_code_by_risk(verdict.risk_type)
    suspicious = verdict.status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS
    return {
        "riskType": verdict.risk_type,
        "methodCode": method_code,
        "methodLabel": get_method_label_by_code(method_code),
        "status": verdict.status,
        "severity": verdict.severity if suspicious else "",
        "confidenceTier": get_risk_confidence_tier(verdict.risk_type) if suspicious else "",
        "confidenceLabel": get_risk_confidence_label(verdict.risk_type) if suspicious else "",
        "summary": verdict.summary_message,
        "detectedAt": verdict.detected_at.isoformat() if verdict.detected_at else None,
        "snapshotId": verdict.snapshot_id,
        "ruleVersion": verdict.rule_version,
        "confidenceTierStored": verdict.confidence_tier,
        "reviewStatus": verdict.review_status,
        "reviewedAt": verdict.reviewed_at.isoformat() if verdict.reviewed_at else None,
        "reviewNote": verdict.review_note,
        "evidence": verdict.evidence,
    }


def _build_suspicious_result_summary(suspicious_verdicts):
    risk_types = [verdict.risk_type for verdict in suspicious_verdicts]
    high_confidence = [item for item in suspicious_verdicts if get_risk_confidence_tier(item.risk_type) == "high_confidence"]
    review_required = [item for item in suspicious_verdicts if get_risk_confidence_tier(item.risk_type) == "review_required"]
    risk_preview = ", ".join(risk_types[:4])
    if high_confidence and review_required:
        return "发现 %s 类 DNS 异常，含 %s 类高置信项：%s" % (
            len(risk_types),
            len(high_confidence),
            risk_preview,
        )
    if high_confidence:
        return "发现 %s 类高置信 DNS 异常：%s" % (
            len(risk_types),
            risk_preview,
        )
    return "发现 %s 类需复核 DNS 异常：%s" % (
        len(risk_types),
        risk_preview,
    )


def _build_scan_result_defaults(job, host, snapshot, result_payload, suspicious_verdicts, insufficient_verdicts=None, all_verdicts=None):
    suspicious_risk_types = [verdict.risk_type for verdict in suspicious_verdicts]
    insufficient_verdicts = list(insufficient_verdicts or [])
    insufficient_risk_types = [verdict.risk_type for verdict in insufficient_verdicts]
    if all_verdicts is None:
        all_verdicts = list(suspicious_verdicts) + insufficient_verdicts
    all_verdicts = list(all_verdicts)
    verdict_order = {risk_type: index for index, risk_type in enumerate(STABLE_BATCH_RISKS)}
    status_order = {
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS: 0,
        DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE: 1,
        DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE: 2,
        DnsRiskVerdictLatest.STATUS_NORMAL: 3,
        DnsRiskVerdictLatest.STATUS_ERROR: 4,
    }
    all_verdicts.sort(
        key=lambda item: (
            status_order.get(item.status, 9),
            verdict_order.get(item.risk_type, len(verdict_order)),
            item.risk_type,
        )
    )
    insufficient_baseline_verdicts = [
        item for item in insufficient_verdicts
        if item.status == DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE
    ]
    insufficient_evidence_verdicts = [
        item for item in insufficient_verdicts
        if item.status == DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
    ]
    method_codes = sorted({get_method_code_by_risk(item) for item in suspicious_risk_types if get_method_code_by_risk(item)})
    confidence_tier = get_highest_confidence_tier(suspicious_risk_types)
    confidence_label = (
        "高置信异常" if confidence_tier == "high_confidence"
        else "需复核异常" if confidence_tier == "review_required"
        else ""
    )
    if suspicious_verdicts:
        status = DnsBatchScanResult.STATUS_SUSPICIOUS
        summary_message = _build_suspicious_result_summary(suspicious_verdicts)
    elif snapshot and snapshot.error_kind == "environment_fake_ip":
        status = DnsBatchScanResult.STATUS_ERROR
        summary_message = snapshot.summary_message or "检测到 fake-IP 解析结果，已跳过风险判定"
    elif insufficient_baseline_verdicts:
        status = DnsBatchScanResult.STATUS_INSUFFICIENT_BASELINE
        summary_message = "基线缺失、过期或样本不足，%s 类基线判定无法完成" % len(insufficient_baseline_verdicts)
    elif insufficient_evidence_verdicts:
        status = DnsBatchScanResult.STATUS_INSUFFICIENT_EVIDENCE
        summary_message = "方法证据未采集或采集失败，%s 类判定无法完成" % len(insufficient_evidence_verdicts)
    elif snapshot:
        status = DnsBatchScanResult.STATUS_NORMAL
        summary_message = snapshot.summary_message or "扫描完成，未发现 DNS 异常"
    else:
        status = DnsBatchScanResult.STATUS_ERROR
        summary_message = result_payload.get("error_message") or "DNS 扫描失败"
    return {
        "domain": host.domain,
        "snapshot": snapshot,
        "status": status,
        "severity": _highest_severity(suspicious_verdicts),
        "suspicious_count": len(suspicious_verdicts),
        "summary_message": summary_message[:255],
        "rcode": snapshot.rcode if snapshot else "",
        "error_kind": snapshot.error_kind if snapshot else (result_payload.get("error_code") or ""),
        "latency_ms": snapshot.latency_ms if snapshot else result_payload.get("latency_ms"),
        "risk_types_text": json_dumps(suspicious_risk_types, []),
        "evidence_text": json_dumps(
            {
                "jobId": job.id,
                "fqdn": host.fqdn,
                "resolver": job.resolver_ip,
                "queryPlan": snapshot.query_plan if snapshot else [],
                "verdicts": [_serialize_verdict_summary(item) for item in all_verdicts],
                "suspiciousRiskTypes": suspicious_risk_types,
                "normalRiskTypes": [item.risk_type for item in all_verdicts if item.status == DnsRiskVerdictLatest.STATUS_NORMAL],
                "insufficientBaselineRiskTypes": [item.risk_type for item in insufficient_baseline_verdicts],
                "insufficientBaselineReasons": sorted(
                    {
                        str((item.evidence or {}).get("baselineInsufficientReason") or "")
                        for item in insufficient_baseline_verdicts
                        if (item.evidence or {}).get("baselineInsufficientReason")
                    }
                ),
                "insufficientEvidenceRiskTypes": [item.risk_type for item in insufficient_evidence_verdicts],
                "insufficientEvidenceReasons": sorted(
                    {
                        str((item.evidence or {}).get("insufficientReason") or "")
                        for item in insufficient_evidence_verdicts
                        if (item.evidence or {}).get("insufficientReason")
                    }
                ),
                "insufficientRiskTypes": insufficient_risk_types,
                "methodCodes": method_codes,
                "methodLabels": [item["label"] for item in OWNERSHIP_METHOD_CATALOG if item["code"] in method_codes],
                "methodCount": len(method_codes),
                "confidenceTier": confidence_tier,
                "confidenceLabel": confidence_label,
                "confidenceLabels": sorted({get_risk_confidence_label(item.risk_type) for item in suspicious_verdicts if get_risk_confidence_label(item.risk_type)}),
                "snapshotId": snapshot.id if snapshot else None,
                "rcode": snapshot.rcode if snapshot else "",
                "errorKind": snapshot.error_kind if snapshot else (result_payload.get("error_code") or ""),
            },
            {},
        ),
    }


def _should_run_route_path_analysis(job, host):
    if str(getattr(job, "analysis_mode", "") or DnsBatchScanJob.ANALYSIS_MODE_DEEP).strip().lower() == DnsBatchScanJob.ANALYSIS_MODE_FAST:
        return False
    percent = getattr(job, "route_sample_percent", 100)
    percent = 100 if percent is None else max(0, min(100, int(percent)))
    if percent >= 100:
        return True
    if percent <= 0:
        return False
    fqdn = str(getattr(host, "fqdn", "") or "").strip().lower()
    bucket = int(hashlib.sha1(fqdn.encode("utf-8")).hexdigest(), 16) % 100
    return bucket < percent


def _build_scan_probe_options(job, host):
    options = {
        "resolver": job.resolver_ip,
        "record_type": "A",
        "timeout": job.timeout_seconds,
        "transport": "udp",
        "server_mode": "resolver",
        "compare_with_trust": True,
        "hostId": host.id,
        "query_plan": build_batch_scan_query_plan(host),
    }
    options["trace_transport"] = str(getattr(settings, "DNSRISK_TRACE_TRANSPORT", "udp") or "udp").strip().lower()
    options["latency_transport"] = str(getattr(settings, "DNSRISK_LATENCY_TRANSPORT", options["trace_transport"]) or options["trace_transport"]).strip().lower()
    options["collect_dnssec_validation"] = True
    options["collect_tld_root_probe"] = True
    resolver_pool = normalize_resolver_pool(job.resolver_ip, (job.filters or {}).get("resolverPool"))
    options["dnssec_resolvers"] = resolver_pool
    options["confirmation_resolvers"] = resolver_pool
    analysis_mode = str(getattr(job, "analysis_mode", "") or DnsBatchScanJob.ANALYSIS_MODE_DEEP).strip().lower()
    if analysis_mode == DnsBatchScanJob.ANALYSIS_MODE_FAST:
        # 快速模式：只做主查询/基线比对/跨解析器复核，跳过解析路径追踪、延迟分布与 MTR 路由
        options.update(
            {
                "trace_resolution_path": False,
                "authority_method_analysis": False,
                "route_path_analysis": False,
                "latency_sample_count": 1,
            }
        )
    else:
        options["route_path_analysis"] = _should_run_route_path_analysis(job, host)
    return options


def _build_scan_probe_task(job, host):
    return {
        "hostId": host.id,
        "fqdn": host.fqdn,
        "options": _build_scan_probe_options(job, host),
    }


def _scan_probe_result(host_id, result_payload):
    return {
        "kind": "probe_result",
        "hostId": int(host_id),
        "resultPayload": result_payload,
    }


def _scan_probe_error(host_id, error_message, error_kind="scan_error"):
    return {
        "kind": "probe_error",
        "hostId": int(host_id),
        "error": str(error_message or ""),
        "errorKind": str(error_kind or "scan_error"),
    }


def _close_worker_thread_connections():
    close_old_connections()
    connections.close_all()


def _normalize_probe_step_result(step_result):
    return {
        "success": bool(step_result.get("success")),
        "status": "success" if step_result.get("success") else "failed",
        "resolved_target": step_result.get("resolvedTarget", ""),
        "latency_ms": step_result.get("latencyMs"),
        "error_code": step_result.get("errorCode", "") or "",
        "error_message": step_result.get("errorMessage", "") or "",
        "raw_payload": step_result.get("rawPayload") or {},
        "detail": step_result.get("detail") or {},
    }


def _upsert_scan_result(job, host, defaults):
    updated = DnsBatchScanResult.objects.filter(job=job, host=host).update(**defaults)
    if updated:
        return
    try:
        DnsBatchScanResult.objects.create(job=job, host=host, **defaults)
    except IntegrityError:
        DnsBatchScanResult.objects.filter(job=job, host=host).update(**defaults)


def _persist_scan_error_result(job, host, error_message, error_kind="scan_error"):
    defaults = {
        "domain": host.domain,
        "snapshot": None,
        "status": DnsBatchScanResult.STATUS_ERROR,
        "severity": "",
        "suspicious_count": 0,
        "summary_message": str(error_message or "DNS 扫描失败")[:255],
        "rcode": "",
        "error_kind": str(error_kind or "scan_error")[:64],
        "latency_ms": None,
        "risk_types_text": json_dumps([], []),
        "evidence_text": json_dumps({"error": str(error_message or ""), "hostId": host.id}, {}),
    }
    _upsert_scan_result(job, host, defaults)
    return {
        "hostId": host.id,
        "domain": host.domain.domain,
        "status": DnsBatchScanResult.STATUS_ERROR,
        "severity": "",
        "confidenceTier": "",
        "riskTypes": [],
        "latencyMs": None,
        "error": str(error_message or ""),
    }


def _persist_scan_host_result(job, host, result_payload):
    observation_payload = ((result_payload.get("detail") or {}).get("observation_payload")) or {}
    resolver_pool = normalize_resolver_pool(job.resolver_ip, (job.filters or {}).get("resolverPool"))
    snapshot = record_dns_observation(
        None,
        observation_payload,
        scan_job=job,
        allowed_risks=STABLE_BATCH_RISKS,
        host=host,
    ) if observation_payload else None
    suspicious_verdicts = []
    insufficient_verdicts = []
    if snapshot and snapshot.error_kind != "environment_fake_ip" and host.baseline_status == DnsTrustHost.STATUS_TRUSTED:
        evaluate_resolver_divergence(
            snapshot,
            resolver_pool=resolver_pool,
            timeout_seconds=job.timeout_seconds,
            allowed_risks=STABLE_BATCH_RISKS,
        )
        all_verdicts = list(
            DnsRiskVerdictLatest.objects.filter(
                host=host,
                snapshot=snapshot,
                risk_type__in=STABLE_BATCH_RISKS,
            ).order_by("risk_type")
        )
        suspicious_verdicts = [
            item for item in all_verdicts
            if item.status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS
        ]
        insufficient_verdicts = [
            item for item in all_verdicts
            if item.status in {
                DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE,
                DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE,
            }
        ]
    else:
        all_verdicts = []
    defaults = _build_scan_result_defaults(
        job,
        host,
        snapshot,
        result_payload,
        suspicious_verdicts,
        insufficient_verdicts=insufficient_verdicts,
        all_verdicts=all_verdicts,
    )
    confidence_tier = get_highest_confidence_tier([item.risk_type for item in suspicious_verdicts])
    _upsert_scan_result(job, host, defaults)
    return {
        "hostId": host.id,
        "domain": host.domain.domain,
        "status": defaults["status"],
        "severity": defaults["severity"],
        "confidenceTier": confidence_tier,
        "riskTypes": [item.risk_type for item in suspicious_verdicts],
        "latencyMs": defaults["latency_ms"],
    }


def _execute_scan_host_locally(job, host, probe_task=None):
    from netprobe.services.executors import execute_dns_probe

    close_old_connections()
    try:
        task = probe_task or _build_scan_probe_task(job, host)
        result_payload = execute_dns_probe(task["fqdn"], task["options"])
        return _scan_probe_result(task["hostId"], result_payload)
    except Exception as exc:
        host_id = (probe_task or {}).get("hostId") or host.id
        return _scan_probe_error(host_id, exc)
    finally:
        _close_worker_thread_connections()


def _persist_scan_probe_outcome(job, host_by_id, outcome):
    host = host_by_id.get(int(outcome.get("hostId") or 0))
    if not host:
        return {
            "hostId": int(outcome.get("hostId") or 0),
            "domain": "",
            "status": DnsBatchScanResult.STATUS_ERROR,
            "severity": "",
            "confidenceTier": "",
            "riskTypes": [],
            "latencyMs": None,
            "error": "scan host missing",
        }
    if outcome.get("kind") == "probe_result":
        return _persist_scan_host_result(job, host, outcome.get("resultPayload") or {})
    return _persist_scan_error_result(
        job,
        host,
        outcome.get("error") or "DNS 扫描失败",
        error_kind=outcome.get("errorKind") or "scan_error",
    )


def _flush_scan_probe_outcomes(job, host_by_id, outcomes):
    results = []
    for outcome in outcomes or []:
        results.append(_persist_scan_probe_outcome(job, host_by_id, outcome))
    return results


def _build_scan_chunk_stats(results):
    stats = {
        "processedHosts": 0,
        "successHosts": 0,
        "suspiciousHosts": 0,
        "insufficientBaselineHosts": 0,
        "insufficientEvidenceHosts": 0,
        "errorHosts": 0,
        "riskCounter": Counter(),
        "severityCounter": Counter(),
        "confidenceCounter": Counter(),
        "domainCounter": Counter(),
        "methodCounter": Counter(),
        "latencySumMs": 0.0,
        "latencyCount": 0,
    }
    for result in results or []:
        stats["processedHosts"] += 1
        status = result.get("status")
        if status == DnsBatchScanResult.STATUS_SUSPICIOUS:
            stats["suspiciousHosts"] += 1
            risk_types = result.get("riskTypes") or []
            stats["riskCounter"].update(risk_types)
            stats["methodCounter"].update(
                [
                    get_method_code_by_risk(risk_type)
                    for risk_type in risk_types
                    if get_method_code_by_risk(risk_type)
                ]
            )
            if result.get("severity"):
                stats["severityCounter"].update([result["severity"]])
            if result.get("confidenceTier"):
                stats["confidenceCounter"].update([result["confidenceTier"]])
            if result.get("domain"):
                stats["domainCounter"].update([result["domain"]])
        elif status == DnsBatchScanResult.STATUS_INSUFFICIENT_BASELINE:
            stats["insufficientBaselineHosts"] += 1
            stats["successHosts"] += 1
        elif status == DnsBatchScanResult.STATUS_INSUFFICIENT_EVIDENCE:
            stats["insufficientEvidenceHosts"] += 1
            stats["successHosts"] += 1
        elif status == DnsBatchScanResult.STATUS_ERROR:
            stats["errorHosts"] += 1
        else:
            stats["successHosts"] += 1
        if result.get("latencyMs") is not None:
            stats["latencySumMs"] += float(result["latencyMs"])
            stats["latencyCount"] += 1
    return stats


def _merge_scan_job_progress(job_id, results, last_error=""):
    if not results:
        return
    stats = _build_scan_chunk_stats(results)
    with transaction.atomic():
        job = DnsBatchScanJob.objects.select_for_update().get(pk=job_id)
        existing_summary = job.summary or {}
        total_hosts = max(int(job.total_hosts or 0), 1)
        risk_counter = Counter(existing_summary.get("riskTypeCounts") or {})
        severity_counter = Counter(existing_summary.get("severityCounts") or {})
        confidence_counter = Counter(existing_summary.get("confidenceCounts") or {})
        method_counter = Counter(existing_summary.get("methodCounts") or {})
        domain_counter = Counter(existing_summary.get("_domainCounts") or {})
        latency_sum = float(existing_summary.get("_latencySumMs") or 0.0)
        latency_count = int(existing_summary.get("_latencySampleCount") or 0)

        risk_counter.update(stats["riskCounter"])
        severity_counter.update(stats["severityCounter"])
        confidence_counter.update(stats["confidenceCounter"])
        method_counter.update(stats["methodCounter"])
        domain_counter.update(stats["domainCounter"])
        domain_counter = Counter(dict(domain_counter.most_common(20)))
        latency_sum += stats["latencySumMs"]
        latency_count += stats["latencyCount"]

        job.processed_hosts = int(job.processed_hosts or 0) + stats["processedHosts"]
        job.success_hosts = int(job.success_hosts or 0) + stats["successHosts"]
        job.suspicious_hosts = int(job.suspicious_hosts or 0) + stats["suspiciousHosts"]
        job.error_hosts = int(job.error_hosts or 0) + stats["errorHosts"]
        insufficient_baseline_hosts = int(existing_summary.get("insufficientBaselineHosts") or 0) + stats["insufficientBaselineHosts"]
        insufficient_evidence_hosts = int(existing_summary.get("insufficientEvidenceHosts") or 0) + stats["insufficientEvidenceHosts"]
        job.status = DnsBatchScanJob.STATUS_RUNNING
        job.summary_message = "已完成 %s/%s 主机，异常 %s，错误 %s" % (
            job.processed_hosts,
            job.total_hosts,
            job.suspicious_hosts,
            job.error_hosts,
        )
        job.last_error = str(last_error or "")[:255]
        job.summary_text = json_dumps(
            {
                "processedHosts": job.processed_hosts,
                "totalHosts": job.total_hosts,
                "successHosts": job.success_hosts,
                "suspiciousHosts": job.suspicious_hosts,
                "insufficientBaselineHosts": insufficient_baseline_hosts,
                "insufficientEvidenceHosts": insufficient_evidence_hosts,
                "errorHosts": job.error_hosts,
                "riskTypeCounts": dict(risk_counter),
                "severityCounts": dict(severity_counter),
                "confidenceCounts": dict(confidence_counter),
                "methodCounts": dict(method_counter),
                "methodCount": len([item for item, count in method_counter.items() if count > 0]),
                "avgLatencyMs": round(latency_sum / latency_count, 2) if latency_count else None,
                "topRiskDomains": [
                    {"domain": domain, "riskCount": count}
                    for domain, count in domain_counter.most_common(10)
                ],
                "progressPercent": round((job.processed_hosts / max(total_hosts, 1)) * 100, 2),
                "_latencySumMs": round(latency_sum, 4),
                "_latencySampleCount": latency_count,
                "_domainCounts": dict(domain_counter),
            },
            {},
        )
        job.save(
            update_fields=[
                "status",
                "processed_hosts",
                "success_hosts",
                "suspicious_hosts",
                "error_hosts",
                "summary_message",
                "summary_text",
                "last_error",
                "update_time",
            ]
        )


def _build_scan_summary_from_db(job):
    rows = list(DnsBatchScanResult.objects.filter(job=job).select_related("domain"))
    risk_counter = Counter()
    severity_counter = Counter()
    confidence_counter = Counter()
    domain_counter = Counter()
    method_counter = Counter()
    latency_samples = []
    success_hosts = 0
    suspicious_hosts = 0
    insufficient_baseline_hosts = 0
    insufficient_evidence_hosts = 0
    error_hosts = 0
    for row in rows:
        if row.status == DnsBatchScanResult.STATUS_SUSPICIOUS:
            suspicious_hosts += 1
            row_risk_types = [item for item in (row.risk_types or []) if item in STABLE_BATCH_RISKS]
            risk_counter.update(row_risk_types)
            method_codes = row.evidence.get("methodCodes") or [
                get_method_code_by_risk(risk_type)
                for risk_type in row_risk_types
                if get_method_code_by_risk(risk_type)
            ]
            method_counter.update([item for item in method_codes if item])
            if row.severity:
                severity_counter.update([row.severity])
            confidence_tier = row.evidence.get("confidenceTier") or get_highest_confidence_tier(row_risk_types)
            if confidence_tier:
                confidence_counter.update([confidence_tier])
            if row.domain_id and row.domain:
                domain_counter.update([row.domain.domain])
        elif row.status == DnsBatchScanResult.STATUS_INSUFFICIENT_BASELINE:
            insufficient_baseline_hosts += 1
            success_hosts += 1
        elif row.status == DnsBatchScanResult.STATUS_INSUFFICIENT_EVIDENCE:
            insufficient_evidence_hosts += 1
            success_hosts += 1
        elif row.status == DnsBatchScanResult.STATUS_ERROR:
            error_hosts += 1
        else:
            success_hosts += 1
        if row.latency_ms is not None:
            latency_samples.append(float(row.latency_ms))
    summary = _build_scan_job_summary(
        len(rows),
        int(job.total_hosts or 0),
        success_hosts,
        suspicious_hosts,
        error_hosts,
        risk_counter,
        severity_counter,
        confidence_counter,
        domain_counter,
        method_counter,
        latency_samples,
        insufficient_baseline_hosts=insufficient_baseline_hosts,
        insufficient_evidence_hosts=insufficient_evidence_hosts,
    )
    return {
        "processed_hosts": len(rows),
        "success_hosts": success_hosts,
        "suspicious_hosts": suspicious_hosts,
        "insufficient_baseline_hosts": insufficient_baseline_hosts,
        "insufficient_evidence_hosts": insufficient_evidence_hosts,
        "error_hosts": error_hosts,
        "summary": summary,
    }


def _finalize_scan_job(job_id, last_error=""):
    with transaction.atomic():
        job = DnsBatchScanJob.objects.select_for_update().get(pk=job_id)
        aggregate = _build_scan_summary_from_db(job)
        job.processed_hosts = aggregate["processed_hosts"]
        job.success_hosts = aggregate["success_hosts"]
        job.suspicious_hosts = aggregate["suspicious_hosts"]
        job.error_hosts = aggregate["error_hosts"]
        job.status = (
            DnsBatchScanJob.STATUS_COMPLETED
            if aggregate["processed_hosts"] > 0
            else DnsBatchScanJob.STATUS_FAILED
        )
        job.summary_message = "已完成 %s/%s 主机，异常 %s，错误 %s" % (
            job.processed_hosts,
            job.total_hosts,
            job.suspicious_hosts,
            job.error_hosts,
        )
        job.summary_text = json_dumps(aggregate["summary"], {})
        job.last_error = str(last_error or "")[:255]
        job.finished_at = timezone.now()
        job.save(
            update_fields=[
                "status",
                "processed_hosts",
                "success_hosts",
                "suspicious_hosts",
                "error_hosts",
                "summary_message",
                "summary_text",
                "last_error",
                "finished_at",
                "update_time",
            ]
        )
    return job


def _build_probe_job_name(prefix, parent_id, agent_code=""):
    return "%s-%s-%s-%s" % (
        prefix,
        int(parent_id),
        str(agent_code or "agent"),
        uuid4().hex[:12],
    )


def _dispatch_probe_steps_to_agent(steps, agent, job_name_prefix, parent_id):
    get_agent_celery_queue, _get_agent_for_node, get_agent_step_workers, _is_agent_dispatchable = _load_probe_dispatch_helpers()
    queue_name = get_agent_celery_queue(agent)
    probe_app = get_probe_dispatch_app()
    async_result = probe_app.send_task(
        "probe_agent.execute_probe_job",
        kwargs={
            "job_id": _build_probe_job_name(job_name_prefix, parent_id, getattr(agent, "code", "")),
            "steps": steps,
            "step_workers": min(len(steps), get_agent_step_workers(agent)),
        },
        queue=queue_name,
        routing_key=queue_name,
    )
    # send_task 内部用 current_app 构造 AsyncResult；在后台线程中 current_app 可能仍是主控 Celery
    # （结果后端 django-db），必须显式绑定到 probe_app，否则会一直等错后端。
    async_result.app = probe_app
    async_result.backend = probe_app.backend
    return async_result


def _wait_for_remote_task_result(async_result, timeout_seconds):
    """轮询 Redis 结果 key 等待 probe-agent 任务结果。

    不使用 AsyncResult.get()：Celery RedisBackend 的 pubsub 结果消费者在同一进程内
    多线程并发等待/多次等待时容易丢事件，导致任务明明已成功却一直等到超时。
    """
    deadline = time.monotonic() + max(1.0, float(timeout_seconds or 0))
    backend = async_result.backend
    while True:
        meta = backend.get_task_meta(async_result.id, cache=False)
        if not isinstance(meta, dict):
            # 兼容测试/自定义 AsyncResult，不返回标准 meta 时回退到 Celery 原生 get
            return async_result.get(timeout=timeout_seconds)
        status = str(meta.get("status") or "").upper()
        if status == "SUCCESS":
            return meta.get("result")
        if status in {"FAILURE", "REVOKED"}:
            raise RuntimeError(str(meta.get("result") or status))
        if time.monotonic() >= deadline:
            raise TimeoutError("The operation timed out.")
        time.sleep(0.2)


def _run_remote_scan_chunk(job, hosts, agent, probe_tasks=None):
    close_old_connections()
    tasks = list(probe_tasks or [_build_scan_probe_task(job, host) for host in hosts])
    try:
        steps = [
            {
                "stepId": task["hostId"],
                "sequence": index,
                "protocol": "dns",
                "target": task["fqdn"],
                "options": task["options"],
            }
            for index, task in enumerate(tasks, start=1)
        ]
        async_result = _dispatch_probe_steps_to_agent(steps, agent, "dnsrisk-scan", job.id)
    except Exception as exc:
        try:
            return [_scan_probe_error(task["hostId"], "probe dispatch failed: %s" % exc, error_kind="probe_dispatch_error") for task in tasks]
        finally:
            _close_worker_thread_connections()
    try:
        try:
            payload = _wait_for_remote_task_result(async_result, get_dnsrisk_probe_task_timeout_seconds())
        except Exception as exc:
            error_kind = "probe_timeout" if isinstance(exc, TimeoutError) else "probe_error"
            return [_scan_probe_error(task["hostId"], "probe execution failed: %s" % exc, error_kind=error_kind) for task in tasks]
        step_map = {str(item.get("stepId")): item for item in (payload or {}).get("steps") or []}
        results = []
        for task in tasks:
            step_result = step_map.get(str(task["hostId"]))
            if not step_result:
                results.append(_scan_probe_error(task["hostId"], "probe result missing", error_kind="probe_result_missing"))
                continue
            results.append(_scan_probe_result(task["hostId"], _normalize_probe_step_result(step_result)))
        return results
    finally:
        try:
            async_result.forget()
        except Exception:
            pass
        _close_worker_thread_connections()


def _build_scan_job_summary(
    processed_hosts,
    total_hosts,
    success_hosts,
    suspicious_hosts,
    error_hosts,
    risk_counter,
    severity_counter,
    confidence_counter,
    domain_counter,
    method_counter,
    latency_samples,
    insufficient_baseline_hosts=0,
    insufficient_evidence_hosts=0,
):
    top_domains = [
        {"domain": domain, "riskCount": count}
        for domain, count in domain_counter.most_common(10)
    ]
    avg_latency_ms = round(sum(latency_samples) / len(latency_samples), 2) if latency_samples else None
    return {
        "processedHosts": processed_hosts,
        "totalHosts": total_hosts,
        "successHosts": success_hosts,
        "suspiciousHosts": suspicious_hosts,
        "insufficientBaselineHosts": int(insufficient_baseline_hosts or 0),
        "insufficientEvidenceHosts": int(insufficient_evidence_hosts or 0),
        "errorHosts": error_hosts,
        "riskTypeCounts": dict(risk_counter),
        "severityCounts": dict(severity_counter),
        "confidenceCounts": dict(confidence_counter),
        "methodCounts": dict(method_counter),
        "methodCount": len([item for item, count in method_counter.items() if count > 0]),
        "avgLatencyMs": avg_latency_ms,
        "topRiskDomains": top_domains,
        "progressPercent": round((processed_hosts / max(total_hosts, 1)) * 100, 2),
    }


def _run_scan_job(job_id):
    close_old_connections()
    try:
        job = DnsBatchScanJob.objects.get(pk=job_id)
        filters = job.filters
        host_ids = normalize_integer_list(filters.get("selectedHostIds") or [])
        hosts = list(
            DnsTrustHost.objects.select_related("domain")
            .filter(id__in=host_ids)
            .order_by("domain__domain", "fqdn")
        )
        host_order = {int(host_id): index for index, host_id in enumerate(host_ids)}
        hosts.sort(key=lambda item: host_order.get(int(item.id), len(host_order)))
        host_by_id = {int(host.id): host for host in hosts}
        if not hosts:
            raise ValueError("扫描任务没有可执行的可信主机")
        DnsBatchScanJob.objects.filter(pk=job_id).update(
            status=DnsBatchScanJob.STATUS_RUNNING,
            started_at=timezone.now(),
            summary_message="批量 DNS 扫描执行中",
            last_error="",
            finished_at=None,
            processed_hosts=0,
            success_hosts=0,
            suspicious_hosts=0,
            error_hosts=0,
            summary_text=json_dumps(
                _build_scan_job_summary(
                    0,
                    len(hosts),
                    0,
                    0,
                    0,
                    Counter(),
                    Counter(),
                    Counter(),
                    Counter(),
                    Counter(),
                    [],
                ),
                {},
            ),
        )
        nodes = [] if job.environment == DnsTrustDomain.ENV_LAB else get_dnsrisk_execution_nodes("global")
        NODE_TRANSPORT_LOCAL, _NetProbeNode, _is_node_currently_online = _load_dnsrisk_node_dependencies()
        get_agent_celery_queue, get_agent_for_node, get_agent_step_workers, is_agent_dispatchable = _load_probe_dispatch_helpers()

        remote_chunks = []
        local_hosts = []
        if nodes:
            for node, assigned_hosts in split_dnsrisk_work_items_across_nodes(hosts, nodes):
                if node.transport != NODE_TRANSPORT_LOCAL:
                    agent = get_agent_for_node(node)
                    if agent and is_agent_dispatchable(agent, node=node):
                        for host_chunk in chunked(
                            assigned_hosts,
                            min(get_dnsrisk_remote_chunk_size(max(int(job.concurrency or 1), 16)), len(assigned_hosts)),
                        ):
                            remote_chunks.append((agent, list(host_chunk)))
                        continue
                local_hosts.extend(assigned_hosts)
        else:
            local_hosts = list(hosts)

        if job.environment == DnsTrustDomain.ENV_LAB:
            local_max_workers = min(max(1, int(job.concurrency or 1)), len(local_hosts)) if local_hosts else 0
        else:
            local_max_workers = min(get_dnsrisk_local_max_workers(job.concurrency or 1), len(local_hosts)) if local_hosts else 0
        task_specs = [
            ("remote", agent, host_chunk, [_build_scan_probe_task(job, host) for host in host_chunk])
            for agent, host_chunk in remote_chunks
        ]
        task_specs.extend(("local", host, None, _build_scan_probe_task(job, host)) for host in local_hosts)
        if job.environment == DnsTrustDomain.ENV_LAB:
            max_workers = min(len(task_specs), local_max_workers or 1) if task_specs else 0
        else:
            dispatch_max_workers = get_dnsrisk_dispatch_max_workers(max(local_max_workers, 16))
            max_workers = min(len(task_specs), max(dispatch_max_workers, local_max_workers or 1)) if task_specs else 0
        if connection.vendor == "sqlite":
            # 探测 worker 只执行网络探测并返回结果，落库由主线程 flush 串行完成，
            # 因此 SQLite 下只需要限制并发上限，不必退化成单线程。
            sqlite_max_workers = max(1, int(getattr(settings, "DNSRISK_SQLITE_MAX_WORKERS", 32) or 32))
            max_workers = min(max_workers, sqlite_max_workers)

        result_buffer = []

        def flush_probe_outcomes(outcomes):
            persisted_results = _flush_scan_probe_outcomes(job, host_by_id, outcomes)
            _merge_scan_job_progress(
                job.id,
                persisted_results,
                last_error="; ".join(
                    [entry.get("error", "") for entry in persisted_results if entry.get("status") == DnsBatchScanResult.STATUS_ERROR][:3]
                ),
            )

        if max_workers <= 1:
            for task_type, item, host_chunk, probe_task in task_specs:
                if task_type == "remote":
                    chunk_results = _run_remote_scan_chunk(job, host_chunk, item, probe_task)
                else:
                    chunk_results = [_execute_scan_host_locally(job, item, probe_task)]
                result_buffer.extend(chunk_results)
                if len(result_buffer) >= 10:
                    flush_probe_outcomes(result_buffer)
                    result_buffer = []
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {}
                for task_type, item, host_chunk, probe_task in task_specs:
                    if task_type == "remote":
                        future = executor.submit(_run_remote_scan_chunk, job, host_chunk, item, probe_task)
                    else:
                        future = executor.submit(_execute_scan_host_locally, job, item, probe_task)
                    future_map[future] = (task_type, item, host_chunk)
                for future in as_completed(future_map):
                    task_type, item, host_chunk = future_map[future]
                    try:
                        payload = future.result()
                    except Exception as exc:
                        if task_type == "remote":
                            payload = [_scan_probe_error(host.id, exc) for host in host_chunk]
                        else:
                            payload = _scan_probe_error(item.id, exc)
                    if task_type == "remote":
                        result_buffer.extend(payload)
                    else:
                        result_buffer.append(payload)
                    if len(result_buffer) >= 10:
                        flush_probe_outcomes(result_buffer)
                        result_buffer = []
        if result_buffer:
            flush_probe_outcomes(result_buffer)

        _finalize_scan_job(job.id)
    except Exception as exc:
        DnsBatchScanJob.objects.filter(pk=job_id).update(
            status=DnsBatchScanJob.STATUS_FAILED,
            finished_at=timezone.now(),
            last_error=str(exc)[:255],
            summary_message=str(exc)[:255],
        )
    finally:
        close_old_connections()
        with _SCAN_JOB_LOCK:
            _SCAN_JOB_THREADS.pop(job_id, None)


def start_scan_job(job_id):
    with _SCAN_JOB_LOCK:
        worker = _SCAN_JOB_THREADS.get(job_id)
        if worker and worker.is_alive():
            return False
        worker = threading.Thread(target=_run_scan_job, args=(job_id,), daemon=True)
        _SCAN_JOB_THREADS[job_id] = worker
        worker.start()
        return True


def run_scan_job_sync(job_id):
    _run_scan_job(job_id)


def _build_scan_job_queryset(environment=DnsTrustDomain.ENV_PROD, domain_ids=None, host_ids=None, keyword=""):
    queryset = DnsTrustHost.objects.select_related("domain").filter(
        enabled=True,
        baseline_status=DnsTrustHost.STATUS_TRUSTED,
        domain__enabled=True,
        domain__environment=environment,
    )
    if (
        environment == DnsTrustDomain.ENV_LAB
        and not domain_ids
        and not host_ids
        and not str(keyword or "").strip()
    ):
        selected_host_ids = []
        for scenario_code in LAB_DEFAULT_PUBLIC_SCAN_SCENARIOS:
            prefix = LAB_DEFAULT_PUBLIC_SCAN_PREFIXES[scenario_code]
            scenario_host_ids = list(
                queryset.filter(
                    baseline_source=DnsTrustHost.SOURCE_LAB_SEED,
                    notes="lab scenario=%s" % scenario_code,
                    fqdn__startswith=prefix,
                )
                .order_by("id")
                .values_list("id", flat=True)[:LAB_DEFAULT_PUBLIC_SCAN_HOSTS_PER_SCENARIO]
            )
            selected_host_ids.extend(scenario_host_ids)
        queryset = queryset.filter(id__in=selected_host_ids)
    if domain_ids:
        queryset = queryset.filter(domain_id__in=list(domain_ids))
    if host_ids:
        queryset = queryset.filter(id__in=list(host_ids))
    if keyword:
        queryset = queryset.filter(fqdn__icontains=str(keyword).strip().lower())
    return queryset.order_by("domain__domain", "fqdn")


def create_scan_job(
    environment=DnsTrustDomain.ENV_PROD,
    domain_ids=None,
    host_ids=None,
    resolver="8.8.8.8",
    resolver_pool=None,
    timeout=3,
    concurrency=10,
    keyword="",
    limit=None,
    requested_by=None,
    auto_start=True,
    extra_filters=None,
    analysis_mode=DnsBatchScanJob.ANALYSIS_MODE_DEEP,
    route_sample_percent=100,
):
    normalized_concurrency = max(1, int(concurrency or 0)) if concurrency else get_dnsrisk_recommended_scan_concurrency(default_value=10)
    normalized_analysis_mode = str(analysis_mode or DnsBatchScanJob.ANALYSIS_MODE_DEEP).strip().lower()
    if normalized_analysis_mode not in {DnsBatchScanJob.ANALYSIS_MODE_DEEP, DnsBatchScanJob.ANALYSIS_MODE_FAST}:
        raise ValueError("analysis_mode 仅支持 deep/fast")
    normalized_route_sample_percent = max(0, min(100, int(route_sample_percent if route_sample_percent is not None else 100)))
    if normalized_analysis_mode == DnsBatchScanJob.ANALYSIS_MODE_FAST:
        normalized_route_sample_percent = 0
    queryset = _build_scan_job_queryset(environment=environment, domain_ids=domain_ids, host_ids=host_ids, keyword=keyword)
    normalized_limit = max(1, int(limit)) if limit else None
    if normalized_limit and not host_ids:
        queryset = queryset[:normalized_limit]
    hosts = list(queryset)
    if host_ids:
        host_order = {int(host_id): index for index, host_id in enumerate(host_ids)}
        hosts.sort(key=lambda item: host_order.get(int(item.id), len(host_order)))
        if normalized_limit:
            hosts = hosts[:normalized_limit]
    if not hosts:
        raise ValueError("当前筛选条件下没有已审批可信主机")

    selected_host_ids = [item.id for item in hosts]
    domain_names = sorted({item.domain.domain for item in hosts})
    filters_payload = {
        "environment": environment,
        "domainIds": list(domain_ids or []),
        "hostIds": list(host_ids or []),
        "selectedHostIds": selected_host_ids,
        "resolverPool": normalize_resolver_pool(resolver, resolver_pool),
        "keyword": str(keyword or ""),
        "limit": int(limit or 0),
        "stableRisks": STABLE_BATCH_RISKS,
        "analysisMode": normalized_analysis_mode,
        "routeSamplePercent": normalized_route_sample_percent,
    }
    if extra_filters:
        filters_payload.update(dict(extra_filters or {}))

    job = DnsBatchScanJob.objects.create(
        environment=environment,
        status=DnsBatchScanJob.STATUS_PENDING,
        requested_by=requested_by,
        resolver_ip=str(resolver or "8.8.8.8"),
        timeout_seconds=float(timeout or 3),
        concurrency=normalized_concurrency,
        analysis_mode=normalized_analysis_mode,
        route_sample_percent=normalized_route_sample_percent,
        total_domains=len(domain_names),
        total_hosts=len(selected_host_ids),
        summary_message="待执行：%s 个域名 / %s 个主机" % (len(domain_names), len(selected_host_ids)),
        filters_text=json_dumps(filters_payload, {}),
        summary_text=json_dumps(
            _build_scan_job_summary(0, len(selected_host_ids), 0, 0, 0, Counter(), Counter(), Counter(), Counter(), Counter(), []),
            {},
        ),
    )
    if auto_start:
        transaction.on_commit(lambda: start_scan_job(job.id))
    return job


def list_scan_jobs(environment="", status="", page=1, page_size=20):
    queryset = DnsBatchScanJob.objects.select_related("requested_by").defer("filters_text", "summary_text").order_by("-id")
    if environment:
        queryset = queryset.filter(environment=environment)
    if status:
        queryset = queryset.filter(status=status)
    total = queryset.count()
    offset = (page - 1) * page_size
    rows = list(queryset[offset : offset + page_size])
    return {
        "results": rows,
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": (total + page_size - 1) // page_size if total else 0,
    }


def get_scan_job(job_id):
    job = DnsBatchScanJob.objects.select_related("requested_by").filter(pk=job_id).first()
    if not job:
        raise ValueError("扫描任务不存在")
    return job


def list_scan_job_results(job_id, page=1, page_size=20, status="", keyword=""):
    job = get_scan_job(job_id)
    queryset = DnsBatchScanResult.objects.select_related("domain", "host", "snapshot").filter(job=job).order_by("-suspicious_count", "-id")
    if status:
        queryset = queryset.filter(status=status)
    if keyword:
        queryset = queryset.filter(host__fqdn__icontains=str(keyword).strip().lower())
    total = queryset.count()
    offset = (page - 1) * page_size
    rows = list(queryset[offset : offset + page_size])
    return {
        "job": job,
        "results": rows,
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": (total + page_size - 1) // page_size if total else 0,
    }


def list_monitor_profiles(environment=""):
    queryset = DnsOwnershipMonitorProfile.objects.select_related("last_job").order_by("-id")
    if environment:
        queryset = queryset.filter(environment=environment)
    return list(queryset)


def create_monitor_profile(
    name,
    environment=DnsTrustDomain.ENV_PROD,
    resolver="223.5.5.5",
    resolver_pool=None,
    interval_seconds=60,
    timeout=3,
    concurrency=10,
    keyword="",
    limit=None,
    domain_ids=None,
    host_ids=None,
    enabled=True,
    target_detection_seconds=120,
):
    normalized_concurrency = max(1, int(concurrency or 0)) if concurrency else get_dnsrisk_recommended_scan_concurrency(default_value=10)
    normalized_resolver_pool = resolver_pool
    if environment != DnsTrustDomain.ENV_LAB and resolver_pool is not None:
        normalized_resolver_pool = list(resolver_pool or []) + DEFAULT_MONITOR_RESOLVER_POOL
    return DnsOwnershipMonitorProfile.objects.create(
        environment=environment,
        name=str(name or "分钟级连续监测")[:128],
        enabled=bool(enabled),
        interval_seconds=max(30, min(int(interval_seconds or 60), 3600)),
        target_detection_seconds=max(60, min(int(target_detection_seconds or 120), 3600)),
        resolver_ip=str(resolver or "223.5.5.5").strip() or "223.5.5.5",
        resolver_pool_text=json_dumps(normalize_resolver_pool(resolver, normalized_resolver_pool), []),
        timeout_seconds=max(0.5, min(float(timeout or 3), 20)),
        concurrency=normalized_concurrency,
        keyword=str(keyword or "")[:255],
        limit=max(1, int(limit)) if limit else None,
        domain_ids_text=json_dumps(normalize_integer_list(domain_ids), []),
        host_ids_text=json_dumps(normalize_integer_list(host_ids), []),
        summary_message="监测已创建，等待首次调度",
    )


def _profile_due(profile, now):
    if not profile.enabled:
        return False
    if profile.last_job_id and getattr(profile.last_job, "status", "") in {DnsBatchScanJob.STATUS_PENDING, DnsBatchScanJob.STATUS_RUNNING}:
        last_started_at = profile.last_job.started_at or profile.last_job.create_time or profile.last_run_at
        stale_after_seconds = max(45, int(profile.interval_seconds or 60) * 2)
        if last_started_at and (now - last_started_at).total_seconds() < stale_after_seconds:
            return False
    if not profile.last_run_at:
        return True
    return (now - profile.last_run_at).total_seconds() >= int(profile.interval_seconds or 60)


def run_due_monitor_profiles(environment=""):
    now = timezone.now()
    queryset = DnsOwnershipMonitorProfile.objects.select_related("last_job").filter(enabled=True)
    if environment:
        queryset = queryset.filter(environment=environment)
    triggered = []
    skipped = []
    failed = []
    for profile in queryset.order_by("id"):
        if not _profile_due(profile, now):
            skipped.append(profile.id)
            continue
        try:
            job = create_scan_job(
                environment=profile.environment,
                domain_ids=profile.domain_ids,
                host_ids=profile.host_ids,
                resolver=profile.resolver_ip,
                resolver_pool=profile.resolver_pool,
                timeout=profile.timeout_seconds,
                concurrency=profile.concurrency,
                keyword=profile.keyword,
                limit=profile.limit,
                requested_by=None,
                auto_start=True,
                extra_filters={"monitorProfileId": profile.id},
            )
            profile.last_run_at = now
            profile.last_job = job
            profile.summary_message = "最近调度任务 #%s，目标发现时延 %ss" % (job.id, profile.target_detection_seconds)
            profile.save(update_fields=["last_run_at", "last_job", "summary_message", "update_time"])
            triggered.append({"profileId": profile.id, "jobId": job.id})
        except Exception as exc:
            profile.last_run_at = now
            profile.summary_message = "调度失败：%s" % str(exc)[:200]
            profile.save(update_fields=["last_run_at", "summary_message", "update_time"])
            failed.append({"profileId": profile.id, "error": str(exc)})
    return {
        "triggeredCount": len(triggered),
        "skippedCount": len(skipped),
        "failedCount": len(failed),
        "triggered": triggered,
        "failed": failed,
    }


def _build_benchmark_record(query_name, rrtype, rrvalue, section="answer", ttl=300):
    value_kind = classify_value_kind(rrtype, rrvalue)
    return {
        "step_index": 1,
        "repeat_index": 1,
        "query_name": normalize_name(query_name),
        "query_type": str(rrtype or "").upper(),
        "transport": "udp",
        "server_mode": "resolver",
        "section": section,
        "rrname": normalize_name(query_name),
        "rrtype": str(rrtype or "").upper(),
        "rrvalue": str(rrvalue).strip(),
        "ttl": ttl,
        "value_kind": value_kind,
        "ip_class": classify_ip_class(rrvalue) if value_kind == "ip" else "",
        "raw_line": "%s %s IN %s %s" % (normalize_name(query_name), ttl, str(rrtype or "").upper(), str(rrvalue).strip()),
    }


def _create_benchmark_hosts(case_code):
    suffix = "%s-%s" % (case_code, int(timezone.now().timestamp() * 1000))
    domain_name = "bench-%s.test" % suffix
    domain = DnsTrustDomain.objects.create(domain=domain_name, environment=DnsTrustDomain.ENV_LAB, owner=SYNTHETIC_BENCHMARK_PREFIX)
    apex = DnsTrustHost.objects.create(domain=domain, fqdn=domain_name, baseline_status=DnsTrustHost.STATUS_TRUSTED)
    primary = DnsTrustHost.objects.create(domain=domain, fqdn="www.%s" % domain_name, baseline_status=DnsTrustHost.STATUS_TRUSTED)
    ns_host = DnsTrustHost.objects.create(domain=domain, fqdn="ns1.%s" % domain_name, baseline_status=DnsTrustHost.STATUS_TRUSTED, notes="role=ns_host")
    DnsTrustRecordBaseline.objects.create(host=apex, section="answer", rrname=domain_name, rrtype="A", rrvalue="2.2.2.2", ttl_min=300, ttl_max=300)
    DnsTrustRecordBaseline.objects.create(host=apex, section="authority", rrname=domain_name, rrtype="NS", rrvalue="ns1.%s" % domain_name, ttl_min=300, ttl_max=300)
    DnsTrustRecordBaseline.objects.create(host=ns_host, section="answer", rrname="ns1.%s" % domain_name, rrtype="A", rrvalue="1.1.1.53", ttl_min=300, ttl_max=300)
    DnsTrustRecordBaseline.objects.create(host=primary, section="answer", rrname="www.%s" % domain_name, rrtype="A", rrvalue="1.1.1.1", ttl_min=300, ttl_max=300)
    return {"domain": domain, "apex": apex, "primary": primary, "ns_host": ns_host}


def run_synthetic_ownership_benchmark():
    scenarios = [
        {
            "code": "normal",
            "expected": set(),
            "build": lambda bundle: {
                "host": bundle["primary"],
                "payload": {
                    "fqdn": bundle["primary"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "success",
                    "rcode": "NOERROR",
                    "error_kind": "",
                    "query_plan": [],
                    "flags": {},
                    "ns_name_list": [],
                    "ns_glue_ip_list": [],
                    "unique_ip_set": ["1.1.1.1"],
                    "records": [_build_benchmark_record(bundle["primary"].fqdn, "A", "1.1.1.1")],
                },
            },
        },
        {
            "code": "unreach",
            "expected": {"unreach"},
            "build": lambda bundle: {
                "host": bundle["primary"],
                "payload": {
                    "fqdn": bundle["primary"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "failed",
                    "rcode": "SERVFAIL",
                    "error_kind": "timeout",
                    "query_plan": [],
                    "flags": {
                        "resolutionTrace": {
                            "status": "failed",
                            "hopCount": 1,
                            "hops": [
                                {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "TIMEOUT", "errorKind": "timeout"},
                                {"index": 1, "role": "root", "server": "199.9.14.201", "rcode": "TIMEOUT", "errorKind": "timeout"},
                            ],
                            "errors": [
                                {"hop": 1, "role": "root", "server": "198.41.0.4", "type": "timeout", "message": "TIMEOUT"},
                                {"hop": 1, "role": "root", "server": "199.9.14.201", "type": "timeout", "message": "TIMEOUT"},
                            ],
                            "rawSummary": "root hop timeout",
                        }
                    },
                    "ns_name_list": [],
                    "ns_glue_ip_list": [],
                    "unique_ip_set": [],
                    "records": [],
                },
            },
        },
        {
            "code": "no_service",
            "expected": {"no_service"},
            "build": lambda bundle: {
                "host": bundle["primary"],
                "payload": {
                    "fqdn": bundle["primary"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "failed",
                    "rcode": "SERVFAIL",
                    "error_kind": "connection_refused",
                    "query_plan": [],
                    "flags": {
                        "resolutionTrace": {
                            "status": "failed",
                            "hopCount": 1,
                            "hops": [
                                {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "SERVFAIL", "errorKind": "servfail"},
                                {"index": 1, "role": "root", "server": "199.9.14.201", "rcode": "SERVFAIL", "errorKind": "servfail"},
                            ],
                            "errors": [
                                {"hop": 1, "role": "root", "server": "198.41.0.4", "type": "servfail", "message": "SERVFAIL"},
                                {"hop": 1, "role": "root", "server": "199.9.14.201", "type": "servfail", "message": "SERVFAIL"},
                            ],
                            "rawSummary": "root hop servfail",
                        }
                    },
                    "ns_name_list": [],
                    "ns_glue_ip_list": [],
                    "unique_ip_set": [],
                    "records": [],
                },
            },
        },
        {
            "code": "refused",
            "expected": {"refused"},
            "build": lambda bundle: {
                "host": bundle["primary"],
                "payload": {
                    "fqdn": bundle["primary"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "failed",
                    "rcode": "REFUSED",
                    "error_kind": "",
                    "query_plan": [],
                    "flags": {
                        "resolutionTrace": {
                            "status": "failed",
                            "hops": [
                                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "REFUSED", "errorKind": "refused"},
                                {"index": 2, "role": "tld", "server": "192.5.6.31", "rcode": "REFUSED", "errorKind": "refused"},
                            ],
                            "errors": [
                                {"hop": 2, "role": "tld", "server": "192.5.6.30", "type": "refused"},
                                {"hop": 2, "role": "tld", "server": "192.5.6.31", "type": "refused"},
                            ],
                            "rawSummary": "tld hop refused",
                        }
                    },
                    "ns_name_list": [],
                    "ns_glue_ip_list": [],
                    "unique_ip_set": [],
                    "records": [],
                },
            },
        },
        {
            "code": "empty_answer",
            "expected": {"empty_answer"},
            "build": lambda bundle: {
                "host": bundle["primary"],
                "payload": {
                    "fqdn": bundle["primary"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "failed",
                    "rcode": "NOERROR",
                    "error_kind": "",
                    "query_plan": [],
                    "flags": {
                        "resolutionTrace": {
                            "status": "partial",
                            "hops": [
                                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NOERROR", "errorKind": "", "ns": [], "glueIps": []},
                            ],
                            "errors": [],
                            "rawSummary": "tld hop empty referral",
                        }
                    },
                    "ns_name_list": [],
                    "ns_glue_ip_list": [],
                    "unique_ip_set": [],
                    "records": [],
                },
            },
        },
        {
            "code": "record_deletion",
            "expected": {"record_deletion"},
            "build": lambda bundle: {
                "host": bundle["primary"],
                "payload": {
                    "fqdn": bundle["primary"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "failed",
                    "rcode": "NXDOMAIN",
                    "error_kind": "",
                    "query_plan": [],
                    "flags": {
                        "resolutionTrace": {
                            "status": "failed",
                            "hops": [
                                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NXDOMAIN", "errorKind": "dns_error"},
                                {"index": 2, "role": "tld", "server": "192.5.6.31", "rcode": "NXDOMAIN", "errorKind": "dns_error"},
                            ],
                            "errors": [
                                {"hop": 2, "role": "tld", "server": "192.5.6.30", "type": "dns_error"},
                                {"hop": 2, "role": "tld", "server": "192.5.6.31", "type": "dns_error"},
                            ],
                            "rawSummary": "tld hop nxdomain",
                        }
                    },
                    "ns_name_list": [],
                    "ns_glue_ip_list": [],
                    "unique_ip_set": [],
                    "records": [],
                },
            },
        },
        {
            "code": "ns_name_hijack",
            "expected": {"ns_name_hijack"},
            "build": lambda bundle: {
                "host": bundle["apex"],
                "payload": {
                    "fqdn": bundle["apex"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "success",
                    "rcode": "NOERROR",
                    "error_kind": "",
                    "query_plan": [],
                    "flags": {
                        "resolutionTrace": {
                            "status": "complete",
                            "terminalNs": ["ns2.%s" % bundle["domain"].domain],
                            "terminalIps": [],
                            "hops": [],
                            "errors": [],
                            "rawSummary": "ns_name_hijack benchmark",
                        }
                    },
                    "ns_name_list": ["ns2.%s" % bundle["domain"].domain],
                    "ns_glue_ip_list": [],
                    "unique_ip_set": ["2.2.2.2"],
                    "records": [
                        _build_benchmark_record(bundle["apex"].fqdn, "A", "2.2.2.2"),
                        dict(_build_benchmark_record(bundle["domain"].domain, "NS", "ns2.%s" % bundle["domain"].domain, section="authority"), rrname=bundle["domain"].domain),
                    ],
                },
            },
        },
        {
            "code": "ns_ip_hijack",
            "expected": {"ns_ip_hijack"},
            "build": lambda bundle: {
                "host": bundle["apex"],
                "payload": {
                    "fqdn": bundle["apex"].fqdn,
                    "zone_domain": bundle["domain"].domain,
                    "resolver_ip": "223.5.5.5",
                    "compare_with_trust": True,
                    "status": "success",
                    "rcode": "NOERROR",
                    "error_kind": "",
                    "query_plan": [],
                    "flags": {
                        "resolutionTrace": {
                            "status": "complete",
                            "terminalNs": ["ns1.%s" % bundle["domain"].domain],
                            "terminalIps": ["9.9.9.53"],
                            "hops": [],
                            "errors": [],
                            "rawSummary": "ns_ip_hijack benchmark",
                        }
                    },
                    "ns_name_list": ["ns1.%s" % bundle["domain"].domain],
                    "ns_glue_ip_list": ["9.9.9.53"],
                    "unique_ip_set": ["2.2.2.2"],
                    "records": [
                        _build_benchmark_record(bundle["apex"].fqdn, "A", "2.2.2.2"),
                        dict(_build_benchmark_record(bundle["domain"].domain, "NS", "ns1.%s" % bundle["domain"].domain, section="authority"), rrname=bundle["domain"].domain),
                        dict(_build_benchmark_record("ns1.%s" % bundle["domain"].domain, "A", "9.9.9.53", section="additional"), rrname="ns1.%s" % bundle["domain"].domain),
                    ],
                },
            },
        },
    ]
    passed = 0
    results = []
    for scenario in scenarios:
        bundle = _create_benchmark_hosts(scenario["code"])
        try:
            built = scenario["build"](bundle)
            snapshot = record_dns_observation(None, built["payload"], allowed_risks=STABLE_BATCH_RISKS, host=built["host"])
            actual = {
                verdict.risk_type
                for verdict in DnsRiskVerdictLatest.objects.filter(
                    host=built["host"],
                    snapshot=snapshot,
                    status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
                    risk_type__in=STABLE_BATCH_RISKS,
                )
            }
            expected = set(scenario["expected"])
            matched = (not expected and not actual) or expected.issubset(actual)
            if matched:
                passed += 1
            results.append(
                {
                    "code": scenario["code"],
                    "expected": sorted(expected),
                    "actual": sorted(actual),
                    "extra": sorted(actual - expected),
                    "matched": matched,
                }
            )
        finally:
            bundle["domain"].delete()
    accuracy_percent = round((passed / max(len(scenarios), 1)) * 100, 2)
    return {
        "accuracyPercent": accuracy_percent,
        "caseCount": len(scenarios),
        "passedCount": passed,
        "results": results,
    }


def _average_completed_scan_seconds(environment):
    jobs = DnsBatchScanJob.objects.filter(
        environment=environment,
        status=DnsBatchScanJob.STATUS_COMPLETED,
        started_at__isnull=False,
        finished_at__isnull=False,
    ).order_by("-id")[:20]
    durations = [
        max((item.finished_at - item.started_at).total_seconds(), 0)
        for item in jobs
        if item.started_at and item.finished_at
    ]
    if not durations:
        return None
    return round(sum(durations) / len(durations), 2)


def _load_recent_completed_scan_jobs(environment, limit=20):
    return list(
        DnsBatchScanJob.objects.filter(
            environment=environment,
            status=DnsBatchScanJob.STATUS_COMPLETED,
            started_at__isnull=False,
            finished_at__isnull=False,
        )
        .order_by("-finished_at", "-id")[:limit]
    )


def _build_real_measurement_stats(recent_jobs):
    jobs = list(recent_jobs or [])
    latest_job = jobs[0] if jobs else None
    measured_hosts = sum(int(item.processed_hosts or 0) for item in jobs)
    success_hosts = sum(int(item.success_hosts or 0) for item in jobs)
    suspicious_hosts = sum(int(item.suspicious_hosts or 0) for item in jobs)
    error_hosts = sum(int(item.error_hosts or 0) for item in jobs)
    insufficient_baseline_hosts = 0
    insufficient_evidence_hosts = 0
    for item in jobs:
        summary = {}
        try:
            summary = json.loads(item.summary_text or "{}")
        except (TypeError, ValueError):
            summary = {}
        insufficient_baseline_hosts += int(summary.get("insufficientBaselineHosts") or 0)
        insufficient_evidence_hosts += int(summary.get("insufficientEvidenceHosts") or 0)
    normal_hosts = max(0, success_hosts - insufficient_baseline_hosts - insufficient_evidence_hosts)
    determined_hosts = normal_hosts + suspicious_hosts
    return {
        "recentCompletedJobCount": len(jobs),
        "recentMeasuredHostCount": measured_hosts,
        "recentNormalHostCount": normal_hosts,
        "recentSuspiciousHostCount": suspicious_hosts,
        "recentErrorHostCount": error_hosts,
        "recentInsufficientBaselineHostCount": insufficient_baseline_hosts,
        "recentInsufficientEvidenceHostCount": insufficient_evidence_hosts,
        "recentDeterminedHostCount": determined_hosts,
        "validDeterminationPercent": round((determined_hosts / measured_hosts) * 100, 2) if measured_hosts else 0,
        "latestCompletedAt": latest_job.finished_at.isoformat() if latest_job and latest_job.finished_at else None,
    }


def get_ownership_kpi_payload(environment=DnsTrustDomain.ENV_PROD):
    recent_jobs = _load_recent_completed_scan_jobs(environment)
    measurement = _build_real_measurement_stats(recent_jobs)
    measured_hosts = int(measurement.get("recentMeasuredHostCount") or 0)
    normal_hosts = int(measurement.get("recentNormalHostCount") or 0)
    normal_ratio_percent = round((normal_hosts / measured_hosts) * 100, 2) if measured_hosts else 0
    quality_payload = get_rule_quality_stats(environment=environment, days=30)
    feedback_precision = (quality_payload.get("summary") or {}).get("precision")
    accuracy_percent = round(feedback_precision * 100, 2) if feedback_precision is not None else None
    profiles = list(
        DnsOwnershipMonitorProfile.objects.select_related("last_job")
        .filter(environment=environment, enabled=True)
        .order_by("id")
    )
    avg_scan_seconds = _average_completed_scan_seconds(environment)
    estimated_detection_seconds = None
    if profiles:
        estimated_detection_seconds = min(
            int(profile.interval_seconds or 60) + int(avg_scan_seconds or max(profile.timeout_seconds * 2, 30))
            for profile in profiles
        )
    return {
        "environment": environment,
        "detectionTargetSeconds": 120,
        "estimatedDetectionSeconds": estimated_detection_seconds,
        "detectionQualified": estimated_detection_seconds is not None and estimated_detection_seconds <= 120,
        "methodTargetCount": 3,
        "supportedMethodCount": len(OWNERSHIP_METHOD_CATALOG),
        "methodQualified": len(OWNERSHIP_METHOD_CATALOG) >= 3,
        "accuracyPercent": accuracy_percent,
        "normalRatioPercent": normal_ratio_percent,
        "determinationCoveragePercent": measurement.get("validDeterminationPercent"),
        "methodCatalog": build_method_catalog(),
        "enabledProfileCount": len(profiles),
        "recentAvgScanSeconds": avg_scan_seconds,
        **measurement,
        "profiles": [
            {
                "id": item.id,
                "name": item.name,
                "intervalSeconds": item.interval_seconds,
                "targetDetectionSeconds": item.target_detection_seconds,
                "resolverPool": item.resolver_pool,
                "lastRunAt": item.last_run_at.isoformat() if item.last_run_at else None,
                "lastJobId": item.last_job_id,
                "summary": item.summary_message,
            }
            for item in profiles
        ],
    }


def purge_unsupported_public_verdicts():
    return DnsRiskVerdictLatest.objects.filter(
        host__domain__environment=DnsTrustDomain.ENV_PROD,
        risk_type__in=UNSUPPORTED_PUBLIC_RISKS,
    ).delete()[0]


def build_trust_manifest_from_file(
    file_path,
    limit=None,
    max_hosts_per_domain=3,
    snapshot_date="",
    environment=DnsTrustDomain.ENV_PROD,
):
    path = Path(str(file_path or "").strip())
    if not path.exists():
        raise ValueError("域名文件不存在: %s" % path)

    raw_lines = path.read_text(encoding="utf-8").splitlines()
    ordered_hosts = []
    seen_hosts = set()
    normalized_limit = max(0, int(limit or 0)) or None
    normalized_max_hosts = max(1, int(max_hosts_per_domain or 3))

    for line in raw_lines:
        host = normalize_name(line)
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)
        ordered_hosts.append(host)
        if normalized_limit and len(ordered_hosts) >= normalized_limit:
            break

    domain_order = []
    domain_map = OrderedDict()
    snapshot_label = str(snapshot_date or timezone.now().strftime("%Y-%m-%d"))
    for rank, host in enumerate(ordered_hosts, start=1):
        root_domain = infer_zone_domain(host, fallback=host)
        if not root_domain:
            continue
        if root_domain not in domain_map:
            importance = "critical" if len(domain_order) < 100 else ("high" if len(domain_order) < 1000 else "medium")
            domain_map[root_domain] = {
                "domain": root_domain,
                "owner": "china_top_30000",
                "importance": importance,
                "environment": environment,
                "notes": "source=china_top_30000_domains.txt rank=%s snapshot=%s" % (rank, snapshot_label),
                "key_hosts": [],
                "_seen_hosts": set(),
            }
            domain_order.append(root_domain)
        entry = domain_map[root_domain]
        if host not in entry["_seen_hosts"] and len(entry["key_hosts"]) < normalized_max_hosts:
            entry["_seen_hosts"].add(host)
            entry["key_hosts"].append(
                {
                    "fqdn": host,
                    "allow_wildcard": False,
                    "allow_axfr": False,
                    "allow_rebind": False,
                    "dnssec_expected": False,
                    "enabled": True,
                    "notes": "source=china_top_30000_domains.txt rank=%s snapshot=%s" % (rank, snapshot_label),
                }
            )

    domains = []
    for domain in domain_order:
        item = dict(domain_map[domain])
        item.pop("_seen_hosts", None)
        domains.append(item)

    return {
        "domains": domains,
        "stats": {
            "inputHostCount": len(ordered_hosts),
            "domainCount": len(domains),
        },
    }


def _count_trust_hosts(environment):
    trusted_hosts = DnsTrustHost.objects.filter(
        domain__environment=environment,
        baseline_status=DnsTrustHost.STATUS_TRUSTED,
    ).count()
    draft_hosts = DnsTrustHost.objects.filter(
        domain__environment=environment,
        baseline_status=DnsTrustHost.STATUS_DRAFT,
    ).count()
    return trusted_hosts, draft_hosts


def create_trust_build_job(
    input_path,
    environment=DnsTrustDomain.ENV_PROD,
    limit=None,
    chunk_size=300,
    max_hosts_per_domain=3,
    resolver="223.5.5.5",
    timeout=2,
    source_label="china_top_30000 baseline build",
    import_only=False,
    auto_approve=True,
    requested_by=None,
    auto_start=True,
    retry_of=None,
):
    manifest_payload = build_trust_manifest_from_file(
        file_path=input_path,
        limit=limit,
        max_hosts_per_domain=max_hosts_per_domain,
        environment=environment,
    )
    total_domains = int(manifest_payload["stats"]["domainCount"])
    total_input_hosts = int(manifest_payload["stats"]["inputHostCount"])
    if total_domains <= 0:
        raise ValueError("没有从文件中解析出可导入的主域")

    requested_chunk_size = max(1, int(chunk_size or 300))
    normalized_chunk_size = min(
        requested_chunk_size,
        get_dnsrisk_trust_build_effective_chunk_size(requested_chunk_size),
    )
    total_chunks = (total_domains + normalized_chunk_size - 1) // normalized_chunk_size
    trusted_hosts, draft_hosts = _count_trust_hosts(environment)
    job = DnsTrustBuildJob.objects.create(
        environment=environment,
        status=DnsTrustBuildJob.STATUS_PENDING,
        requested_by=requested_by,
        retry_of=retry_of,
        input_path=str(input_path or "").strip(),
        source_label=str(source_label or "china_top_30000 baseline build")[:128],
        resolver_ip=str(resolver or "223.5.5.5").strip(),
        timeout_seconds=float(timeout or 2),
        chunk_size=normalized_chunk_size,
        max_hosts_per_domain=max(1, int(max_hosts_per_domain or 3)),
        limit=max(1, int(limit)) if limit else None,
        import_only=bool(import_only),
        auto_approve=bool(auto_approve),
        total_input_hosts=total_input_hosts,
        total_domains=total_domains,
        total_chunks=total_chunks,
        trusted_hosts=trusted_hosts,
        draft_hosts=draft_hosts,
        summary_message="任务已提交，待处理 %s 个分片 / %s 个主域" % (total_chunks, total_domains),
    )
    if auto_start:
        from dnsrisk.tasks import run_trust_build_job

        async_result = run_trust_build_job.delay(job.id)
        job.celery_task_id = str(async_result.id or "")
        job.save(update_fields=["celery_task_id", "update_time"])
    return job


def get_trust_build_job(job_id):
    job = DnsTrustBuildJob.objects.select_related("requested_by", "retry_of").filter(pk=job_id).first()
    if not job:
        raise ValueError("可信库构建任务不存在")
    return job


def list_trust_build_jobs(environment="", status="", page=1, page_size=20):
    queryset = DnsTrustBuildJob.objects.select_related("requested_by", "retry_of").order_by("-id")
    if environment:
        queryset = queryset.filter(environment=environment)
    if status:
        queryset = queryset.filter(status=status)
    total = queryset.count()
    offset = (page - 1) * page_size
    rows = list(queryset[offset : offset + page_size])
    return {
        "results": rows,
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": (total + page_size - 1) // page_size if total else 0,
    }


def retry_trust_build_job(job_id, requested_by=None, auto_start=True):
    original = get_trust_build_job(job_id)
    if original.status not in {DnsTrustBuildJob.STATUS_FAILED, DnsTrustBuildJob.STATUS_COMPLETED}:
        raise ValueError("仅已完成或失败的任务支持重试")
    return create_trust_build_job(
        input_path=original.input_path,
        environment=original.environment,
        limit=original.limit,
        chunk_size=original.chunk_size,
        max_hosts_per_domain=original.max_hosts_per_domain,
        resolver=original.resolver_ip,
        timeout=original.timeout_seconds,
        source_label=original.source_label or "china_top_30000 baseline build",
        import_only=original.import_only,
        auto_approve=original.auto_approve,
        requested_by=requested_by,
        auto_start=auto_start,
        retry_of=original,
    )


def _update_trust_build_job_live(
    job_id,
    summary_message="",
    current_chunk=None,
    processed_chunks_delta=0,
    imported_domains_delta=0,
    imported_hosts_delta=0,
    discovered_hosts_delta=0,
    candidate_records_delta=0,
    approved_hosts_delta=0,
    refresh_trust_counts=False,
):
    with transaction.atomic():
        job = DnsTrustBuildJob.objects.select_for_update().get(pk=job_id)
        update_fields = [
            "current_chunk",
            "processed_chunks",
            "imported_domains",
            "imported_hosts",
            "discovered_hosts",
            "candidate_records",
            "approved_hosts",
            "summary_message",
            "update_time",
        ]
        if current_chunk is not None:
            job.current_chunk = max(int(job.current_chunk or 0), int(current_chunk or 0))
        if processed_chunks_delta:
            job.processed_chunks = int(job.processed_chunks or 0) + int(processed_chunks_delta or 0)
        if imported_domains_delta:
            job.imported_domains = int(job.imported_domains or 0) + int(imported_domains_delta or 0)
        if imported_hosts_delta:
            job.imported_hosts = int(job.imported_hosts or 0) + int(imported_hosts_delta or 0)
        if discovered_hosts_delta:
            job.discovered_hosts = int(job.discovered_hosts or 0) + int(discovered_hosts_delta or 0)
        if candidate_records_delta:
            job.candidate_records = int(job.candidate_records or 0) + int(candidate_records_delta or 0)
        if approved_hosts_delta:
            job.approved_hosts = int(job.approved_hosts or 0) + int(approved_hosts_delta or 0)
        if summary_message:
            job.summary_message = str(summary_message)[:255]
        if refresh_trust_counts:
            trusted_hosts, draft_hosts = _count_trust_hosts(job.environment)
            job.trusted_hosts = trusted_hosts
            job.draft_hosts = draft_hosts
            update_fields.extend(["trusted_hosts", "draft_hosts"])
        job.save(update_fields=update_fields)
    return job


def _run_trust_build_chunk(job_id, domain_chunk, chunk_index):
    close_old_connections()
    try:
        job = get_trust_build_job(job_id)
        _update_trust_build_job_live(
            job.id,
            current_chunk=chunk_index,
            summary_message="正在导入第 %s/%s 个分片" % (chunk_index, job.total_chunks),
        )
        chunk_manifest_text = json.dumps({"domains": domain_chunk}, ensure_ascii=False)
        import_payload = import_trust_manifest(
            manifest_text=chunk_manifest_text,
            format_code="json",
            source_label="%s import chunk=%s" % (job.source_label or "baseline build", chunk_index),
            requested_by=job.requested_by,
        )
        imported_domain_total = int(import_payload["domainCount"])
        imported_host_total = int(import_payload["hostCount"])
        _update_trust_build_job_live(
            job.id,
            current_chunk=chunk_index,
            imported_domains_delta=imported_domain_total,
            imported_hosts_delta=imported_host_total,
            summary_message="第 %s/%s 个分片导入完成，正在发现候选" % (chunk_index, job.total_chunks),
        )
        domain_ids = list(
            DnsTrustDomain.objects.filter(
                environment=job.environment,
                domain__in=[item["domain"] for item in domain_chunk],
            ).values_list("id", flat=True)
        )

        discovered_host_total = 0
        candidate_total = 0
        approved_host_total = 0
        if not job.import_only:
            draft_host_ids = list(
                DnsTrustHost.objects.filter(
                    domain_id__in=domain_ids,
                    enabled=True,
                    baseline_status=DnsTrustHost.STATUS_DRAFT,
                ).values_list("id", flat=True)
            )
            if draft_host_ids:
                discovery_payload = discover_candidate_records(
                    environment=job.environment,
                    host_ids=draft_host_ids,
                    resolver=job.resolver_ip,
                    timeout=job.timeout_seconds,
                    source_label="%s discovery chunk=%s" % (job.source_label or "baseline build", chunk_index),
                    requested_by=job.requested_by,
                )
                discovered_host_total += int(discovery_payload["processedHostCount"])
                candidate_total += int(discovery_payload["candidateCount"])
                _update_trust_build_job_live(
                    job.id,
                    current_chunk=chunk_index,
                    discovered_hosts_delta=int(discovery_payload["processedHostCount"]),
                    candidate_records_delta=int(discovery_payload["candidateCount"]),
                    summary_message="第 %s/%s 个分片发现完成，正在批准候选" % (chunk_index, job.total_chunks),
                )
                if job.auto_approve and int(discovery_payload["candidateCount"]) > 0:
                    approval_state = {"reported": 0}

                    def _approval_progress(reviewed_count, total_hosts, _record_count):
                        delta = int(reviewed_count) - int(approval_state["reported"])
                        if delta <= 0:
                            return
                        approval_state["reported"] = int(reviewed_count)
                        _update_trust_build_job_live(
                            job.id,
                            current_chunk=chunk_index,
                            approved_hosts_delta=delta,
                            summary_message="第 %s/%s 个分片正在批准候选：%s/%s 主机"
                            % (chunk_index, job.total_chunks, reviewed_count, total_hosts),
                        )

                    approve_payload = bulk_review_host_candidates(
                        batch_id=discovery_payload["batchId"],
                        reviewer=job.requested_by,
                        approve=True,
                        domain_ids=domain_ids,
                        review_note="auto approved from %s" % (job.source_label or "baseline build"),
                        progress_callback=_approval_progress,
                    )
                    approved_host_total += int(approve_payload["hostCount"])
                    if int(approve_payload["hostCount"]) > int(approval_state["reported"]):
                        _update_trust_build_job_live(
                            job.id,
                            current_chunk=chunk_index,
                            approved_hosts_delta=int(approve_payload["hostCount"]) - int(approval_state["reported"]),
                            summary_message="第 %s/%s 个分片批准完成" % (chunk_index, job.total_chunks),
                        )

        _update_trust_build_job_live(
            job.id,
            current_chunk=chunk_index,
            processed_chunks_delta=1,
            summary_message="已完成 %s/%s 个分片" % (min(int(chunk_index), int(job.total_chunks or chunk_index)), job.total_chunks),
            refresh_trust_counts=True,
        )

        return {
            "chunkIndex": int(chunk_index),
            "importedDomains": imported_domain_total,
            "importedHosts": imported_host_total,
            "discoveredHosts": discovered_host_total,
            "candidateRecords": candidate_total,
            "approvedHosts": approved_host_total,
        }
    finally:
        close_old_connections()


def run_trust_build_job_sync(job_id):
    close_old_connections()
    now = timezone.now()
    job = get_trust_build_job(job_id)
    try:
        manifest_payload = build_trust_manifest_from_file(
            file_path=job.input_path,
            limit=job.limit,
            max_hosts_per_domain=job.max_hosts_per_domain,
            environment=job.environment,
            snapshot_date=now.strftime("%Y-%m-%d"),
        )
        domains = list(manifest_payload["domains"])
        if not domains:
            raise ValueError("没有可执行的域名分片")
        effective_chunk_size = min(
            max(1, int(job.chunk_size or 300)),
            get_dnsrisk_trust_build_effective_chunk_size(max(1, int(job.chunk_size or 300))),
        )
        domain_chunks = [list(domain_chunk) for domain_chunk in chunked(domains, effective_chunk_size)]
        total_chunks = len(domain_chunks)
        trusted_hosts, draft_hosts = _count_trust_hosts(job.environment)

        job.status = DnsTrustBuildJob.STATUS_RUNNING
        job.started_at = job.started_at or now
        job.finished_at = None
        job.chunk_size = effective_chunk_size
        job.total_chunks = total_chunks
        job.current_chunk = 0
        job.processed_chunks = 0
        job.imported_domains = 0
        job.imported_hosts = 0
        job.discovered_hosts = 0
        job.candidate_records = 0
        job.approved_hosts = 0
        job.trusted_hosts = trusted_hosts
        job.draft_hosts = draft_hosts
        job.last_error = ""
        job.summary_message = "任务已启动，待处理 %s 个分片" % total_chunks
        job.save(
            update_fields=[
                "status",
                "started_at",
                "finished_at",
                "chunk_size",
                "total_chunks",
                "current_chunk",
                "processed_chunks",
                "imported_domains",
                "imported_hosts",
                "discovered_hosts",
                "candidate_records",
                "approved_hosts",
                "trusted_hosts",
                "draft_hosts",
                "last_error",
                "summary_message",
                "update_time",
            ]
        )

        max_workers = min(get_dnsrisk_trust_build_max_workers(len(domain_chunks)), len(domain_chunks))
        if connection.vendor == "sqlite":
            max_workers = min(max_workers, 1)

        if max_workers <= 1:
            for index, domain_chunk in enumerate(domain_chunks, start=1):
                _run_trust_build_chunk(job.id, domain_chunk, index)
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {
                    executor.submit(_run_trust_build_chunk, job.id, domain_chunk, index): index
                    for index, domain_chunk in enumerate(domain_chunks, start=1)
                }
                try:
                    for future in as_completed(future_map):
                        future.result()
                except Exception:
                    for future in future_map:
                        future.cancel()
                    raise

        job.refresh_from_db()
        trusted_hosts, draft_hosts = _count_trust_hosts(job.environment)
        DnsTrustBuildJob.objects.filter(pk=job.id).update(
            status=DnsTrustBuildJob.STATUS_COMPLETED,
            processed_chunks=total_chunks,
            current_chunk=total_chunks,
            trusted_hosts=trusted_hosts,
            draft_hosts=draft_hosts,
            finished_at=timezone.now(),
            last_error="",
            summary_message="执行完成：导入 %s 个主域 / %s 个主机，批准 %s 个主机"
            % (job.imported_domains, job.imported_hosts, job.approved_hosts),
            update_time=timezone.now(),
        )
    except Exception as exc:
        job.refresh_from_db()
        trusted_hosts, draft_hosts = _count_trust_hosts(job.environment)
        DnsTrustBuildJob.objects.filter(pk=job.id).update(
            status=DnsTrustBuildJob.STATUS_FAILED,
            finished_at=timezone.now(),
            trusted_hosts=trusted_hosts,
            draft_hosts=draft_hosts,
            last_error=str(exc)[:255],
            summary_message="执行失败：%s" % str(exc)[:120],
            update_time=timezone.now(),
        )
        raise
    finally:
        close_old_connections()


def _probe_resolver_consensus(host, resolver_pool, timeout_seconds):
    """转发到 risk_rules 的真实探测实现（保留历史 patch 点 dnsrisk.services._probe_resolver_consensus）。"""
    return risk_rules.probe_resolver_consensus(host, resolver_pool, timeout_seconds)


IANA_TLD_LIST_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
IANA_ROOT_ZONE_URL = "https://www.internic.net/domain/root.zone"


def _normalize_tld_name(value):
    tld = normalize_name(value)
    if not tld or "." in tld:
        return ""
    try:
        tld.encode("ascii")
    except UnicodeEncodeError:
        try:
            tld = tld.encode("idna").decode("ascii").lower()
        except Exception:
            return ""
    return tld


def _parse_iana_tld_list_text(text):
    """解析 IANA tlds-alpha-by-domain.txt（每行一个 TLD，忽略 # 注释）。"""
    tlds = []
    seen = set()
    for line in str(text or "").splitlines():
        value = str(line or "").strip()
        if not value or value.startswith("#"):
            continue
        tld = _normalize_tld_name(value)
        if tld and tld not in seen:
            seen.add(tld)
            tlds.append(tld)
    return sorted(tlds)


def _parse_root_zone_tlds(text):
    """从 IANA 根区文件（root.zone）解析所有已委派 TLD。"""
    import re

    pattern = re.compile(r"^([A-Za-z0-9-]+)\.\s+\d+\s+IN\s+NS\s+", re.IGNORECASE)
    tlds = []
    seen = set()
    for line in str(text or "").splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        tld = _normalize_tld_name(match.group(1))
        if tld and tld not in seen:
            seen.add(tld)
            tlds.append(tld)
    return sorted(tlds)


def fetch_all_tlds(tld_list_url="", root_zone_url="", file_path="", timeout=20):
    """获取全球根区 TLD 全量列表。

    优先读取 IANA tlds-alpha-by-domain.txt；失败时回退解析 IANA root.zone，
    确保不依赖受保护域名子集也能覆盖根区全部已委派 TLD。
    """
    if file_path:
        with open(file_path, "r", encoding="utf-8") as handle:
            content = handle.read()
        tlds = _parse_iana_tld_list_text(content)
        if not tlds:
            tlds = _parse_root_zone_tlds(content)
        if not tlds:
            raise ValueError("TLD 列表文件为空或格式无法识别: %s" % file_path)
        return tlds

    import requests

    urls = [
        str(tld_list_url or getattr(settings, "DNSRISK_IANA_TLD_LIST_URL", IANA_TLD_LIST_URL) or IANA_TLD_LIST_URL).strip(),
        str(root_zone_url or getattr(settings, "DNSRISK_IANA_ROOT_ZONE_URL", IANA_ROOT_ZONE_URL) or IANA_ROOT_ZONE_URL).strip(),
    ]
    errors = []
    for index, url in enumerate(urls):
        if not url:
            continue
        try:
            response = requests.get(
                url,
                timeout=timeout,
                headers={"User-Agent": "domain-risk-tld-sync/1.0"},
            )
            if response.status_code != 200:
                raise ValueError("HTTP %s" % response.status_code)
            tlds = _parse_iana_tld_list_text(response.text)
            if not tlds:
                tlds = _parse_root_zone_tlds(response.text)
            if not tlds:
                raise ValueError("响应中未解析到 TLD")
            return tlds
        except Exception as exc:
            errors.append("%s: %s" % (url, exc))
    raise ValueError("获取 IANA TLD 全量列表失败: %s" % "; ".join(errors))


def _probe_tld_root_baseline(tld_name, timeout=3, root_servers=None, transport="udp", max_servers=5):
    """探测单个 TLD 的根区委派并按多根服务器一致性求共识。"""
    from netprobe.services.executors import collect_tld_root_probe

    probe = collect_tld_root_probe(
        tld_name,
        timeout=timeout,
        root_servers=root_servers,
        transport=transport,
        max_servers=max_servers,
    )
    outcomes = [item for item in (probe.get("outcomes") or []) if isinstance(item, dict)]
    groups = {}
    for item in outcomes:
        if not item.get("success"):
            continue
        ns_tuple = tuple(
            sorted({normalize_name(name) for name in (item.get("ns") or []) if normalize_name(name)})
        )
        if not ns_tuple:
            continue
        glue_tuple = tuple(
            sorted({str(ip).strip() for ip in (item.get("glueIps") or []) if str(ip or "").strip()})
        )
        groups.setdefault(ns_tuple, []).append((str(item.get("server") or ""), glue_tuple))
    if groups:
        ns_tuple, entries = max(groups.items(), key=lambda pair: len(pair[1]))
    else:
        ns_tuple, entries = (), []
    distinct_success_servers = sorted({server for server, _ in entries if server})
    ns_names = list(ns_tuple)
    glue_ips = sorted({ip for _, glue in entries for ip in glue})
    ok = bool(len(distinct_success_servers) >= 2 and ns_names)
    return {
        "tld": tld_name,
        "ok": ok,
        "nsNames": ns_names,
        "glueIps": glue_ips,
        "successServerCount": len(distinct_success_servers),
        "reason": "" if ok else (probe.get("reason") or "insufficient_consistent_root_servers"),
    }


def probe_tld_root_verdict(
    tld,
    environment=DnsTrustDomain.ENV_PROD,
    timeout=3,
    root_servers=None,
    transport=None,
    max_servers=5,
    risk_types=None,
):
    """只针对某个顶级域做根区委派探测并返回 tld_deleted / tld_tampered 结论。

    有可用 TLD 基线时与基线比对；没有可用基线时不再返回基线不足，
    改用多台根服务器响应一致性做无基线兜底判定。
    """
    tld_name = _normalize_tld_name(tld)
    if not tld_name:
        raise ValueError("无效的顶级域")
    normalized_environment = str(environment or DnsTrustDomain.ENV_PROD).strip().lower()
    if normalized_environment not in {DnsTrustDomain.ENV_PROD, DnsTrustDomain.ENV_LAB}:
        raise ValueError("environment 仅支持 prod/lab")
    try:
        timeout_value = float(timeout if timeout is not None else 3)
    except (TypeError, ValueError):
        timeout_value = 3.0
    timeout_value = max(0.5, min(10.0, timeout_value))
    try:
        max_servers_value = int(max_servers if max_servers is not None else 5)
    except (TypeError, ValueError):
        max_servers_value = 5
    max_servers_value = max(2, min(10, max_servers_value))
    transport_value = str(transport or getattr(settings, "DNSRISK_TRACE_TRANSPORT", "udp") or "udp").strip().lower()
    if transport_value not in {"udp", "tcp"}:
        transport_value = "udp"
    selected_risks = {str(item or "").strip() for item in (risk_types or []) if str(item or "").strip()}
    invalid_risks = selected_risks - {"tld_deleted", "tld_tampered"}
    if invalid_risks:
        raise ValueError("riskType 仅支持 tld_deleted/tld_tampered")

    baseline = DnsTrustTldBaseline.objects.filter(
        environment=normalized_environment,
        tld=tld_name,
    ).first()
    baseline_from_prod_fallback = False
    if baseline is None and normalized_environment != DnsTrustDomain.ENV_PROD:
        baseline = DnsTrustTldBaseline.objects.filter(
            environment=DnsTrustDomain.ENV_PROD,
            tld=tld_name,
        ).first()
        baseline_from_prod_fallback = baseline is not None
    current_egress_version = get_dnsrisk_egress_version()
    baseline_missing = baseline is None
    baseline_stale = bool(
        baseline
        and current_egress_version
        and (normalized_environment == DnsTrustDomain.ENV_PROD or baseline_from_prod_fallback)
        and str(baseline.egress_version or "") != current_egress_version
    )
    baseline_usable = not (baseline_missing or baseline_stale)

    from netprobe.services.executors import collect_tld_root_probe

    probe = collect_tld_root_probe(
        tld_name,
        timeout=timeout_value,
        root_servers=root_servers,
        transport=transport_value,
        max_servers=max_servers_value,
    )

    class _ProbeSnapshot(object):
        flags = {"tldRootProbe": probe} if isinstance(probe, dict) else {}

    if baseline_usable:
        tld_root_evidence, deleted_hit, tampered_hit = risk_rules._build_tld_root_layer_evidence(
            _ProbeSnapshot(),
            tld_name,
            tld_baseline=baseline,
            baseline_missing=False,
            baseline_stale=False,
        )
    else:
        tld_root_evidence, deleted_hit, tampered_hit = risk_rules._build_tld_root_baseline_free_evidence(
            _ProbeSnapshot(), tld_name
        )
        tld_root_evidence["baselineMissing"] = bool(baseline_missing)
        tld_root_evidence["baselineStale"] = bool(baseline_stale)

    if not tld_root_evidence.get("evaluable"):
        overall_status = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
        overall_reason = tld_root_evidence.get("reason") or "insufficient_tld_root_evidence"
    elif deleted_hit:
        overall_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
        overall_reason = ""
    elif tampered_hit:
        overall_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
        overall_reason = ""
    elif str(tld_root_evidence.get("mode") or "") in {"delegation_ok", "delegation_consistent"}:
        overall_status = DnsRiskVerdictLatest.STATUS_NORMAL
        overall_reason = ""
    else:
        overall_status = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
        overall_reason = tld_root_evidence.get("reason") or "insufficient_tld_root_evidence"

    tld_evidence = {
        "tld": tld_name,
        "evaluationMode": "baseline_comparison" if baseline_usable else "baseline_free",
        "rootTldLayer": tld_root_evidence,
        "baselineNs": tld_root_evidence.get("baselineNs") or [],
        "baselineGlueIps": tld_root_evidence.get("baselineGlueIps") or [],
        "observedNs": tld_root_evidence.get("observedNs") or [],
        "observedGlueIps": tld_root_evidence.get("observedGlueIps") or [],
    }
    if baseline_from_prod_fallback:
        tld_evidence["baselineSourceEnvironment"] = DnsTrustDomain.ENV_PROD
    if overall_reason:
        tld_evidence["insufficientReason"] = overall_reason

    specs = [
        (
            "tld_deleted",
            deleted_hit,
            "未发现顶级域被删除风险",
            "高置信异常：根区中顶级域 %s 的委派被删除/缺失" % tld_name,
            "缺少根区 TLD 委派探测证据，无法判断顶级域是否被删除",
        ),
        (
            "tld_tampered",
            tampered_hit,
            "未发现顶级域被篡改风险",
            "高置信异常：根区中顶级域 %s 的委派 NS/Glue 被篡改，与可信基线不一致" % tld_name
            if baseline_usable else "需复核异常：多台根服务器对顶级域 %s 的委派响应不一致" % tld_name,
            "缺少根区 TLD 委派探测证据，无法判断顶级域是否被篡改",
        ),
    ]
    checked_at = timezone.now().isoformat()
    results = []
    for risk_type, hit, normal_summary, hit_summary, insufficient_summary in specs:
        if hit:
            item_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
            summary = hit_summary
        elif overall_status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS:
            item_status = DnsRiskVerdictLatest.STATUS_NORMAL
            summary = normal_summary
        elif overall_status == DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE:
            item_status = overall_status
            summary = insufficient_summary
        else:
            item_status = DnsRiskVerdictLatest.STATUS_NORMAL
            summary = normal_summary + ("（无基线兜底判定）" if not baseline_usable else "")
        suspicious = item_status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS
        method_code = get_method_code_by_risk(risk_type)
        results.append(
            {
                "riskType": risk_type,
                "methodCode": method_code,
                "methodLabel": get_method_label_by_code(method_code),
                "status": item_status,
                "severity": RISK_SEVERITY.get(risk_type, "") if suspicious else "",
                "confidenceTier": get_risk_confidence_tier(risk_type) if suspicious else "",
                "confidenceLabel": get_risk_confidence_label(risk_type) if suspicious else "",
                "summaryMessage": summary,
                "evidence": dict(tld_evidence),
                "checkedAt": checked_at,
            }
        )
    if selected_risks:
        results = [item for item in results if item["riskType"] in selected_risks]
    SUSPICIOUS = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
    INSUFFICIENT_EVIDENCE = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
    if any(item["status"] == SUSPICIOUS for item in results):
        response_status = SUSPICIOUS
    elif any(item["status"] == INSUFFICIENT_EVIDENCE for item in results):
        response_status = INSUFFICIENT_EVIDENCE
    else:
        response_status = DnsRiskVerdictLatest.STATUS_NORMAL
    return {
        "tld": tld_name,
        "environment": normalized_environment,
        "checkedAt": checked_at,
        "status": response_status,
        "evaluationMode": "baseline_comparison" if baseline_usable else "baseline_free",
        "riskTypes": [item["riskType"] for item in results if item["status"] == SUSPICIOUS],
        "results": results,
        "rootTldLayer": tld_root_evidence,
        "baseline": {
            "available": not baseline_missing,
            "stale": bool(baseline_stale),
            "usable": bool(baseline_usable),
            "fallbackFromProd": bool(baseline_from_prod_fallback),
            "egressVersion": current_egress_version,
            "baselineEgressVersion": str(getattr(baseline, "egress_version", "") or ""),
            "capturedAt": baseline.captured_at.isoformat() if baseline and baseline.captured_at else "",
            "nsNames": tld_evidence["baselineNs"],
            "glueIps": tld_evidence["baselineGlueIps"],
        },
    }


def sync_tld_root_baselines(
    environment=DnsTrustDomain.ENV_PROD,
    tlds=None,
    root_servers=None,
    timeout=3,
    overwrite=True,
    include_all_tlds=False,
    tld_list_file="",
    tld_list_url="",
    root_zone_url="",
    http_timeout=20,
    max_workers=None,
    max_servers=5,
    limit=None,
):
    """从多台根服务器采集并保存 TLD 根区委派基线。

    默认只同步已启用受保护域名涉及的 TLD；传入 include_all_tlds=True 时，
    先从 IANA 获取全球根区 TLD 全量列表，再逐个 TLD 向多台根服务器查询
    ``<tld> NS``，只接受至少 2 台根服务器一致返回的 NS/Glue。
    """
    normalized_environment = str(environment or DnsTrustDomain.ENV_PROD).strip().lower()
    if normalized_environment not in {DnsTrustDomain.ENV_PROD, DnsTrustDomain.ENV_LAB}:
        raise ValueError("environment 仅支持 prod/lab")
    normalized_tlds = []
    if include_all_tlds:
        for item in fetch_all_tlds(
            tld_list_url=tld_list_url,
            root_zone_url=root_zone_url,
            file_path=tld_list_file,
            timeout=http_timeout,
        ):
            value = _normalize_tld_name(item)
            if value and value not in normalized_tlds:
                normalized_tlds.append(value)
    for item in tlds or []:
        value = _normalize_tld_name(item)
        if value and value not in normalized_tlds:
            normalized_tlds.append(value)
    if not normalized_tlds:
        for domain_value in DnsTrustDomain.objects.filter(environment=normalized_environment).values_list("domain", flat=True):
            tld_name = _root_tld_name(domain_value)
            if tld_name and tld_name not in normalized_tlds:
                normalized_tlds.append(tld_name)
    if not normalized_tlds:
        raise ValueError("没有可同步的 TLD：受保护域名为空或 TLD 列表为空")
    normalized_tlds = sorted(normalized_tlds)
    if limit:
        normalized_tlds = normalized_tlds[: max(1, int(limit))]

    egress_version = get_dnsrisk_egress_version()
    now = timezone.now()
    transport = str(getattr(settings, "DNSRISK_TRACE_TRANSPORT", "udp") or "udp").strip().lower()
    if max_workers is None:
        max_workers = getattr(settings, "DNSRISK_TLD_SYNC_MAX_WORKERS", 8)
    try:
        workers = max(1, int(max_workers or 1))
    except (TypeError, ValueError):
        workers = 1

    probe_results = []
    if workers > 1 and len(normalized_tlds) > 1:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {
                executor.submit(
                    _probe_tld_root_baseline,
                    tld_name,
                    timeout=timeout,
                    root_servers=root_servers,
                    transport=transport,
                    max_servers=max_servers,
                ): tld_name
                for tld_name in normalized_tlds
            }
            for future in as_completed(future_map):
                probe_results.append(future.result())
    else:
        for tld_name in normalized_tlds:
            probe_results.append(
                _probe_tld_root_baseline(
                    tld_name,
                    timeout=timeout,
                    root_servers=root_servers,
                    transport=transport,
                    max_servers=max_servers,
                )
            )
    probe_results.sort(key=lambda item: item.get("tld") or "")

    results = []
    for item in probe_results:
        tld_name = item["tld"]
        ns_names = item["nsNames"]
        glue_ips = item["glueIps"]
        ok = item["ok"]
        if ok:
            baseline, created = DnsTrustTldBaseline.objects.get_or_create(
                environment=normalized_environment,
                tld=tld_name,
                defaults={
                    "ns_names_text": json_dumps(ns_names, []),
                    "glue_ips_text": json_dumps(glue_ips, []),
                    "egress_version": egress_version,
                    "captured_at": now,
                    "enabled": True,
                },
            )
            if not created and overwrite:
                baseline.ns_names_text = json_dumps(ns_names, [])
                baseline.glue_ips_text = json_dumps(glue_ips, [])
                baseline.egress_version = egress_version
                baseline.captured_at = now
                baseline.enabled = True
                baseline.save(update_fields=["ns_names_text", "glue_ips_text", "egress_version", "captured_at", "enabled", "update_time"])
        results.append(
            {
                "tld": tld_name,
                "environment": normalized_environment,
                "ok": ok,
                "nsNames": ns_names,
                "glueIps": glue_ips,
                "successServerCount": item.get("successServerCount") or 0,
                "reason": item.get("reason") or "",
            }
        )
    return {
        "environment": normalized_environment,
        "egressVersion": egress_version,
        "total": len(normalized_tlds),
        "succeeded": sum(1 for item in results if item["ok"]),
        "failed": sum(1 for item in results if not item["ok"]),
        "results": results,
    }


def submit_risk_feedback(
    verdict_id=None,
    host_id=None,
    risk_type="",
    label="",
    note="",
    reviewer=None,
):
    """记录人工复核反馈，并同步最新结论的复核状态。"""
    normalized_label = str(label or "").strip().lower()
    valid_labels = {code for code, _ in DnsRiskFeedback.LABEL_CHOICES}
    if normalized_label not in valid_labels:
        raise ValueError("反馈结论仅支持 confirmed/false_positive/false_negative")
    verdict = None
    if verdict_id:
        verdict = DnsRiskVerdictLatest.objects.select_related("host__domain").filter(pk=verdict_id).first()
        if not verdict:
            raise ValueError("风险结论不存在")
    host = verdict.host if verdict else None
    if host is None and host_id:
        host = DnsTrustHost.objects.select_related("domain").filter(pk=host_id).first()
    if host is None:
        raise ValueError("主机不存在或未指定")
    normalized_risk_type = str(risk_type or (verdict.risk_type if verdict else "") or "").strip()
    if not normalized_risk_type:
        raise ValueError("缺少风险类型")
    now = timezone.now()
    defaults = {
        "host": host,
        "snapshot": verdict.snapshot if verdict else None,
        "environment": getattr(host.domain, "environment", "") or "prod",
        "risk_type": normalized_risk_type,
        "label": normalized_label,
        "note": str(note or ""),
        "reviewer": reviewer,
        "rule_version": str(
            (verdict.rule_version if verdict else "") or getattr(settings, "DNSRISK_RULE_VERSION", "") or ""
        )[:64],
        "reviewed_at": now,
    }
    if verdict is not None:
        feedback, _ = DnsRiskFeedback.objects.update_or_create(verdict=verdict, defaults=defaults)
        if normalized_label == DnsRiskFeedback.LABEL_CONFIRMED:
            DnsRiskVerdictLatest.objects.filter(pk=verdict.pk).update(
                review_status=DnsRiskVerdictLatest.REVIEW_STATUS_CONFIRMED,
                reviewed_by=reviewer,
                reviewed_at=now,
                review_note=str(note or ""),
                update_time=now,
            )
        elif normalized_label == DnsRiskFeedback.LABEL_FALSE_POSITIVE:
            DnsRiskVerdictLatest.objects.filter(pk=verdict.pk).update(
                review_status=DnsRiskVerdictLatest.REVIEW_STATUS_FALSE_POSITIVE,
                reviewed_by=reviewer,
                reviewed_at=now,
                review_note=str(note or ""),
                update_time=now,
            )
    else:
        feedback = DnsRiskFeedback.objects.create(verdict=None, **defaults)
    return {
        "id": feedback.id,
        "verdictId": feedback.verdict_id,
        "hostId": host.id,
        "fqdn": host.fqdn,
        "riskType": feedback.risk_type,
        "label": feedback.label,
        "note": feedback.note,
        "environment": feedback.environment,
        "ruleVersion": feedback.rule_version,
        "reviewedAt": feedback.reviewed_at.isoformat() if feedback.reviewed_at else None,
        "reviewer": getattr(reviewer, "username", ""),
    }


def get_rule_quality_stats(environment="", days=30):
    """按风险类型统计人工反馈的确认/误报/漏报与估算准确率。"""
    from collections import Counter, defaultdict
    from datetime import timedelta

    normalized_days = max(1, int(days or 30))
    since = timezone.now() - timedelta(days=normalized_days)
    verdict_qs = DnsRiskVerdictLatest.objects.filter(update_time__gte=since, risk_type__in=STABLE_BATCH_RISKS)
    feedback_qs = DnsRiskFeedback.objects.filter(reviewed_at__gte=since, risk_type__in=STABLE_BATCH_RISKS)
    if environment:
        verdict_qs = verdict_qs.filter(host__domain__environment=environment)
        feedback_qs = feedback_qs.filter(environment=environment)
    risk_types = set(verdict_qs.values_list("risk_type", flat=True).distinct())
    risk_types.update(feedback_qs.values_list("risk_type", flat=True).distinct())
    verdict_status_counts = defaultdict(Counter)
    for row in verdict_qs.values("risk_type", "status"):
        verdict_status_counts[row["risk_type"]][row["status"]] += 1
    feedback_counts = defaultdict(Counter)
    for row in feedback_qs.values("risk_type", "label"):
        feedback_counts[row["risk_type"]][row["label"]] += 1
    by_risk = {}
    totals = Counter()
    for risk_type in sorted(risk_types):
        suspicious = int(verdict_status_counts[risk_type].get(DnsRiskVerdictLatest.STATUS_SUSPICIOUS, 0))
        insufficient = int(verdict_status_counts[risk_type].get(DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE, 0))
        normal = int(verdict_status_counts[risk_type].get(DnsRiskVerdictLatest.STATUS_NORMAL, 0))
        error = int(verdict_status_counts[risk_type].get(DnsRiskVerdictLatest.STATUS_ERROR, 0))
        confirmed = int(feedback_counts[risk_type].get(DnsRiskFeedback.LABEL_CONFIRMED, 0))
        false_positive = int(feedback_counts[risk_type].get(DnsRiskFeedback.LABEL_FALSE_POSITIVE, 0))
        false_negative = int(feedback_counts[risk_type].get(DnsRiskFeedback.LABEL_FALSE_NEGATIVE, 0))
        reviewed_positive = confirmed + false_positive
        by_risk[risk_type] = {
            "normal": normal,
            "suspicious": suspicious,
            "insufficientBaseline": insufficient,
            "error": error,
            "confirmed": confirmed,
            "falsePositive": false_positive,
            "falseNegative": false_negative,
            "unreviewedSuspicious": max(0, suspicious - reviewed_positive),
            "precision": round(confirmed / reviewed_positive, 4) if reviewed_positive else None,
            "falsePositiveRate": round(false_positive / reviewed_positive, 4) if reviewed_positive else None,
            "recall": round(confirmed / (confirmed + false_negative), 4) if (confirmed + false_negative) else None,
            "reviewCoverage": round(reviewed_positive / suspicious, 4) if suspicious else None,
        }
        totals["normal"] += normal
        totals["suspicious"] += suspicious
        totals["insufficientBaseline"] += insufficient
        totals["error"] += error
        totals["confirmed"] += confirmed
        totals["falsePositive"] += false_positive
        totals["falseNegative"] += false_negative
        totals["reviewedPositive"] += reviewed_positive
    totals["precision"] = (
        round(totals["confirmed"] / totals["reviewedPositive"], 4) if totals["reviewedPositive"] else None
    )
    totals["falsePositiveRate"] = (
        round(totals["falsePositive"] / totals["reviewedPositive"], 4) if totals["reviewedPositive"] else None
    )
    totals["recall"] = (
        round(totals["confirmed"] / (totals["confirmed"] + totals["falseNegative"]), 4)
        if (totals["confirmed"] + totals["falseNegative"])
        else None
    )
    return {
        "generatedAt": timezone.now().isoformat(),
        "environment": environment or "all",
        "days": normalized_days,
        "ruleVersion": getattr(settings, "DNSRISK_RULE_VERSION", ""),
        "summary": dict(totals),
        "byRiskType": by_risk,
    }
