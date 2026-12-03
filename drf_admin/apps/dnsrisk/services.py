import json
import os
import statistics
import threading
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
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
)


RISK_ORDER = [
    "unreach",
    "no_service",
    "refused",
    "empty_answer",
    "record_deletion",
    "resolution_path_anomaly",
    "latency_distribution_anomaly",
    "route_path_anomaly",
    "ns_ip_hijack",
    "ns_name_hijack",
    "resolver_divergence",
    "wildcard_poisoning",
    "dns_rebind",
    "axfr_exposed",
]

LAB_DEFAULT_PUBLIC_SCAN_SCENARIOS = [
    "normal",
    "unreach",
    "no_service",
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
    "refused": "www.refused-",
    "empty_answer": "www.empty-",
    "record_deletion": "www.deleted-",
    "ns_ip_hijack": "ns1.ns-ip-",
    "ns_name_hijack": "ns-name-",
}

RISK_SEVERITY = {
    "unreach": "high",
    "no_service": "high",
    "refused": "high",
    "empty_answer": "medium",
    "record_deletion": "medium",
    "resolution_path_anomaly": "high",
    "latency_distribution_anomaly": "medium",
    "route_path_anomaly": "medium",
    "ns_ip_hijack": "medium",
    "ns_name_hijack": "medium",
    "resolver_divergence": "medium",
    "wildcard_poisoning": "high",
    "dns_rebind": "critical",
    "axfr_exposed": "high",
}

HIGH_CONFIDENCE_RISKS = {
    "unreach",
    "no_service",
    "refused",
}

REVIEW_REQUIRED_RISKS = {
    "empty_answer",
    "record_deletion",
    "resolution_path_anomaly",
    "latency_distribution_anomaly",
    "route_path_anomaly",
    "ns_ip_hijack",
    "ns_name_hijack",
    "resolver_divergence",
}

LAB_IMPORT_SCENARIOS = {
    "normal",
    "unreach",
    "no_service",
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

STABLE_BATCH_RISKS = [
    "unreach",
    "no_service",
    "refused",
    "empty_answer",
    "record_deletion",
    "resolution_path_anomaly",
    "latency_distribution_anomaly",
    "route_path_anomaly",
    "ns_ip_hijack",
    "ns_name_hijack",
    "resolver_divergence",
]

UNSUPPORTED_PUBLIC_RISKS = [
    "wildcard_poisoning",
    "axfr_exposed",
    "dns_rebind",
]

SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "": 0,
}

_SCAN_JOB_THREADS = {}
_SCAN_JOB_LOCK = threading.Lock()
_PROBE_DISPATCH_APP = None
_PROBE_DISPATCH_APP_LOCK = threading.Lock()

OWNERSHIP_METHOD_CATALOG = [
    {
        "code": "availability_baseline_validation",
        "label": "服务可达性与记录基线校验",
        "description": "通过可达性、RCODE 和主记录基线比对发现停服、拒绝服务、空应答与记录缺失。",
        "riskTypes": ["unreach", "no_service", "refused", "empty_answer", "record_deletion"],
    },
    {
        "code": "authority_chain_integrity",
        "label": "权威链完整性校验",
        "description": "通过 NS / SOA / Glue / AXFR / 泛解析 等链路特征识别所有权相关权威链异常。",
        "riskTypes": ["ns_ip_hijack", "ns_name_hijack", "wildcard_poisoning", "dns_rebind", "axfr_exposed"],
    },
    {
        "code": "resolution_path_analysis",
        "label": "解析路径分析",
        "description": "从 Root/TLD/Auth 逐跳追踪解析路径，识别关键路径失败、终端 NS 偏离和 Glue/Auth IP 完全失配。",
        "riskTypes": ["resolution_path_anomaly"],
    },
    {
        "code": "latency_distribution_analysis",
        "label": "延迟分布分析",
        "description": "对终端权威 NS/Auth IP 进行多次 DNS 查询采样，基于历史正常基线识别延迟分布异常。",
        "riskTypes": ["latency_distribution_anomaly"],
    },
    {
        "code": "route_path_analysis",
        "label": "路由路径分析",
        "description": "对终端权威 NS/Auth IP 执行 MTR/Traceroute，基于历史正常基线识别路径不可达、跳数和路径指纹异常。",
        "riskTypes": ["route_path_anomaly"],
    },
    {
        "code": "cross_resolver_consensus",
        "label": "跨解析器差异对比",
        "description": "使用多家公共解析器交叉复核同一域名的应答是否收敛，用于识别运营实体间的异常解析差异。",
        "riskTypes": ["resolver_divergence"],
    },
]

DEFAULT_MONITOR_RESOLVER_POOL = ["223.5.5.5", "119.29.29.29", "180.76.76.76"]
SYNTHETIC_BENCHMARK_PREFIX = "__dnsrisk_benchmark__"


def json_dumps(value, default):
    return json.dumps(value if value is not None else default, ensure_ascii=False)


def get_risk_confidence_tier(risk_type):
    if risk_type in HIGH_CONFIDENCE_RISKS:
        return "high_confidence"
    if risk_type in REVIEW_REQUIRED_RISKS:
        return "review_required"
    return ""


def get_risk_confidence_label(risk_type):
    tier = get_risk_confidence_tier(risk_type)
    if tier == "high_confidence":
        return "高置信异常"
    if tier == "review_required":
        return "需复核异常"
    return ""


def get_highest_confidence_tier(risk_types):
    normalized = [get_risk_confidence_tier(item) for item in (risk_types or []) if get_risk_confidence_tier(item)]
    if "high_confidence" in normalized:
        return "high_confidence"
    if "review_required" in normalized:
        return "review_required"
    return ""


def build_method_catalog():
    return [dict(item) for item in OWNERSHIP_METHOD_CATALOG]


def get_method_code_by_risk(risk_type):
    for item in OWNERSHIP_METHOD_CATALOG:
        if risk_type in item["riskTypes"]:
            return item["code"]
    return ""


def get_method_label_by_code(method_code):
    for item in OWNERSHIP_METHOD_CATALOG:
        if item["code"] == method_code:
            return item["label"]
    return ""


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


def normalize_resolver_pool(primary_resolver, resolver_pool=None):
    values = []
    seen = set()
    explicit_pool = resolver_pool is not None
    pool = list(resolver_pool or [])
    if not explicit_pool:
        pool.extend(DEFAULT_MONITOR_RESOLVER_POOL)
    for resolver in [primary_resolver] + pool:
        current = str(resolver or "").strip()
        if not current or current in seen:
            continue
        seen.add(current)
        values.append(current)
    return values[:5]


def normalize_name(value):
    return str(value or "").strip().rstrip(".").lower()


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
        or "redis://127.0.0.1:6379/2"
    )
    result_backend = (
        os.getenv("PROBE_AGENT_CELERY_RESULT_BACKEND")
        or os.getenv("CELERY_RESULT_BACKEND")
        or broker_url
    )
    return broker_url, result_backend


def get_probe_dispatch_app():
    global _PROBE_DISPATCH_APP
    if _PROBE_DISPATCH_APP is not None:
        return _PROBE_DISPATCH_APP
    with _PROBE_DISPATCH_APP_LOCK:
        if _PROBE_DISPATCH_APP is not None:
            return _PROBE_DISPATCH_APP
        broker_url, result_backend = _probe_dispatch_backend_urls()
        app = Celery("dnsrisk_probe_dispatch")
        app.conf.update(
            broker_url=broker_url,
            result_backend=result_backend,
            task_serializer="json",
            result_serializer="json",
            accept_content=["json"],
            enable_utc=False,
        )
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


def infer_zone_domain(fqdn, fallback=""):
    value = normalize_name(fqdn)
    if not value:
        value = normalize_name(fallback)
    if not value:
        return ""
    extracted = tldextract.extract(value)
    if extracted.domain and extracted.suffix:
        return normalize_name("%s.%s" % (extracted.domain, extracted.suffix))
    labels = value.split(".")
    if len(labels) <= 2:
        return value
    return ".".join(labels[-2:])


def classify_ip_class(value):
    import ipaddress

    try:
        ip_obj = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return ""
    if ip_obj.is_private:
        return "private"
    if ip_obj.is_global:
        return "public"
    return "reserved"


def classify_value_kind(rrtype, rrvalue):
    rrtype = str(rrtype or "").upper()
    if rrtype in {"A", "AAAA"}:
        return "ip"
    if rrtype in {"NS", "CNAME", "PTR"}:
        return "domain"
    return "text"


def parse_rr_line(line):
    text = str(line or "").strip()
    if not text:
        return None
    parts = text.split()
    if len(parts) < 4:
        return None
    rrname = normalize_name(parts[0])
    ttl = None
    cursor = 1
    if cursor < len(parts) and parts[cursor].isdigit():
        ttl = int(parts[cursor])
        cursor += 1
    if cursor < len(parts) and parts[cursor].upper() == "IN":
        cursor += 1
    if cursor >= len(parts):
        return None
    rrtype = parts[cursor].upper()
    rrvalue = " ".join(parts[cursor + 1 :]).strip()
    value_kind = classify_value_kind(rrtype, rrvalue)
    return {
        "rrname": rrname,
        "rrtype": rrtype,
        "rrvalue": rrvalue,
        "ttl": ttl,
        "value_kind": value_kind,
        "ip_class": classify_ip_class(rrvalue) if value_kind == "ip" else "",
        "raw_line": text,
    }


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


def find_trust_host(fqdn, host_id=None):
    queryset = DnsTrustHost.objects.select_related("domain").filter(fqdn=normalize_name(fqdn), enabled=True, domain__enabled=True)
    if host_id:
        # 同名主机可能同时存在于生产和实验环境，调用方指定了主机时只认该主机
        return queryset.filter(pk=host_id).first()
    return queryset.first()


def get_zone_reference_host(host):
    if not host or not host.domain_id:
        return host
    exact = host.domain.hosts.filter(fqdn=host.domain.domain, enabled=True).first()
    return exact or host


def get_zone_related_baseline_records(zone_host, zone_domain):
    if not zone_host:
        return []
    apex_records = list(zone_host.baseline_records.all())
    baseline_ns_names = {
        normalize_name(value)
        for value in values_from_records(apex_records, rrtype="NS", rrname=zone_domain)
        if normalize_name(value)
    }
    if not baseline_ns_names:
        return apex_records
    related_records = list(apex_records)
    for ns_host in zone_host.domain.hosts.filter(fqdn__in=list(baseline_ns_names), enabled=True).prefetch_related("baseline_records"):
        related_records.extend(list(ns_host.baseline_records.all()))
    return related_records


def values_from_records(records, rrtype=None, rrname=None, section=None):
    result = []
    for record in records:
        if rrtype and record.rrtype.upper() != rrtype.upper():
            continue
        if section and record.section != section:
            continue
        if rrname and normalize_name(record.rrname) != normalize_name(rrname):
            continue
        result.append(record.rrvalue.strip())
    return result


def _normalize_primary_record_fingerprint(rrtype, rrvalue):
    record_type = str(rrtype or "").upper().strip()
    record_value = str(rrvalue or "").strip()
    if not record_type or not record_value:
        return None
    if record_type in {"A", "AAAA"}:
        return (record_type, "__present__")
    if record_type == "SOA":
        parts = record_value.split()
        return (record_type, normalize_name(parts[0]) if parts else "")
    if record_type in {"NS", "CNAME", "PTR"}:
        return (record_type, normalize_name(record_value))
    return (record_type, record_value)


def _build_primary_record_fingerprints(records, fqdn, required_only=False):
    fingerprints = set()
    normalized_fqdn = normalize_name(fqdn)
    for record in records:
        if getattr(record, "section", "") != DnsTrustRecordBaseline.SECTION_ANSWER:
            continue
        if normalize_name(getattr(record, "rrname", "")) != normalized_fqdn:
            continue
        if required_only and getattr(record, "is_required", True) is False:
            continue
        fingerprint = _normalize_primary_record_fingerprint(
            getattr(record, "rrtype", ""),
            getattr(record, "rrvalue", ""),
        )
        if fingerprint:
            fingerprints.add(fingerprint)
    return fingerprints


def _material_record_deletion_state(host_records, observed_records, fqdn, rcode):
    expected_fingerprints = _build_primary_record_fingerprints(host_records, fqdn, required_only=True)
    observed_fingerprints = _build_primary_record_fingerprints(observed_records, fqdn)
    if not expected_fingerprints:
        return False, expected_fingerprints, observed_fingerprints
    if str(rcode or "").upper() == "NXDOMAIN":
        return True, expected_fingerprints, observed_fingerprints
    return False, expected_fingerprints, observed_fingerprints


def _material_ns_ip_mismatch(expected_ips, observed_ips):
    normalized_expected = {str(item or "").strip() for item in expected_ips if str(item or "").strip()}
    normalized_observed = {str(item or "").strip() for item in observed_ips if str(item or "").strip()}
    if not normalized_expected or not normalized_observed:
        return False
    return normalized_expected.isdisjoint(normalized_observed)


def _normalize_dns_value_set(values):
    return {normalize_name(item) for item in values or [] if normalize_name(item)}


def _normalize_ip_value_set(values):
    return {str(item or "").strip() for item in values or [] if str(item or "").strip()}


def _resolution_trace_summary(trace):
    if not isinstance(trace, dict):
        return ""
    return str(trace.get("rawSummary") or "").strip()


_TRACE_ERROR_RCODES = {"TIMEOUT", "DNSERROR", "SERVFAIL", "REFUSED"}


def _trace_hops(trace):
    hops = trace.get("hops") if isinstance(trace, dict) else None
    return [hop for hop in (hops or []) if isinstance(hop, dict)]


def _trace_hop_failed(hop):
    return bool(str(hop.get("errorKind") or "")) or str(hop.get("rcode") or "") in _TRACE_ERROR_RCODES


def _trace_recovered_hop_indexes(trace):
    # 同一跳里只要有服务器成功应答，其余服务器的超时/错误已被兜底，不算路径异常
    return {hop.get("index") for hop in _trace_hops(trace) if not _trace_hop_failed(hop)}


def _trace_terminal_ns(trace):
    # 终端 NS 以最终应答的权威自己给出的 NS 为准，权威没带 NS 时才退回上级委派
    for hop in reversed(_trace_hops(trace)):
        flags = hop.get("flags") if isinstance(hop.get("flags"), dict) else {}
        if _trace_hop_failed(hop) or not (flags.get("aa") or hop.get("answer")):
            continue
        values = sorted(_normalize_dns_value_set(hop.get("answerNs") or hop.get("ns") or []))
        if values:
            return values
    return sorted(_normalize_dns_value_set(trace.get("terminalNs") or []))


def _ns_provider_zones(names):
    # NS 主机名所属的注册域，如 a1.share-dns.com -> share-dns.com，用于判断是否同一批 NS 服务商
    zones = set()
    for name in names:
        zones.add(infer_zone_domain(name) or normalize_name(name))
    return zones


def _ns_sets_materially_differ(baseline_ns, terminal_ns, zone_domain=""):
    # 权威自报的 NS 与基线不完全相等很常见：子集、第三方服务商按套餐/节点分配的主机名不同（a1/a12）。
    # 有交集不算；没有交集时，只要还落在同一家 NS 服务商（注册域有重合）也不算。
    # 域名自己的 NS 主机（与域名同注册域）改名不在此列：那是域名所有者才会做的改动，照常报出
    if set(baseline_ns) & set(terminal_ns):
        return False
    baseline_zones = _ns_provider_zones(baseline_ns)
    terminal_zones = _ns_provider_zones(terminal_ns)
    asset_zone = infer_zone_domain(zone_domain)
    if asset_zone and asset_zone in baseline_zones | terminal_zones:
        return True
    return baseline_zones.isdisjoint(terminal_zones)


def _build_resolution_path_evidence(snapshot, zone_domain, baseline_ns_names, baseline_ns_glue):
    trace = (snapshot.flags or {}).get("resolutionTrace") if snapshot else None
    evidence = {
        "resolutionTraceSummary": _resolution_trace_summary(trace),
        "baselineChain": [],
        "observedChain": [],
        "traceMismatchReasons": [],
    }
    if not isinstance(trace, dict):
        return False, evidence, "未采集解析路径追踪证据"

    baseline_ns = sorted(_normalize_dns_value_set(baseline_ns_names))
    baseline_ips = sorted(_normalize_ip_value_set(baseline_ns_glue))
    terminal_ns = _trace_terminal_ns(trace)
    terminal_ips = sorted(_normalize_ip_value_set(trace.get("terminalIps") or []))
    trace_status = str(trace.get("status") or "")
    errors = trace.get("errors") or []
    observed_hops = []
    for hop in trace.get("hops") or []:
        role = str(hop.get("role") or "hop")
        ns_values = hop.get("answerNs") or hop.get("ns") or []
        glue_values = hop.get("glueIps") or []
        observed_hops.append(
            {
                "role": role,
                "server": hop.get("server") or "",
                "rcode": hop.get("rcode") or "",
                "ns": sorted(_normalize_dns_value_set(ns_values)),
                "glueIps": sorted(_normalize_ip_value_set(glue_values)),
                "latencyMs": hop.get("latencyMs"),
                "errorKind": hop.get("errorKind") or "",
            }
        )

    evidence.update(
        {
            "traceStatus": trace_status,
            "baselineChain": ["Root", "%s TLD" % (zone_domain.split(".")[-1] if zone_domain else "TLD")]
            + baseline_ns
            + baseline_ips,
            "observedChain": ["Root"]
            + [
                "%s:%s" % (hop["role"], ",".join(hop["ns"] or hop["glueIps"] or [hop["server"]]))
                for hop in observed_hops
                if hop.get("server") or hop.get("ns") or hop.get("glueIps")
            ],
            "observedTraceHops": observed_hops,
            "terminalNs": terminal_ns,
            "terminalIps": terminal_ips,
            "traceErrors": errors,
        }
    )

    reasons = []
    if trace_status in {"failed", "error"}:
        reasons.append("critical_path_failed")
    recovered_hops = _trace_recovered_hop_indexes(trace)
    for error in errors:
        if error.get("hop") in recovered_hops:
            continue
        error_type = str(error.get("type") or "").lower()
        error_role = str(error.get("role") or "")
        if error_type in {"timeout", "servfail", "refused", "connection_refused", "timeouterror", "dns_error"}:
            reasons.append("%s_%s" % (error_role or "path", error_type))
    if baseline_ns and terminal_ns and _ns_sets_materially_differ(baseline_ns, terminal_ns, zone_domain):
        reasons.append("terminal_ns_mismatch")
    if baseline_ips and terminal_ips and set(baseline_ips).isdisjoint(set(terminal_ips)):
        reasons.append("terminal_ip_mismatch")

    evidence["traceMismatchReasons"] = sorted(set(reasons))
    hit = bool(reasons)
    if hit:
        summary = "需复核异常：解析路径追踪发现 %s" % ", ".join(evidence["traceMismatchReasons"])
    else:
        summary = "未发现解析路径异常"
    return hit, evidence, summary


def _safe_metric_float(value):
    try:
        if value is None or value == "":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _method_evidence_summary_payload(item):
    if not item:
        return {}
    return {
        "id": item.id,
        "methodCode": item.method_code,
        "targetKind": item.target_kind,
        "targetName": item.target_name,
        "targetIp": item.target_ip,
        "status": item.status,
        "summary": item.summary_message,
        "metrics": item.metrics,
        "evidence": item.evidence,
    }


def _historical_method_evidence(snapshot, method_code, target_ip, limit=20):
    if not snapshot or not snapshot.host_id or not target_ip:
        return []
    normal_snapshot_ids = list(
        DnsBatchScanResult.objects.filter(
            host_id=snapshot.host_id,
            status=DnsBatchScanResult.STATUS_NORMAL,
            snapshot_id__isnull=False,
        )
        .exclude(snapshot_id=snapshot.id)
        .values_list("snapshot_id", flat=True)[:100]
    )
    if not normal_snapshot_ids:
        return []
    return list(
        DnsObservationMethodEvidence.objects.filter(
            host_id=snapshot.host_id,
            method_code=method_code,
            target_ip=target_ip,
            status=DnsObservationMethodEvidence.STATUS_SUCCESS,
            snapshot_id__in=normal_snapshot_ids,
        )
        .exclude(snapshot_id=snapshot.id)
        .order_by("-id")[:limit]
    )


def _latency_baseline_from_history(snapshot, target_ip):
    rows = _historical_method_evidence(snapshot, "latency_distribution_analysis", target_ip)
    p95_values = [_safe_metric_float(row.metrics.get("p95Ms")) for row in rows]
    avg_values = [_safe_metric_float(row.metrics.get("avgMs")) for row in rows]
    p95_values = [item for item in p95_values if item is not None]
    avg_values = [item for item in avg_values if item is not None]
    sample_count = min(len(p95_values), len(avg_values))
    baseline = {
        "sampleCount": sample_count,
        "p95AvgMs": round(statistics.mean(p95_values), 2) if p95_values else None,
        "avgAvgMs": round(statistics.mean(avg_values), 2) if avg_values else None,
        "p95StddevMs": round(statistics.pstdev(p95_values), 2) if len(p95_values) > 1 else 0,
        "avgStddevMs": round(statistics.pstdev(avg_values), 2) if len(avg_values) > 1 else 0,
    }
    baseline["status"] = "ready" if sample_count >= 3 else "insufficient"
    return baseline


def _route_fingerprint(hops):
    values = []
    for hop in hops or []:
        address = str((hop or {}).get("address") or "").strip()
        if address:
            values.append(address)
    return values


def _route_baseline_from_history(snapshot, target_ip):
    rows = _historical_method_evidence(snapshot, "route_path_analysis", target_ip)
    hop_counts = []
    reached_count = 0
    fingerprints = []
    for row in rows:
        metrics = row.metrics
        hop_count = _safe_metric_float(metrics.get("hopCount"))
        if hop_count is not None:
            hop_counts.append(hop_count)
        if metrics.get("destinationReached"):
            reached_count += 1
        fingerprints.append(_route_fingerprint(row.evidence.get("hops") or []))
    baseline = {
        "sampleCount": len(rows),
        "hopAvg": round(statistics.mean(hop_counts), 2) if hop_counts else None,
        "hopStddev": round(statistics.pstdev(hop_counts), 2) if len(hop_counts) > 1 else 0,
        "destinationReachedRatio": round(reached_count / len(rows), 4) if rows else None,
        "fingerprints": fingerprints[:5],
    }
    baseline["status"] = "ready" if len(rows) >= 3 else "insufficient"
    return baseline


def _evaluate_latency_distribution_evidence(snapshot):
    item = snapshot.method_evidence.filter(method_code="latency_distribution_analysis").order_by("-id").first()
    if not item:
        evidence = {"baselineStatus": "insufficient", "anomalyReasons": ["missing_method_evidence"], "methodEvidenceIds": []}
        return False, evidence, "未采集延迟分布分析证据"
    metrics = item.metrics
    baseline = _latency_baseline_from_history(snapshot, item.target_ip)
    reasons = []
    if item.status != DnsObservationMethodEvidence.STATUS_SUCCESS:
        evidence = {
            "latencyDistributionSummary": item.summary_message,
            "latencyMetrics": metrics,
            "latencyBaseline": baseline,
            "methodEvidenceIds": [item.id],
            "baselineStatus": baseline["status"],
            "anomalyReasons": [],
            "collectionStatus": item.status,
        }
        return False, evidence, "延迟分布采集失败，已保存证据但不直接判定异常"
    if baseline["status"] != "ready":
        evidence = {
            "latencyDistributionSummary": item.summary_message,
            "latencyMetrics": metrics,
            "latencyBaseline": baseline,
            "methodEvidenceIds": [item.id],
            "baselineStatus": "insufficient",
            "anomalyReasons": [],
        }
        return False, evidence, "延迟分布基线样本不足，暂不判定异常"
    current_p95 = _safe_metric_float(metrics.get("p95Ms"))
    current_avg = _safe_metric_float(metrics.get("avgMs"))
    timeout_count = int(metrics.get("timeoutCount") or 0)
    if current_p95 is not None and baseline["p95AvgMs"] is not None:
        p95_threshold = max(baseline["p95AvgMs"] * 1.8, baseline["p95AvgMs"] + max(baseline["p95StddevMs"] * 3, 50))
        if current_p95 > p95_threshold:
            reasons.append("p95_latency_regression")
    if current_avg is not None and baseline["avgAvgMs"] is not None:
        avg_threshold = max(baseline["avgAvgMs"] * 1.8, baseline["avgAvgMs"] + max(baseline["avgStddevMs"] * 3, 30))
        if current_avg > avg_threshold:
            reasons.append("avg_latency_regression")
    if timeout_count >= max(2, int(metrics.get("sampleCount") or 0) // 2):
        reasons.append("authority_latency_timeouts")
    evidence = {
        "latencyDistributionSummary": item.summary_message,
        "latencyMetrics": metrics,
        "latencyBaseline": baseline,
        "methodEvidenceIds": [item.id],
        "baselineStatus": "ready",
        "anomalyReasons": sorted(set(reasons)),
    }
    return bool(reasons), evidence, (
        "需复核异常：权威链延迟分布偏离历史基线" if reasons else "未发现权威链延迟分布异常"
    )


def _evaluate_route_path_evidence(snapshot):
    item = snapshot.method_evidence.filter(method_code="route_path_analysis").order_by("-id").first()
    if not item:
        evidence = {"baselineStatus": "insufficient", "anomalyReasons": ["missing_method_evidence"], "methodEvidenceIds": []}
        return False, evidence, "未采集路由路径分析证据"
    metrics = item.metrics
    route_hops = item.evidence.get("hops") or []
    baseline = _route_baseline_from_history(snapshot, item.target_ip)
    if item.status != DnsObservationMethodEvidence.STATUS_SUCCESS:
        evidence = {
            "routePathSummary": item.summary_message,
            "routeHops": route_hops,
            "routeBaseline": baseline,
            "methodEvidenceIds": [item.id],
            "baselineStatus": baseline["status"],
            "anomalyReasons": [],
            "collectionStatus": item.status,
        }
        return False, evidence, "路由路径采集失败，已保存证据但不直接判定异常"
    if baseline["status"] != "ready":
        evidence = {
            "routePathSummary": item.summary_message,
            "routeHops": route_hops,
            "routeBaseline": baseline,
            "methodEvidenceIds": [item.id],
            "baselineStatus": "insufficient",
            "anomalyReasons": [],
        }
        return False, evidence, "路由路径基线样本不足，暂不判定异常"
    reasons = []
    current_hop = _safe_metric_float(metrics.get("hopCount"))
    baseline_hop = _safe_metric_float(baseline.get("hopAvg"))
    reached_ratio = _safe_metric_float(baseline.get("destinationReachedRatio"))
    if reached_ratio is not None and reached_ratio >= 0.67 and not metrics.get("destinationReached"):
        reasons.append("authority_route_unreached")
    if current_hop is not None and baseline_hop is not None:
        hop_threshold = max(4, (baseline.get("hopStddev") or 0) * 3)
        if abs(current_hop - baseline_hop) > hop_threshold:
            reasons.append("hop_count_regression")
    current_fingerprint = _route_fingerprint(route_hops)
    baseline_fingerprints = baseline.get("fingerprints") or []
    if current_fingerprint and baseline_fingerprints:
        prefix = current_fingerprint[: min(3, len(current_fingerprint))]
        if not any(prefix == fingerprint[: len(prefix)] for fingerprint in baseline_fingerprints if fingerprint):
            if not metrics.get("destinationReached") or "hop_count_regression" in reasons:
                reasons.append("route_fingerprint_changed")
    evidence = {
        "routePathSummary": item.summary_message,
        "routeHops": route_hops,
        "routeBaseline": baseline,
        "methodEvidenceIds": [item.id],
        "baselineStatus": "ready",
        "anomalyReasons": sorted(set(reasons)),
    }
    return bool(reasons), evidence, (
        "需复核异常：权威链路由路径偏离历史基线" if reasons else "未发现权威链路由路径异常"
    )


def build_snapshot_summary(payload):
    answers = len(
        [item for item in payload.get("records") or [] if item.get("section") == DnsTrustRecordBaseline.SECTION_ANSWER]
    )
    return "%s / answers=%s" % (payload.get("rcode") or "UNKNOWN", answers)


def create_or_update_verdict(host, snapshot, risk_type, status, summary_message, evidence):
    detected_at = timezone.now()
    defaults = {
        "snapshot": snapshot,
        "status": status,
        "severity": RISK_SEVERITY.get(risk_type, ""),
        "summary_message": summary_message[:255],
        "detected_at": detected_at,
        "evidence_text": json_dumps(evidence, {}),
        # QuerySet.update() 不触发 auto_now，必须显式写入；否则情报接口按 update_time 的排序和 updated_since 增量拿不到重新检测的结论
        "update_time": detected_at,
    }
    updated = DnsRiskVerdictLatest.objects.filter(host=host, risk_type=risk_type).update(**defaults)
    if updated:
        return
    try:
        DnsRiskVerdictLatest.objects.create(host=host, risk_type=risk_type, **defaults)
    except IntegrityError:
        DnsRiskVerdictLatest.objects.filter(host=host, risk_type=risk_type).update(**defaults)


def _evaluate_risk(snapshot, allowed_risks, risk_type, status, summary_message, evidence):
    if allowed_risks is not None and risk_type not in allowed_risks:
        return
    create_or_update_verdict(snapshot.host, snapshot, risk_type, status, summary_message, evidence)


def evaluate_snapshot(snapshot, allowed_risks=None):
    host = snapshot.host
    if not host:
        return
    zone_host = get_zone_reference_host(host)
    host_records = list(host.baseline_records.all())
    zone_records = get_zone_related_baseline_records(zone_host, normalize_name(snapshot.zone_domain or host.domain.domain)) if zone_host else host_records
    observed_records = list(snapshot.records.all())
    fqdn = normalize_name(snapshot.fqdn)
    zone_domain = normalize_name(snapshot.zone_domain or host.domain.domain)

    primary_expected = set(values_from_records(host_records, rrname=fqdn, section=DnsTrustRecordBaseline.SECTION_ANSWER))
    primary_observed = set(values_from_records(observed_records, rrname=fqdn, section=DnsTrustRecordBaseline.SECTION_ANSWER))
    record_deletion_hit, expected_fingerprints, observed_fingerprints = _material_record_deletion_state(
        host_records,
        observed_records,
        fqdn,
        snapshot.rcode,
    )
    primary_ttls = [
        item.ttl
        for item in observed_records
        if normalize_name(item.rrname) == fqdn and item.section == DnsTrustRecordBaseline.SECTION_ANSWER and item.ttl is not None
    ]

    baseline_ns_names = set(values_from_records(zone_records, rrtype="NS", rrname=zone_domain))
    observed_ns_names = set(values_from_records(observed_records, rrtype="NS", rrname=zone_domain))
    baseline_ns_glue = {
        item.rrvalue.strip()
        for item in zone_records
        if item.rrtype in {"A", "AAAA"} and normalize_name(item.rrname) in {normalize_name(x) for x in baseline_ns_names}
    }
    observed_ns_glue = {
        item.rrvalue.strip()
        for item in observed_records
        if item.rrtype in {"A", "AAAA"} and normalize_name(item.rrname) in {normalize_name(x) for x in observed_ns_names}
    }
    resolution_path_hit, resolution_path_evidence, resolution_path_summary = _build_resolution_path_evidence(
        snapshot,
        zone_domain,
        baseline_ns_names,
        baseline_ns_glue,
    )
    latency_distribution_hit, latency_distribution_evidence, latency_distribution_summary = _evaluate_latency_distribution_evidence(snapshot)
    route_path_hit, route_path_evidence, route_path_summary = _evaluate_route_path_evidence(snapshot)

    unique_ip_set = set(snapshot.unique_ip_set)
    ip_classes = {classify_ip_class(item) for item in unique_ip_set if item}
    ttl_min = min([item.ttl_min for item in host_records if item.ttl_min is not None] or [0])
    ttl_max = max([item.ttl_max for item in host_records if item.ttl_max is not None] or [0])
    ns_ip_hijack_hit = _material_ns_ip_mismatch(baseline_ns_glue, observed_ns_glue) or (
        _is_ns_host(host) and _material_ns_ip_mismatch(primary_expected, primary_observed)
    )
    ns_ip_evidence = {
        "baselineGlueIps": sorted(baseline_ns_glue),
        "observedGlueIps": sorted(observed_ns_glue),
        "expected": sorted(primary_expected),
        "observed": sorted(primary_observed),
    }
    ns_name_evidence = {"baselineNs": sorted(baseline_ns_names), "observedNs": sorted(observed_ns_names)}
    if resolution_path_evidence.get("resolutionTraceSummary"):
        trace_support = {
            key: resolution_path_evidence.get(key)
            for key in (
                "resolutionTraceSummary",
                "baselineChain",
                "observedChain",
                "traceMismatchReasons",
                "traceStatus",
                "observedTraceHops",
                "terminalNs",
                "terminalIps",
            )
        }
        trace_support["supportingMethodCodes"] = ["resolution_path_analysis"]
        trace_support["supportingMethodLabels"] = [get_method_label_by_code("resolution_path_analysis")]
        ns_ip_evidence.update(trace_support)
        ns_name_evidence.update(trace_support)

    _evaluate_risk(
        snapshot,
        allowed_risks,
        "unreach",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if primary_expected and snapshot.error_kind == "timeout" else DnsRiskVerdictLatest.STATUS_NORMAL,
        "高置信异常：查询超时，建议优先排查解析链路" if primary_expected and snapshot.error_kind == "timeout" else "未发现不可达异常",
        {"expected": sorted(primary_expected), "errorKind": snapshot.error_kind, "rcode": snapshot.rcode},
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "no_service",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if primary_expected and snapshot.error_kind in {"servfail", "connection_refused"} else DnsRiskVerdictLatest.STATUS_NORMAL,
        "高置信异常：目标 DNS 服务返回 SERVFAIL 或连接被拒绝" if primary_expected and snapshot.error_kind in {"servfail", "connection_refused"} else "未发现 no-service 异常",
        {"expected": sorted(primary_expected), "errorKind": snapshot.error_kind, "rcode": snapshot.rcode},
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "refused",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if snapshot.rcode == "REFUSED" else DnsRiskVerdictLatest.STATUS_NORMAL,
        "高置信异常：目标返回 REFUSED" if snapshot.rcode == "REFUSED" else "未发现拒绝查询异常",
        {"rcode": snapshot.rcode},
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "empty_answer",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if primary_expected and snapshot.rcode == "NOERROR" and not primary_observed else DnsRiskVerdictLatest.STATUS_NORMAL,
        "需复核异常：基线要求存在记录，但本次为空，应结合业务变更复核" if primary_expected and snapshot.rcode == "NOERROR" and not primary_observed else "未发现需要复核的空应答异常",
        {"expected": sorted(primary_expected), "observed": sorted(primary_observed), "rcode": snapshot.rcode},
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "record_deletion",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if record_deletion_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        "需复核异常：结构性基线记录缺失，需结合基线完整性与变更记录复核" if record_deletion_hit else "未发现需要复核的记录缺失异常",
        {
            "expected": sorted(primary_expected),
            "observed": sorted(primary_observed),
            "expectedFingerprints": [list(item) for item in sorted(expected_fingerprints)],
            "observedFingerprints": [list(item) for item in sorted(observed_fingerprints)],
            "rcode": snapshot.rcode,
        },
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "resolution_path_anomaly",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if resolution_path_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        resolution_path_summary,
        resolution_path_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "latency_distribution_anomaly",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if latency_distribution_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        latency_distribution_summary,
        latency_distribution_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "route_path_anomaly",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if route_path_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        route_path_summary,
        route_path_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "ns_ip_hijack",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if ns_ip_hijack_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        "需复核异常：NS 主机 IP 与可信集合完全失配，需复核是否为预期变更" if ns_ip_hijack_hit else "未发现需要复核的 NS IP 偏差",
        ns_ip_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "ns_name_hijack",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if baseline_ns_names and observed_ns_names and baseline_ns_names != observed_ns_names else DnsRiskVerdictLatest.STATUS_NORMAL,
        "需复核异常：权威 NS 名称与可信基线不一致，需复核是否为预期变更" if baseline_ns_names and observed_ns_names and baseline_ns_names != observed_ns_names else "未发现需要复核的 NS 名称偏差",
        ns_name_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "wildcard_poisoning",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if (not zone_host.allow_wildcard and snapshot.wildcard_hit) else DnsRiskVerdictLatest.STATUS_NORMAL,
        "随机子域命中有效 RRSet" if (not zone_host.allow_wildcard and snapshot.wildcard_hit) else "未发现泛解析污染风险",
        {"allowWildcard": zone_host.allow_wildcard, "wildcardHit": snapshot.wildcard_hit, "randomLabel": snapshot.random_label},
    )
    dns_rebind_hit = bool(
        not host.allow_rebind
        and len(unique_ip_set) > 1
        and (
            len(ip_classes) > 1
            or (primary_expected and not unique_ip_set.issubset(primary_expected))
            or (ttl_min and any((item or 0) < ttl_min for item in primary_ttls))
            or (ttl_max and any((item or 0) > ttl_max for item in primary_ttls))
        )
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "dns_rebind",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if dns_rebind_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        "同一主机名在短窗口返回异常多值 IP" if dns_rebind_hit else "未发现 DNS Rebind 风险",
        {"allowRebind": host.allow_rebind, "expected": sorted(primary_expected), "observedUniqueIps": sorted(unique_ip_set), "ipClasses": sorted([item for item in ip_classes if item]), "ttls": primary_ttls},
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "axfr_exposed",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if (not zone_host.allow_axfr and snapshot.axfr_success) else DnsRiskVerdictLatest.STATUS_NORMAL,
        "AXFR 可成功传送整区" if (not zone_host.allow_axfr and snapshot.axfr_success) else "未发现 AXFR 暴露风险",
        {"allowAxfr": zone_host.allow_axfr, "axfrSuccess": snapshot.axfr_success, "axfrRecordCount": snapshot.axfr_record_count, "axfrZoneHash": snapshot.axfr_zone_hash},
    )


def _extract_signature_from_dns_result(query_name, record_type, step_result):
    values = []
    for row in step_result.get("answer") or []:
        parsed = parse_rr_line(row)
        if not parsed:
            continue
        if normalize_name(parsed["rrname"]) != normalize_name(query_name):
            continue
        values.append("%s:%s" % (parsed["rrtype"], normalize_name(parsed["rrvalue"]) if parsed["value_kind"] == "domain" else parsed["rrvalue"].strip()))
    return {
        "rcode": str(step_result.get("rcode") or ""),
        "recordType": str(record_type or "").upper(),
        "values": sorted(set(values)),
    }


def _build_resolver_consensus_plan(host):
    zone_domain = normalize_name(host.domain.domain)
    fqdn = normalize_name(host.fqdn)
    if fqdn == zone_domain:
        return [
            {"query_name": zone_domain, "record_type": "A"},
            {"query_name": zone_domain, "record_type": "NS"},
        ]
    if _is_ns_host(host):
        return [
            {"query_name": fqdn, "record_type": "A"},
            {"query_name": fqdn, "record_type": "AAAA"},
        ]
    return [
        {"query_name": fqdn, "record_type": "A"},
        {"query_name": fqdn, "record_type": "CNAME"},
    ]


def _split_resolver_signature_values(values):
    grouped = defaultdict(set)
    for item in values or []:
        text = str(item or "").strip()
        if not text:
            continue
        if ":" in text:
            rrtype, rrvalue = text.split(":", 1)
        else:
            rrtype, rrvalue = "", text
        rrtype = rrtype.upper().strip()
        rrvalue = rrvalue.strip()
        if rrtype in {"NS", "CNAME", "PTR"}:
            rrvalue = normalize_name(rrvalue)
        if rrtype and rrvalue:
            grouped[rrtype].add(rrvalue)
    return grouped


def _resolver_signature_payload(signature):
    payload = signature or {}
    values = sorted(set(payload.get("values") or []))
    return {
        "rcode": str(payload.get("rcode") or "").upper(),
        "recordType": str(payload.get("recordType") or "").upper(),
        "values": values,
        "groups": _split_resolver_signature_values(values),
    }


def _has_terminal_ip_values(groups):
    return bool(groups.get("A") or groups.get("AAAA"))


def _has_non_public_terminal_ip(groups):
    for rrtype in ("A", "AAAA"):
        for value in groups.get(rrtype, set()):
            if classify_ip_class(value) in {"private", "reserved"}:
                return True
    return False


def _is_material_query_divergence(signatures):
    normalized = [_resolver_signature_payload(item) for item in signatures]
    if len(normalized) < 2:
        return False
    comparable = [
        {
            "rcode": item["rcode"],
            "recordType": item["recordType"],
            "values": item["values"],
        }
        for item in normalized
    ]
    if len({json.dumps(item, ensure_ascii=False, sort_keys=True) for item in comparable}) <= 1:
        return False
    record_type = next((item["recordType"] for item in normalized if item["recordType"]), "")
    rcodes = {item["rcode"] for item in normalized}
    if record_type == "AAAA" and not any(item["values"] for item in normalized):
        return False
    if record_type in {"A", "AAAA"}:
        if any(_has_non_public_terminal_ip(item["groups"]) for item in normalized):
            return True
        if any(not item["values"] for item in normalized):
            return True
        if any(item["rcode"] not in {"", "NOERROR"} for item in normalized):
            return True
        cname_sets = {
            tuple(sorted(item["groups"].get("CNAME", set())))
            for item in normalized
            if item["groups"].get("CNAME")
        }
        if len(cname_sets) > 1:
            return True
        if any(_has_terminal_ip_values(item["groups"]) for item in normalized):
            return False
        return False
    if record_type == "CNAME":
        if any(item["rcode"] not in {"", "NOERROR"} for item in normalized):
            return True
        cname_sets = {tuple(sorted(item["groups"].get("CNAME", set()))) for item in normalized}
        return len(cname_sets) > 1
    if record_type == "NS":
        if any(item["rcode"] not in {"", "NOERROR"} for item in normalized):
            return True
        ns_sets = {tuple(sorted(item["groups"].get("NS", set()))) for item in normalized}
        return len(ns_sets) > 1
    return len({json.dumps(item, ensure_ascii=False, sort_keys=True) for item in comparable}) > 1


def _find_material_resolver_divergence_keys(signatures):
    if len(signatures or {}) < 2:
        return []
    query_keys = []
    for payload in signatures.values():
        for key in payload.keys():
            if key not in query_keys:
                query_keys.append(key)
    divergent_keys = []
    for query_key in query_keys:
        query_signatures = [payload.get(query_key) or {} for payload in signatures.values() if payload.get(query_key) is not None]
        if _is_material_query_divergence(query_signatures):
            divergent_keys.append(query_key)
    return divergent_keys


def _probe_resolver_consensus(host, resolver_pool, timeout_seconds):
    from netprobe.services.executors import run_single_dns_query

    signatures = OrderedDict()
    errors = []
    for resolver_ip in normalize_resolver_pool("", resolver_pool):
        resolver_signatures = OrderedDict()
        for probe in _build_resolver_consensus_plan(host):
            try:
                result = run_single_dns_query(
                    query_name=probe["query_name"],
                    record_type=probe["record_type"],
                    resolver_ip=resolver_ip,
                    timeout=timeout_seconds,
                    transport="udp",
                    server_mode="resolver",
                    edns=True,
                    dnssec=False,
                )
            except Exception as exc:
                errors.append(
                    {
                        "resolver": resolver_ip,
                        "queryName": probe["query_name"],
                        "recordType": probe["record_type"],
                        "error": str(exc),
                    }
                )
                continue
            key = "%s/%s" % (probe["query_name"], probe["record_type"])
            resolver_signatures[key] = _extract_signature_from_dns_result(probe["query_name"], probe["record_type"], result)
        if resolver_signatures:
            signatures[resolver_ip] = resolver_signatures
    divergent_keys = _find_material_resolver_divergence_keys(signatures)
    return {
        "resolverCount": len(signatures),
        "divergence": bool(divergent_keys),
        "divergentKeys": divergent_keys,
        "signatures": signatures,
        "errors": errors,
    }


def evaluate_resolver_divergence(snapshot, resolver_pool, timeout_seconds=3, allowed_risks=None):
    if allowed_risks is not None and "resolver_divergence" not in allowed_risks:
        return None
    if not snapshot or not snapshot.host_id:
        return None
    normalized_pool = normalize_resolver_pool(snapshot.resolver_ip, resolver_pool)
    if len(normalized_pool) < 2:
        return None
    consensus = _probe_resolver_consensus(snapshot.host, normalized_pool, timeout_seconds)
    divergent_keys = _find_material_resolver_divergence_keys(consensus.get("signatures") or {})
    divergence = bool(divergent_keys)
    create_or_update_verdict(
        snapshot.host,
        snapshot,
        "resolver_divergence",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if divergence else DnsRiskVerdictLatest.STATUS_NORMAL,
        "需复核异常：跨公共解析器结果不一致，疑似存在跨运营实体解析差异" if divergence else "未发现跨解析器差异异常",
        {
            "resolverPool": normalized_pool,
            "resolverCount": consensus["resolverCount"],
            "divergentKeys": divergent_keys,
            "signatures": consensus["signatures"],
            "errors": consensus["errors"],
        },
    )
    return consensus


@transaction.atomic
def record_dns_observation(region_result, observation_payload, scan_job=None, allowed_risks=None, host=None):
    if not observation_payload:
        return None
    fqdn = normalize_name(observation_payload.get("fqdn"))
    # 判定要记在任务指定的主机上；拿不到时才按域名查找，并优先采用探测结果带回的主机 id
    if host is not None and normalize_name(getattr(host, "fqdn", "")) != fqdn:
        host = None
    if host is None:
        host = find_trust_host(fqdn, host_id=observation_payload.get("host_id") or observation_payload.get("hostId"))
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
                summary_message=str(item.get("summary") or item.get("summaryMessage") or "")[:255],
                metrics_text=json_dumps(item.get("metrics"), {}),
                evidence_text=json_dumps(item.get("evidence"), {}),
                raw_output_text=str(item.get("rawOutput") or item.get("raw_output") or ""),
            )
        )
    if method_evidence_rows:
        DnsObservationMethodEvidence.objects.bulk_create(method_evidence_rows, batch_size=20)
    if snapshot.compare_with_trust and snapshot.host_id and snapshot.host.baseline_status == DnsTrustHost.STATUS_TRUSTED:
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


def build_host_discovery_plan(host):
    zone_domain = normalize_name(host.domain.domain)
    role_notes = str(host.notes or "").lower()
    is_apex = normalize_name(host.fqdn) == zone_domain
    is_ns_host = "role=ns_host" in role_notes or role_notes.startswith("ns host") or host.fqdn.startswith("ns")
    if is_apex:
        return [
            {"query_name": zone_domain, "record_type": "A", "transport": "udp", "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "AAAA", "transport": "udp", "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "NS", "transport": "udp", "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "SOA", "transport": "udp", "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "A", "transport": "udp", "server_mode": "resolver", "random_label": True},
            {"query_name": zone_domain, "record_type": "AXFR", "transport": "tcp", "server_mode": "authoritative"},
        ]
    if is_ns_host:
        return [
            {"query_name": host.fqdn, "record_type": "A", "transport": "udp", "server_mode": "resolver"},
            {"query_name": host.fqdn, "record_type": "AAAA", "transport": "udp", "server_mode": "resolver"},
        ]
    return [
        {"query_name": host.fqdn, "record_type": "A", "transport": "udp", "server_mode": "resolver"},
        {"query_name": host.fqdn, "record_type": "AAAA", "transport": "udp", "server_mode": "resolver"},
        {"query_name": host.fqdn, "record_type": "CNAME", "transport": "udp", "server_mode": "resolver"},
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
    return {
        "resolver": resolver,
        "record_type": "A",
        "timeout": timeout,
        "transport": "udp",
        "server_mode": "resolver",
        "compare_with_trust": False,
        "query_plan": build_host_discovery_plan(host),
    }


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
    return {
        "host": host,
        "rows": rows,
        "nsValues": sorted(ns_values),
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
            payload = async_result.get(timeout=get_dnsrisk_probe_task_timeout_seconds())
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

    batch = DnsTrustCandidateBatch.objects.create(
        source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
        source_label=str(source_label or "dns candidate discovery")[:128],
        environment=environment,
        status=DnsTrustCandidateBatch.STATUS_DRAFT,
        requested_by=requested_by,
        summary_message="候选发现执行中",
        manifest_text="",
        meta_text=json_dumps({"resolver": resolver, "timeout": timeout, "hostIds": [host.id for host in hosts[:1000]]}, {}),
    )
    candidate_rows = []
    candidate_seen = set()
    discovered_ns_hosts = []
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
            max_workers = min(max_workers, 1)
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
            "processedHostCount": len(processed_host_ids),
            "candidateCount": len(candidate_rows),
            "discoveredNsHosts": discovered_ns_hosts[:500],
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
        host.baseline_records.all().delete()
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
                )
                for record in records
            ],
            batch_size=200,
        )
        host.baseline_status = DnsTrustHost.STATUS_TRUSTED
        if host.domain.environment == DnsTrustDomain.ENV_PROD:
            host.baseline_source = DnsTrustHost.SOURCE_MANUAL
        host.save(update_fields=["baseline_status", "baseline_source", "update_time"])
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


def _is_ns_host(host):
    role_notes = str(host.notes or "").lower()
    fqdn = normalize_name(host.fqdn)
    zone_domain = normalize_name(host.domain.domain)
    first_label = fqdn.split(".", 1)[0]
    return "role=ns_host" in role_notes or role_notes.startswith("ns host") or (
        fqdn != zone_domain and first_label.startswith("ns")
    )


def build_batch_scan_query_plan(host):
    zone_domain = normalize_name(host.domain.domain)
    fqdn = normalize_name(host.fqdn)
    if fqdn == zone_domain:
        return [
            {"query_name": zone_domain, "record_type": "A", "transport": "udp", "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "AAAA", "transport": "udp", "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "NS", "transport": "udp", "server_mode": "resolver"},
            {"query_name": zone_domain, "record_type": "SOA", "transport": "udp", "server_mode": "resolver"},
        ]
    if _is_ns_host(host):
        return [
            {"query_name": fqdn, "record_type": "A", "transport": "udp", "server_mode": "resolver"},
            {"query_name": fqdn, "record_type": "AAAA", "transport": "udp", "server_mode": "resolver"},
        ]
    return [
        {"query_name": fqdn, "record_type": "A", "transport": "udp", "server_mode": "resolver"},
        {"query_name": fqdn, "record_type": "AAAA", "transport": "udp", "server_mode": "resolver"},
        {"query_name": fqdn, "record_type": "CNAME", "transport": "udp", "server_mode": "resolver"},
    ]


def _highest_severity(verdicts):
    level = ""
    for verdict in verdicts:
        severity = str(getattr(verdict, "severity", "") or "")
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(level, 0):
            level = severity
    return level


def _serialize_verdict_summary(verdict):
    method_code = get_method_code_by_risk(verdict.risk_type)
    return {
        "riskType": verdict.risk_type,
        "methodCode": method_code,
        "methodLabel": get_method_label_by_code(method_code),
        "status": verdict.status,
        "severity": verdict.severity,
        "confidenceTier": get_risk_confidence_tier(verdict.risk_type),
        "confidenceLabel": get_risk_confidence_label(verdict.risk_type),
        "summary": verdict.summary_message,
        "detectedAt": verdict.detected_at.isoformat() if verdict.detected_at else None,
        "snapshotId": verdict.snapshot_id,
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


def _build_scan_result_defaults(job, host, snapshot, result_payload, suspicious_verdicts):
    suspicious_risk_types = [verdict.risk_type for verdict in suspicious_verdicts]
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
                "verdicts": [_serialize_verdict_summary(item) for item in suspicious_verdicts],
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


def _build_scan_probe_options(job, host):
    return {
        "resolver": job.resolver_ip,
        "record_type": "A",
        "timeout": job.timeout_seconds,
        "transport": "udp",
        "server_mode": "resolver",
        "compare_with_trust": True,
        "hostId": host.id,
        "query_plan": build_batch_scan_query_plan(host),
    }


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
    if snapshot and host.baseline_status == DnsTrustHost.STATUS_TRUSTED:
        evaluate_resolver_divergence(
            snapshot,
            resolver_pool=resolver_pool,
            timeout_seconds=job.timeout_seconds,
            allowed_risks=STABLE_BATCH_RISKS,
        )
        suspicious_verdicts = list(
            DnsRiskVerdictLatest.objects.filter(
                host=host,
                snapshot=snapshot,
                risk_type__in=STABLE_BATCH_RISKS,
                status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
            ).order_by("risk_type")
        )
    defaults = _build_scan_result_defaults(job, host, snapshot, result_payload, suspicious_verdicts)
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
    error_hosts = 0
    for row in rows:
        if row.status == DnsBatchScanResult.STATUS_SUSPICIOUS:
            suspicious_hosts += 1
            risk_counter.update(row.risk_types)
            method_codes = row.evidence.get("methodCodes") or [
                get_method_code_by_risk(risk_type)
                for risk_type in row.risk_types
                if get_method_code_by_risk(risk_type)
            ]
            method_counter.update([item for item in method_codes if item])
            if row.severity:
                severity_counter.update([row.severity])
            confidence_tier = row.evidence.get("confidenceTier") or get_highest_confidence_tier(row.risk_types)
            if confidence_tier:
                confidence_counter.update([confidence_tier])
            if row.domain_id and row.domain:
                domain_counter.update([row.domain.domain])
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
    )
    return {
        "processed_hosts": len(rows),
        "success_hosts": success_hosts,
        "suspicious_hosts": suspicious_hosts,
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
    return async_result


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
            payload = async_result.get(timeout=get_dnsrisk_probe_task_timeout_seconds())
        except Exception as exc:
            return [_scan_probe_error(task["hostId"], "probe execution failed: %s" % exc, error_kind="probe_timeout") for task in tasks]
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
            max_workers = min(max_workers, 1)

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
):
    normalized_concurrency = max(1, int(concurrency or 0)) if concurrency else get_dnsrisk_recommended_scan_concurrency(default_value=10)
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
                    "flags": {},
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
                    "flags": {},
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
                    "flags": {},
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
                    "flags": {},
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
                    "flags": {},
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
                    "flags": {},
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
                    "flags": {},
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
    return {
        "recentCompletedJobCount": len(jobs),
        "recentMeasuredHostCount": sum(int(item.processed_hosts or 0) for item in jobs),
        "recentNormalHostCount": sum(int(item.success_hosts or 0) for item in jobs),
        "recentSuspiciousHostCount": sum(int(item.suspicious_hosts or 0) for item in jobs),
        "recentErrorHostCount": sum(int(item.error_hosts or 0) for item in jobs),
        "latestCompletedAt": latest_job.finished_at.isoformat() if latest_job and latest_job.finished_at else None,
    }


def get_ownership_kpi_payload(environment=DnsTrustDomain.ENV_PROD):
    recent_jobs = _load_recent_completed_scan_jobs(environment)
    measurement = _build_real_measurement_stats(recent_jobs)
    measured_hosts = int(measurement.get("recentMeasuredHostCount") or 0)
    normal_hosts = int(measurement.get("recentNormalHostCount") or 0)
    accuracy_percent = round((normal_hosts / measured_hosts) * 100, 2) if measured_hosts else 0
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
